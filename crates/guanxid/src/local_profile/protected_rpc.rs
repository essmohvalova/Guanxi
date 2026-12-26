//! Opt-in Stage 3 (`#109`) protected local test profile (`bootstrap v3`).
//!
//! Wires real `#102` (`storage::atomic`), `#103` (`storage::trust`), `#104` (`storage::grants`),
//! `#105` (`storage::budgets`), `#106` (`storage::finalgate`), `#107` (`storage::dispatch`), and
//! `#108` (`storage::restore` + `epoch_link::EpochCheckedDispatchGuard`) on one `ProfileWriter`
//! inside `--local-test-profile`, using one fixed synthetic HTTPS origin
//! (`https://local-test.example`, zero network), a separate synthetic HMAC key, and a local
//! controlled receiver (`<profile_dir>/receiver.jsonl`).
//!
//! Does **not** touch `v1`, `v2`, CLI flags, `guanxi-contract`, or `--mock` Gate 1.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, PolicyEffect, PolicyRequestContext,
    TaintLevel, TrustLevel,
};
use guanxi_contract::rpc::{
    canonicalize_replay_request_payload, RpcErrorCode, RpcId, RpcRequestId, JSONRPC_VERSION,
    MAX_FRAME_BYTES, OPERATION_GET_RECEIPT_METHOD,
};
use guanxi_contract::task_handoff::TaskId;
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique, CONTRACT_VERSION};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::authorization::{
    compute_bundle_sha256, compute_bundle_signature_hex, constant_time_eq, sha256_bytes,
    stage_and_validate, standard_policy_bundle_candidate, standard_trusted_policy_config,
    strictest_taint, to_lower_hex, AuthorizationMode, CedarAuthorizer, DecisionPolicyEvaluator,
    EffectState, ExpectedDecision, InMemoryAuditSink, InMemoryRevocationPersistence, OwnerContext,
    PolicyBundleCandidate, PolicyClock, PolicyDocument, PolicyErrorClass, PolicyEvalRequest,
    PolicyExample, PolicyOutcomeCode, PolicyStore, RawDecisionKind, RevocationPersistence,
    RevocationState, RevocationTarget, SchemaFormat, SecretKey, SystemPolicyClock,
    STANDARD_SCHEMA_VERSION_V1,
};
use crate::rpc::{encode_error_frame, ok_result_byte_budget, BoundedVecWriter};
use crate::storage::atomic::{
    migrate as migrate_atomic, prepare_append_journal_frame, prepare_create_task_frame,
    prepare_get_handoff_frame, set_authority_tx, verify_migrated_for_local_test, AtomicError,
    AtomicLimits, TrustedContext, ATOMIC_METHOD_APPEND_JOURNAL, ATOMIC_METHOD_CREATE,
    ATOMIC_METHOD_GET_HANDOFF,
};
use crate::storage::budgets::{self, BudgetUsage, TrustedSource, TrustedTariff};
use crate::storage::dispatch::{self, AttemptView};
use crate::storage::finalgate::{
    DispatchTargetKind, ExpectedOperationFacts, FinalAdmissionRequest, FinalDenyCode,
    PreparedExecutorRequest, TrustedChannelFacts,
};
use crate::storage::grants::{
    self, GrantConstraints, PolicyBinding, RevocationKind, RevokeGrantRequest, RootGrantRequest,
    TrustedActorBinding, TrustedAuthority, GRANT_METHOD_REVOKE,
};
use crate::storage::restore::{
    self, ArtifactPart, BuildEnvelope, BuildKind, BuildManifest, DependencyVersion,
    ExpectedGeneration, PreparedBuild, RestoreMode, TrustedBuildPin,
    TrustedChannel as RestoreChannel, TrustedRecoveryAuthority,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver, GrantDomainTrustBindingRequest,
    IndependentTrustFreshness, L4GrantConsent, TrustAccessContext, TrustCommandEnvelope,
    TrustFreshness, TRUST_METHOD_GRANT, TRUST_METHOD_LIST, TRUST_METHOD_REVOKE, TRUST_METHOD_USE,
};
use crate::storage::{OpenMode, OperationKey, ProfileId, ProfileStorage, SqlValue, StorageError};

use super::imp::{
    build_evaluator_with_facts, fail, fixed_synthetic_envelope, is_forbidden_context_key,
    now_unix_ms, LocalPolicy, ProfileResult, LOCAL_TEST_POLICY_VERSION, POLICY_ISSUER,
    POLICY_KEY_ID, PROFILE_ID_PREFIX,
};
use super::protected_dispatch::{
    parse_get_receipt, protected_method_is_supported, BindingAnchor, CedarFaultReport,
    ProtectedDispatchService, ProtectedReceiptAccess, ReceiverDelivery, SettleOutcomeKind,
    SubmitInput, SubmitOutcomeKind,
};

/// Internal test-only RPC methods accepted strictly under `bootstrap v3`.
pub(super) const PROTECTED_SUBMIT_METHOD: &str = "local_test.protected.submit";
pub(super) const PROTECTED_SETTLE_ACK_METHOD: &str = "local_test.protected.settle_ack";

const FLAG_PROTECTED_ENABLE: u8 = 0x01;
const FLAG_REVOKE_BINDING: u8 = 0x02;
const FLAG_REVOKE_GRANT: u8 = 0x04;
const FLAG_CEDAR_FAULT: u8 = 0x08;
const FLAG_REVOKE_BUILD: u8 = 0x10;
const FLAG_STALE_BINDING_ANCHOR: u8 = 0x20;
const FLAG_REVOKE_POLICY_ACTION: u8 = 0x40;
const ALLOWED_FLAGS_MASK: u8 = FLAG_PROTECTED_ENABLE
    | FLAG_REVOKE_BINDING
    | FLAG_REVOKE_GRANT
    | FLAG_CEDAR_FAULT
    | FLAG_REVOKE_BUILD
    | FLAG_STALE_BINDING_ANCHOR
    | FLAG_REVOKE_POLICY_ACTION;

const FAULT_NONE: u8 = 0;
const FAULT_EXIT_AFTER_DISPATCH_WRITE: u8 = 1;
const FAULT_LOSE_ACK_AFTER_WRITE: u8 = 2;
const FAULT_EXIT_AFTER_COMMIT_BEFORE_FIRST_BYTE: u8 = 3;
const FAULT_EXIT_AFTER_SETTLE_BEFORE_REPLY: u8 = 4;
const FAULT_EXIT_AFTER_TASK_COMMIT_BEFORE_REPLY: u8 = 5;
const BOOTSTRAP_V3_TAIL_LEN: usize = 32 + 5;

const PROTECTED_META_TABLE: &str = "local_test_protected_meta";
const PROTECTED_SCHEMA_TABLE: &str = "local_test_protected_schema";
const PROTECTED_POLICY_REVOCATIONS_TABLE: &str = "local_test_policy_revocations";
const PROTECTED_SCHEMA_VERSION_V2: i64 = 2;
const PROTECTED_REVOKED_ACTION: &str = "domain.send";
const RECEIVER_FILE_NAME: &str = "receiver.jsonl";
const MAX_RECEIVER_LOG_BYTES: u64 = 256 * 1024;
const MAX_RECEIVER_RECORDS: usize = 1024;

const PROTECTED_BINDING_ID: &str = "local-test-domain-binding-1";
const PROTECTED_ROOT_GRANT_ID: &str = "local-test-root-grant-1";
const PROTECTED_NODE_ID: &str = "local-test-node-1";
const PROTECTED_SESSION_ID: &str = "local-test-session-1";
const PROTECTED_TASK_ID: &str = "local-test-protected-task-1";
const PROTECTED_AREA_ID: &str = "local-test-area-1";
const PROTECTED_EXECUTOR_ID: &str = "local-test-executor-1";
const PROTECTED_EXECUTOR_VERSION: &str = "1.0.0";
const PROTECTED_SOURCE_ID: &str = "local-test-source-1";
const PROTECTED_TARIFF_ID: &str = "local-test-tariff-1";
const PROTECTED_ACTION_ID: &str = "local-test-domain-send-1";
const PROTECTED_ORIGIN: &str = "https://local-test.example";
const PROTECTED_METHOD: &str = "POST";
const PROTECTED_PATH_PREFIX: &str = "/local-test/protected";
const PROTECTED_PATH: &str = "/local-test/protected/submit";
const PROTECTED_INTENT: &str = "submit:SyntheticProtectedAction";
const PROTECTED_BODY_BYTES: &[u8] = b"guanxi-local-test-protected-synthetic-payload-v1";
const PROTECTED_SENSITIVITY_CLASS: DataSensitivityClass = DataSensitivityClass::PersonalPii;
const PROTECTED_APPROVAL_ID: &str = "local-test-consent-1";
const PROTECTED_APPROVED_BY: &str = "local-test-profile-fixture";
const PROTECTED_GRANT_OP_KEY: &str = "local-test-grant-binding-1";
const PROTECTED_REVOKE_BINDING_OP_KEY: &str = "local-test-revoke-binding-1";
const PROTECTED_REVOKE_GRANT_OP_KEY: &str = "local-test-revoke-grant-1";
const PROTECTED_GENERATION_ID: &str = "local-test-gen-1";
const PROTECTED_INDEX_METADATA_VERSION: u64 = 1;
const PROTECTED_ARTIFACT_TAG: &[u8] = b"guanxi-local-test-artifact-v1";
const PROTECTED_DEP_LOCK_TAG: &[u8] = b"guanxi-local-test-dep-v1";
const PROTECTED_POLICY_KEY_BYTES: &[u8] = b"guanxi-local-test-profile-policy-hmac-key-v1";

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const DEADLINE_WINDOW_MS: u64 = 2 * HOUR_MS;
const REQ_USD_MICROS: u64 = 10_000;
const REQ_TOKENS: u64 = 1_000;
const REQ_WALL_MS: u64 = 5_000;
const REQ_STEPS: u32 = 1;
const STALE_ANCHOR_ROW_SEQ: u64 = 99;

const REQUIRED_PROTECTED_TABLES: &[&str] = &[
    PROTECTED_META_TABLE,
    "domain_trust_bindings",
    "domain_trust_journal",
    "guanxi_grants",
    "guanxi_grant_revocations",
    "guanxi_grant_audit",
    "_guanxi_budget_profile",
    "_guanxi_budget_accounts",
    "_guanxi_budget_reservations",
    "_guanxi_budget_reservation_accounts",
    "restore_meta",
    "restore_boot",
    "_guanxi_dispatch_meta",
    "dispatch_events",
    "dispatch_attempts",
    "dispatch_settlements",
];

const ALLOWED_PARAMS_KEYS: &[&str] = &[
    "origin",
    "method",
    "path",
    "operation_intent",
    "body_sha256",
    "sensitivity_class",
    "taint_level",
    "amount_usd_micros",
    "tokens",
    "steps",
    "peer_scope",
];

const ALLOWED_SETTLE_ACK_KEYS: &[&str] = &[
    "confirmation_id",
    "actual_usd_micros",
    "actual_tokens",
    "actual_steps",
];

/// Unforgeable internal proof allowing [`L4GrantConsent::for_local_test_profile`] only for the
/// single fixed synthetic binding created by `--local-test-profile` (`bootstrap v3`).
pub(crate) struct LocalTestConsentProof {
    owner_id: String,
    profile_id: String,
    binding_id: String,
    version: u64,
}

impl LocalTestConsentProof {
    fn issue(
        owner_id: &str,
        profile_id: &str,
        binding_id: &str,
        version: u64,
    ) -> ProfileResult<Self> {
        if !profile_id.starts_with(PROFILE_ID_PREFIX)
            || binding_id != PROTECTED_BINDING_ID
            || version != 1
            || !is_clean_identifier(owner_id, 256)
        {
            return Err(fail("invalid local test consent proof scope"));
        }
        Ok(Self {
            owner_id: owner_id.to_owned(),
            profile_id: profile_id.to_owned(),
            binding_id: binding_id.to_owned(),
            version,
        })
    }

    pub(crate) fn verified_scope<'a>(
        &'a self,
        binding: &DomainTrustBinding,
    ) -> Result<(&'a str, &'a str, u64), StorageError> {
        let valid_scope = self.profile_id.starts_with(PROFILE_ID_PREFIX)
            && self.binding_id == PROTECTED_BINDING_ID
            && self.version == 1
            && binding.binding_id == PROTECTED_BINDING_ID
            && binding.origin == PROTECTED_ORIGIN
            && binding.peer_scope == PeerTrustScope::OwnerLocalOnly
            && binding.allowed_classes.as_slice() == [PROTECTED_SENSITIVITY_CLASS]
            && binding.allowed_methods.len() == 1
            && binding.allowed_methods[0] == PROTECTED_METHOD
            && binding.path_prefixes.len() == 1
            && binding.path_prefixes[0] == PROTECTED_PATH_PREFIX
            && !binding.revoked;
        if !valid_scope {
            return Err(StorageError::TransactionFailed(
                "local test consent scope mismatch".to_owned(),
            ));
        }
        Ok((
            self.owner_id.as_str(),
            self.profile_id.as_str(),
            self.version,
        ))
    }
}

pub(super) struct ProtectedBootstrapOptions {
    hmac_key: Zeroizing<[u8; 32]>,
    revoke_binding: bool,
    revoke_grant: bool,
    cedar_fault: bool,
    revoke_build: bool,
    stale_binding_anchor: bool,
    revoke_policy_action: bool,
    fault_code: u8,
    expected_restore_epoch: u64,
    anchor_binding_version: u64,
    anchor_row_seq: u64,
}

pub(super) struct ProtectedReadyInfo {
    pub(super) restore_generation_epoch: u64,
    pub(super) restore_mode: &'static str,
    pub(super) dispatch_generation: u64,
    pub(super) recovered_events: u32,
    pub(super) reconcile_only: bool,
}

pub(super) fn parse_bootstrap_v3_tail(
    tail: &[u8],
    sqlcipher_key: &Zeroizing<[u8; 32]>,
    mode: OpenMode,
    subject_present: bool,
) -> Result<ProtectedBootstrapOptions, &'static str> {
    if tail.len() != BOOTSTRAP_V3_TAIL_LEN {
        return Err("invalid bootstrap v3 options length");
    }
    let mut raw_hmac = [0u8; 32];
    raw_hmac.copy_from_slice(&tail[..32]);
    if raw_hmac.iter().all(|&byte| byte == 0) {
        raw_hmac.zeroize();
        return Err("bootstrap v3 hmac key is unavailable");
    }
    if raw_hmac == **sqlcipher_key {
        raw_hmac.zeroize();
        return Err("bootstrap v3 hmac key must differ from sqlcipher key");
    }
    let hmac_key = Zeroizing::new(raw_hmac);
    raw_hmac.zeroize();

    let flags = tail[32];
    if (flags & !ALLOWED_FLAGS_MASK) != 0 {
        return Err("invalid bootstrap v3 flags");
    }
    if (flags & FLAG_PROTECTED_ENABLE) == 0 {
        return Err("bootstrap v3 requires protected opt-in flag");
    }
    let fault_code = tail[33];
    if !matches!(
        fault_code,
        FAULT_NONE
            | FAULT_EXIT_AFTER_DISPATCH_WRITE
            | FAULT_LOSE_ACK_AFTER_WRITE
            | FAULT_EXIT_AFTER_COMMIT_BEFORE_FIRST_BYTE
            | FAULT_EXIT_AFTER_SETTLE_BEFORE_REPLY
            | FAULT_EXIT_AFTER_TASK_COMMIT_BEFORE_REPLY
    ) {
        return Err("invalid bootstrap v3 fault code");
    }
    let expected_restore_epoch = u64::from(tail[34]);
    if expected_restore_epoch == 0 {
        return Err("bootstrap v3 expected restore epoch must be >= 1");
    }
    let anchor_binding_version = u64::from(tail[35]);
    let anchor_row_seq = u64::from(tail[36]);
    match mode {
        OpenMode::CreateNew => {
            if !subject_present {
                return Err("bootstrap v3 CreateNew requires confirmed subject");
            }
            if expected_restore_epoch != 1 {
                return Err("bootstrap v3 CreateNew requires expected restore epoch 1");
            }
            if (anchor_binding_version != 0 && anchor_binding_version != 1)
                || (anchor_row_seq != 0 && anchor_row_seq != 1)
            {
                return Err("bootstrap v3 CreateNew anchor must be 0 or 1");
            }
        }
        OpenMode::OpenExisting => {
            if anchor_binding_version == 0 || anchor_row_seq == 0 {
                return Err("bootstrap v3 OpenExisting requires independent binding anchor");
            }
        }
    }

    Ok(ProtectedBootstrapOptions {
        hmac_key,
        revoke_binding: (flags & FLAG_REVOKE_BINDING) != 0,
        revoke_grant: (flags & FLAG_REVOKE_GRANT) != 0,
        cedar_fault: (flags & FLAG_CEDAR_FAULT) != 0,
        revoke_build: (flags & FLAG_REVOKE_BUILD) != 0,
        stale_binding_anchor: (flags & FLAG_STALE_BINDING_ANCHOR) != 0,
        revoke_policy_action: (flags & FLAG_REVOKE_POLICY_ACTION) != 0,
        fault_code,
        expected_restore_epoch,
        anchor_binding_version: if anchor_binding_version == 0 {
            1
        } else {
            anchor_binding_version
        },
        anchor_row_seq: if anchor_row_seq == 0 {
            1
        } else {
            anchor_row_seq
        },
    })
}

struct FixedHmacResolver {
    key: Zeroizing<[u8; 32]>,
    expected_profile: ProfileId,
}

impl DestinationTrustHmacKeyResolver for FixedHmacResolver {
    fn resolve_hmac_key(
        &self,
        profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        if profile_id != &self.expected_profile {
            return Err(StorageError::ProfileMismatch);
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&self.key[..]);
        let result = DestinationTrustHmacKey::from_raw_bytes(raw);
        raw.zeroize();
        result
    }
}

struct LocalFileReceiver {
    path: PathBuf,
    dir: PathBuf,
    exit_after_write: bool,
    lose_ack_after_write: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiverRecord {
    owner_id: String,
    profile_id: String,
    rpc_method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    recipient: String,
    action_sha256: String,
    effect_key: String,
    billing_key: String,
    origin: String,
    method: String,
    path: String,
    intent: String,
    body_sha256: String,
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    binding_version: u64,
    usd_micros: u64,
    tokens: u64,
    wall_time_ms: u64,
    steps: u32,
    policy_generation: u64,
    revocation_epoch: u64,
    confirmation_id: String,
}

struct ReceiverAckClaim<'a> {
    owner_id: &'a str,
    profile_id: &'a str,
    operation_key: &'a str,
    confirmation_id: &'a str,
    actual_usd_micros: u64,
    actual_tokens: u64,
    actual_steps: u64,
}

/// Verified receipt loaded from the controlled local receiver log outside any SQLCipher
/// transaction. Private fields prevent constructing a receipt directly from RPC client input.
pub(super) struct VerifiedReceiverReceipt {
    owner_id: String,
    profile_id: String,
    rpc_method: String,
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
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    binding_version: u64,
    policy_generation: u64,
    confirmation_id: String,
    actual: BudgetUsage,
}

impl VerifiedReceiverReceipt {
    pub(super) fn retained_bytes(&self) -> Option<usize> {
        [
            &self.owner_id,
            &self.profile_id,
            &self.rpc_method,
            &self.operation_key,
            &self.event_id,
            &self.attempt_id,
            &self.executor_id,
            &self.reservation_id,
            &self.recipient,
            &self.effect_key,
            &self.billing_key,
            &self.grant_id,
            &self.binding_id,
            &self.confirmation_id,
        ]
        .into_iter()
        .try_fold(std::mem::size_of::<Self>(), |n, s| {
            n.checked_add(s.capacity())
        })
    }

    pub(super) fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub(super) fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub(super) fn rpc_method(&self) -> &str {
        &self.rpc_method
    }

    pub(super) fn operation_key(&self) -> &str {
        &self.operation_key
    }

    pub(super) fn event_id(&self) -> &str {
        &self.event_id
    }

    pub(super) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub(super) fn attempt_no(&self) -> u64 {
        self.attempt_no
    }

    pub(super) fn executor_id(&self) -> &str {
        &self.executor_id
    }

    pub(super) fn fencing_epoch(&self) -> u64 {
        self.fencing_epoch
    }

    pub(super) fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    pub(super) fn recipient(&self) -> &str {
        &self.recipient
    }

    pub(super) fn action_sha256(&self) -> [u8; 32] {
        self.action_sha256
    }

    pub(super) fn effect_key(&self) -> &str {
        &self.effect_key
    }

    pub(super) fn billing_key(&self) -> &str {
        &self.billing_key
    }

    pub(super) fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub(super) fn grant_version(&self) -> u64 {
        self.grant_version
    }

    pub(super) fn binding_id(&self) -> &str {
        &self.binding_id
    }

    pub(super) fn binding_version(&self) -> u64 {
        self.binding_version
    }

    pub(super) fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    pub(super) fn confirmation_id(&self) -> &str {
        &self.confirmation_id
    }

    pub(super) fn actual(&self) -> BudgetUsage {
        self.actual
    }
}

fn expected_confirmation_id(action_hex: &str) -> String {
    format!("local-rx-{}", &action_hex[..16])
}

fn from_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_lower_sha256_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = from_lower_hex_nibble(bytes[idx * 2])?;
        let lo = from_lower_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn check_receiver_file_metadata(file: &File) -> Result<u64, &'static str> {
    let meta = file.metadata().map_err(|_| "receiver_log_invalid")?;
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || meta.uid() != euid
        || (meta.mode() & 0o077) != 0
    {
        return Err("receiver_log_invalid");
    }
    Ok(meta.len())
}

impl ReceiverRecord {
    fn validate(&self) -> Result<[u8; 32], &'static str> {
        let valid_ids = is_clean_identifier(&self.owner_id, 256)
            && is_clean_identifier(&self.profile_id, 256)
            && is_clean_identifier(&self.rpc_method, 128)
            && is_clean_identifier(&self.operation_key, 128)
            && is_clean_identifier(&self.event_id, 256)
            && is_clean_identifier(&self.attempt_id, 256)
            && is_clean_identifier(&self.executor_id, 256)
            && is_clean_identifier(&self.reservation_id, 256)
            && is_clean_identifier(&self.recipient, 256)
            && is_clean_identifier(&self.effect_key, 256)
            && is_clean_identifier(&self.billing_key, 256)
            && is_clean_identifier(&self.grant_id, 256)
            && is_clean_identifier(&self.binding_id, 256)
            && is_clean_identifier(&self.confirmation_id, 256);
        if !valid_ids
            || self.rpc_method != TRUST_METHOD_USE
            || self.attempt_no == 0
            || self.fencing_epoch == 0
            || self.grant_version == 0
            || self.binding_version == 0
            || self.policy_generation == 0
            || !is_js_safe_u64(self.usd_micros)
            || !is_js_safe_u64(self.tokens)
            || !is_js_safe_u64(self.wall_time_ms)
            || self.origin.is_empty()
            || self.method.is_empty()
            || !self.path.starts_with('/')
            || self.intent.is_empty()
            || parse_lower_sha256_hex(&self.body_sha256).is_none()
        {
            return Err("receiver_log_corrupt");
        }
        let action_sha256 =
            parse_lower_sha256_hex(&self.action_sha256).ok_or("receiver_log_corrupt")?;
        if self.confirmation_id != expected_confirmation_id(&self.action_sha256)
            || self.recipient != format!("{}{}", self.origin, self.path)
        {
            return Err("receiver_log_corrupt");
        }
        Ok(action_sha256)
    }
}

impl LocalFileReceiver {
    fn deliver(
        &self,
        view: &AttemptView<'_>,
        request: &FinalAdmissionRequest,
        binding_version: u64,
        revocation_epoch: u64,
    ) -> ReceiverDelivery {
        let action_hex = to_lower_hex(&view.action_sha256);
        let confirmation_id = expected_confirmation_id(&action_hex);
        let record = ReceiverRecord {
            owner_id: request.channel.owner.user_id.clone(),
            profile_id: request.channel.profile_id.as_str().to_owned(),
            rpc_method: TRUST_METHOD_USE.to_owned(),
            operation_key: request.operation_key.as_str().to_owned(),
            event_id: view.event_id.to_owned(),
            attempt_id: view.attempt_id.to_owned(),
            attempt_no: view.attempt_no,
            executor_id: view.executor_id.to_owned(),
            fencing_epoch: view.fencing_epoch,
            reservation_id: view.reservation_id.to_owned(),
            recipient: view.recipient.to_owned(),
            action_sha256: action_hex,
            effect_key: view.effect_key.to_owned(),
            billing_key: view.billing_key.to_owned(),
            origin: request.prepared.origin.clone(),
            method: request.prepared.method.clone(),
            path: request.prepared.path.clone(),
            intent: request.prepared.operation_intent.clone(),
            body_sha256: request.prepared.body_sha256.clone(),
            grant_id: request.grant_id.clone(),
            grant_version: request.expected_grant_version,
            binding_id: request.binding_id.clone(),
            binding_version,
            usd_micros: request.request_budget.max_usd_micros,
            tokens: request.request_budget.max_tokens,
            wall_time_ms: 100,
            steps: request.request_budget.max_steps,
            policy_generation: request.expected_policy.generation,
            revocation_epoch,
            confirmation_id: confirmation_id.clone(),
        };
        let Ok(mut line) = serde_json::to_vec(&record) else {
            return ReceiverDelivery::ResponseLost;
        };
        line.push(b'\n');

        let open_res = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path);
        let Ok(mut file) = open_res else {
            return ReceiverDelivery::ResponseLost;
        };
        let Ok(file_len) = check_receiver_file_metadata(&file) else {
            return ReceiverDelivery::ResponseLost;
        };
        if file_len.saturating_add(line.len() as u64) > MAX_RECEIVER_LOG_BYTES {
            return ReceiverDelivery::ResponseLost;
        }
        if file.write_all(&line).is_err() || file.sync_all().is_err() {
            return ReceiverDelivery::ResponseLost;
        }
        if let Ok(dir_file) = File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        if self.exit_after_write {
            std::process::exit(86);
        }
        if self.lose_ack_after_write {
            return ReceiverDelivery::ResponseLost;
        }
        let claim = ReceiverAckClaim {
            owner_id: &record.owner_id,
            profile_id: &record.profile_id,
            operation_key: &record.operation_key,
            confirmation_id: &confirmation_id,
            actual_usd_micros: record.usd_micros,
            actual_tokens: record.tokens,
            actual_steps: u64::from(record.steps),
        };
        match self.verify_receipt(&claim) {
            Ok(receipt) => ReceiverDelivery::Delivered { receipt },
            Err(_) => ReceiverDelivery::ResponseLost,
        }
    }

    fn verify_receipt(
        &self,
        claim: &ReceiverAckClaim<'_>,
    ) -> Result<VerifiedReceiverReceipt, &'static str> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err("receiver_receipt_missing");
            }
            Err(_) => return Err("receiver_log_invalid"),
        };
        let file_len = check_receiver_file_metadata(&file)?;
        if file_len == 0 {
            return Err("receiver_receipt_missing");
        }
        if file_len > MAX_RECEIVER_LOG_BYTES {
            return Err("receiver_log_too_large");
        }
        let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
        file.take(MAX_RECEIVER_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| "receiver_log_invalid")?;
        if buf.is_empty() {
            return Err("receiver_receipt_missing");
        }
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_RECEIVER_LOG_BYTES {
            return Err("receiver_log_too_large");
        }
        if !buf.ends_with(b"\n") || buf.contains(&0) {
            return Err("receiver_log_corrupt");
        }
        let text = std::str::from_utf8(&buf).map_err(|_| "receiver_log_corrupt")?;
        let body = text.strip_suffix('\n').ok_or("receiver_log_corrupt")?;
        let mut seen_op_keys = BTreeSet::new();
        let mut seen_conf_ids = BTreeSet::new();
        let mut seen_event_ids = BTreeSet::new();
        let mut seen_attempt_ids = BTreeSet::new();
        let mut matched: Option<(ReceiverRecord, [u8; 32])> = None;
        let mut line_count = 0usize;
        for line in body.split('\n') {
            line_count += 1;
            if line_count > MAX_RECEIVER_RECORDS {
                return Err("receiver_log_too_large");
            }
            if line.is_empty() || line.contains('\r') {
                return Err("receiver_log_corrupt");
            }
            let value = parse_json_unique(line).map_err(|_| "receiver_log_corrupt")?;
            let record: ReceiverRecord =
                serde_json::from_value(value).map_err(|_| "receiver_log_corrupt")?;
            let action_sha256 = record.validate()?;
            if !seen_op_keys.insert(record.operation_key.clone())
                || !seen_conf_ids.insert(record.confirmation_id.clone())
                || !seen_event_ids.insert(record.event_id.clone())
                || !seen_attempt_ids.insert(record.attempt_id.clone())
            {
                return Err("receiver_log_ambiguous");
            }
            if record.operation_key == claim.operation_key {
                matched = Some((record, action_sha256));
            }
        }
        let Some((record, action_sha256)) = matched else {
            return Err("receiver_receipt_missing");
        };
        if record.owner_id != claim.owner_id
            || record.profile_id != claim.profile_id
            || record.confirmation_id != claim.confirmation_id
            || record.usd_micros != claim.actual_usd_micros
            || record.tokens != claim.actual_tokens
            || u64::from(record.steps) != claim.actual_steps
        {
            return Err("receiver_receipt_mismatch");
        }
        Ok(VerifiedReceiverReceipt {
            owner_id: record.owner_id,
            profile_id: record.profile_id,
            rpc_method: record.rpc_method,
            operation_key: record.operation_key,
            event_id: record.event_id,
            attempt_id: record.attempt_id,
            attempt_no: record.attempt_no,
            executor_id: record.executor_id,
            fencing_epoch: record.fencing_epoch,
            reservation_id: record.reservation_id,
            recipient: record.recipient,
            action_sha256,
            effect_key: record.effect_key,
            billing_key: record.billing_key,
            grant_id: record.grant_id,
            grant_version: record.grant_version,
            binding_id: record.binding_id,
            binding_version: record.binding_version,
            policy_generation: record.policy_generation,
            confirmation_id: record.confirmation_id,
            actual: BudgetUsage {
                usd_micros: record.usd_micros,
                tokens: record.tokens,
                wall_time_ms: record.wall_time_ms,
                steps: u64::from(record.steps),
            },
        })
    }
}

struct ProtectedMeta {
    owner_id: String,
    fixture_t0_ms: u64,
    policy_sha256: String,
}

pub(super) struct ProtectedSession {
    service: Option<ProtectedDispatchService>,
    closed_storage: Option<ProfileStorage>,
    channel: Option<TrustedChannelFacts>,
    evaluator: Option<DecisionPolicyEvaluator>,
    cedar_fault_probe: Option<Arc<CedarFaultProbe>>,
    policy_store: Arc<PolicyStore>,
    policy_binding: Option<PolicyBinding>,
    reconcile_only: bool,
    fixture_t0_ms: u64,
    restore_generation_epoch: u64,
    anchor_binding_version: u64,
    anchor_row_seq: u64,
    exit_after_commit_before_first_byte: bool,
    exit_after_settle_before_reply: bool,
    exit_after_task_commit_before_reply: bool,
    receiver: LocalFileReceiver,
}

/// Real Cedar 4.16.0 evaluation-fault probe used strictly by `bootstrap v3` `FLAG_CEDAR_FAULT`.
///
/// Validates and publishes an isolated bundle containing `permit_allow_clean`, `forbid_untrusted`,
/// and `forbid_overflow_probe` (`context.probe_count + 1 < 0`). Evaluating with
/// `probe_count = i64::MAX` produces a real Cedar `IntegerOverflow` diagnostic error alongside a
/// raw `Decision::Allow`, which `CedarAuthorizer` suppresses to `PolicyOutcomeCode::EvaluationFault`
/// with `allow_execution == false`.
struct CedarFaultProbe {
    authorizer: Arc<CedarAuthorizer>,
    generation: u64,
}

impl CedarFaultProbe {
    fn build(fixture_t0_ms: u64) -> ProfileResult<Self> {
        const FAULT_BUNDLE_VERSION: &str = "local-test-cedar-fault-v1";
        const FAULT_SCHEMA: &str = r#"
namespace Guanxi {
  entity Agent;
  entity Resource;
  action "domain.send" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: {
      effective_taint: String,
      taint: Bool,
      full_access: Bool,
      trust_level: String,
      action_class: String,
      egress_zone: String,
      target_resource: String,
      probe_count: Long,
    },
  };
}
"#;
        let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
        let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec())
            .ok_or_else(|| fail("failed to initialize cedar fault policy key"))?;
        let base_entities_json = serde_json::json!([
            {
                "uid": { "type": "Guanxi::Agent", "id": "probe-agent" },
                "attrs": {},
                "parents": []
            },
            {
                "uid": { "type": "Guanxi::Resource", "id": "probe-resource" },
                "attrs": {},
                "parents": []
            }
        ]);
        let example_ctx = |effective_taint: &str, taint: bool| {
            serde_json::json!({
                "effective_taint": effective_taint,
                "taint": taint,
                "full_access": false,
                "trust_level": "L3",
                "action_class": "external_write",
                "egress_zone": "allowlisted_external",
                "target_resource": PROTECTED_ORIGIN,
                "probe_count": 1,
            })
        };
        let mut candidate = PolicyBundleCandidate {
            bundle_version: FAULT_BUNDLE_VERSION.to_owned(),
            bundle_sequence: 1,
            issuer: POLICY_ISSUER.to_owned(),
            key_id: POLICY_KEY_ID.to_owned(),
            issued_at_ms: fixture_t0_ms.saturating_sub(60_000),
            expires_at_ms: fixture_t0_ms.saturating_add(DAY_MS),
            schema_version: STANDARD_SCHEMA_VERSION_V1.to_owned(),
            schema_format: SchemaFormat::CedarSchema,
            schema_source: FAULT_SCHEMA.to_owned(),
            scopes: vec!["egress".to_owned()],
            policies: vec![
                PolicyDocument {
                    id: "permit_allow_clean".to_owned(),
                    source: r#"permit(principal, action == Guanxi::Action::"domain.send", resource) when { context.effective_taint == "clean_user_intent" && !context.taint };"#.to_owned(),
                },
                PolicyDocument {
                    id: "forbid_untrusted".to_owned(),
                    source: r#"forbid(principal, action == Guanxi::Action::"domain.send", resource) when { context.effective_taint != "clean_user_intent" || context.taint };"#.to_owned(),
                },
                PolicyDocument {
                    id: "forbid_overflow_probe".to_owned(),
                    source: r#"forbid(principal, action == Guanxi::Action::"domain.send", resource) when { context.probe_count + 1 < 0 };"#.to_owned(),
                },
            ],
            global_forbid_policy_ids: vec!["forbid_untrusted".to_owned()],
            required_context_fields: vec![
                "effective_taint".to_owned(),
                "taint".to_owned(),
                "probe_count".to_owned(),
            ],
            base_entities_json,
            examples: vec![
                PolicyExample {
                    id: "allow_clean_probe".to_owned(),
                    principal_type: "Guanxi::Agent".to_owned(),
                    principal_id: "probe-agent".to_owned(),
                    action_type: "Guanxi::Action".to_owned(),
                    action_id: "domain.send".to_owned(),
                    resource_type: "Guanxi::Resource".to_owned(),
                    resource_id: "probe-resource".to_owned(),
                    context_json: example_ctx("clean_user_intent", false),
                    entities_json: None,
                    expected_decision: ExpectedDecision::Allow,
                    expected_reason_policy_ids: vec!["permit_allow_clean".to_owned()],
                },
                PolicyExample {
                    id: "deny_tainted_probe".to_owned(),
                    principal_type: "Guanxi::Agent".to_owned(),
                    principal_id: "probe-agent".to_owned(),
                    action_type: "Guanxi::Action".to_owned(),
                    action_id: "domain.send".to_owned(),
                    resource_type: "Guanxi::Resource".to_owned(),
                    resource_id: "probe-resource".to_owned(),
                    context_json: example_ctx("untrusted_web", true),
                    entities_json: None,
                    expected_decision: ExpectedDecision::Deny,
                    expected_reason_policy_ids: vec!["forbid_untrusted".to_owned()],
                },
            ],
            declared_sha256: String::new(),
            origin_signature_hex: String::new(),
        };
        let digest = compute_bundle_sha256(&candidate);
        candidate.declared_sha256 = to_lower_hex(&digest);
        candidate.origin_signature_hex = compute_bundle_signature_hex(&secret, &digest);

        let config = crate::authorization::TrustedPolicyConfig::new(
            [STANDARD_SCHEMA_VERSION_V1.to_owned()],
            48 * HOUR_MS,
            now_ms,
        )
        .with_trusted_key(crate::authorization::TrustedKey {
            key_id: POLICY_KEY_ID.to_owned(),
            issuer: POLICY_ISSUER.to_owned(),
            secret,
            not_before_ms: None,
            expires_at_ms: None,
        })
        .with_mandatory_forbids(["forbid_untrusted".to_owned()])
        .with_required_actions([r#"Guanxi::Action::"domain.send""#.to_owned()]);
        let validated = stage_and_validate(&config, candidate)
            .map_err(|err| fail(format!("cedar fault bundle validation failed: {err}")))?;
        let store = Arc::new(PolicyStore::new_in_memory());
        let generation = store
            .publish(validated, now_ms)
            .map_err(|err| fail(format!("cedar fault bundle publish failed: {err}")))?;
        let authorizer = Arc::new(CedarAuthorizer::new(
            store,
            Arc::new(InMemoryAuditSink::default()),
        ));
        Ok(Self {
            authorizer,
            generation: generation.generation,
        })
    }

    fn evaluate(&self) -> CedarFaultReport {
        let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
        let mut extra_context = serde_json::Map::new();
        extra_context.insert("probe_count".to_owned(), serde_json::Value::from(i64::MAX));
        let req = PolicyEvalRequest {
            envelope: ActionEnvelope {
                action_id: "domain.send".to_owned(),
                task_id: TaskId::new(PROTECTED_TASK_ID).expect("static task id is valid"),
                action_class: ActionClass::ExternalWrite,
                required_trust: TrustLevel::L3,
                target_resource: PROTECTED_ORIGIN.to_owned(),
                vault_refs: Vec::new(),
                context: PolicyRequestContext {
                    grant_id: None,
                    web_tainted: false,
                    taint_level: TaintLevel::CleanUserIntent,
                    egress_zone: EgressZone::AllowlistedExternal,
                    worktree_path: None,
                    canonical_target_path: None,
                    peer_id: None,
                    target_origin: None,
                    sensitivity_class: None,
                    input_field_hint: None,
                    input_text_preview: None,
                },
                action_sha256: to_lower_hex(&sha256_bytes(
                    b"guanxi-local-test-cedar-fault-probe-v1",
                )),
            },
            scope: "egress".to_owned(),
            principal_type: "Guanxi::Agent".to_owned(),
            principal_id: "probe-agent".to_owned(),
            action_type: "Guanxi::Action".to_owned(),
            action_id: "domain.send".to_owned(),
            resource_type: "Guanxi::Resource".to_owned(),
            resource_id: "probe-resource".to_owned(),
            extra_context,
            entities_json: None,
            taint_fact_present: true,
            expected_generation: Some(self.generation),
            deadline_ms: None,
            mode: AuthorizationMode::Standard,
            effect_state: EffectState::NotStarted,
            human_approved: false,
            model_vote_allow: false,
        };
        let outcome = self.authorizer.evaluate(&req, now_ms);
        let error_class = outcome
            .error_class
            .map_or("engine_evaluation_error", PolicyErrorClass::as_str);
        let raw_allow_suppressed = outcome.code == PolicyOutcomeCode::EvaluationFault
            && !outcome.allow_execution
            && outcome.cedar_raw_decision == Some(RawDecisionKind::Allow);
        CedarFaultReport {
            error_class,
            raw_allow_suppressed,
        }
    }
}

fn install_cedar_fault_if_requested(
    service: &ProtectedDispatchService,
    fixture_t0_ms: u64,
    options: &ProtectedBootstrapOptions,
) -> ProfileResult<Option<Arc<CedarFaultProbe>>> {
    if !options.cedar_fault {
        return Ok(None);
    }
    let probe = Arc::new(CedarFaultProbe::build(fixture_t0_ms)?);
    let hook_probe = Arc::clone(&probe);
    service.install_cedar_fault_hook(Arc::new(move || Some(hook_probe.evaluate())));
    Ok(Some(probe))
}

fn synthetic_body_sha256() -> String {
    to_lower_hex(&sha256_bytes(PROTECTED_BODY_BYTES))
}

fn synthetic_artifact_sha256() -> String {
    to_lower_hex(&sha256_bytes(PROTECTED_ARTIFACT_TAG))
}

fn source_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 500_000,
        max_tokens: 50_000,
        max_wall_time_ms: DAY_MS,
        max_steps: 100,
    }
}

fn root_grant_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 200_000,
        max_tokens: 20_000,
        max_wall_time_ms: DAY_MS,
        max_steps: 50,
    }
}

fn binding_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 100_000,
        max_tokens: 10_000,
        max_wall_time_ms: DAY_MS,
        max_steps: 20,
    }
}

fn tariff_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: REQ_USD_MICROS,
        max_tokens: REQ_TOKENS,
        max_wall_time_ms: REQ_WALL_MS,
        max_steps: REQ_STEPS,
    }
}

fn build_channel(owner_id: &str, profile_id: &ProfileId) -> TrustedChannelFacts {
    let owner = OwnerContext {
        user_id: owner_id.to_owned(),
        profile_id: profile_id.as_str().to_owned(),
        project_id: None,
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
    };
    let actor = TrustedActorBinding {
        owner_user_id: owner_id.to_owned(),
        profile_id: profile_id.as_str().to_owned(),
        project_id: None,
        session_id: PROTECTED_SESSION_ID.to_owned(),
        task_id: PROTECTED_TASK_ID.to_owned(),
        node_id: PROTECTED_NODE_ID.to_owned(),
        area_id: PROTECTED_AREA_ID.to_owned(),
        recipient_id: PROTECTED_EXECUTOR_ID.to_owned(),
        executor_id: PROTECTED_EXECUTOR_ID.to_owned(),
        executor_version: PROTECTED_EXECUTOR_VERSION.to_owned(),
        artifact_sha256: synthetic_artifact_sha256(),
    };
    TrustedChannelFacts {
        owner,
        profile_id: profile_id.clone(),
        node_id: PROTECTED_NODE_ID.to_owned(),
        actor,
    }
}

fn build_fixed_binding(fixture_t0_ms: u64, policy_sha256: &str) -> DomainTrustBinding {
    DomainTrustBinding {
        binding_id: PROTECTED_BINDING_ID.to_owned(),
        origin: PROTECTED_ORIGIN.to_owned(),
        peer_scope: PeerTrustScope::OwnerLocalOnly,
        allowed_classes: vec![PROTECTED_SENSITIVITY_CLASS],
        allowed_methods: vec![PROTECTED_METHOD.to_owned()],
        path_prefixes: vec![PROTECTED_PATH_PREFIX.to_owned()],
        max_budget: Some(binding_budget()),
        approved_by: PROTECTED_APPROVED_BY.to_owned(),
        verified_at_ms: fixture_t0_ms,
        expires_at_ms: Some(fixture_t0_ms.saturating_add(DAY_MS)),
        policy_sha256: Some(policy_sha256.to_owned()),
        revoked: false,
    }
}

fn build_prepared_restore_build(
    profile_id: &ProfileId,
    fixture_t0_ms: u64,
    db_schema_version: u32,
    revoke_build: bool,
) -> ProfileResult<(PreparedBuild, TrustedRecoveryAuthority)> {
    let mut deps = BTreeMap::new();
    deps.insert(
        "guanxi-local-test".to_owned(),
        DependencyVersion {
            version: "1.0.0".to_owned(),
            lock_sha256: to_lower_hex(&sha256_bytes(PROTECTED_DEP_LOCK_TAG)),
        },
    );
    let manifest = BuildManifest {
        theme: serde_json::json!({}),
        layout: serde_json::json!({}),
        ui_components: Vec::new(),
        features: Vec::new(),
        plugins: Vec::new(),
        dependency_versions: deps,
        settings: serde_json::json!({}),
    };
    let built_at_ms =
        i64::try_from(fixture_t0_ms).map_err(|_| fail("invalid fixture timestamp"))?;
    let envelope = BuildEnvelope {
        generation_id: PROTECTED_GENERATION_ID.to_owned(),
        build_kind: BuildKind::BuiltinSafe,
        built_at_ms,
        contract_version: CONTRACT_VERSION.to_owned(),
        db_schema_min: 1,
        db_schema_max: db_schema_version,
        build_metadata_version: PROTECTED_INDEX_METADATA_VERSION,
        manifest,
    };
    let mut artifacts = BTreeMap::new();
    let mut digest_input = Vec::new();
    digest_input.extend_from_slice(b"guanxi.local_test.build.v1\0");
    for part in ArtifactPart::ALL {
        let bytes = restore::canonical_artifact_bytes(part, &envelope.manifest)
            .map_err(|err| fail(format!("failed to encode restore artifact: {err}")))?;
        digest_input.extend_from_slice(part.as_str().as_bytes());
        digest_input.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        digest_input.extend_from_slice(&bytes);
        artifacts.insert(part, bytes);
    }
    let digest_sha256 = to_lower_hex(&sha256_bytes(&digest_input));
    let envelope_sha256 = restore::canonical_envelope_sha256(&envelope)
        .map_err(|err| fail(format!("failed to hash restore envelope: {err}")))?;
    let pin = TrustedBuildPin::new(
        profile_id.as_str(),
        PROTECTED_GENERATION_ID,
        &digest_sha256,
        &envelope_sha256,
        PROTECTED_INDEX_METADATA_VERSION,
    )
    .map_err(|err| fail(format!("invalid restore build pin: {err}")))?;
    let revoked_digests = if revoke_build {
        vec![digest_sha256.clone()]
    } else {
        Vec::new()
    };
    let authority = TrustedRecoveryAuthority::new(
        PROTECTED_INDEX_METADATA_VERSION,
        vec![pin],
        revoked_digests,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .map_err(|err| fail(format!("invalid restore recovery authority: {err}")))?;
    Ok((
        PreparedBuild {
            digest_sha256,
            envelope,
            artifacts,
        },
        authority,
    ))
}

fn open_policy_store(
    persisted_revocations: Option<&RevocationState>,
) -> ProfileResult<Arc<PolicyStore>> {
    let persistence = Arc::new(InMemoryRevocationPersistence::default());
    if let Some(state) = persisted_revocations {
        persistence
            .save(state)
            .map_err(|err| fail(format!("persisted policy revocations invalid: {err}")))?;
    }
    let (store, load_res) = PolicyStore::open(persistence);
    load_res.map_err(|err| {
        fail(format!(
            "failed to load persisted policy revocations: {err}"
        ))
    })?;
    Ok(Arc::new(store))
}

fn synthetic_policy_candidate(
    fixture_t0_ms: u64,
    secret: &SecretKey,
) -> (PolicyBundleCandidate, u64, u64) {
    let issued_at_ms = fixture_t0_ms.saturating_sub(60_000);
    let expires_at_ms = fixture_t0_ms.saturating_add(DAY_MS);
    let candidate = standard_policy_bundle_candidate(
        LOCAL_TEST_POLICY_VERSION,
        1,
        POLICY_ISSUER,
        POLICY_KEY_ID,
        secret,
        issued_at_ms,
        expires_at_ms,
    );
    (candidate, issued_at_ms, expires_at_ms)
}

/// Verifies integrity and HMAC origin authenticity of an already-expired synthetic policy bundle
/// strictly for `reconcile_only` late-ACK accounting. Never alters timestamps, never extends or
/// reissues the bundle, and never publishes an active generation into `PolicyStore`.
fn verify_expired_synthetic_policy(
    fixture_t0_ms: u64,
    now_ms: u64,
    expected_policy_sha256: &str,
    persisted_revocations: Option<&RevocationState>,
) -> ProfileResult<Arc<PolicyStore>> {
    let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec())
        .ok_or_else(|| fail("failed to initialize local test policy signing key"))?;
    let (candidate, issued_at_ms, expires_at_ms) =
        synthetic_policy_candidate(fixture_t0_ms, &secret);
    if !is_js_safe_u64(issued_at_ms)
        || !is_js_safe_u64(expires_at_ms)
        || expires_at_ms <= issued_at_ms
        || expires_at_ms.saturating_sub(issued_at_ms) > 48 * HOUR_MS
        || issued_at_ms > now_ms
    {
        return Err(fail("expired protected policy window is invalid"));
    }
    if now_ms < expires_at_ms {
        return Err(fail("protected policy is not expired"));
    }
    let stored_digest = parse_lower_sha256_hex(expected_policy_sha256)
        .ok_or_else(|| fail("protected policy bundle digest mismatch"))?;
    let declared_digest = parse_lower_sha256_hex(&candidate.declared_sha256)
        .ok_or_else(|| fail("protected policy bundle digest mismatch"))?;
    let computed_digest = compute_bundle_sha256(&candidate);
    if !constant_time_eq(&declared_digest, &computed_digest)
        || !constant_time_eq(&stored_digest, &computed_digest)
    {
        return Err(fail("protected policy bundle digest mismatch"));
    }
    let declared_sig = parse_lower_sha256_hex(&candidate.origin_signature_hex)
        .ok_or_else(|| fail("protected policy origin signature failed"))?;
    let expected_sig =
        parse_lower_sha256_hex(&compute_bundle_signature_hex(&secret, &computed_digest))
            .ok_or_else(|| fail("protected policy origin signature failed"))?;
    if !constant_time_eq(&declared_sig, &expected_sig) {
        return Err(fail("protected policy origin signature failed"));
    }
    open_policy_store(persisted_revocations)
}

fn build_protected_policy(
    fixture_t0_ms: u64,
    persisted_revocations: Option<&RevocationState>,
) -> ProfileResult<(Arc<PolicyStore>, LocalPolicy, PolicyBinding)> {
    let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
    let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec())
        .ok_or_else(|| fail("failed to initialize local test policy signing key"))?;
    let (candidate, _, _) = synthetic_policy_candidate(fixture_t0_ms, &secret);
    let config =
        standard_trusted_policy_config(POLICY_ISSUER, POLICY_KEY_ID, secret, now_ms, 48 * HOUR_MS);
    let validated = stage_and_validate(&config, candidate)
        .map_err(|err| fail(format!("protected policy validation failed: {err}")))?;
    let store = open_policy_store(persisted_revocations)?;
    let generation = store
        .publish(validated, now_ms)
        .map_err(|err| fail(format!("protected policy publish failed: {err}")))?;
    if generation.bundle_version != LOCAL_TEST_POLICY_VERSION {
        return Err(fail("published policy version mismatch"));
    }
    let audit = Arc::new(InMemoryAuditSink::default());
    let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit));
    let sanity_owner = OwnerContext {
        user_id: "local-test-sanity".to_owned(),
        profile_id: "local-test-profile".to_owned(),
        project_id: Some(super::imp::SYNTHETIC_PROJECT_ID.to_owned()),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
    };
    let sanity = build_evaluator_with_facts(
        Arc::clone(&authorizer),
        &sanity_owner,
        Arc::new(SanityFactsProvider),
    );
    let eval = sanity.evaluate_action(&fixed_synthetic_envelope());
    if !eval.outcome.allow_execution
        || eval.decision.effect != PolicyEffect::Allow
        || eval.decision.matched_rule.as_deref() != Some("permit_browser_input_clean")
    {
        return Err(fail("protected policy sanity check failed"));
    }
    let binding = PolicyBinding {
        generation: generation.generation,
        bundle_sha256: generation.bundle_sha256.clone(),
    };
    let local_policy = LocalPolicy {
        authorizer,
        bundle_version: generation.bundle_version.clone(),
        generation: generation.generation,
    };
    Ok((store, local_policy, binding))
}

struct SanityFactsProvider;

impl crate::authorization::ActionFactsProvider for SanityFactsProvider {
    fn resolve_facts(
        &self,
        envelope: &guanxi_contract::policy::ActionEnvelope,
    ) -> Option<crate::authorization::TrustedActionFacts> {
        if *envelope != fixed_synthetic_envelope() {
            return None;
        }
        Some(crate::authorization::TrustedActionFacts {
            trusted_grant_id: Some(super::imp::SYNTHETIC_GRANT_ID.to_owned()),
            trusted_action_class: Some(ActionClass::BrowserInput),
            trusted_required_trust: Some(TrustLevel::L2),
            trusted_egress_zone: Some(EgressZone::ZeroEgress),
            trusted_taint_level: Some(TaintLevel::CleanUserIntent),
            taint_fact_present: true,
            ..crate::authorization::TrustedActionFacts::default()
        })
    }
}

fn verify_required_tables(tx: &crate::storage::StorageTx<'_>) -> Result<(), StorageError> {
    for table in REQUIRED_PROTECTED_TABLES {
        let row = tx.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1;",
            &[SqlValue::Text((*table).to_owned())],
        )?;
        if row.get_i64(0)? != 1 {
            return Err(StorageError::TransactionFailed(
                "missing required protected schema table".to_owned(),
            ));
        }
    }
    Ok(())
}

fn write_protected_meta(
    tx: &mut crate::storage::StorageTx<'_>,
    owner_id: &str,
    profile_id: &ProfileId,
    fixture_t0_ms: u64,
    policy_sha256: &str,
) -> Result<(), StorageError> {
    let create_sql = format!(
        "CREATE TABLE {PROTECTED_META_TABLE} (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            owner_id TEXT NOT NULL,
            profile_id TEXT NOT NULL,
            fixture_t0_ms INTEGER NOT NULL CHECK (fixture_t0_ms >= 1),
            binding_id TEXT NOT NULL,
            grant_id TEXT NOT NULL,
            policy_sha256 TEXT NOT NULL,
            generation_id TEXT NOT NULL,
            index_metadata_version INTEGER NOT NULL CHECK (index_metadata_version >= 1)
        ) STRICT;"
    );
    let insert_sql = format!(
        "INSERT INTO {PROTECTED_META_TABLE}
            (singleton_id, owner_id, profile_id, fixture_t0_ms, binding_id, grant_id,
             policy_sha256, generation_id, index_metadata_version)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);"
    );
    let t0_i64 = i64::try_from(fixture_t0_ms)
        .map_err(|_| StorageError::InvalidConfig("fixture_t0_ms overflow"))?;
    let meta_ver_i64 = i64::try_from(PROTECTED_INDEX_METADATA_VERSION)
        .map_err(|_| StorageError::InvalidConfig("index_metadata_version overflow"))?;
    tx.execute(&create_sql, &[])?;
    tx.execute(
        &insert_sql,
        &[
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Text(profile_id.as_str().to_owned()),
            SqlValue::Integer(t0_i64),
            SqlValue::Text(PROTECTED_BINDING_ID.to_owned()),
            SqlValue::Text(PROTECTED_ROOT_GRANT_ID.to_owned()),
            SqlValue::Text(policy_sha256.to_owned()),
            SqlValue::Text(PROTECTED_GENERATION_ID.to_owned()),
            SqlValue::Integer(meta_ver_i64),
        ],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectedSchemaState {
    LegacyV1,
    CurrentV2,
}

struct PersistedPolicyRevocations {
    max_epoch: u64,
    targets: Vec<RevocationTarget>,
}

fn table_exists(tx: &crate::storage::StorageTx<'_>, name: &str) -> Result<bool, StorageError> {
    Ok(tx
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1;",
            &[SqlValue::Text(name.to_owned())],
        )?
        .get_i64(0)?
        == 1)
}

fn init_protected_schema_v2(tx: &mut crate::storage::StorageTx<'_>) -> Result<(), StorageError> {
    let create_schema_sql = format!(
        "CREATE TABLE {PROTECTED_SCHEMA_TABLE} (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            version INTEGER NOT NULL CHECK (version >= 1)
        ) STRICT;"
    );
    let insert_schema_sql =
        format!("INSERT INTO {PROTECTED_SCHEMA_TABLE} (singleton_id, version) VALUES (1, ?1);");
    let create_rev_sql = format!(
        "CREATE TABLE {PROTECTED_POLICY_REVOCATIONS_TABLE} (
            profile_id TEXT NOT NULL,
            target_kind TEXT NOT NULL CHECK (target_kind IN ('grant', 'peer', 'action', 'scope', 'bundle')),
            target_id TEXT NOT NULL,
            revocation_epoch INTEGER NOT NULL CHECK (revocation_epoch >= 1),
            PRIMARY KEY (profile_id, target_kind, target_id)
        ) STRICT;"
    );
    let no_update_trigger = format!(
        "CREATE TRIGGER {PROTECTED_POLICY_REVOCATIONS_TABLE}_no_update
            BEFORE UPDATE ON {PROTECTED_POLICY_REVOCATIONS_TABLE}
            BEGIN SELECT RAISE(ABORT, 'policy revocations are append-only'); END;"
    );
    let no_delete_trigger = format!(
        "CREATE TRIGGER {PROTECTED_POLICY_REVOCATIONS_TABLE}_no_delete
            BEFORE DELETE ON {PROTECTED_POLICY_REVOCATIONS_TABLE}
            BEGIN SELECT RAISE(ABORT, 'policy revocations are append-only'); END;"
    );
    tx.execute(&create_schema_sql, &[])?;
    tx.execute(
        &insert_schema_sql,
        &[SqlValue::Integer(PROTECTED_SCHEMA_VERSION_V2)],
    )?;
    tx.execute(&create_rev_sql, &[])?;
    tx.execute(&no_update_trigger, &[])?;
    tx.execute(&no_delete_trigger, &[])?;
    Ok(())
}

fn inspect_protected_schema_state(
    tx: &crate::storage::StorageTx<'_>,
) -> Result<ProtectedSchemaState, StorageError> {
    let has_schema = table_exists(tx, PROTECTED_SCHEMA_TABLE)?;
    let has_rev = table_exists(tx, PROTECTED_POLICY_REVOCATIONS_TABLE)?;
    match (has_schema, has_rev) {
        (false, false) => Ok(ProtectedSchemaState::LegacyV1),
        (false, true) => Err(StorageError::IntegrityCheckFailed {
            detail: "protected schema version table missing".to_owned(),
        }),
        (true, false) => Err(StorageError::IntegrityCheckFailed {
            detail: "protected policy revocation table missing".to_owned(),
        }),
        (true, true) => {
            let count_sql = format!("SELECT COUNT(*) FROM {PROTECTED_SCHEMA_TABLE};");
            if tx.query_row(&count_sql, &[])?.get_i64(0)? != 1 {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid protected schema version row".to_owned(),
                });
            }
            let ver_sql =
                format!("SELECT version FROM {PROTECTED_SCHEMA_TABLE} WHERE singleton_id = 1;");
            let version = tx.query_row(&ver_sql, &[])?.get_i64(0)?;
            if version == PROTECTED_SCHEMA_VERSION_V2 {
                Ok(ProtectedSchemaState::CurrentV2)
            } else {
                Err(StorageError::IntegrityCheckFailed {
                    detail: "unsupported protected schema version".to_owned(),
                })
            }
        }
    }
}

/// One-shot migration from implicit `e23d462` `v1` to `v2`: creates version and durable policy
/// revocation tables and inserts only the newly introduced `grant.revoke` authority if absent,
/// preserving all existing authority rows and revocations. Never called for `CurrentV2`.
fn migrate_legacy_v1_to_v2_tx(
    tx: &mut crate::storage::StorageTx<'_>,
    owner_id: &str,
    profile_id: &ProfileId,
) -> Result<(), StorageError> {
    if inspect_protected_schema_state(tx)? != ProtectedSchemaState::LegacyV1 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "legacy protected schema migration precondition failed".to_owned(),
        });
    }
    init_protected_schema_v2(tx)?;
    tx.execute(
        "INSERT OR IGNORE INTO atomic_authority (owner_id, profile_id, method, revision, revoked)
         VALUES (?1, ?2, ?3, 1, 0);",
        &[
            SqlValue::Text(owner_id.to_owned()),
            SqlValue::Text(profile_id.as_str().to_owned()),
            SqlValue::Text(GRANT_METHOD_REVOKE.to_owned()),
        ],
    )?;
    Ok(())
}

fn load_policy_revocations_tx(
    tx: &crate::storage::StorageTx<'_>,
    expected_profile_id: &ProfileId,
) -> Result<PersistedPolicyRevocations, StorageError> {
    match inspect_protected_schema_state(tx)? {
        ProtectedSchemaState::LegacyV1 => {
            return Ok(PersistedPolicyRevocations {
                max_epoch: 0,
                targets: Vec::new(),
            });
        }
        ProtectedSchemaState::CurrentV2 => {}
    }
    let foreign_sql = format!(
        "SELECT COUNT(*) FROM {PROTECTED_POLICY_REVOCATIONS_TABLE} WHERE profile_id != ?1;"
    );
    let foreign = tx
        .query_row(
            &foreign_sql,
            &[SqlValue::Text(expected_profile_id.as_str().to_owned())],
        )?
        .get_i64(0)?;
    if foreign != 0 {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "policy revocation profile mismatch".to_owned(),
        });
    }
    let count_sql =
        format!("SELECT COUNT(*) FROM {PROTECTED_POLICY_REVOCATIONS_TABLE} WHERE profile_id = ?1;");
    let count = tx
        .query_row(
            &count_sql,
            &[SqlValue::Text(expected_profile_id.as_str().to_owned())],
        )?
        .get_i64(0)?;
    let count = usize::try_from(count).map_err(|_| StorageError::IntegrityCheckFailed {
        detail: "invalid policy revocation count".to_owned(),
    })?;
    let select_sql = format!(
        "SELECT target_kind, target_id, revocation_epoch
         FROM {PROTECTED_POLICY_REVOCATIONS_TABLE}
         WHERE profile_id = ?1
         ORDER BY revocation_epoch ASC, target_kind ASC, target_id ASC
         LIMIT 1 OFFSET ?2;"
    );
    let mut max_epoch = 0u64;
    let mut targets = Vec::with_capacity(count);
    for offset in 0..count {
        let offset_i64 = i64::try_from(offset).map_err(|_| StorageError::IntegrityCheckFailed {
            detail: "policy revocation offset overflow".to_owned(),
        })?;
        let row = tx.query_row(
            &select_sql,
            &[
                SqlValue::Text(expected_profile_id.as_str().to_owned()),
                SqlValue::Integer(offset_i64),
            ],
        )?;
        let kind = row.get_text(0)?;
        let target_id = row.get_text(1)?.to_owned();
        let epoch =
            u64::try_from(row.get_i64(2)?).map_err(|_| StorageError::IntegrityCheckFailed {
                detail: "invalid policy revocation epoch".to_owned(),
            })?;
        if epoch == 0 || !is_js_safe_u64(epoch) || !is_clean_identifier(&target_id, 256) {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "invalid policy revocation entry".to_owned(),
            });
        }
        let target = match kind {
            "grant" => RevocationTarget::Grant(target_id),
            "peer" => RevocationTarget::Peer(target_id),
            "action" => RevocationTarget::Action(target_id),
            "scope" => RevocationTarget::Scope(target_id),
            "bundle" => RevocationTarget::Bundle(target_id),
            _ => {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "invalid policy revocation target kind".to_owned(),
                });
            }
        };
        max_epoch = max_epoch.max(epoch);
        targets.push(target);
    }
    Ok(PersistedPolicyRevocations { max_epoch, targets })
}

fn persist_policy_revocation_tx(
    tx: &mut crate::storage::StorageTx<'_>,
    profile_id: &ProfileId,
    target_kind: &str,
    target_id: &str,
) -> Result<bool, StorageError> {
    if !is_clean_identifier(target_id, 256) {
        return Err(StorageError::InvalidConfig(
            "invalid policy revocation target",
        ));
    }
    let exists_sql = format!(
        "SELECT COUNT(*) FROM {PROTECTED_POLICY_REVOCATIONS_TABLE}
         WHERE profile_id = ?1 AND target_kind = ?2 AND target_id = ?3;"
    );
    let exists = tx
        .query_row(
            &exists_sql,
            &[
                SqlValue::Text(profile_id.as_str().to_owned()),
                SqlValue::Text(target_kind.to_owned()),
                SqlValue::Text(target_id.to_owned()),
            ],
        )?
        .get_i64(0)?;
    if exists != 0 {
        return Ok(false);
    }
    let max_sql = format!(
        "SELECT COALESCE(MAX(revocation_epoch), 0)
         FROM {PROTECTED_POLICY_REVOCATIONS_TABLE}
         WHERE profile_id = ?1;"
    );
    let current_epoch = tx
        .query_row(&max_sql, &[SqlValue::Text(profile_id.as_str().to_owned())])?
        .get_i64(0)?;
    let next_epoch = current_epoch
        .checked_add(1)
        .ok_or(StorageError::InvalidConfig(
            "policy revocation epoch overflow",
        ))?;
    let insert_sql = format!(
        "INSERT INTO {PROTECTED_POLICY_REVOCATIONS_TABLE}
             (profile_id, target_kind, target_id, revocation_epoch)
         VALUES (?1, ?2, ?3, ?4);"
    );
    let inserted = tx.execute(
        &insert_sql,
        &[
            SqlValue::Text(profile_id.as_str().to_owned()),
            SqlValue::Text(target_kind.to_owned()),
            SqlValue::Text(target_id.to_owned()),
            SqlValue::Integer(next_epoch),
        ],
    )?;
    if inserted != 1 {
        return Err(StorageError::TransactionFailed(
            "policy revocation insert failed".to_owned(),
        ));
    }
    Ok(true)
}

fn build_revocation_state(persisted: &PersistedPolicyRevocations) -> Option<RevocationState> {
    if persisted.targets.is_empty() {
        return None;
    }
    let mut state = RevocationState {
        revocation_epoch: persisted.max_epoch,
        ..RevocationState::default()
    };
    for target in &persisted.targets {
        match target {
            RevocationTarget::Grant(id) => {
                state.revoked_grants.insert(id.clone());
            }
            RevocationTarget::Peer(id) => {
                state.revoked_peers.insert(id.clone());
            }
            RevocationTarget::Action(id) => {
                state.revoked_actions.insert(id.clone());
            }
            RevocationTarget::Scope(id) => {
                state.revoked_scopes.insert(id.clone());
            }
            RevocationTarget::Bundle(id) => {
                state.revoked_bundles.insert(id.clone());
            }
        }
    }
    state.reseal();
    Some(state)
}

fn read_protected_meta(
    tx: &crate::storage::StorageTx<'_>,
    expected_profile_id: &ProfileId,
) -> Result<ProtectedMeta, StorageError> {
    let select_sql = format!(
        "SELECT owner_id, profile_id, fixture_t0_ms, binding_id, grant_id,
                policy_sha256, generation_id, index_metadata_version
         FROM {PROTECTED_META_TABLE} WHERE singleton_id = 1;"
    );
    let row = tx.query_row(&select_sql, &[])?;
    let owner_id = row.get_text(0)?.to_owned();
    let profile_id = row.get_text(1)?;
    let t0_i64 = row.get_i64(2)?;
    let binding_id = row.get_text(3)?;
    let grant_id = row.get_text(4)?;
    let policy_sha256 = row.get_text(5)?.to_owned();
    let generation_id = row.get_text(6)?;
    let index_metadata_version = row.get_i64(7)?;
    let fixture_t0_ms = u64::try_from(t0_i64).map_err(|_| StorageError::IntegrityCheckFailed {
        detail: "invalid fixture_t0_ms".to_owned(),
    })?;
    if profile_id != expected_profile_id.as_str()
        || binding_id != PROTECTED_BINDING_ID
        || grant_id != PROTECTED_ROOT_GRANT_ID
        || generation_id != PROTECTED_GENERATION_ID
        || index_metadata_version != PROTECTED_INDEX_METADATA_VERSION as i64
        || fixture_t0_ms == 0
        || !is_js_safe_u64(fixture_t0_ms)
    {
        return Err(StorageError::IntegrityCheckFailed {
            detail: "protected profile metadata mismatch".to_owned(),
        });
    }
    Ok(ProtectedMeta {
        owner_id,
        fixture_t0_ms,
        policy_sha256,
    })
}

fn current_unix_u64_ms() -> ProfileResult<u64> {
    let Ok(ms) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return Err(fail("system clock predates unix epoch"));
    };
    let ms = u64::try_from(ms.as_millis()).map_err(|_| fail("system clock overflow"))?;
    if ms == 0 || !is_js_safe_u64(ms) {
        return Err(fail("system clock outside safe range"));
    }
    Ok(ms)
}

fn build_task_evaluator(
    local_policy: &LocalPolicy,
    owner_id: &str,
    profile_id: &ProfileId,
) -> DecisionPolicyEvaluator {
    let owner = OwnerContext {
        user_id: owner_id.to_owned(),
        profile_id: profile_id.as_str().to_owned(),
        project_id: Some(super::imp::SYNTHETIC_PROJECT_ID.to_owned()),
        membership_revision: 1,
        peer_id: None,
        is_owner_local: true,
    };
    build_evaluator_with_facts(
        Arc::clone(&local_policy.authorizer),
        &owner,
        Arc::new(SanityFactsProvider),
    )
}

fn apply_post_start_options(
    service: &ProtectedDispatchService,
    policy_binding: &PolicyBinding,
    owner: &OwnerContext,
    profile_id: &ProfileId,
    stored_binding_version: Option<(u64, bool)>,
    options: &ProtectedBootstrapOptions,
) -> ProfileResult<()> {
    let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
    if options.revoke_binding {
        if let Some((version, already_revoked)) = stored_binding_version {
            if !already_revoked {
                let trust_ctx = TrustedContext::new(owner.user_id.clone(), profile_id.clone(), 1)
                    .map_err(|err| fail(format!("invalid revoke context: {err}")))?;
                let op_key = OperationKey::new(PROTECTED_REVOKE_BINDING_OP_KEY)
                    .map_err(|err| fail(format!("invalid revoke op key: {err}")))?;
                service
                    .revoke_binding(
                        trust_ctx,
                        owner.clone(),
                        op_key,
                        PROTECTED_BINDING_ID.to_owned(),
                        version,
                        now_ms,
                    )
                    .map_err(|err| fail(format!("failed to revoke local test binding: {err}")))?;
            }
        }
    }
    if options.revoke_grant {
        let trust_ctx = TrustedContext::new(owner.user_id.clone(), profile_id.clone(), 1)
            .map_err(|err| fail(format!("invalid revoke grant context: {err}")))?;
        let op_key = OperationKey::new(PROTECTED_REVOKE_GRANT_OP_KEY)
            .map_err(|err| fail(format!("invalid revoke grant op key: {err}")))?;
        let authority = TrustedAuthority::bind(profile_id.as_str())
            .map_err(|err| fail(format!("invalid grant authority: {err}")))?;
        service
            .revoke_grant(
                trust_ctx,
                op_key,
                authority,
                RevokeGrantRequest {
                    grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
                    expected_version: 1,
                    kind: RevocationKind::Revoked,
                    reason_code: "LOCAL_TEST_REVOKED".to_owned(),
                },
                policy_binding.clone(),
                now_ms,
            )
            .map_err(|err| fail(format!("failed to revoke local test grant: {err}")))?;
    }
    Ok(())
}

impl ProtectedSession {
    #[allow(clippy::too_many_arguments)]
    fn start_expired_reconcile_only(
        mut storage: ProfileStorage,
        meta: ProtectedMeta,
        schema_state: ProtectedSchemaState,
        persisted_rev_state: Option<&RevocationState>,
        subject: Option<&str>,
        profile_id: &ProfileId,
        hmac_resolver: Arc<FixedHmacResolver>,
        options: ProtectedBootstrapOptions,
        receiver: LocalFileReceiver,
        now_ms: u64,
    ) -> ProfileResult<(Self, Option<LocalPolicy>, ProtectedReadyInfo)> {
        let Some(owner_id) = subject else {
            let _ = storage.close();
            return Err(fail(
                "expired protected policy requires confirmed subject for reconciliation",
            ));
        };
        if owner_id != meta.owner_id {
            let _ = storage.close();
            return Err(fail("protected profile owner mismatch"));
        }
        if options.cedar_fault || options.fault_code != FAULT_NONE {
            let _ = storage.close();
            return Err(fail(
                "fault options are not permitted in expired policy reconciliation mode",
            ));
        }
        if options.revoke_build {
            let _ = storage.close();
            return Err(fail("restore build revoked or entered protected mode"));
        }
        if options.revoke_policy_action && schema_state != ProtectedSchemaState::CurrentV2 {
            let _ = storage.close();
            return Err(fail(
                "policy action revocation requires migrated protected schema in reconcile-only mode",
            ));
        }
        let policy_store = match verify_expired_synthetic_policy(
            meta.fixture_t0_ms,
            now_ms,
            &meta.policy_sha256,
            persisted_rev_state,
        ) {
            Ok(store) => store,
            Err(err) => {
                let _ = storage.close();
                return Err(err);
            }
        };
        let channel = build_channel(owner_id, profile_id);
        let restore_channel = match RestoreChannel::new(profile_id.clone(), owner_id) {
            Ok(ch) => ch,
            Err(err) => {
                let _ = storage.close();
                return Err(fail(format!("invalid restore channel: {err}")));
            }
        };
        let hmac_key = match hmac_resolver.resolve_hmac_key(profile_id) {
            Ok(key) => key,
            Err(err) => {
                let _ = storage.close();
                return Err(fail(format!("hmac key unavailable: {err}")));
            }
        };
        let trust_ctx = match TrustedContext::new(owner_id, profile_id.clone(), 1) {
            Ok(ctx) => ctx,
            Err(err) => {
                let _ = storage.close();
                return Err(fail(format!("invalid trust context: {err}")));
            }
        };
        let expected_binding_expiry = meta.fixture_t0_ms.saturating_add(DAY_MS);
        let check_res = storage.with_transaction(|tx| {
            let rstate = restore::state_tx(tx, &restore_channel)?;
            if rstate.mode == RestoreMode::Protected {
                return Err(StorageError::TransactionFailed(
                    "restore:protected_mode".to_owned(),
                ));
            }
            if options.expected_restore_epoch != rstate.generation_epoch
                || rstate.active_generation_id != PROTECTED_GENERATION_ID
            {
                return Err(StorageError::TransactionFailed(
                    "restore:fencing_conflict".to_owned(),
                ));
            }
            dispatch::inspect_events_tx(tx, &trust_ctx, 1)?;
            let dispatch_gen_raw = tx
                .query_row(
                    "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                    &[],
                )?
                .get_i64(0)?;
            let dispatch_gen = u64::try_from(dispatch_gen_raw)
                .ok()
                .filter(|&g| g >= 1)
                .ok_or_else(|| {
                    StorageError::TransactionFailed("restore:state_corrupt".to_owned())
                })?;
            if dispatch_gen > rstate.generation_epoch {
                return Err(StorageError::TransactionFailed(
                    "restore:state_corrupt".to_owned(),
                ));
            }
            let access = TrustAccessContext {
                ctx: &trust_ctx,
                owner: &channel.owner,
                profile_id,
            };
            let stored = trust::get_domain_binding(tx, &access, &hmac_key, PROTECTED_BINDING_ID)?;
            if stored.binding.policy_sha256.as_deref() != Some(meta.policy_sha256.as_str())
                || stored.binding.verified_at_ms != meta.fixture_t0_ms
                || stored.binding.expires_at_ms != Some(expected_binding_expiry)
            {
                return Err(StorageError::IntegrityCheckFailed {
                    detail: "expired policy binding metadata mismatch".to_owned(),
                });
            }
            let mut newly_revoked = false;
            if options.revoke_policy_action {
                newly_revoked = persist_policy_revocation_tx(
                    tx,
                    profile_id,
                    "action",
                    PROTECTED_REVOKED_ACTION,
                )?;
            }
            Ok((
                rstate.generation_epoch,
                rstate.mode.as_str(),
                dispatch_gen,
                (stored.version, stored.binding.revoked),
                newly_revoked,
            ))
        });
        drop(hmac_key);
        let (restore_epoch, restore_mode, dispatch_generation, stored_binding_state, newly_revoked) =
            match check_res {
                Ok(values) => values,
                Err(err) => {
                    let _ = storage.close();
                    return Err(fail(format!(
                        "failed to verify expired protected profile: {err}"
                    )));
                }
            };
        if let Err(err) = storage.verify_integrity() {
            let _ = storage.close();
            return Err(fail(format!("protected profile integrity failed: {err}")));
        }
        if newly_revoked {
            if let Err(err) = policy_store.revoke(RevocationTarget::Action(
                PROTECTED_REVOKED_ACTION.to_owned(),
            )) {
                let _ = storage.close();
                return Err(fail(format!(
                    "failed to apply policy action revocation: {err}"
                )));
            }
        }
        let service = ProtectedDispatchService::new(
            storage,
            Arc::clone(&policy_store),
            Arc::new(InMemoryAuditSink::default()),
            hmac_resolver,
            Arc::new(SystemPolicyClock),
        )
        .map_err(|err| fail(format!("failed to start protected dispatch service: {err}")))?;
        let recovered_events = match service.recover(trust_ctx, now_ms) {
            Ok(n) => n,
            Err(err) => {
                let _ = service.shutdown_drain();
                return Err(fail(format!("failed to recover dispatch state: {err}")));
            }
        };
        // Local audit binding only for monotonic `revoke_grant`; never stored as a live policy
        // binding on `ProtectedSession`.
        let audit_policy_binding = PolicyBinding {
            generation: 1,
            bundle_sha256: meta.policy_sha256,
        };
        if let Err(err) = apply_post_start_options(
            &service,
            &audit_policy_binding,
            &channel.owner,
            profile_id,
            Some(stored_binding_state),
            &options,
        ) {
            let _ = service.shutdown_drain();
            return Err(err);
        }
        let ready_info = ProtectedReadyInfo {
            restore_generation_epoch: restore_epoch,
            restore_mode,
            dispatch_generation,
            recovered_events,
            reconcile_only: true,
        };
        Ok((
            Self {
                service: Some(service),
                closed_storage: None,
                channel: Some(channel),
                evaluator: None,
                cedar_fault_probe: None,
                policy_store,
                policy_binding: None,
                reconcile_only: true,
                fixture_t0_ms: meta.fixture_t0_ms,
                restore_generation_epoch: restore_epoch,
                anchor_binding_version: options.anchor_binding_version,
                anchor_row_seq: options.anchor_row_seq,
                exit_after_commit_before_first_byte: false,
                exit_after_settle_before_reply: false,
                exit_after_task_commit_before_reply: false,
                receiver,
            },
            None,
            ready_info,
        ))
    }

    pub(super) fn start(
        mut storage: ProfileStorage,
        mode: OpenMode,
        profile_dir: &Path,
        subject: Option<&str>,
        profile_id: &ProfileId,
        options: ProtectedBootstrapOptions,
    ) -> ProfileResult<(Self, Option<LocalPolicy>, ProtectedReadyInfo)> {
        let db_schema_version = storage.build_info().schema_version;
        let receiver = LocalFileReceiver {
            path: profile_dir.join(RECEIVER_FILE_NAME),
            dir: profile_dir.to_path_buf(),
            exit_after_write: options.fault_code == FAULT_EXIT_AFTER_DISPATCH_WRITE,
            lose_ack_after_write: options.fault_code == FAULT_LOSE_ACK_AFTER_WRITE,
        };
        let exit_after_commit_before_first_byte =
            options.fault_code == FAULT_EXIT_AFTER_COMMIT_BEFORE_FIRST_BYTE;
        let exit_after_settle_before_reply =
            options.fault_code == FAULT_EXIT_AFTER_SETTLE_BEFORE_REPLY;
        let exit_after_task_commit_before_reply =
            options.fault_code == FAULT_EXIT_AFTER_TASK_COMMIT_BEFORE_REPLY;
        let hmac_resolver = Arc::new(FixedHmacResolver {
            key: Zeroizing::new(*options.hmac_key),
            expected_profile: profile_id.clone(),
        });
        let anchor_binding_version = options.anchor_binding_version;
        let anchor_row_seq = if options.stale_binding_anchor {
            STALE_ANCHOR_ROW_SEQ
        } else {
            options.anchor_row_seq
        };

        match mode {
            OpenMode::CreateNew => {
                let owner_id = subject
                    .ok_or_else(|| fail("protected CreateNew requires confirmed subject"))?;
                let fixture_t0_ms = current_unix_u64_ms()?;
                let (policy_store, local_policy, policy_binding) =
                    build_protected_policy(fixture_t0_ms, None)?;
                let (prepared_build, recovery_authority) = build_prepared_restore_build(
                    profile_id,
                    fixture_t0_ms,
                    db_schema_version,
                    options.revoke_build,
                )?;
                migrate_atomic(&mut storage, AtomicLimits::default())
                    .map_err(|err| fail(format!("failed to migrate atomic schema: {err}")))?;
                let channel = build_channel(owner_id, profile_id);
                let restore_channel = RestoreChannel::new(profile_id.clone(), owner_id)
                    .map_err(|err| fail(format!("invalid restore channel: {err}")))?;
                let hmac_key = hmac_resolver
                    .resolve_hmac_key(profile_id)
                    .map_err(|err| fail(format!("hmac key unavailable: {err}")))?;
                let trust_ctx = TrustedContext::new(owner_id, profile_id.clone(), 1)
                    .map_err(|err| fail(format!("invalid trust context: {err}")))?;
                let grant_op_key = OperationKey::new(PROTECTED_GRANT_OP_KEY)
                    .map_err(|err| fail(format!("invalid grant op key: {err}")))?;
                let binding = build_fixed_binding(fixture_t0_ms, &policy_binding.bundle_sha256);
                let proof = LocalTestConsentProof::issue(
                    owner_id,
                    profile_id.as_str(),
                    PROTECTED_BINDING_ID,
                    1,
                )?;
                let consent = L4GrantConsent::for_local_test_profile(
                    &proof,
                    &binding,
                    PROTECTED_APPROVAL_ID,
                    fixture_t0_ms,
                )
                .map_err(|err| fail(format!("failed to construct fixture consent: {err}")))?;
                let grant_authorizer = Arc::clone(&local_policy.authorizer);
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
                let (restore_epoch, dispatch_generation) = storage
                    .with_transaction(|tx| {
                        write_protected_meta(
                            tx,
                            owner_id,
                            profile_id,
                            fixture_t0_ms,
                            &policy_binding.bundle_sha256,
                        )?;
                        init_protected_schema_v2(tx)?;
                        if options.revoke_policy_action {
                            persist_policy_revocation_tx(
                                tx,
                                profile_id,
                                "action",
                                PROTECTED_REVOKED_ACTION,
                            )?;
                        }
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
                            set_authority_tx(tx, owner_id, profile_id, method, 1, false)?;
                        }
                        restore::init_tx(
                            tx,
                            &restore_channel,
                            profile_dir,
                            &prepared_build,
                            &recovery_authority,
                        )?;
                        let decision = restore::boot_begin_tx(
                            tx,
                            &restore_channel,
                            profile_dir,
                            &recovery_authority,
                        )?;
                        if decision.mode != RestoreMode::SafeMode || decision.generation.is_none() {
                            return Err(StorageError::TransactionFailed(
                                "restore boot did not confirm safe mode".to_owned(),
                            ));
                        }
                        let rstate = restore::confirm_boot_tx(
                            tx,
                            &restore_channel,
                            profile_dir,
                            PROTECTED_GENERATION_ID,
                            decision.attempt_epoch,
                            decision.attempt_sequence,
                            &recovery_authority,
                        )?;
                        if !rstate.admission_open || rstate.generation_epoch != 1 {
                            return Err(StorageError::TransactionFailed(
                                "restore state failed readiness invariants".to_owned(),
                            ));
                        }
                        restore::check_epoch_tx(
                            tx,
                            &restore_channel,
                            PROTECTED_GENERATION_ID,
                            options.expected_restore_epoch,
                        )?;
                        restore::sync_dispatch_generation_if_present_tx(
                            tx,
                            &trust_ctx,
                            fixture_t0_ms,
                        )?;
                        let verified_epoch = restore::verify_admission_epoch_tx(
                            tx,
                            &trust_ctx,
                            Some(ExpectedGeneration {
                                generation_id: PROTECTED_GENERATION_ID,
                                generation_epoch: rstate.generation_epoch,
                            }),
                        )?
                        .ok_or_else(|| {
                            StorageError::TransactionFailed("restore:not_initialized".to_owned())
                        })?;
                        let trust_env = TrustCommandEnvelope {
                            ctx: &trust_ctx,
                            owner: &channel.owner,
                            profile_id,
                            operation_key: &grant_op_key,
                            params_schema_version: 1,
                        };
                        let granted = trust::grant_domain_binding(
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
                        if granted.version != 1 || granted.row_sequence != 1 {
                            return Err(StorageError::TransactionFailed(
                                "unexpected initial binding version or sequence".to_owned(),
                            ));
                        }
                        let authority = TrustedAuthority::bind(profile_id.as_str())?;
                        grants::mint_root_grant(
                            tx,
                            &grant_authorizer,
                            &authority,
                            &root_grant_req,
                            &policy_binding,
                            fixture_t0_ms,
                        )?;
                        Ok((rstate.generation_epoch, verified_epoch))
                    })
                    .map_err(|err| {
                        fail(format!("failed to initialize protected profile: {err}"))
                    })?;
                drop(hmac_key);
                storage
                    .verify_integrity()
                    .map_err(|err| fail(format!("protected profile integrity failed: {err}")))?;
                if options.revoke_policy_action {
                    if let Err(err) = policy_store.revoke(RevocationTarget::Action(
                        PROTECTED_REVOKED_ACTION.to_owned(),
                    )) {
                        let _ = storage.close();
                        return Err(fail(format!(
                            "failed to apply policy action revocation: {err}"
                        )));
                    }
                }
                let service = ProtectedDispatchService::new(
                    storage,
                    Arc::clone(&policy_store),
                    Arc::new(InMemoryAuditSink::default()),
                    hmac_resolver,
                    Arc::new(SystemPolicyClock),
                )
                .map_err(|err| {
                    fail(format!("failed to start protected dispatch service: {err}"))
                })?;
                let recovered_events = match service.recover(trust_ctx, fixture_t0_ms) {
                    Ok(n) => n,
                    Err(err) => {
                        let _ = service.shutdown_drain();
                        return Err(fail(format!("failed to recover dispatch state: {err}")));
                    }
                };
                if let Err(err) = apply_post_start_options(
                    &service,
                    &policy_binding,
                    &channel.owner,
                    profile_id,
                    Some((1, false)),
                    &options,
                ) {
                    let _ = service.shutdown_drain();
                    return Err(err);
                }
                let cedar_fault_probe =
                    match install_cedar_fault_if_requested(&service, fixture_t0_ms, &options) {
                        Ok(probe) => probe,
                        Err(err) => {
                            let _ = service.shutdown_drain();
                            return Err(err);
                        }
                    };
                let evaluator = build_task_evaluator(&local_policy, owner_id, profile_id);
                let ready_info = ProtectedReadyInfo {
                    restore_generation_epoch: restore_epoch,
                    restore_mode: RestoreMode::SafeMode.as_str(),
                    dispatch_generation,
                    recovered_events,
                    reconcile_only: false,
                };
                Ok((
                    Self {
                        service: Some(service),
                        closed_storage: None,
                        channel: Some(channel),
                        evaluator: Some(evaluator),
                        cedar_fault_probe,
                        policy_store,
                        policy_binding: Some(policy_binding),
                        reconcile_only: false,
                        fixture_t0_ms,
                        restore_generation_epoch: restore_epoch,
                        anchor_binding_version,
                        anchor_row_seq,
                        exit_after_commit_before_first_byte,
                        exit_after_settle_before_reply,
                        exit_after_task_commit_before_reply,
                        receiver,
                    },
                    Some(local_policy),
                    ready_info,
                ))
            }
            OpenMode::OpenExisting => {
                verify_migrated_for_local_test(&mut storage)
                    .map_err(|err| fail(format!("protected atomic schema check failed: {err}")))?;
                let (meta, schema_state, persisted_revocations) = storage
                    .with_transaction(|tx| {
                        verify_required_tables(tx)?;
                        let meta = read_protected_meta(tx, profile_id)?;
                        let schema_state = inspect_protected_schema_state(tx)?;
                        let persisted = load_policy_revocations_tx(tx, profile_id)?;
                        Ok((meta, schema_state, persisted))
                    })
                    .map_err(|err| fail(format!("protected profile schema check failed: {err}")))?;
                let persisted_rev_state = build_revocation_state(&persisted_revocations);
                let now_ms = current_unix_u64_ms()?;
                if now_ms >= meta.fixture_t0_ms.saturating_add(DAY_MS) {
                    return Self::start_expired_reconcile_only(
                        storage,
                        meta,
                        schema_state,
                        persisted_rev_state.as_ref(),
                        subject,
                        profile_id,
                        hmac_resolver,
                        options,
                        receiver,
                        now_ms,
                    );
                }
                let (policy_store, local_policy, policy_binding) =
                    build_protected_policy(meta.fixture_t0_ms, persisted_rev_state.as_ref())?;
                if policy_binding.bundle_sha256 != meta.policy_sha256 {
                    return Err(fail("protected policy bundle digest mismatch"));
                }
                let owner_id = match subject {
                    Some(owner_id) => {
                        if owner_id != meta.owner_id {
                            return Err(fail("protected profile owner mismatch"));
                        }
                        owner_id
                    }
                    None => meta.owner_id.as_str(),
                };
                let (_prepared_build, recovery_authority) = build_prepared_restore_build(
                    profile_id,
                    meta.fixture_t0_ms,
                    db_schema_version,
                    options.revoke_build,
                )?;
                let channel = build_channel(owner_id, profile_id);
                let restore_channel = RestoreChannel::new(profile_id.clone(), owner_id)
                    .map_err(|err| fail(format!("invalid restore channel: {err}")))?;

                if subject.is_none()
                    && (options.revoke_binding
                        || options.revoke_grant
                        || options.revoke_policy_action
                        || options.cedar_fault)
                {
                    let _ = storage.close();
                    return Err(fail("protected revocation flags require confirmed subject"));
                }

                // Read-only preflight before `boot_begin_tx` prevents rejected opens from burning
                // retry budget on a healthy or recoverable `#108` profile.
                let mut preflight_rejection = None;
                let preflight = storage.with_transaction(|tx| {
                    let rstate = restore::state_tx(tx, &restore_channel)?;
                    if rstate.mode == RestoreMode::Protected {
                        return Ok(());
                    }
                    let hmac_key = match hmac_resolver.resolve_hmac_key(profile_id) {
                        Ok(key) => key,
                        Err(err) => {
                            preflight_rejection =
                                Some(fail(format!("hmac key unavailable: {err}")));
                            return Err(err);
                        }
                    };
                    let trust_ctx = match TrustedContext::new(owner_id, profile_id.clone(), 1) {
                        Ok(ctx) => ctx,
                        Err(err) => {
                            preflight_rejection =
                                Some(fail(format!("invalid trust context: {err}")));
                            return Err(StorageError::TransactionFailed(
                                "invalid trust context".to_owned(),
                            ));
                        }
                    };
                    if let Err(err) = dispatch::inspect_events_tx(tx, &trust_ctx, 1) {
                        preflight_rejection = Some(fail(format!(
                            "protected dispatch schema check failed: {err}"
                        )));
                        return Err(err);
                    }
                    if options.expected_restore_epoch != rstate.generation_epoch
                        || rstate.active_generation_id != PROTECTED_GENERATION_ID
                    {
                        let err =
                            StorageError::TransactionFailed("restore:fencing_conflict".to_owned());
                        preflight_rejection =
                            Some(fail(format!("failed to verify protected profile: {err}")));
                        return Err(err);
                    }
                    let dispatch_gen_raw = tx
                        .query_row(
                            "SELECT generation FROM _guanxi_dispatch_meta WHERE singleton_id = 1;",
                            &[],
                        )?
                        .get_i64(0)?;
                    let dispatch_gen = match u64::try_from(dispatch_gen_raw) {
                        Ok(g) if g >= 1 => g,
                        _ => {
                            let err =
                                StorageError::TransactionFailed("restore:state_corrupt".to_owned());
                            preflight_rejection =
                                Some(fail(format!("failed to verify protected profile: {err}")));
                            return Err(err);
                        }
                    };
                    if dispatch_gen > rstate.generation_epoch
                        || (subject.is_none() && dispatch_gen != rstate.generation_epoch)
                    {
                        let err = StorageError::TransactionFailed(
                            if dispatch_gen > rstate.generation_epoch {
                                "restore:state_corrupt".to_owned()
                            } else {
                                "restore:fencing_conflict".to_owned()
                            },
                        );
                        preflight_rejection =
                            Some(fail(format!("failed to verify protected profile: {err}")));
                        return Err(err);
                    }
                    let access = TrustAccessContext {
                        ctx: &trust_ctx,
                        owner: &channel.owner,
                        profile_id,
                    };
                    if let Err(err) =
                        trust::get_domain_binding(tx, &access, &hmac_key, PROTECTED_BINDING_ID)
                    {
                        preflight_rejection =
                            Some(fail(format!("failed to verify protected profile: {err}")));
                        return Err(err);
                    }
                    Ok(())
                });
                if let Some(err) = preflight_rejection {
                    let _ = storage.close();
                    return Err(err);
                }
                if let Err(err) = preflight {
                    let _ = storage.close();
                    return Err(fail(format!("failed to verify protected profile: {err}")));
                }

                // Commit `boot_begin_tx` in its own transaction so fail-closed transitions remain
                // durable even if startup fails before readiness.
                let decision = storage
                    .with_transaction(|tx| {
                        restore::boot_begin_tx(
                            tx,
                            &restore_channel,
                            profile_dir,
                            &recovery_authority,
                        )
                    })
                    .map_err(|err| fail(format!("failed to begin restore boot: {err}")))?;
                if decision.mode != RestoreMode::SafeMode || decision.generation.is_none() {
                    let _ = storage.close();
                    return Err(fail("restore build revoked or entered protected mode"));
                }
                if subject.is_none()
                    && (options.revoke_binding
                        || options.revoke_grant
                        || options.revoke_policy_action
                        || options.cedar_fault)
                {
                    let _ = storage.close();
                    return Err(fail("protected revocation flags require confirmed subject"));
                }
                let hmac_key = hmac_resolver
                    .resolve_hmac_key(profile_id)
                    .map_err(|err| fail(format!("hmac key unavailable: {err}")))?;
                let trust_ctx = TrustedContext::new(owner_id, profile_id.clone(), 1)
                    .map_err(|err| fail(format!("invalid trust context: {err}")))?;
                let (restore_epoch, dispatch_generation, stored_binding_state, newly_revoked) =
                    storage
                        .with_transaction(|tx| {
                            let rstate = restore::confirm_boot_tx(
                                tx,
                                &restore_channel,
                                profile_dir,
                                PROTECTED_GENERATION_ID,
                                decision.attempt_epoch,
                                decision.attempt_sequence,
                                &recovery_authority,
                            )?;
                            restore::check_epoch_tx(
                                tx,
                                &restore_channel,
                                PROTECTED_GENERATION_ID,
                                options.expected_restore_epoch,
                            )?;
                            dispatch::inspect_events_tx(tx, &trust_ctx, 1)?;
                            if subject.is_some() {
                                restore::sync_dispatch_generation_if_present_tx(
                                    tx, &trust_ctx, now_ms,
                                )?;
                            }
                            let verified_epoch = restore::verify_admission_epoch_tx(
                                tx,
                                &trust_ctx,
                                Some(ExpectedGeneration {
                                    generation_id: PROTECTED_GENERATION_ID,
                                    generation_epoch: rstate.generation_epoch,
                                }),
                            )?
                            .ok_or_else(|| {
                                StorageError::TransactionFailed(
                                    "restore:not_initialized".to_owned(),
                                )
                            })?;
                            // Ensure additive domain trust schema updates (including
                            // `domain_trust_consumed_consents` once updated in `storage::trust`)
                            // are applied before publishing readiness.
                            trust::migrate_domain_trust_bindings(tx)?;
                            let access = TrustAccessContext {
                                ctx: &trust_ctx,
                                owner: &channel.owner,
                                profile_id,
                            };
                            let stored = trust::get_domain_binding(
                                tx,
                                &access,
                                &hmac_key,
                                PROTECTED_BINDING_ID,
                            )?;
                            let mut newly_revoked = false;
                            if subject.is_some() {
                                if schema_state == ProtectedSchemaState::LegacyV1 {
                                    migrate_legacy_v1_to_v2_tx(tx, owner_id, profile_id)?;
                                }
                                if options.revoke_policy_action {
                                    newly_revoked = persist_policy_revocation_tx(
                                        tx,
                                        profile_id,
                                        "action",
                                        PROTECTED_REVOKED_ACTION,
                                    )?;
                                }
                            }
                            Ok((
                                rstate.generation_epoch,
                                verified_epoch,
                                (stored.version, stored.binding.revoked),
                                newly_revoked,
                            ))
                        })
                        .map_err(|err| {
                            fail(format!("failed to verify protected profile: {err}"))
                        })?;
                drop(hmac_key);
                storage
                    .verify_integrity()
                    .map_err(|err| fail(format!("protected profile integrity failed: {err}")))?;
                if subject.is_none() {
                    let ready_info = ProtectedReadyInfo {
                        restore_generation_epoch: restore_epoch,
                        restore_mode: RestoreMode::SafeMode.as_str(),
                        dispatch_generation,
                        recovered_events: 0,
                        reconcile_only: false,
                    };
                    return Ok((
                        Self {
                            service: None,
                            closed_storage: Some(storage),
                            channel: None,
                            evaluator: None,
                            cedar_fault_probe: None,
                            policy_store,
                            policy_binding: Some(policy_binding),
                            reconcile_only: false,
                            fixture_t0_ms: meta.fixture_t0_ms,
                            restore_generation_epoch: restore_epoch,
                            anchor_binding_version,
                            anchor_row_seq,
                            exit_after_commit_before_first_byte,
                            exit_after_settle_before_reply,
                            exit_after_task_commit_before_reply,
                            receiver,
                        },
                        Some(local_policy),
                        ready_info,
                    ));
                }
                if newly_revoked {
                    if let Err(err) = policy_store.revoke(RevocationTarget::Action(
                        PROTECTED_REVOKED_ACTION.to_owned(),
                    )) {
                        let _ = storage.close();
                        return Err(fail(format!(
                            "failed to apply policy action revocation: {err}"
                        )));
                    }
                }
                let service = ProtectedDispatchService::new(
                    storage,
                    Arc::clone(&policy_store),
                    Arc::new(InMemoryAuditSink::default()),
                    hmac_resolver,
                    Arc::new(SystemPolicyClock),
                )
                .map_err(|err| {
                    fail(format!("failed to start protected dispatch service: {err}"))
                })?;
                let recovered_events = match service.recover(trust_ctx, now_ms) {
                    Ok(n) => n,
                    Err(err) => {
                        let _ = service.shutdown_drain();
                        return Err(fail(format!("failed to recover dispatch state: {err}")));
                    }
                };
                if let Err(err) = apply_post_start_options(
                    &service,
                    &policy_binding,
                    &channel.owner,
                    profile_id,
                    Some(stored_binding_state),
                    &options,
                ) {
                    let _ = service.shutdown_drain();
                    return Err(err);
                }
                let cedar_fault_probe = match install_cedar_fault_if_requested(
                    &service,
                    meta.fixture_t0_ms,
                    &options,
                ) {
                    Ok(probe) => probe,
                    Err(err) => {
                        let _ = service.shutdown_drain();
                        return Err(err);
                    }
                };
                let evaluator = build_task_evaluator(&local_policy, owner_id, profile_id);
                let ready_info = ProtectedReadyInfo {
                    restore_generation_epoch: restore_epoch,
                    restore_mode: RestoreMode::SafeMode.as_str(),
                    dispatch_generation,
                    recovered_events,
                    reconcile_only: false,
                };
                Ok((
                    Self {
                        service: Some(service),
                        closed_storage: None,
                        channel: Some(channel),
                        evaluator: Some(evaluator),
                        cedar_fault_probe,
                        policy_store,
                        policy_binding: Some(policy_binding),
                        reconcile_only: false,
                        fixture_t0_ms: meta.fixture_t0_ms,
                        restore_generation_epoch: restore_epoch,
                        anchor_binding_version,
                        anchor_row_seq,
                        exit_after_commit_before_first_byte,
                        exit_after_settle_before_reply,
                        exit_after_task_commit_before_reply,
                        receiver,
                    },
                    Some(local_policy),
                    ready_info,
                ))
            }
        }
    }

    pub(super) fn shutdown_drain(self) -> ProfileResult<()> {
        if let Some(service) = self.service {
            service.shutdown_drain().map_err(|err| {
                fail(format!("failed to close protected dispatch service: {err}"))
            })?;
        } else if let Some(storage) = self.closed_storage {
            storage
                .close()
                .map_err(|err| fail(format!("failed to close protected profile: {err}")))?;
        }
        Ok(())
    }

    fn check_task_cedar(&self, method: &str) -> Result<(), &'static str> {
        let Some(evaluator) = self.evaluator.as_ref() else {
            log_protected_method_event(method, "no_confirmed_subject", false);
            return Err("no confirmed local test subject");
        };
        if let Some(probe) = self.cedar_fault_probe.as_ref() {
            let report = probe.evaluate();
            log_protected_cedar_fault(method, report.error_class, report.raw_allow_suppressed);
            return Err("policy denied");
        }
        let eval = evaluator.evaluate_action(&fixed_synthetic_envelope());
        if eval.outcome.allow_execution && eval.decision.effect == PolicyEffect::Allow {
            return Ok(());
        }
        if let Some(err_class) = eval.outcome.error_class {
            log_protected_cedar_fault(
                method,
                err_class.as_str(),
                eval.outcome.cedar_raw_decision == Some(RawDecisionKind::Allow),
            );
        } else {
            log_protected_method_event(method, "cedar_denied", false);
        }
        Err("policy denied")
    }
}

/// Returns `true` iff `raw_frame` is a unique-key JSON object targeting one of the `v3` methods.
pub(super) fn classify_protected_frame(raw_frame: &[u8]) -> bool {
    let line = strip_crlf(raw_frame);
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    let Ok(value) = parse_json_unique(text) else {
        return false;
    };
    value
        .as_object()
        .and_then(|obj| obj.get("method"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|m| {
            m == PROTECTED_SUBMIT_METHOD
                || m == PROTECTED_SETTLE_ACK_METHOD
                || protected_method_is_supported(m)
        })
}

pub(super) fn handle_protected_frame(
    session: &ProtectedSession,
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
    if map.get("jsonrpc").and_then(serde_json::Value::as_str) != Some(JSONRPC_VERSION) {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_REQUEST,
            "invalid or missing jsonrpc field".to_owned(),
            None,
        ));
    }
    let method = match map.get("method").and_then(serde_json::Value::as_str) {
        Some(m) => m,
        None => {
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INVALID_REQUEST,
                "missing method".to_owned(),
                None,
            ));
        }
    };
    match method {
        PROTECTED_SUBMIT_METHOD => handle_submit(session, &map, &req_id, resp_id),
        PROTECTED_SETTLE_ACK_METHOD => handle_settle_ack(session, &map, &req_id, resp_id),
        ATOMIC_METHOD_CREATE
        | ATOMIC_METHOD_APPEND_JOURNAL
        | ATOMIC_METHOD_GET_HANDOFF
        | OPERATION_GET_RECEIPT_METHOD => {
            handle_task_method(session, method, &map, &req_id, resp_id, raw_frame)
        }
        _ => Some(encode_error_frame(
            resp_id,
            RpcErrorCode::METHOD_NOT_FOUND,
            "method not found".to_owned(),
            None,
        )),
    }
}

fn check_top_level_and_key(
    method: &str,
    map: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    req_id: &RpcRequestId,
    resp_id: &Option<RpcId>,
) -> Result<Option<OperationKey>, Option<Vec<u8>>> {
    if map.keys().any(|key| !allowed.contains(&key.as_str())) {
        log_protected_method_event(method, "forbidden_top_level_field", false);
        return Err(Some(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_REQUEST,
            "unsupported top-level request field".to_owned(),
            None,
        )));
    }
    if req_id.is_missing() {
        return Err(None);
    }
    if !allowed.contains(&"operation_key") {
        return Ok(None);
    }
    let Some(op_key_str) = map.get("operation_key").and_then(serde_json::Value::as_str) else {
        log_protected_method_event(method, "invalid_operation_key", false);
        return Err(Some(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_PARAMS,
            "missing or invalid operation_key".to_owned(),
            None,
        )));
    };
    let Ok(operation_key) = OperationKey::new(op_key_str) else {
        log_protected_method_event(method, "invalid_operation_key", false);
        return Err(Some(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_PARAMS,
            "invalid operation_key".to_owned(),
            None,
        )));
    };
    let id_matches_op_key = match req_id {
        RpcRequestId::Value(RpcId::String(s)) => s == operation_key.as_str(),
        RpcRequestId::Value(RpcId::Number(n)) => n.to_string() == operation_key.as_str(),
        RpcRequestId::Missing | RpcRequestId::Null => false,
    };
    if id_matches_op_key {
        log_protected_method_event(method, "operation_key_matches_request_id", false);
        return Err(Some(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_PARAMS,
            "operation_key must be distinct from request id".to_owned(),
            None,
        )));
    }
    Ok(Some(operation_key))
}

fn extract_params<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    resp_id: &Option<RpcId>,
) -> Result<
    (
        &'a serde_json::Value,
        &'a serde_json::Map<String, serde_json::Value>,
    ),
    Vec<u8>,
> {
    match map.get("params") {
        Some(value @ serde_json::Value::Object(obj)) => Ok((value, obj)),
        Some(
            serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_),
        ) => Err(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_REQUEST,
            "params must be a JSON object".to_owned(),
            None,
        )),
        _ => Err(encode_error_frame(
            resp_id.clone(),
            RpcErrorCode::INVALID_PARAMS,
            "params must be a JSON object".to_owned(),
            None,
        )),
    }
}

fn handle_submit(
    session: &ProtectedSession,
    map: &serde_json::Map<String, serde_json::Value>,
    req_id: &RpcRequestId,
    resp_id: Option<RpcId>,
) -> Option<Vec<u8>> {
    const ALLOWED_TOP_LEVEL: &[&str] = &["jsonrpc", "id", "method", "params", "operation_key"];
    let operation_key = match check_top_level_and_key(
        PROTECTED_SUBMIT_METHOD,
        map,
        ALLOWED_TOP_LEVEL,
        req_id,
        &resp_id,
    ) {
        Ok(Some(k)) => k,
        Ok(None) => return Some(invalid_params(resp_id)),
        Err(resp) => return resp,
    };
    let (params_val, params) = match extract_params(map, &resp_id) {
        Ok(pair) => pair,
        Err(frame) => return Some(frame),
    };
    if let Err(msg) = reject_protected_forbidden_fields(params_val) {
        log_protected_event("forbidden_override_field", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            msg.to_owned(),
            None,
        ));
    }
    if params.len() != ALLOWED_PARAMS_KEYS.len()
        || params
            .keys()
            .any(|key| !ALLOWED_PARAMS_KEYS.contains(&key.as_str()))
    {
        log_protected_event("invalid_params_shape", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            "unsupported or missing params field".to_owned(),
            None,
        ));
    }
    if session.reconcile_only {
        log_protected_event("policy_expired_reconcile_only", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    }
    let (Some(service), Some(channel), Some(policy_binding)) = (
        session.service.as_ref(),
        session.channel.as_ref(),
        session.policy_binding.as_ref(),
    ) else {
        log_protected_event("no_confirmed_subject", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };

    let origin = match req_str(params, "origin") {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let http_method = match req_str(params, "method") {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let path = match req_str(params, "path") {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let operation_intent = match req_str(params, "operation_intent") {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let body_sha256 = match req_str(params, "body_sha256") {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let sensitivity_class = match req_str(params, "sensitivity_class") {
        Some("personal_pii") => DataSensitivityClass::PersonalPii,
        Some("bank_card") => DataSensitivityClass::BankCard,
        _ => return Some(invalid_params(resp_id)),
    };
    let requested_taint = match req_str(params, "taint_level") {
        Some("clean_user_intent") => TaintLevel::CleanUserIntent,
        Some("untrusted_web") => TaintLevel::UntrustedWeb,
        _ => return Some(invalid_params(resp_id)),
    };
    let peer_scope = match req_str(params, "peer_scope") {
        Some("owner_local_only") => PeerTrustScope::OwnerLocalOnly,
        Some(_) => {
            log_protected_event("peer_scope_denied", false);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::POLICY_DENIED,
                "policy denied".to_owned(),
                None,
            ));
        }
        None => return Some(invalid_params(resp_id)),
    };
    let amount_usd_micros = match req_u64(params, "amount_usd_micros") {
        Some(v) if is_js_safe_u64(v) => v,
        _ => return Some(invalid_params(resp_id)),
    };
    let tokens = match req_u64(params, "tokens") {
        Some(v) if is_js_safe_u64(v) => v,
        _ => return Some(invalid_params(resp_id)),
    };
    let steps = match req_u64(params, "steps").and_then(|v| u32::try_from(v).ok()) {
        Some(v) => v,
        None => return Some(invalid_params(resp_id)),
    };
    let Ok(canonical_payload) =
        canonicalize_replay_request_payload(TRUST_METHOD_USE, 1, params_val)
    else {
        return Some(invalid_params(resp_id));
    };

    let effective_taint = strictest_taint(TaintLevel::CleanUserIntent, requested_taint);
    let expected_body_sha = synthetic_body_sha256();
    let req_budget = BudgetEnvelope {
        max_usd_micros: amount_usd_micros,
        max_tokens: tokens,
        max_wall_time_ms: REQ_WALL_MS,
        max_steps: steps,
    };
    let request = FinalAdmissionRequest {
        channel: channel.clone(),
        prepared: PreparedExecutorRequest {
            origin: origin.to_owned(),
            method: http_method.to_owned(),
            path: path.to_owned(),
            operation_intent: operation_intent.to_owned(),
            body_sha256: body_sha256.to_owned(),
            target_kind: DispatchTargetKind::DomainHttp,
            vault_refs: Vec::new(),
            peer_scope,
            input_field_hint: None,
            input_text_preview: None,
        },
        expected: ExpectedOperationFacts {
            origin: PROTECTED_ORIGIN.to_owned(),
            method: PROTECTED_METHOD.to_owned(),
            path: PROTECTED_PATH.to_owned(),
            operation_intent: PROTECTED_INTENT.to_owned(),
            body_sha256: expected_body_sha,
            sensitivity_class: Some(sensitivity_class),
            taint_level: Some(effective_taint),
            taint_fact_present: true,
            web_tainted: effective_taint != TaintLevel::CleanUserIntent,
            peer_scope: PeerTrustScope::OwnerLocalOnly,
            target_kind: DispatchTargetKind::DomainHttp,
            required_trust: TrustLevel::L3,
            egress_zone: EgressZone::AllowlistedExternal,
        },
        action_id: PROTECTED_ACTION_ID.to_owned(),
        grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
        expected_grant_version: 1,
        binding_id: PROTECTED_BINDING_ID.to_owned(),
        expected_binding_version: session.anchor_binding_version,
        expected_policy: policy_binding.clone(),
        authority_revision: 1,
        operation_key,
        source: TrustedSource {
            source_id: PROTECTED_SOURCE_ID.to_owned(),
            limit: source_budget(),
            started_at_ms: session.fixture_t0_ms,
            expires_at_ms: Some(session.fixture_t0_ms.saturating_add(DAY_MS)),
        },
        tariff: TrustedTariff {
            tariff_id: PROTECTED_TARIFF_ID.to_owned(),
            tariff_version: 1,
            max_price: tariff_budget(),
        },
        request_budget: req_budget,
        retry: None,
        preflight: None,
        deadline_ms: session.fixture_t0_ms.saturating_add(DEADLINE_WINDOW_MS),
    };
    let freshness = match IndependentTrustFreshness::from_independent_source(
        &channel.owner.user_id,
        channel.profile_id.as_str(),
        PROTECTED_BINDING_ID,
        session.anchor_binding_version,
        session.anchor_row_seq,
        false,
        None,
    ) {
        Ok(evidence) => TrustFreshness::Independent(evidence),
        Err(_) => {
            log_protected_event(FinalDenyCode::HmacOrBindingInvalid.as_tag(), false);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::POLICY_DENIED,
                "policy denied".to_owned(),
                None,
            ));
        }
    };
    let Ok(trust_ctx) =
        TrustedContext::new(channel.owner.user_id.clone(), channel.profile_id.clone(), 1)
    else {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    let req_for_rx = request.clone();
    let rev_epoch = session
        .policy_store
        .active_snapshot(PolicyClock::now_ms(&SystemPolicyClock))
        .map_or(0, |s| s.revocations.revocation_epoch);
    let binding_version = session.anchor_binding_version;
    let binding_anchor = BindingAnchor {
        owner_id: channel.owner.user_id.clone(),
        profile_id: channel.profile_id.as_str().to_owned(),
        binding_id: PROTECTED_BINDING_ID.to_owned(),
        version: session.anchor_binding_version,
        row_sequence: session.anchor_row_seq,
        revoked: false,
        revoked_at_ms: None,
    };
    let input = SubmitInput {
        ctx: trust_ctx,
        canonical_payload: canonical_payload.into_bytes(),
        request,
        freshness,
        binding_anchor,
        expected_generation_id: PROTECTED_GENERATION_ID.to_owned(),
        expected_generation_epoch: session.restore_generation_epoch,
    };

    match service.submit_and_deliver(
        input,
        session.exit_after_commit_before_first_byte,
        session.exit_after_settle_before_reply,
        |view| {
            session
                .receiver
                .deliver(view, &req_for_rx, binding_version, rev_epoch)
        },
    ) {
        SubmitOutcomeKind::Delivered { result } => Some(encode_ok_value(resp_id, &result)),
        SubmitOutcomeKind::Denied {
            code,
            post_commit_held,
        } => {
            log_protected_event(code.as_tag(), post_commit_held);
            Some(encode_error_frame(
                resp_id,
                deny_code_to_rpc(code),
                "policy denied".to_owned(),
                None,
            ))
        }
        SubmitOutcomeKind::CedarFault {
            error_class,
            raw_allow_suppressed,
        } => {
            log_protected_cedar_fault(PROTECTED_SUBMIT_METHOD, error_class, raw_allow_suppressed);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::POLICY_DENIED,
                "policy denied".to_owned(),
                None,
            ))
        }
        SubmitOutcomeKind::UncertainAfterSend(reason) => {
            log_protected_event(reason, true);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INTERNAL_ERROR,
                "operation outcome uncertain".to_owned(),
                None,
            ))
        }
        SubmitOutcomeKind::UncertainBeforeSend => {
            log_protected_event("uncertain_before_send", false);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INTERNAL_ERROR,
                "operation outcome uncertain".to_owned(),
                None,
            ))
        }
    }
}

fn handle_settle_ack(
    session: &ProtectedSession,
    map: &serde_json::Map<String, serde_json::Value>,
    req_id: &RpcRequestId,
    resp_id: Option<RpcId>,
) -> Option<Vec<u8>> {
    const ALLOWED_TOP_LEVEL: &[&str] = &["jsonrpc", "id", "method", "params", "operation_key"];
    let operation_key = match check_top_level_and_key(
        PROTECTED_SETTLE_ACK_METHOD,
        map,
        ALLOWED_TOP_LEVEL,
        req_id,
        &resp_id,
    ) {
        Ok(Some(k)) => k,
        Ok(None) => return Some(invalid_params(resp_id)),
        Err(resp) => return resp,
    };
    let (params_val, params) = match extract_params(map, &resp_id) {
        Ok(pair) => pair,
        Err(frame) => return Some(frame),
    };
    if let Err(msg) = reject_protected_forbidden_fields(params_val) {
        log_protected_method_event(
            PROTECTED_SETTLE_ACK_METHOD,
            "forbidden_override_field",
            false,
        );
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            msg.to_owned(),
            None,
        ));
    }
    if params.len() != ALLOWED_SETTLE_ACK_KEYS.len()
        || params
            .keys()
            .any(|key| !ALLOWED_SETTLE_ACK_KEYS.contains(&key.as_str()))
    {
        return Some(invalid_params(resp_id));
    }
    let (Some(service), Some(channel)) = (session.service.as_ref(), session.channel.as_ref())
    else {
        log_protected_method_event(PROTECTED_SETTLE_ACK_METHOD, "no_confirmed_subject", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    let confirmation_id = match req_str(params, "confirmation_id") {
        Some(v) if is_clean_identifier(v, 256) => v.to_owned(),
        _ => return Some(invalid_params(resp_id)),
    };
    let actual_usd_micros = match req_u64(params, "actual_usd_micros") {
        Some(v) if is_js_safe_u64(v) => v,
        _ => return Some(invalid_params(resp_id)),
    };
    let actual_tokens = match req_u64(params, "actual_tokens") {
        Some(v) if is_js_safe_u64(v) => v,
        _ => return Some(invalid_params(resp_id)),
    };
    let actual_steps = match req_u64(params, "actual_steps") {
        Some(v) if is_js_safe_u64(v) => v,
        _ => return Some(invalid_params(resp_id)),
    };
    let Ok(trust_ctx) =
        TrustedContext::new(channel.owner.user_id.clone(), channel.profile_id.clone(), 1)
    else {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    let claim = ReceiverAckClaim {
        owner_id: &channel.owner.user_id,
        profile_id: channel.profile_id.as_str(),
        operation_key: operation_key.as_str(),
        confirmation_id: &confirmation_id,
        actual_usd_micros,
        actual_tokens,
        actual_steps,
    };
    let receipt = match session.receiver.verify_receipt(&claim) {
        Ok(receipt) => receipt,
        Err(tag) => {
            log_protected_method_event(PROTECTED_SETTLE_ACK_METHOD, tag, true);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::FENCING_CONFLICT,
                "settlement disputed".to_owned(),
                None,
            ));
        }
    };
    let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
    match service.settle_ack(trust_ctx, receipt, now_ms) {
        Ok(SettleOutcomeKind::Settled {
            event_id,
            confirmation_id,
            actual,
            duplicate,
        }) => {
            let result = serde_json::json!({
                "status": if duplicate { "duplicate_settled" } else { "settled" },
                "event_id": event_id,
                "confirmation_id": confirmation_id,
                "actual_usd_micros": actual.usd_micros,
                "actual_tokens": actual.tokens,
                "actual_steps": actual.steps,
            });
            Some(encode_ok_value(resp_id, &result))
        }
        Ok(SettleOutcomeKind::Disputed(tag)) => {
            log_protected_method_event(PROTECTED_SETTLE_ACK_METHOD, tag, true);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::FENCING_CONFLICT,
                "settlement disputed".to_owned(),
                None,
            ))
        }
        Ok(SettleOutcomeKind::Denied(tag)) => {
            log_protected_method_event(PROTECTED_SETTLE_ACK_METHOD, tag, false);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::POLICY_DENIED,
                "settlement denied".to_owned(),
                None,
            ))
        }
        Err(_) => {
            log_protected_method_event(PROTECTED_SETTLE_ACK_METHOD, "storage_error", true);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INTERNAL_ERROR,
                "settlement failed".to_owned(),
                None,
            ))
        }
    }
}

fn build_protected_access(
    session: &ProtectedSession,
    channel: &TrustedChannelFacts,
    policy_binding: &PolicyBinding,
) -> ProtectedReceiptAccess {
    ProtectedReceiptAccess {
        owner: channel.owner.clone(),
        grant_id: PROTECTED_ROOT_GRANT_ID.to_owned(),
        grant_version: 1,
        binding_id: PROTECTED_BINDING_ID.to_owned(),
        expected_binding_version: session.anchor_binding_version,
        expected_policy: policy_binding.clone(),
        action_id: PROTECTED_ACTION_ID.to_owned(),
        anchor: BindingAnchor {
            owner_id: channel.owner.user_id.clone(),
            profile_id: channel.profile_id.as_str().to_owned(),
            binding_id: PROTECTED_BINDING_ID.to_owned(),
            version: session.anchor_binding_version,
            row_sequence: session.anchor_row_seq,
            revoked: false,
            revoked_at_ms: None,
        },
    }
}

fn handle_task_method(
    session: &ProtectedSession,
    method: &str,
    map: &serde_json::Map<String, serde_json::Value>,
    req_id: &RpcRequestId,
    resp_id: Option<RpcId>,
    raw_frame: &[u8],
) -> Option<Vec<u8>> {
    let allowed_top: &[&str] = match method {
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
    if let Err(resp) = check_top_level_and_key(method, map, allowed_top, req_id, &resp_id) {
        return resp;
    }
    let (params_val, _) = match extract_params(map, &resp_id) {
        Ok(pair) => pair,
        Err(frame) => return Some(frame),
    };
    if let Err(msg) = reject_task_forbidden_fields(method, params_val) {
        log_protected_method_event(method, "forbidden_override_field", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            msg.to_owned(),
            None,
        ));
    }
    if session.reconcile_only {
        log_protected_method_event(method, "policy_expired_reconcile_only", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    }
    let (Some(service), Some(channel), Some(policy_binding)) = (
        session.service.as_ref(),
        session.channel.as_ref(),
        session.policy_binding.as_ref(),
    ) else {
        log_protected_method_event(method, "no_confirmed_subject", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    if let Err(msg) = session.check_task_cedar(method) {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            msg.to_owned(),
            None,
        ));
    }
    let Ok(ctx) = TrustedContext::new(channel.owner.user_id.clone(), channel.profile_id.clone(), 1)
    else {
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::POLICY_DENIED,
            "policy denied".to_owned(),
            None,
        ));
    };
    match method {
        ATOMIC_METHOD_CREATE => {
            let created_at_ms = u64::try_from(now_unix_ms().max(0)).unwrap_or(0);
            let prepared = match prepare_create_task_frame(raw_frame, ctx, created_at_ms) {
                Ok(prepared) => prepared,
                Err(err) => return Some(task_error_frame(method, resp_id, err)),
            };
            match service.task_create(
                prepared,
                PROTECTED_GENERATION_ID.to_owned(),
                session.restore_generation_epoch,
                Some(build_protected_access(session, channel, policy_binding)),
            ) {
                Ok(record) => {
                    if session.exit_after_task_commit_before_reply {
                        std::process::exit(86);
                    }
                    Some(encode_ok_value(resp_id, &record))
                }
                Err(err) => Some(task_error_frame(method, resp_id, err)),
            }
        }
        ATOMIC_METHOD_APPEND_JOURNAL => {
            let prepared = match prepare_append_journal_frame(raw_frame, ctx) {
                Ok(prepared) => prepared,
                Err(err) => return Some(task_error_frame(method, resp_id, err)),
            };
            match service.task_append(
                prepared,
                PROTECTED_GENERATION_ID.to_owned(),
                session.restore_generation_epoch,
                Some(build_protected_access(session, channel, policy_binding)),
            ) {
                Ok(ack) => {
                    if session.exit_after_task_commit_before_reply {
                        std::process::exit(86);
                    }
                    Some(encode_ok_value(resp_id, &ack))
                }
                Err(err) => Some(task_error_frame(method, resp_id, err)),
            }
        }
        ATOMIC_METHOD_GET_HANDOFF => {
            let prepared = match prepare_get_handoff_frame(raw_frame, ctx) {
                Ok(prepared) => prepared,
                Err(err) => return Some(task_error_frame(method, resp_id, err)),
            };
            match service.task_get_handoff(prepared) {
                Ok(handoff) => Some(encode_ok_value(resp_id, &handoff)),
                Err(err) => Some(task_error_frame(method, resp_id, err)),
            }
        }
        OPERATION_GET_RECEIPT_METHOD => {
            let result_budget = ok_result_byte_budget(resp_id.as_ref());
            let req = match parse_get_receipt(params_val) {
                Ok(r) => r,
                Err(err) => return Some(task_error_frame(method, resp_id, err)),
            };
            let protected_access = (req.method == TRUST_METHOD_USE)
                .then(|| build_protected_access(session, channel, policy_binding));
            match service.get_receipt(ctx, req, result_budget, protected_access) {
                Ok(receipt) => Some(encode_ok_value(resp_id, &receipt)),
                Err(err) => Some(task_error_frame(method, resp_id, err)),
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

fn task_error_frame(method: &str, id: Option<RpcId>, error: AtomicError) -> Vec<u8> {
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
    log_protected_method_event(method, tag, false);
    let port_err = error.port_error();
    encode_error_frame(id, port_err.code, port_err.message, port_err.data)
}

fn reject_task_forbidden_fields(
    method: &str,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower = key.to_ascii_lowercase();
                let is_create_only = method == ATOMIC_METHOD_CREATE
                    && matches!(lower.as_str(), "fencing_epoch" | "state");
                let is_always = is_forbidden_context_key(key)
                    || matches!(
                        lower.as_str(),
                        "authority_revision" | "revoked" | "deliver_events" | "object_version"
                    );
                if is_always || is_create_only {
                    return Err("profile, epoch, or authority override field is not permitted");
                }
                reject_task_forbidden_fields(method, nested)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                reject_task_forbidden_fields(method, item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn deny_code_to_rpc(code: FinalDenyCode) -> RpcErrorCode {
    match code {
        FinalDenyCode::BankCardDenied => RpcErrorCode::BANK_CARD_DENY,
        FinalDenyCode::IdempotencyConflict => RpcErrorCode::IDEMPOTENCY_CONFLICT,
        FinalDenyCode::AlreadyMarkedReconciliationRequired => RpcErrorCode::FENCING_CONFLICT,
        _ => RpcErrorCode::POLICY_DENIED,
    }
}

fn req_str<'a>(
    params: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    params.get(key).and_then(serde_json::Value::as_str)
}

fn req_u64(params: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u64> {
    params.get(key).and_then(serde_json::Value::as_u64)
}

fn invalid_params(id: Option<RpcId>) -> Vec<u8> {
    encode_error_frame(
        id,
        RpcErrorCode::INVALID_PARAMS,
        "invalid params".to_owned(),
        None,
    )
}

fn reject_protected_forbidden_fields(value: &serde_json::Value) -> Result<(), &'static str> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower = key.to_ascii_lowercase();
                if is_forbidden_context_key(key)
                    || matches!(
                        lower.as_str(),
                        "grant_id"
                            | "grant_version"
                            | "binding_id"
                            | "binding_version"
                            | "policy"
                            | "policy_sha256"
                            | "fencing_epoch"
                            | "authority_revision"
                            | "revoked"
                            | "deliver_events"
                            | "object_version"
                            | "deadline_ms"
                            | "source_id"
                            | "tariff_id"
                            | "action_id"
                            | "vault_refs"
                            | "input_field_hint"
                            | "input_text_preview"
                            | "worktree_path"
                            | "canonical_target_path"
                            | "target_origin"
                            | "peer_id"
                            | "web_tainted"
                            | "consent"
                            | "approval"
                            | "approval_id"
                            | "restore_epoch"
                            | "generation_id"
                    )
                {
                    return Err("profile, consent, or authority override field is not permitted");
                }
                reject_protected_forbidden_fields(nested)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                reject_protected_forbidden_fields(item)?;
            }
        }
        _ => {}
    }
    Ok(())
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

fn log_protected_event(reason: &str, post_commit_held: bool) {
    log_protected_method_event(PROTECTED_SUBMIT_METHOD, reason, post_commit_held);
}

fn log_protected_method_event(method: &str, reason: &str, post_commit_held: bool) {
    let line = serde_json::json!({
        "event": "protected_denied",
        "method": method,
        "reason": reason,
        "post_commit_held": post_commit_held,
    });
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

fn log_protected_cedar_fault(method: &str, error_class: &str, raw_allow_suppressed: bool) {
    let line = serde_json::json!({
        "event": "protected_denied",
        "method": method,
        "reason": "cedar_evaluation_fault",
        "error_class": error_class,
        "raw_allow_suppressed": raw_allow_suppressed,
        "post_commit_held": false,
    });
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{ProfileResolver, ResolvedProfile, StorageConfig, StorageKey};

    struct TestProfileDir(PathBuf);

    impl TestProfileDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = std::env::temp_dir().join(format!("gx-pd-unit-{tag}-{pid}-{nanos}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create unit profile dir");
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
            let text =
                std::fs::read_to_string(self.dir.0.join(RECEIVER_FILE_NAME)).expect("read rx");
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
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod rx");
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
        let consent = L4GrantConsent::for_local_test_profile(
            &proof,
            &binding,
            PROTECTED_APPROVAL_ID,
            aged_t0_ms,
        )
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
        let receiver = LocalFileReceiver {
            path: dir.0.join(RECEIVER_FILE_NAME),
            dir: dir.0.clone(),
            exit_after_write: false,
            lose_ack_after_write: true,
        };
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
            SubmitOutcomeKind::UncertainAfterSend("uncertain_after_send")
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
}
