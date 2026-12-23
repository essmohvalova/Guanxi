//! Opt-in Stage 3 (`#109`) protected local test profile (`bootstrap v3`).
//!
//! Wires real `#103` (`storage::trust`), `#104` (`storage::grants`), `#105` (`storage::budgets`),
//! `#106` (`storage::finalgate`), and `#108` (`storage::restore`) inside `--local-test-profile`
//! using one fixed synthetic HTTPS origin (`https://local-test.example`, zero network), a
//! separate synthetic HMAC key, and a local controlled receiver (`<profile_dir>/receiver.jsonl`).
//!
//! Explicitly does **not** add a second `DispatchGuard` or settlement path: until `#107` is
//! connected to `finalgate` and `epochlink`, admitted operations remain durably in
//! `ReservationState::PossibleSend` (`settlement_status = "pending_dispatch_integration_107"`),
//! and any retry with the same `operation_key` is refused with `AlreadyMarkedReconciliationRequired`
//! and zero second receiver effects or reservations.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::{
    ActionClass, BudgetEnvelope, EgressZone, PolicyEffect, TaintLevel, TrustLevel,
};
use guanxi_contract::rpc::{RpcErrorCode, RpcId, RpcRequestId, JSONRPC_VERSION, MAX_FRAME_BYTES};
use guanxi_contract::vault_ipc::{DataSensitivityClass, DomainTrustBinding, PeerTrustScope};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique, CONTRACT_VERSION};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::authorization::{
    sha256_bytes, stage_and_validate, standard_policy_bundle_candidate,
    standard_trusted_policy_config, strictest_taint, to_lower_hex, CedarAuthorizer,
    InMemoryAuditSink, OwnerContext, PolicyClock, PolicyStore, RevocationTarget, SecretKey,
    SystemPolicyClock,
};
use crate::rpc::{encode_error_frame, BoundedVecWriter};
use crate::storage::atomic::{
    migrate as migrate_atomic, set_authority_tx, verify_migrated_for_local_test, AtomicLimits,
    TrustedContext,
};
use crate::storage::budgets::{self, TrustedSource, TrustedTariff};
use crate::storage::finalgate::{
    capture_preflight_snapshot, ControlledExecutor, DispatchTargetKind, ExecutorOutcome,
    ExpectedOperationFacts, FinalAdmissionOutcome, FinalAdmissionRequest, FinalAdmissionService,
    FinalDenyCode, PreparedExecutorRequest, TrustedChannelFacts, VerifiedDispatchAction,
};
use crate::storage::grants::{
    self, GrantConstraints, PolicyBinding, RevocationKind, RevokeGrantRequest, RootGrantRequest,
    TrustedActorBinding, TrustedAuthority,
};
use crate::storage::restore::{
    self, ArtifactPart, BuildEnvelope, BuildKind, BuildManifest, DependencyVersion, PreparedBuild,
    RestoreMode, TrustedBuildPin, TrustedChannel as RestoreChannel, TrustedRecoveryAuthority,
};
use crate::storage::trust::{
    self, DestinationTrustHmacKey, DestinationTrustHmacKeyResolver, GrantDomainTrustBindingRequest,
    IndependentTrustFreshness, L4GrantConsent, TrustAccessContext, TrustCommandEnvelope,
    TrustFreshness, TRUST_METHOD_GRANT, TRUST_METHOD_LIST, TRUST_METHOD_REVOKE, TRUST_METHOD_USE,
};
use crate::storage::{
    AdmissionGate, OpenMode, OperationKey, ProfileId, ProfileStorage, SqlValue, StorageError,
    StorageTx, WriterConfig,
};

use super::imp::{
    fail, fixed_synthetic_envelope, is_forbidden_context_key, LocalPolicy, ProfileResult,
    LOCAL_TEST_POLICY_VERSION, POLICY_ISSUER, POLICY_KEY_ID, PROFILE_ID_PREFIX,
};

/// Internal test-only RPC method accepted strictly under `bootstrap v3`.
pub(super) const PROTECTED_SUBMIT_METHOD: &str = "local_test.protected.submit";

const FLAG_PROTECTED_ENABLE: u8 = 0x01;
const FLAG_REVOKE_BINDING: u8 = 0x02;
const FLAG_REVOKE_GRANT: u8 = 0x04;
const FLAG_CEDAR_FAULT: u8 = 0x08;
const FLAG_REVOKE_BUILD: u8 = 0x10;
const FLAG_STALE_BINDING_ANCHOR: u8 = 0x20;
const ALLOWED_FLAGS_MASK: u8 = FLAG_PROTECTED_ENABLE
    | FLAG_REVOKE_BINDING
    | FLAG_REVOKE_GRANT
    | FLAG_CEDAR_FAULT
    | FLAG_REVOKE_BUILD
    | FLAG_STALE_BINDING_ANCHOR;

const FAULT_NONE: u8 = 0;
const FAULT_EXIT_AFTER_DISPATCH_WRITE: u8 = 1;
const BOOTSTRAP_V3_TAIL_LEN: usize = 32 + 5;

const PROTECTED_META_TABLE: &str = "local_test_protected_meta";
const RECEIVER_FILE_NAME: &str = "receiver.jsonl";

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

/// Unforgeable internal proof allowing [`L4GrantConsent::for_local_test_profile`] only for the
/// single fixed synthetic binding created by `--local-test-profile` (`bootstrap v3`).
///
/// Fields and constructor are strictly private to this module; neither IPC clients nor other
/// crate modules can forge arbitrary L4 consent.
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
    exit_after_dispatch_write: bool,
    expected_restore_epoch: u64,
    anchor_binding_version: u64,
    anchor_row_seq: u64,
}

pub(super) struct ProtectedReadyInfo {
    pub(super) restore_generation_epoch: u64,
    pub(super) restore_mode: &'static str,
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
    let exit_after_dispatch_write = match fault_code {
        FAULT_NONE => false,
        FAULT_EXIT_AFTER_DISPATCH_WRITE => true,
        _ => return Err("invalid bootstrap v3 fault code"),
    };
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
        exit_after_dispatch_write,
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
}

#[derive(Serialize)]
struct ReceiverRecord<'a> {
    operation_key: &'a str,
    origin: &'a str,
    method: &'a str,
    path: &'a str,
    intent: &'a str,
    body_sha256: &'a str,
    grant_id: &'a str,
    grant_version: u64,
    binding_id: &'a str,
    binding_version: u64,
    usd_micros: u64,
    tokens: u64,
    steps: u32,
    policy_generation: u64,
    revocation_epoch: u64,
    confirmation_id: &'a str,
}

impl ControlledExecutor for LocalFileReceiver {
    fn dispatch(&self, action: VerifiedDispatchAction) -> ExecutorOutcome {
        let confirmation_id = format!("local-rx-{}", &action.action_sha256[..16]);
        let record = ReceiverRecord {
            operation_key: action.operation_key.as_str(),
            origin: &action.origin,
            method: &action.method,
            path: &action.path,
            intent: &action.operation_intent,
            body_sha256: &action.body_sha256,
            grant_id: &action.grant_id,
            grant_version: action.grant_version,
            binding_id: &action.binding_id,
            binding_version: action.binding_version,
            usd_micros: action.request_budget.max_usd_micros,
            tokens: action.request_budget.max_tokens,
            steps: action.request_budget.max_steps,
            policy_generation: action.policy.generation,
            revocation_epoch: action.revocation_epoch,
            confirmation_id: &confirmation_id,
        };
        let Ok(mut line) = serde_json::to_vec(&record) else {
            return ExecutorOutcome::ResponseLost;
        };
        line.push(b'\n');

        let open_res = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path);
        let Ok(mut file) = open_res else {
            return ExecutorOutcome::ResponseLost;
        };
        let Ok(meta) = file.metadata() else {
            return ExecutorOutcome::ResponseLost;
        };
        // SAFETY: `geteuid()` takes no pointers and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_file()
            || meta.nlink() != 1
            || meta.uid() != euid
            || (meta.mode() & 0o077) != 0
        {
            return ExecutorOutcome::ResponseLost;
        }
        if file.write_all(&line).is_err() || file.sync_all().is_err() {
            return ExecutorOutcome::ResponseLost;
        }
        if let Ok(dir_file) = File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        if self.exit_after_write {
            std::process::exit(86);
        }
        ExecutorOutcome::Delivered {
            confirmation_id,
            actual_usage: crate::storage::budgets::BudgetUsage {
                usd_micros: action.request_budget.max_usd_micros,
                tokens: action.request_budget.max_tokens,
                wall_time_ms: 100,
                steps: u64::from(action.request_budget.max_steps),
            },
        }
    }
}

struct ProtectedMeta {
    owner_id: String,
    fixture_t0_ms: u64,
    policy_sha256: String,
}

pub(super) struct ProtectedSession {
    service: Option<FinalAdmissionService>,
    closed_storage: Option<ProfileStorage>,
    channel: Option<TrustedChannelFacts>,
    policy_store: Arc<PolicyStore>,
    policy_binding: PolicyBinding,
    fixture_t0_ms: u64,
    anchor_binding_version: u64,
    anchor_row_seq: u64,
    receiver: LocalFileReceiver,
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

fn build_protected_policy(
    fixture_t0_ms: u64,
) -> ProfileResult<(Arc<PolicyStore>, LocalPolicy, PolicyBinding)> {
    let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
    let secret = SecretKey::new(PROTECTED_POLICY_KEY_BYTES.to_vec())
        .ok_or_else(|| fail("failed to initialize local test policy signing key"))?;
    let issued_at_ms = fixture_t0_ms.saturating_sub(60_000);
    let expires_at_ms = fixture_t0_ms.saturating_add(DAY_MS);
    let candidate = standard_policy_bundle_candidate(
        LOCAL_TEST_POLICY_VERSION,
        1,
        POLICY_ISSUER,
        POLICY_KEY_ID,
        &secret,
        issued_at_ms,
        expires_at_ms,
    );
    let config =
        standard_trusted_policy_config(POLICY_ISSUER, POLICY_KEY_ID, secret, now_ms, 48 * HOUR_MS);
    let validated = stage_and_validate(&config, candidate)
        .map_err(|err| fail(format!("protected policy validation failed: {err}")))?;
    let store = Arc::new(PolicyStore::new_in_memory());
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
    let sanity = super::imp::build_evaluator_with_facts(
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

fn verify_required_tables(tx: &StorageTx<'_>) -> Result<(), StorageError> {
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
    tx: &mut StorageTx<'_>,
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

fn read_protected_meta(
    tx: &StorageTx<'_>,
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

fn apply_post_start_options(
    service: &FinalAdmissionService,
    policy_store: &PolicyStore,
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
                    .submit_control_revoke_binding(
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
        let authority = TrustedAuthority::bind(profile_id.as_str())
            .map_err(|err| fail(format!("invalid grant authority: {err}")))?;
        service
            .submit_control_revoke_grant(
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
    if options.cedar_fault {
        policy_store
            .revoke(RevocationTarget::Action("domain.send".to_owned()))
            .map_err(|err| fail(format!("failed to apply cedar revocation fault: {err}")))?;
    }
    Ok(())
}

impl ProtectedSession {
    pub(super) fn start(
        mut storage: ProfileStorage,
        mode: OpenMode,
        profile_dir: &Path,
        subject: Option<&str>,
        profile_id: &ProfileId,
        options: ProtectedBootstrapOptions,
    ) -> ProfileResult<(Self, LocalPolicy, ProtectedReadyInfo)> {
        let db_schema_version = storage.build_info().schema_version;
        let receiver = LocalFileReceiver {
            path: profile_dir.join(RECEIVER_FILE_NAME),
            dir: profile_dir.to_path_buf(),
            exit_after_write: options.exit_after_dispatch_write,
        };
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
                    build_protected_policy(fixture_t0_ms)?;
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
                let restore_epoch = storage
                    .with_transaction(|tx| {
                        write_protected_meta(
                            tx,
                            owner_id,
                            profile_id,
                            fixture_t0_ms,
                            &policy_binding.bundle_sha256,
                        )?;
                        trust::migrate_domain_trust_bindings(tx)?;
                        grants::ensure_grant_schema(tx)?;
                        budgets::ensure_budget_schema(tx, profile_id.as_str())?;
                        for method in [
                            TRUST_METHOD_GRANT,
                            TRUST_METHOD_REVOKE,
                            TRUST_METHOD_LIST,
                            TRUST_METHOD_USE,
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
                        Ok(rstate.generation_epoch)
                    })
                    .map_err(|err| {
                        fail(format!("failed to initialize protected profile: {err}"))
                    })?;
                drop(hmac_key);
                storage
                    .verify_integrity()
                    .map_err(|err| fail(format!("protected profile integrity failed: {err}")))?;
                let service = FinalAdmissionService::new(
                    storage,
                    AdmissionGate::new(),
                    WriterConfig::default(),
                    Arc::clone(&policy_store),
                    Arc::new(InMemoryAuditSink::default()),
                    hmac_resolver,
                    Arc::new(SystemPolicyClock),
                )
                .map_err(|err| fail(format!("failed to start final admission service: {err}")))?;
                if let Err(err) = apply_post_start_options(
                    &service,
                    &policy_store,
                    &policy_binding,
                    &channel.owner,
                    profile_id,
                    Some((1, false)),
                    &options,
                ) {
                    let _ = service.shutdown_drain();
                    return Err(err);
                }
                let ready_info = ProtectedReadyInfo {
                    restore_generation_epoch: restore_epoch,
                    restore_mode: RestoreMode::SafeMode.as_str(),
                };
                Ok((
                    Self {
                        service: Some(service),
                        closed_storage: None,
                        channel: Some(channel),
                        policy_store,
                        policy_binding,
                        fixture_t0_ms,
                        anchor_binding_version,
                        anchor_row_seq,
                        receiver,
                    },
                    local_policy,
                    ready_info,
                ))
            }
            OpenMode::OpenExisting => {
                verify_migrated_for_local_test(&mut storage)
                    .map_err(|err| fail(format!("protected atomic schema check failed: {err}")))?;
                let meta = storage
                    .with_transaction(|tx| {
                        verify_required_tables(tx)?;
                        read_protected_meta(tx, profile_id)
                    })
                    .map_err(|err| fail(format!("protected profile schema check failed: {err}")))?;
                let (policy_store, local_policy, policy_binding) =
                    build_protected_policy(meta.fixture_t0_ms)?;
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
                // Before calling `boot_begin_tx` (which durably marks `boot_phase = 'started'`
                // and consumes retry budget), run read-only caller/epoch/HMAC checks when the
                // profile is already in a confirmed, valid `#108` state so rejected `OpenExisting`
                // calls cannot lock out a healthy profile. If `load_confirmed_tx` fails (e.g.
                // `revoked_build`, protected mode, corrupt artifacts, or an unconfirmed boot
                // attempt), fall through so `boot_begin_tx` commits the fail-closed transition.
                let mut preflight_rejection = None;
                let preflight = storage.with_transaction(|tx| {
                    if restore::load_confirmed_tx(
                        tx,
                        &restore_channel,
                        profile_dir,
                        &recovery_authority,
                    )
                    .is_err()
                    {
                        return Ok(());
                    }
                    if subject.is_none()
                        && (options.revoke_binding || options.revoke_grant || options.cedar_fault)
                    {
                        preflight_rejection =
                            Some(fail("protected revocation flags require confirmed subject"));
                        return Err(StorageError::TransactionFailed(
                            "preflight_rejected".to_owned(),
                        ));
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
                    if let Err(err) = restore::check_epoch_tx(
                        tx,
                        &restore_channel,
                        PROTECTED_GENERATION_ID,
                        options.expected_restore_epoch,
                    ) {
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
                // Commit `boot_begin_tx` in its own transaction as required by `#108` so
                // fail-closed transitions (e.g. `revoked_build` -> `Protected`, bumped epoch)
                // remain durable even when startup refuses before `ready`.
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
                    && (options.revoke_binding || options.revoke_grant || options.cedar_fault)
                {
                    let _ = storage.close();
                    return Err(fail("protected revocation flags require confirmed subject"));
                }
                let hmac_key = hmac_resolver
                    .resolve_hmac_key(profile_id)
                    .map_err(|err| fail(format!("hmac key unavailable: {err}")))?;
                let trust_ctx = TrustedContext::new(owner_id, profile_id.clone(), 1)
                    .map_err(|err| fail(format!("invalid trust context: {err}")))?;
                let (restore_epoch, stored_binding_state) = storage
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
                        Ok((
                            rstate.generation_epoch,
                            (stored.version, stored.binding.revoked),
                        ))
                    })
                    .map_err(|err| fail(format!("failed to verify protected profile: {err}")))?;
                drop(hmac_key);
                storage
                    .verify_integrity()
                    .map_err(|err| fail(format!("protected profile integrity failed: {err}")))?;
                if subject.is_none() {
                    let ready_info = ProtectedReadyInfo {
                        restore_generation_epoch: restore_epoch,
                        restore_mode: RestoreMode::SafeMode.as_str(),
                    };
                    return Ok((
                        Self {
                            service: None,
                            closed_storage: Some(storage),
                            channel: None,
                            policy_store,
                            policy_binding,
                            fixture_t0_ms: meta.fixture_t0_ms,
                            anchor_binding_version,
                            anchor_row_seq,
                            receiver,
                        },
                        local_policy,
                        ready_info,
                    ));
                }
                let service = FinalAdmissionService::new(
                    storage,
                    AdmissionGate::new(),
                    WriterConfig::default(),
                    Arc::clone(&policy_store),
                    Arc::new(InMemoryAuditSink::default()),
                    hmac_resolver,
                    Arc::new(SystemPolicyClock),
                )
                .map_err(|err| fail(format!("failed to start final admission service: {err}")))?;
                if let Err(err) = apply_post_start_options(
                    &service,
                    &policy_store,
                    &policy_binding,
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
                    restore_mode: RestoreMode::SafeMode.as_str(),
                };
                Ok((
                    Self {
                        service: Some(service),
                        closed_storage: None,
                        channel: Some(channel),
                        policy_store,
                        policy_binding,
                        fixture_t0_ms: meta.fixture_t0_ms,
                        anchor_binding_version,
                        anchor_row_seq,
                        receiver,
                    },
                    local_policy,
                    ready_info,
                ))
            }
        }
    }

    pub(super) fn shutdown_drain(self) -> ProfileResult<()> {
        if let Some(service) = self.service {
            service
                .shutdown_drain()
                .map_err(|err| fail(format!("failed to close final admission service: {err}")))?;
        } else if let Some(storage) = self.closed_storage {
            storage
                .close()
                .map_err(|err| fail(format!("failed to close protected profile: {err}")))?;
        }
        Ok(())
    }
}

/// Returns `true` iff `raw_frame` is a unique-key JSON object targeting `local_test.protected.submit`.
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
        == Some(PROTECTED_SUBMIT_METHOD)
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
    const ALLOWED_TOP_LEVEL: &[&str] = &["jsonrpc", "id", "method", "params", "operation_key"];
    if map
        .keys()
        .any(|key| !ALLOWED_TOP_LEVEL.contains(&key.as_str()))
    {
        log_protected_event("forbidden_top_level_field", false);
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
    let op_key_str = match map.get("operation_key").and_then(serde_json::Value::as_str) {
        Some(raw) => raw,
        None => {
            log_protected_event("invalid_operation_key", false);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INVALID_PARAMS,
                "missing or invalid operation_key".to_owned(),
                None,
            ));
        }
    };
    let operation_key = match OperationKey::new(op_key_str) {
        Ok(key) => key,
        Err(_) => {
            log_protected_event("invalid_operation_key", false);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INVALID_PARAMS,
                "invalid operation_key".to_owned(),
                None,
            ));
        }
    };
    let id_matches_op_key = match &req_id {
        RpcRequestId::Value(RpcId::String(s)) => s == operation_key.as_str(),
        RpcRequestId::Value(RpcId::Number(n)) => n.to_string() == operation_key.as_str(),
        RpcRequestId::Missing | RpcRequestId::Null => false,
    };
    if id_matches_op_key {
        log_protected_event("operation_key_matches_request_id", false);
        return Some(encode_error_frame(
            resp_id,
            RpcErrorCode::INVALID_PARAMS,
            "operation_key must be distinct from request id".to_owned(),
            None,
        ));
    }
    let (params_val, params) = match map.get("params") {
        Some(value @ serde_json::Value::Object(obj)) => (value, obj),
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
    let (Some(service), Some(channel)) = (session.service.as_ref(), session.channel.as_ref())
    else {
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
        expected_policy: session.policy_binding.clone(),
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

    let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
    let revocation_epoch = match session.policy_store.active_snapshot(now_ms) {
        Ok(snap) => snap.revocations.revocation_epoch,
        Err(_) => {
            log_protected_event(FinalDenyCode::PolicyMismatchOrFault.as_tag(), false);
            return Some(encode_error_frame(
                resp_id,
                RpcErrorCode::POLICY_DENIED,
                "policy denied".to_owned(),
                None,
            ));
        }
    };
    let mut request = request;
    match capture_preflight_snapshot(&request, revocation_epoch, now_ms) {
        Ok(preflight) => request.preflight = Some(preflight),
        Err(code) => {
            log_protected_event(code.as_tag(), false);
            return Some(encode_error_frame(
                resp_id,
                deny_code_to_rpc(code),
                "policy denied".to_owned(),
                None,
            ));
        }
    }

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

    match service.admit_and_dispatch(request, freshness, &session.receiver) {
        FinalAdmissionOutcome::Delivered {
            action,
            confirmation_id,
            actual_usage,
            ..
        } => {
            let result = serde_json::json!({
                "status": "delivered",
                "reservation_state": "possible_send",
                "settlement_status": "pending_dispatch_integration_107",
                "confirmation_id": confirmation_id,
                "action_sha256": action.action_sha256,
                "binding_id": action.binding_id,
                "binding_version": action.binding_version,
                "grant_id": action.grant_id,
                "grant_version": action.grant_version,
                "policy_generation": action.policy.generation,
                "revocation_epoch": action.revocation_epoch,
                "actual_usd_micros": actual_usage.usd_micros,
                "actual_tokens": actual_usage.tokens,
                "actual_steps": actual_usage.steps,
            });
            Some(encode_ok_value(resp_id, &result))
        }
        FinalAdmissionOutcome::Denied {
            code,
            post_commit_held,
            ..
        } => {
            log_protected_event(code.as_tag(), post_commit_held);
            Some(encode_error_frame(
                resp_id,
                deny_code_to_rpc(code),
                "policy denied".to_owned(),
                None,
            ))
        }
        FinalAdmissionOutcome::UncertainAfterSend { .. } => {
            log_protected_event("uncertain_after_send", true);
            Some(encode_error_frame(
                resp_id,
                RpcErrorCode::INTERNAL_ERROR,
                "operation outcome uncertain".to_owned(),
                None,
            ))
        }
        FinalAdmissionOutcome::UncertainBeforeSend { .. } => {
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
    let line = serde_json::json!({
        "event": "protected_denied",
        "method": PROTECTED_SUBMIT_METHOD,
        "reason": reason,
        "post_commit_held": post_commit_held,
    });
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}
