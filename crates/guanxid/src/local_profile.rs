//! Isolated Unix-only local test profile entrypoint for `#109` part 1.
//!
//! # Trust boundary
//! The immediate test parent process is trusted to supply two already-connected inherited
//! channels: an anonymous pipe on `stdin` carrying one bounded bootstrap frame, and an unnamed
//! local `AF_UNIX`/`SOCK_STREAM` socketpair on `stdout` carrying JSON-RPC NDJSON. No network
//! listener, ready-file, environment variable, CLI path, or RPC field can supply storage or
//! authority context. This is a test-only boundary and makes no production identity claim.
//!
//! This narrow slice intentionally has no operations, tasks, receipts, Outbox, delivery, money,
//! or crash recovery (parts 2/3). It never falls back to `MockEngine`, never resets an existing
//! profile, and never deletes foreign files.

#[cfg(not(unix))]
use std::process::ExitCode;

#[cfg(not(unix))]
pub fn run_local_test_profile() -> ExitCode {
    eprintln!("guanxid: --local-test-profile is only supported on Unix platforms");
    ExitCode::from(2)
}

#[cfg(unix)]
mod atomic_rpc;
#[cfg(unix)]
mod protected_dispatch;
#[cfg(unix)]
mod protected_rpc;

#[cfg(unix)]
pub(crate) use protected_rpc::LocalTestConsentProof;

#[cfg(unix)]
mod imp {
    use std::fmt;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use guanxi_contract::policy::{
        ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, GrantToken, PolicyEffect,
        PolicyRequestContext, TaintLevel, TrustLevel,
    };
    use guanxi_contract::ports::{PolicyPort, PortError};
    use guanxi_contract::rpc::{
        HealthResponse, RpcErrorCode, RpcMethod, ShutdownRequest, VersionCapabilitiesResponse,
        MAX_FRAME_BYTES, RPC_REPLAY_V1_CAPABILITY,
    };
    use guanxi_contract::task_handoff::TaskId;
    use guanxi_contract::{CONTRACT_VERSION, SCHEMA_NAMESPACE};
    use zeroize::{Zeroize, Zeroizing};

    use super::atomic_rpc::{
        classify_atomic_frame, handle_atomic_frame, parse_bootstrap_v2_tail,
        AtomicBootstrapOptions, AtomicSession,
    };
    use super::protected_rpc::{
        classify_protected_frame, handle_protected_frame, parse_bootstrap_v3_tail,
        ProtectedBootstrapOptions, ProtectedReadyInfo, ProtectedSession,
    };
    use crate::authorization::{
        sha256_bytes, stage_and_validate, standard_policy_bundle_candidate,
        standard_trusted_policy_config, to_lower_hex, ActionFactsProvider, CedarAuthorizer,
        DecisionPolicyEvaluator, DomainBindingRecord, DomainTrustProvider, GrantProvider,
        GrantRecord, IdentityProvider, InMemoryAuditSink, OwnerContext, PolicyClock, PolicyStore,
        SecUiApprovalProvider, SecUiApprovalRecord, SecretKey, SystemPolicyClock,
        TrustedActionFacts,
    };
    use crate::rpc::{
        dispatch_frame_encoded, encode_error_frame, Command, EncodedReply, Reply, RpcExecutor,
    };
    use crate::storage::atomic::ATOMIC_SCHEMA_VERSION;
    use crate::storage::{
        OpenMode, ProfileId, ProfileResolver, ProfileStorage, ResolvedProfile, SqlValue,
        StorageConfig, StorageError, StorageKey,
    };

    /// Readiness mode marker (safe, non-secret).
    pub const LOCAL_TEST_MODE: &str = "local-test-profile";
    /// Policy bundle version published through `PolicyStore` before readiness.
    pub const LOCAL_TEST_POLICY_VERSION: &str = "local-test-policy-v1";

    const BOOTSTRAP_MAGIC: &[u8; 4] = b"GXLP";
    const BOOTSTRAP_VERSION_V1: u8 = 1;
    const BOOTSTRAP_VERSION_V2: u8 = 2;
    const BOOTSTRAP_VERSION_V3: u8 = 3;
    const MAX_V1_V2_BOOTSTRAP_PAYLOAD_BYTES: usize = 128;
    const MAX_BOOTSTRAP_PAYLOAD_BYTES: usize = 160;
    const MIN_NONCE_LEN: usize = 8;
    const MAX_NONCE_LEN: usize = 32;
    const MIN_SUBJECT_LEN: usize = 4;
    const MAX_SUBJECT_LEN: usize = 32;
    const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);
    const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    const FRAME_DEADLINE: Duration = Duration::from_secs(2);
    const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
    const STREAM_CHUNK_BYTES: usize = 8 * 1024;

    const PROFILE_DIR_PREFIX: &str = "guanxi-local-test-profile-";
    pub(super) const PROFILE_ID_PREFIX: &str = "local-test-";
    const PROFILE_FILE_NAME: &str = "profile.db";
    const MARKER_TABLE: &str = "_guanxi_local_test_profile";
    const MARKER_VALUE: &str = "guanxi-local-test-profile-v1";
    const PROTECTED_MARKER_VALUE: &str = "guanxi-local-test-profile-v3";
    const PROTECTED_DOWNGRADE_ERROR: &str =
        "protected profile cannot be opened in non-protected mode";

    const SYNTHETIC_TASK_ID: &str = "local-test-task-1";
    pub(super) const SYNTHETIC_GRANT_ID: &str = "local-test-grant-1";
    pub(super) const SYNTHETIC_PROJECT_ID: &str = "local-test-project";
    const SYNTHETIC_TARGET_RESOURCE: &str = "/local-test-fixture/browser-input";
    pub(super) const POLICY_ISSUER: &str = "guanxi-local-test-profile";
    pub(super) const POLICY_KEY_ID: &str = "local-test-policy-key-1";

    /// Fixed synthetic ActionEnvelope accepted by the only positive `policy.evaluate` path.
    pub fn fixed_synthetic_envelope() -> ActionEnvelope {
        ActionEnvelope {
            action_id: "browser.input".to_owned(),
            task_id: TaskId::new(SYNTHETIC_TASK_ID).expect("static synthetic task id is valid"),
            action_class: ActionClass::BrowserInput,
            required_trust: TrustLevel::L2,
            target_resource: SYNTHETIC_TARGET_RESOURCE.to_owned(),
            vault_refs: Vec::new(),
            context: PolicyRequestContext {
                grant_id: Some(SYNTHETIC_GRANT_ID.to_owned()),
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: EgressZone::ZeroEgress,
                worktree_path: None,
                canonical_target_path: None,
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: to_lower_hex(&sha256_bytes(
                b"guanxi-local-test-profile-fixed-action-v1",
            )),
        }
    }

    #[derive(Debug)]
    pub(super) struct ProfileError(String);

    impl fmt::Display for ProfileError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    pub(super) type ProfileResult<T> = Result<T, ProfileError>;

    pub(super) fn fail(message: impl Into<String>) -> ProfileError {
        ProfileError(message.into())
    }

    struct Bootstrap {
        key: Zeroizing<[u8; 32]>,
        nonce: String,
        mode: OpenMode,
        subject: Option<String>,
        atomic: AtomicBootstrapOptions,
        protected: Option<ProtectedBootstrapOptions>,
    }

    struct DerivedProfile {
        base: PathBuf,
        dir: PathBuf,
        profile_id: ProfileId,
    }

    pub(super) struct LocalPolicy {
        pub(super) authorizer: Arc<CedarAuthorizer>,
        pub(super) bundle_version: String,
        pub(super) generation: u64,
    }

    struct LocalTestResolver {
        expected_profile_id: String,
        path: PathBuf,
        key: Zeroizing<[u8; 32]>,
    }

    impl ProfileResolver for LocalTestResolver {
        fn resolve(&self, profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            if profile_id.as_str() != self.expected_profile_id {
                return Err(StorageError::ProfileMismatch);
            }
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&self.key[..]);
            let key = match StorageKey::from_raw_bytes(raw) {
                Ok(key) => key,
                Err(err) => {
                    raw.zeroize();
                    return Err(err);
                }
            };
            raw.zeroize();
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key,
            })
        }
    }

    struct FixedIdentityProvider {
        owner: OwnerContext,
    }

    impl IdentityProvider for FixedIdentityProvider {
        fn resolve_identity(&self, task_id: &TaskId) -> Option<OwnerContext> {
            (task_id.as_str() == SYNTHETIC_TASK_ID).then(|| self.owner.clone())
        }
    }

    struct FixedGrantProvider {
        record: GrantRecord,
    }

    impl GrantProvider for FixedGrantProvider {
        fn get_grant(&self, grant_id: &str) -> Option<GrantRecord> {
            (grant_id == SYNTHETIC_GRANT_ID).then(|| self.record.clone())
        }
    }

    struct NoDomainProvider;

    impl DomainTrustProvider for NoDomainProvider {
        fn find_binding(
            &self,
            _origin: &str,
            _owner_user_id: &str,
            _profile_id: &str,
        ) -> Option<DomainBindingRecord> {
            None
        }
    }

    struct NoSecUiProvider;

    impl SecUiApprovalProvider for NoSecUiProvider {
        fn get_approval(&self, _approval_id: &str) -> Option<SecUiApprovalRecord> {
            None
        }
    }

    struct FixedFactsProvider;

    impl ActionFactsProvider for FixedFactsProvider {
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
                taint_fact_present: true,
                ..TrustedActionFacts::default()
            })
        }
    }

    struct LocalTestExecutor {
        evaluator: Option<DecisionPolicyEvaluator>,
        subject_confirmed: bool,
        governor_paused: bool,
        started_at: Instant,
        atomic_replay_enabled: bool,
    }

    impl LocalTestExecutor {
        fn new(
            policy: Option<&LocalPolicy>,
            subject: Option<&str>,
            profile_id: &ProfileId,
            atomic_replay_enabled: bool,
        ) -> Self {
            let evaluator = policy.and_then(|p| {
                subject.map(|subject_id| {
                    let owner = OwnerContext {
                        user_id: subject_id.to_owned(),
                        profile_id: profile_id.as_str().to_owned(),
                        project_id: Some(SYNTHETIC_PROJECT_ID.to_owned()),
                        membership_revision: 1,
                        peer_id: None,
                        is_owner_local: true,
                    };
                    build_evaluator(Arc::clone(&p.authorizer), &owner)
                })
            });
            Self {
                evaluator,
                subject_confirmed: subject.is_some(),
                governor_paused: policy.is_none(),
                started_at: Instant::now(),
                atomic_replay_enabled,
            }
        }

        fn subject_confirmed(&self) -> bool {
            self.subject_confirmed
        }

        fn health(&self) -> HealthResponse {
            HealthResponse {
                ok: true,
                mock_mode: false,
                contract_version: CONTRACT_VERSION.to_owned(),
                schema_namespace: SCHEMA_NAMESPACE.to_owned(),
                governor_paused: self.governor_paused,
                uptime_ms: u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            }
        }

        fn version_capabilities(&self) -> VersionCapabilitiesResponse {
            let capabilities = if self.atomic_replay_enabled {
                vec![RPC_REPLAY_V1_CAPABILITY.to_owned()]
            } else {
                Vec::new()
            };
            VersionCapabilitiesResponse {
                crate_version: env!("CARGO_PKG_VERSION").to_owned(),
                contract_version: CONTRACT_VERSION.to_owned(),
                schema_namespace: SCHEMA_NAMESPACE.to_owned(),
                ports: Vec::new(),
                capabilities,
            }
        }
    }

    impl RpcExecutor for LocalTestExecutor {
        fn execute(&self, command: Command, reply: Reply) -> EncodedReply {
            match command {
                Command::SystemHealth => reply.result(Ok(self.health())),
                Command::SystemVersion if self.atomic_replay_enabled => {
                    reply.result(Ok(self.version_capabilities()))
                }
                Command::PolicyEvaluate(envelope) => {
                    if reply.is_notification() {
                        return reply.error(PortError::new(
                            RpcErrorCode::POLICY_DENIED,
                            "notifications are not executed",
                        ));
                    }
                    let Some(evaluator) = self.evaluator.as_ref() else {
                        let msg = if self.subject_confirmed {
                            "policy evaluation unavailable in reconcile-only mode"
                        } else {
                            "no confirmed local test subject"
                        };
                        return reply.error(PortError::new(RpcErrorCode::POLICY_DENIED, msg));
                    };
                    if envelope != fixed_synthetic_envelope() {
                        return reply.error(PortError::new(
                            RpcErrorCode::POLICY_DENIED,
                            "only the fixed synthetic ActionEnvelope is supported",
                        ));
                    }
                    let decision = evaluator.evaluate(&envelope);
                    reply.result(decision)
                }
                _ => reply.error(PortError::new(
                    RpcErrorCode::METHOD_NOT_FOUND,
                    "method is not enabled in local-test-profile",
                )),
            }
        }

        fn authorize_shutdown(
            &self,
            _request: &ShutdownRequest,
            is_notification: bool,
        ) -> Result<(), PortError> {
            if is_notification {
                return Err(PortError::new(
                    RpcErrorCode::POLICY_DENIED,
                    "shutdown notification is not authorized",
                ));
            }
            if !self.subject_confirmed() {
                return Err(PortError::new(
                    RpcErrorCode::POLICY_DENIED,
                    "no confirmed local test subject",
                ));
            }
            Ok(())
        }

        fn validate_request_scope(
            &self,
            method: RpcMethod,
            top_level_extra: &serde_json::Map<String, serde_json::Value>,
            params: Option<&serde_json::Value>,
        ) -> Result<(), PortError> {
            if !top_level_extra.is_empty() {
                return Err(PortError::new(
                    RpcErrorCode::INVALID_REQUEST,
                    "unsupported top-level request field",
                ));
            }
            let non_null_params = params.filter(|value| !value.is_null());
            match method {
                RpcMethod::PolicyEvaluate => match non_null_params {
                    Some(params) => validate_policy_params_scope(params),
                    None => Ok(()),
                },
                RpcMethod::SystemShutdown => match non_null_params {
                    Some(params) => validate_named_params_scope(params, &["reason"]),
                    None => Ok(()),
                },
                RpcMethod::SystemHealth => Ok(()),
                RpcMethod::SystemVersion if self.atomic_replay_enabled => match non_null_params {
                    Some(params) => validate_named_params_scope(params, &[]),
                    None => Ok(()),
                },
                _ => {
                    if let Some(params) = non_null_params {
                        reject_forbidden_fields(params)?;
                    }
                    Err(PortError::new(
                        RpcErrorCode::METHOD_NOT_FOUND,
                        "method is not enabled in local-test-profile",
                    ))
                }
            }
        }
    }

    fn validate_policy_params_scope(params: &serde_json::Value) -> Result<(), PortError> {
        let Some(obj) = params.as_object() else {
            return Ok(());
        };
        const TOP_LEVEL_KEYS: &[&str] = &[
            "action_id",
            "task_id",
            "action_class",
            "required_trust",
            "target_resource",
            "vault_refs",
            "context",
            "action_sha256",
        ];
        const CONTEXT_KEYS: &[&str] = &[
            "grant_id",
            "web_tainted",
            "taint_level",
            "egress_zone",
            "worktree_path",
            "canonical_target_path",
            "peer_id",
            "target_origin",
            "sensitivity_class",
            "input_field_hint",
            "input_text_preview",
        ];
        if obj
            .keys()
            .any(|key| !TOP_LEVEL_KEYS.contains(&key.as_str()))
        {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "unsupported policy.evaluate params field in local-test-profile",
            ));
        }
        let unknown_context_key = obj
            .get("context")
            .and_then(|value| value.as_object())
            .is_some_and(|context| {
                context
                    .keys()
                    .any(|key| !CONTEXT_KEYS.contains(&key.as_str()))
            });
        if unknown_context_key {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "unsupported policy.evaluate context field in local-test-profile",
            ));
        }
        reject_forbidden_fields(params)
    }

    fn validate_named_params_scope(
        params: &serde_json::Value,
        allowed: &[&str],
    ) -> Result<(), PortError> {
        let Some(obj) = params.as_object() else {
            return Ok(());
        };
        if obj.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(PortError::new(
                RpcErrorCode::INVALID_PARAMS,
                "unsupported params field in local-test-profile",
            ));
        }
        reject_forbidden_fields(params)
    }

    fn reject_forbidden_fields(value: &serde_json::Value) -> Result<(), PortError> {
        match value {
            serde_json::Value::Object(map) => {
                for (key, nested) in map {
                    if is_forbidden_context_key(key) {
                        return Err(PortError::new(
                            RpcErrorCode::INVALID_PARAMS,
                            "profile or authority override field is not permitted",
                        ));
                    }
                    reject_forbidden_fields(nested)?;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    reject_forbidden_fields(item)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn is_forbidden_context_key(key: &str) -> bool {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "profile"
                | "profile_id"
                | "profile_path"
                | "profile_nonce"
                | "profile_key"
                | "test_profile"
                | "storage_key"
                | "sqlcipher_key"
                | "key"
                | "key_id"
                | "auth"
                | "authorization"
                | "subject"
                | "subject_id"
                | "principal"
                | "principal_id"
                | "owner"
                | "owner_id"
                | "owner_user_id"
                | "user_id"
                | "identity"
                | "role"
                | "credential"
                | "credentials"
                | "session"
                | "token"
                | "secret"
                | "database"
                | "db_path"
        )
    }

    fn build_evaluator(
        authorizer: Arc<CedarAuthorizer>,
        owner: &OwnerContext,
    ) -> DecisionPolicyEvaluator {
        build_evaluator_with_facts(authorizer, owner, Arc::new(FixedFactsProvider))
    }

    pub(super) fn build_evaluator_with_facts(
        authorizer: Arc<CedarAuthorizer>,
        owner: &OwnerContext,
        facts: Arc<dyn ActionFactsProvider>,
    ) -> DecisionPolicyEvaluator {
        let identity: Arc<dyn IdentityProvider> = Arc::new(FixedIdentityProvider {
            owner: owner.clone(),
        });
        let record = GrantRecord {
            grant: GrantToken {
                grant_id: SYNTHETIC_GRANT_ID.to_owned(),
                parent_grant_id: None,
                max_trust: TrustLevel::L2,
                allowed_paths: Vec::new(),
                budget: BudgetEnvelope {
                    max_usd_micros: 1_000_000,
                    max_tokens: 10_000,
                    max_wall_time_ms: 60_000,
                    max_steps: 10,
                },
                expires_at_ms: None,
            },
            owner_user_id: owner.user_id.clone(),
            profile_id: owner.profile_id.clone(),
            project_id: owner.project_id.clone(),
            revoked: false,
        };
        let grant: Arc<dyn GrantProvider> = Arc::new(FixedGrantProvider { record });
        let domains: Arc<dyn DomainTrustProvider> = Arc::new(NoDomainProvider);
        let secui: Arc<dyn SecUiApprovalProvider> = Arc::new(NoSecUiProvider);
        DecisionPolicyEvaluator::with_clock(
            authorizer,
            identity,
            grant,
            domains,
            secui,
            facts,
            Arc::new(SystemPolicyClock),
        )
    }

    fn build_policy() -> ProfileResult<LocalPolicy> {
        let now_ms = PolicyClock::now_ms(&SystemPolicyClock);
        let secret = SecretKey::new(b"guanxi-local-test-profile-policy-hmac-key-v1".to_vec())
            .ok_or_else(|| fail("failed to initialize local test policy signing key"))?;
        let issued_at_ms = now_ms.saturating_sub(60_000);
        let expires_at_ms = now_ms.saturating_add(24 * 60 * 60 * 1000);
        let candidate = standard_policy_bundle_candidate(
            LOCAL_TEST_POLICY_VERSION,
            1,
            POLICY_ISSUER,
            POLICY_KEY_ID,
            &secret,
            issued_at_ms,
            expires_at_ms,
        );
        let config = standard_trusted_policy_config(
            POLICY_ISSUER,
            POLICY_KEY_ID,
            secret,
            now_ms,
            48 * 60 * 60 * 1000,
        );
        let validated = stage_and_validate(&config, candidate)
            .map_err(|err| fail(format!("standard policy validation failed: {err}")))?;
        let store = Arc::new(PolicyStore::new_in_memory());
        let generation = store
            .publish(validated, now_ms)
            .map_err(|err| fail(format!("standard policy publish failed: {err}")))?;
        if generation.bundle_version != LOCAL_TEST_POLICY_VERSION {
            return Err(fail("published policy version mismatch"));
        }
        let audit = Arc::new(InMemoryAuditSink::default());
        let authorizer = Arc::new(CedarAuthorizer::new(Arc::clone(&store), audit));
        let sanity_owner = OwnerContext {
            user_id: "local-test-sanity".to_owned(),
            profile_id: "local-test-profile".to_owned(),
            project_id: Some(SYNTHETIC_PROJECT_ID.to_owned()),
            membership_revision: 1,
            peer_id: None,
            is_owner_local: true,
        };
        let sanity = build_evaluator(Arc::clone(&authorizer), &sanity_owner);
        let eval = sanity.evaluate_action(&fixed_synthetic_envelope());
        if !eval.outcome.allow_execution
            || eval.decision.effect != PolicyEffect::Allow
            || eval.decision.matched_rule.as_deref() != Some("permit_browser_input_clean")
        {
            return Err(fail("standard policy sanity check failed"));
        }
        Ok(LocalPolicy {
            authorizer,
            bundle_version: generation.bundle_version.clone(),
            generation: generation.generation,
        })
    }

    fn read_bootstrap() -> ProfileResult<Bootstrap> {
        let stdin_fd = io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| fail("failed to duplicate stdin descriptor"))?;
        let mut file = File::from(stdin_fd);
        let meta = file
            .metadata()
            .map_err(|_| fail("failed to inspect stdin channel"))?;
        if !meta.file_type().is_fifo() {
            return Err(fail("stdin bootstrap channel must be an anonymous pipe"));
        }

        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("guanxid-bootstrap".to_owned())
            .spawn(move || {
                let _ = tx.send(read_bounded_bootstrap(&mut file));
            })
            .map_err(|_| fail("failed to start bootstrap reader"))?;

        match rx.recv_timeout(BOOTSTRAP_TIMEOUT) {
            Ok(Ok(payload)) => parse_bootstrap(&payload),
            Ok(Err(reason)) => Err(fail(reason)),
            Err(RecvTimeoutError::Timeout) => Err(fail("bootstrap input timed out")),
            Err(RecvTimeoutError::Disconnected) => Err(fail("bootstrap reader terminated")),
        }
    }

    fn read_bounded_bootstrap(file: &mut File) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let mut prefix = [0u8; 2];
        let mut filled = 0usize;
        while filled < prefix.len() {
            match file.read(&mut prefix[filled..]) {
                Ok(0) if filled == 0 => return Err("bootstrap input is empty"),
                Ok(0) => return Err("bootstrap length prefix is truncated"),
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("failed to read bootstrap input"),
            }
        }
        let payload_len = usize::from(u16::from_be_bytes(prefix));
        if payload_len == 0 {
            return Err("bootstrap payload is empty");
        }
        if payload_len > MAX_BOOTSTRAP_PAYLOAD_BYTES {
            return Err("bootstrap payload exceeds size limit");
        }
        let mut payload = Zeroizing::new(vec![0u8; payload_len]);
        let mut filled = 0usize;
        while filled < payload_len {
            match file.read(&mut payload[filled..]) {
                Ok(0) => return Err("bootstrap payload is truncated"),
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("failed to read bootstrap payload"),
            }
        }
        let mut extra = [0u8; 1];
        loop {
            match file.read(&mut extra) {
                Ok(0) => return Ok(payload),
                Ok(_) => return Err("bootstrap contains unexpected trailing input"),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("failed to read bootstrap trailing byte"),
            }
        }
    }

    fn parse_bootstrap(payload: &[u8]) -> ProfileResult<Bootstrap> {
        if payload.len() > MAX_BOOTSTRAP_PAYLOAD_BYTES {
            return Err(fail("bootstrap payload exceeds size limit"));
        }
        if payload.len() < 8 {
            return Err(fail("bootstrap header is truncated"));
        }
        if payload.get(0..4) != Some(BOOTSTRAP_MAGIC.as_slice()) {
            return Err(fail("invalid bootstrap magic"));
        }
        let version = payload[4];
        if version != BOOTSTRAP_VERSION_V1
            && version != BOOTSTRAP_VERSION_V2
            && version != BOOTSTRAP_VERSION_V3
        {
            return Err(fail("unsupported bootstrap version"));
        }
        if version != BOOTSTRAP_VERSION_V3 && payload.len() > MAX_V1_V2_BOOTSTRAP_PAYLOAD_BYTES {
            return Err(fail("bootstrap payload exceeds size limit"));
        }
        let mode = match payload[5] {
            0 => OpenMode::CreateNew,
            1 => OpenMode::OpenExisting,
            _ => return Err(fail("invalid bootstrap open mode")),
        };
        let subject_flag = payload[6];
        if subject_flag > 1 {
            return Err(fail("invalid bootstrap subject flag"));
        }
        let nonce_len = usize::from(payload[7]);
        if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce_len) {
            return Err(fail("invalid test profile nonce length"));
        }
        let nonce_end = 40usize
            .checked_add(nonce_len)
            .ok_or_else(|| fail("invalid test profile nonce length"))?;
        let subject_len_index = nonce_end;
        if payload.len() < subject_len_index + 1 {
            return Err(fail("bootstrap payload is truncated"));
        }
        let nonce_bytes = &payload[40..nonce_end];
        validate_token_bytes(nonce_bytes, MIN_NONCE_LEN, MAX_NONCE_LEN)
            .ok_or_else(|| fail("invalid test profile nonce"))?;
        let nonce = std::str::from_utf8(nonce_bytes)
            .map_err(|_| fail("invalid test profile nonce"))?
            .to_owned();
        let subject_len = usize::from(payload[subject_len_index]);
        let expected_len = subject_len_index
            .checked_add(1)
            .and_then(|value| value.checked_add(subject_len))
            .ok_or_else(|| fail("invalid bootstrap subject length"))?;
        if payload.len() < expected_len {
            return Err(fail("bootstrap payload is truncated"));
        }
        let subject_bytes = &payload[subject_len_index + 1..expected_len];
        let subject = match subject_flag {
            0 => {
                if subject_len != 0 {
                    return Err(fail("invalid absent subject encoding"));
                }
                None
            }
            1 => {
                validate_token_bytes(subject_bytes, MIN_SUBJECT_LEN, MAX_SUBJECT_LEN)
                    .ok_or_else(|| fail("invalid confirmed subject identifier"))?;
                Some(
                    std::str::from_utf8(subject_bytes)
                        .map_err(|_| fail("invalid confirmed subject identifier"))?
                        .to_owned(),
                )
            }
            _ => return Err(fail("invalid bootstrap subject flag")),
        };
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&payload[8..40]);
        if key_bytes.iter().all(|&byte| byte == 0) {
            key_bytes.zeroize();
            return Err(fail("bootstrap key is unavailable"));
        }
        let key = Zeroizing::new(key_bytes);
        key_bytes.zeroize();
        let (atomic, protected) = match version {
            BOOTSTRAP_VERSION_V1 => {
                if payload.len() != expected_len {
                    return Err(fail("invalid bootstrap payload length"));
                }
                (AtomicBootstrapOptions::disabled(), None)
            }
            BOOTSTRAP_VERSION_V2 => {
                let expected_v2 = expected_len
                    .checked_add(3)
                    .ok_or_else(|| fail("invalid bootstrap payload length"))?;
                if payload.len() != expected_v2 {
                    return Err(fail("invalid bootstrap payload length"));
                }
                (
                    parse_bootstrap_v2_tail(&payload[expected_len..]).map_err(fail)?,
                    None,
                )
            }
            BOOTSTRAP_VERSION_V3 => {
                let expected_v3 = expected_len
                    .checked_add(37)
                    .ok_or_else(|| fail("invalid bootstrap payload length"))?;
                if payload.len() != expected_v3 {
                    return Err(fail("invalid bootstrap payload length"));
                }
                let opts = parse_bootstrap_v3_tail(
                    &payload[expected_len..],
                    &key,
                    mode,
                    subject.is_some(),
                )
                .map_err(fail)?;
                (AtomicBootstrapOptions::disabled(), Some(opts))
            }
            _ => return Err(fail("unsupported bootstrap version")),
        };
        Ok(Bootstrap {
            key,
            nonce,
            mode,
            subject,
            atomic,
            protected,
        })
    }

    fn validate_token_bytes(bytes: &[u8], min_len: usize, max_len: usize) -> Option<()> {
        if bytes.len() < min_len || bytes.len() > max_len {
            return None;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return None;
        }
        Some(())
    }

    fn duplicate_stdout_socketpair() -> ProfileResult<UnixStream> {
        let stdout_fd = io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| fail("failed to duplicate stdout descriptor"))?;
        let file = File::from(stdout_fd);
        let meta = file
            .metadata()
            .map_err(|_| fail("failed to inspect stdout channel"))?;
        if !meta.file_type().is_socket() {
            return Err(fail(
                "stdout RPC channel must be an unnamed local Unix socketpair",
            ));
        }
        verify_socket_stream_type(file.as_fd())?;
        let stream = UnixStream::from(OwnedFd::from(file));
        verify_unnamed_unix_stream(&stream)?;
        stream
            .set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT))
            .map_err(|_| fail("failed to configure RPC write timeout"))?;
        Ok(stream)
    }

    fn getsockopt_i32(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        option: libc::c_int,
    ) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is a valid open descriptor borrowed for the duration of `getsockopt`;
        // `value` and `len` are valid initialized mutable pointers.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                level,
                option,
                std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of::<libc::c_int>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected socket option size",
            ));
        }
        Ok(value)
    }

    fn verify_socket_stream_type(fd: BorrowedFd<'_>) -> ProfileResult<()> {
        let socket_type = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_TYPE)
            .map_err(|_| fail("stdout RPC channel must be a Unix stream socket"))?;
        if socket_type != libc::SOCK_STREAM {
            return Err(fail("stdout RPC channel must be a Unix stream socket"));
        }
        Ok(())
    }

    fn verify_unnamed_unix_stream(stream: &UnixStream) -> ProfileResult<()> {
        let local = stream
            .local_addr()
            .map_err(|_| fail("stdout RPC channel must use AF_UNIX"))?;
        let peer = stream
            .peer_addr()
            .map_err(|_| fail("stdout RPC channel must be a connected local Unix socketpair"))?;
        if !local.is_unnamed() || !peer.is_unnamed() {
            return Err(fail(
                "stdout RPC channel must be an unnamed local Unix socketpair",
            ));
        }
        Ok(())
    }

    fn derive_profile_paths(nonce: &str) -> ProfileResult<DerivedProfile> {
        let temp_base = std::env::temp_dir();
        let base = fs::canonicalize(&temp_base)
            .map_err(|_| fail("OS temporary directory is unavailable"))?;
        let meta = fs::symlink_metadata(&base)
            .map_err(|_| fail("failed to inspect OS temporary directory"))?;
        if !meta.file_type().is_dir() {
            return Err(fail("OS temporary path is not a directory"));
        }
        let profile_id = ProfileId::new(format!("{PROFILE_ID_PREFIX}{nonce}"))
            .map_err(|_| fail("invalid local test profile identifier"))?;
        let dir = base.join(format!("{PROFILE_DIR_PREFIX}{nonce}"));
        Ok(DerivedProfile {
            base,
            dir,
            profile_id,
        })
    }

    fn verify_private_dir_meta(meta: &fs::Metadata) -> ProfileResult<()> {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(fail(
                "local test profile path must be a non-symlink directory",
            ));
        }
        // SAFETY: `geteuid()` takes no pointers and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(fail(
                "local test profile directory is owned by a different user",
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(fail("local test profile directory must be private"));
        }
        Ok(())
    }

    fn verify_profile_dir_location(paths: &DerivedProfile) -> ProfileResult<()> {
        let file_name = paths
            .dir
            .file_name()
            .ok_or_else(|| fail("local test profile directory lacks a name"))?;
        let expected = paths.base.join(file_name);
        let canonical = fs::canonicalize(&paths.dir)
            .map_err(|_| fail("failed to resolve local test profile directory"))?;
        if canonical != expected {
            return Err(fail(
                "local test profile directory escaped OS temporary directory",
            ));
        }
        Ok(())
    }

    fn prepare_new_profile_dir(paths: &DerivedProfile) -> ProfileResult<()> {
        match fs::symlink_metadata(&paths.dir) {
            Ok(_) => return Err(fail("local test profile directory already exists")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(fail("failed to inspect local test profile directory")),
        }
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&paths.dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return Err(fail("local test profile directory already exists"));
            }
            Err(_) => {
                return Err(fail(
                    "failed to create private local test profile directory",
                ))
            }
        }
        let meta = fs::symlink_metadata(&paths.dir)
            .map_err(|_| fail("failed to inspect created local test profile directory"))?;
        verify_private_dir_meta(&meta)?;
        verify_profile_dir_location(paths)
    }

    fn verify_existing_profile_dir(paths: &DerivedProfile) -> ProfileResult<()> {
        let meta = fs::symlink_metadata(&paths.dir)
            .map_err(|_| fail("local test profile directory is unavailable"))?;
        verify_private_dir_meta(&meta)?;
        verify_profile_dir_location(paths)
    }

    fn open_profile(
        key: &Zeroizing<[u8; 32]>,
        paths: &DerivedProfile,
        mode: OpenMode,
        nonce: &str,
        expect_protected: bool,
    ) -> ProfileResult<ProfileStorage> {
        match mode {
            OpenMode::CreateNew => prepare_new_profile_dir(paths)?,
            OpenMode::OpenExisting => verify_existing_profile_dir(paths)?,
        }
        let mut raw_key = [0u8; 32];
        raw_key.copy_from_slice(&key[..]);
        let resolver_key = Zeroizing::new(raw_key);
        raw_key.zeroize();
        let resolver = LocalTestResolver {
            expected_profile_id: paths.profile_id.as_str().to_owned(),
            path: paths.dir.join(PROFILE_FILE_NAME),
            key: resolver_key,
        };
        let mut storage = ProfileStorage::open(
            &resolver,
            paths.profile_id.clone(),
            mode,
            StorageConfig::default(),
        )
        .map_err(|err| fail(format!("failed to open local test profile: {err}")))?;
        drop(resolver);
        match mode {
            OpenMode::CreateNew => {
                write_test_marker(&mut storage, &paths.profile_id, nonce, expect_protected)?;
                storage
                    .verify_integrity()
                    .map_err(|err| fail(format!("local test profile integrity failed: {err}")))?;
                verify_test_marker(&mut storage, &paths.profile_id, nonce, expect_protected)?;
            }
            OpenMode::OpenExisting => {
                if let Err(err) = storage.verify_integrity() {
                    let _ = storage.close();
                    return Err(fail(format!("local test profile integrity failed: {err}")));
                }
                if let Err(err) =
                    verify_test_marker(&mut storage, &paths.profile_id, nonce, expect_protected)
                {
                    let _ = storage.close();
                    return Err(err);
                }
                if !expect_protected {
                    if let Err(err) = reject_protected_profile_tables(&mut storage) {
                        let _ = storage.close();
                        return Err(err);
                    }
                }
            }
        }
        Ok(storage)
    }

    pub(super) fn reject_protected_profile_tables(
        storage: &mut ProfileStorage,
    ) -> ProfileResult<()> {
        let count = storage
            .with_transaction(|tx| {
                tx.query_row(
                    "SELECT COUNT(*) FROM main.sqlite_schema
                     WHERE type IN ('table', 'view') AND (
                         name IN (
                             'local_test_protected_meta',
                             'local_test_protected_schema',
                             'local_test_policy_revocations',
                             'domain_trust_bindings',
                             'domain_trust_journal',
                             'domain_trust_consumed_consents',
                             'guanxi_grants',
                             'guanxi_grant_revocations',
                             'guanxi_grant_audit',
                             '_guanxi_budget_profile',
                             '_guanxi_budget_accounts',
                             '_guanxi_budget_reservations',
                             '_guanxi_budget_reservation_accounts',
                             '_guanxi_dispatch_meta',
                             'dispatch_events',
                             'dispatch_attempts',
                             'dispatch_settlements'
                         )
                         OR name LIKE 'restore\\_%' ESCAPE '\\'
                     );",
                    &[],
                )?
                .get_i64(0)
            })
            .map_err(|_| fail("failed to inspect local test profile schema"))?;
        if count != 0 {
            return Err(fail(PROTECTED_DOWNGRADE_ERROR));
        }
        Ok(())
    }

    pub(super) fn now_unix_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn write_test_marker(
        storage: &mut ProfileStorage,
        profile_id: &ProfileId,
        nonce: &str,
        expect_protected: bool,
    ) -> ProfileResult<()> {
        let marker_value = if expect_protected {
            PROTECTED_MARKER_VALUE
        } else {
            MARKER_VALUE
        };
        let create_sql = format!(
            "CREATE TABLE {MARKER_TABLE} (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                marker TEXT NOT NULL,
                profile_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            ) STRICT;"
        );
        let insert_sql = format!(
            "INSERT INTO {MARKER_TABLE}
                (singleton_id, marker, profile_id, nonce, created_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4);"
        );
        storage
            .with_transaction(|tx| {
                tx.execute(&create_sql, &[])?;
                tx.execute(
                    &insert_sql,
                    &[
                        SqlValue::Text(marker_value.to_owned()),
                        SqlValue::Text(profile_id.as_str().to_owned()),
                        SqlValue::Text(nonce.to_owned()),
                        SqlValue::Integer(now_unix_ms()),
                    ],
                )?;
                Ok(())
            })
            .map_err(|err| {
                fail(format!(
                    "failed to initialize local test profile marker: {err}"
                ))
            })
    }

    fn verify_test_marker(
        storage: &mut ProfileStorage,
        profile_id: &ProfileId,
        nonce: &str,
        expect_protected: bool,
    ) -> ProfileResult<()> {
        let select_sql =
            format!("SELECT marker, profile_id, nonce FROM {MARKER_TABLE} WHERE singleton_id = 1;");
        let row = storage
            .with_transaction(|tx| tx.query_row(&select_sql, &[]))
            .map_err(|_| fail("local test profile marker is missing or invalid"))?;
        if row.len() != 3 {
            return Err(fail("local test profile marker is invalid"));
        }
        let marker = row
            .get_text(0)
            .map_err(|_| fail("local test profile marker is invalid"))?;
        let stored_profile = row
            .get_text(1)
            .map_err(|_| fail("local test profile marker is invalid"))?;
        let stored_nonce = row
            .get_text(2)
            .map_err(|_| fail("local test profile marker is invalid"))?;
        if stored_profile != profile_id.as_str() || stored_nonce != nonce {
            return Err(fail("local test profile marker does not match"));
        }
        if expect_protected {
            if marker != MARKER_VALUE && marker != PROTECTED_MARKER_VALUE {
                return Err(fail("local test profile marker does not match"));
            }
        } else if marker == PROTECTED_MARKER_VALUE {
            return Err(fail(PROTECTED_DOWNGRADE_ERROR));
        } else if marker != MARKER_VALUE {
            return Err(fail("local test profile marker does not match"));
        }
        Ok(())
    }

    pub(super) fn format_ready_json(
        policy: Option<&LocalPolicy>,
        subject_confirmed: bool,
        atomic_enabled: bool,
        protected: Option<&ProtectedReadyInfo>,
    ) -> String {
        let reconcile_only = protected.is_some_and(|info| info.reconcile_only);
        let status = if reconcile_only {
            "reconcile_only"
        } else {
            "ready"
        };
        let policy_version = policy
            .map(|p| p.bundle_version.as_str())
            .unwrap_or(LOCAL_TEST_POLICY_VERSION);
        let mut value = serde_json::json!({
            "status": status,
            "mode": LOCAL_TEST_MODE,
            "mock_mode": false,
            "contract_version": CONTRACT_VERSION,
            "policy_version": policy_version,
            "subject_confirmed": subject_confirmed,
            "transport": "inherited-unix-socketpair",
            "pid": std::process::id(),
            "warning": "test-only local profile; trust boundary is the inherited parent process, not production identity",
        });
        if let Some(obj) = value.as_object_mut() {
            if let Some(p) = policy {
                obj.insert(
                    "policy_generation".to_owned(),
                    serde_json::json!(p.generation),
                );
            }
            if atomic_enabled {
                obj.insert("atomic_enabled".to_owned(), serde_json::Value::Bool(true));
                obj.insert(
                    "atomic_schema_version".to_owned(),
                    serde_json::json!(ATOMIC_SCHEMA_VERSION),
                );
            }
            if let Some(info) = protected {
                obj.insert(
                    "protected_enabled".to_owned(),
                    serde_json::Value::Bool(true),
                );
                obj.insert(
                    "restore_generation_epoch".to_owned(),
                    serde_json::json!(info.restore_generation_epoch),
                );
                obj.insert(
                    "restore_mode".to_owned(),
                    serde_json::json!(info.restore_mode),
                );
                obj.insert(
                    "dispatch_generation".to_owned(),
                    serde_json::json!(info.dispatch_generation),
                );
                obj.insert(
                    "recovered_events".to_owned(),
                    serde_json::json!(info.recovered_events),
                );
                obj.insert("settlement_ready".to_owned(), serde_json::Value::Bool(true));
                if info.reconcile_only {
                    obj.insert("reconcile_only".to_owned(), serde_json::Value::Bool(true));
                    obj.insert("policy_expired".to_owned(), serde_json::Value::Bool(true));
                    obj.insert("execution_ready".to_owned(), serde_json::Value::Bool(false));
                }
                if let Some(reason) = info.admission_block_reason {
                    obj.insert(
                        "admission_blocked".to_owned(),
                        serde_json::Value::Bool(true),
                    );
                    obj.insert(
                        "admission_block_reason".to_owned(),
                        serde_json::json!(reason),
                    );
                    obj.insert("execution_ready".to_owned(), serde_json::Value::Bool(false));
                }
            }
        }
        value.to_string()
    }

    fn write_ready_line(line: &str) -> ProfileResult<()> {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{line}").map_err(|_| fail("failed to publish readiness line"))?;
        stderr
            .flush()
            .map_err(|_| fail("failed to flush readiness line"))
    }

    enum FrameRead {
        Frame(Vec<u8>),
        Eof,
        IdleTimeout,
        TooLarge,
        Deadline,
    }

    #[derive(Default)]
    struct FrameBuffer {
        bytes: Vec<u8>,
        // Only the unfinished suffix is timed. Lines already received in full may
        // wait for earlier requests to finish without changing this deadline.
        tail_deadline: Option<Instant>,
    }

    impl FrameBuffer {
        fn expired(&self, now: Instant) -> bool {
            self.tail_deadline.is_some_and(|deadline| now >= deadline)
        }

        fn append(&mut self, chunk: &[u8], now: Instant) -> bool {
            debug_assert!(!chunk.is_empty());
            if self.expired(now) {
                return false;
            }
            if chunk.ends_with(b"\n") {
                self.tail_deadline = None;
            } else if self.tail_deadline.is_none() || chunk.contains(&b'\n') {
                // A line break finishes the previous tail. The next partial line
                // starts in this read, even if it is behind several complete lines.
                self.tail_deadline = Some(now + FRAME_DEADLINE);
            }
            self.bytes.extend_from_slice(chunk);
            true
        }

        fn finish_at_eof(&mut self, now: Instant) -> FrameRead {
            if self.expired(now) {
                return FrameRead::Deadline;
            }
            self.tail_deadline = None;
            if self.bytes.is_empty() {
                FrameRead::Eof
            } else {
                FrameRead::Frame(std::mem::take(&mut self.bytes))
            }
        }
    }

    fn read_next_frame(
        stream: &mut UnixStream,
        pending: &mut FrameBuffer,
        scratch: &mut [u8],
    ) -> ProfileResult<FrameRead> {
        loop {
            if let Some(newline_pos) = pending.bytes.iter().position(|&byte| byte == b'\n') {
                let frame_len = newline_pos + 1;
                if frame_len > MAX_FRAME_BYTES {
                    return Ok(FrameRead::TooLarge);
                }
                return Ok(FrameRead::Frame(pending.bytes.drain(..frame_len).collect()));
            }
            if pending.bytes.len() >= MAX_FRAME_BYTES {
                return Ok(FrameRead::TooLarge);
            }
            let now = Instant::now();
            let timeout = match pending.tail_deadline {
                Some(deadline) if now >= deadline => return Ok(FrameRead::Deadline),
                Some(deadline) => deadline.duration_since(now),
                None => FRAME_IDLE_TIMEOUT,
            };
            let read = match stream.set_read_timeout(Some(timeout)) {
                Ok(()) => stream.read(scratch),
                Err(err)
                    if cfg!(target_vendor = "apple")
                        && err.raw_os_error() == Some(libc::EINVAL) =>
                {
                    // Darwin rejects SO_RCVTIMEO after the peer closes. Only a read
                    // can distinguish queued bytes from EOF. Never block without a timeout.
                    // SAFETY: the live socket is borrowed and scratch is writable for its length.
                    let count = unsafe {
                        libc::recv(
                            stream.as_raw_fd(),
                            scratch.as_mut_ptr().cast(),
                            scratch.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if count < 0 {
                        return Err(fail("failed to configure RPC read timeout"));
                    }
                    Ok(count as usize)
                }
                Err(_) => return Err(fail("failed to configure RPC read timeout")),
            };
            match read {
                Ok(0) => return Ok(pending.finish_at_eof(Instant::now())),
                Ok(read_bytes) => {
                    if !pending.append(&scratch[..read_bytes], Instant::now()) {
                        return Ok(FrameRead::Deadline);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if pending.tail_deadline.is_some() {
                        return Ok(FrameRead::Deadline);
                    }
                    return Ok(FrameRead::IdleTimeout);
                }
                Err(_) => return Err(fail("failed to read RPC frame")),
            }
        }
    }

    fn write_all_frame(stream: &mut UnixStream, frame: &[u8]) -> ProfileResult<()> {
        stream
            .write_all(frame)
            .and_then(|()| stream.flush())
            .map_err(|_| fail("failed to write RPC response"))
    }

    fn serve_local_rpc(
        stream: &mut UnixStream,
        engine: &LocalTestExecutor,
        mut atomic_session: Option<&mut AtomicSession>,
        protected_session: Option<&ProtectedSession>,
    ) -> ProfileResult<()> {
        let mut pending = FrameBuffer::default();
        let mut scratch = [0u8; STREAM_CHUNK_BYTES];
        loop {
            match read_next_frame(stream, &mut pending, &mut scratch)? {
                FrameRead::Frame(frame) => {
                    if let Some(session) = atomic_session.as_deref_mut() {
                        if let Some(method) = classify_atomic_frame(&frame) {
                            if let Some(response) = handle_atomic_frame(session, method, &frame) {
                                write_all_frame(stream, &response)?;
                            }
                            continue;
                        }
                    }
                    if let Some(session) = protected_session {
                        if classify_protected_frame(&frame) {
                            if let Some(response) = handle_protected_frame(session, &frame) {
                                write_all_frame(stream, &response)?;
                            }
                            continue;
                        }
                    }
                    let outcome = dispatch_frame_encoded(engine, &frame);
                    if let Some(response) = outcome.frame {
                        write_all_frame(stream, &response)?;
                    }
                    if outcome.shutdown_requested {
                        return Ok(());
                    }
                }
                FrameRead::Eof | FrameRead::IdleTimeout => return Ok(()),
                FrameRead::TooLarge => {
                    let frame = encode_error_frame(
                        None,
                        RpcErrorCode::INVALID_REQUEST,
                        format!("frame exceeds maximum allowed size of {MAX_FRAME_BYTES} bytes"),
                        None,
                    );
                    let _ = write_all_frame(stream, &frame);
                    return Ok(());
                }
                FrameRead::Deadline => {
                    let frame = encode_error_frame(
                        None,
                        RpcErrorCode::INVALID_REQUEST,
                        "incomplete JSON-RPC frame timed out before newline".to_owned(),
                        None,
                    );
                    let _ = write_all_frame(stream, &frame);
                    return Ok(());
                }
            }
        }
    }

    fn run_inner() -> ProfileResult<()> {
        let mut stream = duplicate_stdout_socketpair()?;
        let Bootstrap {
            key,
            nonce,
            mode,
            subject,
            atomic,
            protected,
        } = read_bootstrap()?;
        let paths = derive_profile_paths(&nonce)?;
        let profile = open_profile(&key, &paths, mode, &nonce, protected.is_some())?;
        drop(key);
        if let Some(protected_opts) = protected {
            let (protected_session, policy, ready_info) = ProtectedSession::start(
                profile,
                mode,
                &paths.dir,
                subject.as_deref(),
                &paths.profile_id,
                protected_opts,
            )?;
            let executor = LocalTestExecutor::new(
                policy.as_ref(),
                subject.as_deref(),
                &paths.profile_id,
                false,
            );
            let ready = format_ready_json(
                policy.as_ref(),
                executor.subject_confirmed(),
                false,
                Some(&ready_info),
            );
            write_ready_line(&ready)?;
            let serve_result =
                serve_local_rpc(&mut stream, &executor, None, Some(&protected_session));
            let close_result = protected_session.shutdown_drain();
            serve_result?;
            close_result?;
            return Ok(());
        }
        let policy = build_policy()?;
        let mut executor =
            LocalTestExecutor::new(Some(&policy), subject.as_deref(), &paths.profile_id, false);
        if atomic.enabled {
            let mut atomic_session = AtomicSession::start(
                profile,
                mode,
                &policy,
                subject.as_deref(),
                &paths.profile_id,
                atomic,
            )?;
            executor.atomic_replay_enabled = true;
            let ready = format_ready_json(Some(&policy), executor.subject_confirmed(), true, None);
            write_ready_line(&ready)?;
            let serve_result =
                serve_local_rpc(&mut stream, &executor, Some(&mut atomic_session), None);
            let close_result = atomic_session.shutdown_drain();
            serve_result?;
            close_result?;
            return Ok(());
        }
        let ready = format_ready_json(Some(&policy), executor.subject_confirmed(), false, None);
        write_ready_line(&ready)?;
        let serve_result = serve_local_rpc(&mut stream, &executor, None, None);
        let close_result = profile
            .close()
            .map_err(|err| fail(format!("failed to close local test profile: {err}")));
        serve_result?;
        close_result?;
        Ok(())
    }

    pub fn run_local_test_profile() -> ExitCode {
        match run_inner() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("guanxid: local-test-profile failed: {error}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn unfinished_line_expires_on_the_exact_boundary() {
            let start = Instant::now();
            let mut pending = FrameBuffer::default();
            assert!(pending.append(b"part", start));
            assert!(pending.append(b"ial", start + FRAME_DEADLINE / 2));
            assert!(!pending.append(b"\n", start + FRAME_DEADLINE));
            assert!(matches!(
                pending.finish_at_eof(start + FRAME_DEADLINE),
                FrameRead::Deadline
            ));
        }

        #[test]
        fn buffered_lines_preserve_the_original_tail_deadline() {
            let (mut server, _client) = UnixStream::pair().unwrap();
            let mut pending = FrameBuffer::default();
            let start = Instant::now() - FRAME_DEADLINE;
            assert!(pending.append(b"first\nsecond\ntail", start));
            for expected in [b"first\n".as_slice(), b"second\n"] {
                let next = read_next_frame(&mut server, &mut pending, &mut [0; 8]).unwrap();
                assert!(matches!(next, FrameRead::Frame(frame) if frame == expected));
            }
            let next = read_next_frame(&mut server, &mut pending, &mut [0; 8]).unwrap();
            assert!(matches!(next, FrameRead::Deadline));
            assert_eq!(pending.tail_deadline, Some(start + FRAME_DEADLINE));
        }

        #[test]
        fn new_partial_line_gets_its_own_deadline() {
            let start = Instant::now();
            let mut pending = FrameBuffer::default();
            assert!(pending.append(b"fir", start));
            let next = start + FRAME_DEADLINE / 2;
            assert!(pending.append(b"st\nnew", next));
            assert_eq!(pending.tail_deadline, Some(next + FRAME_DEADLINE));
            assert!(pending.append(b"er\n", start + FRAME_DEADLINE));
            assert_eq!(pending.tail_deadline, None);
            assert_eq!(pending.bytes, b"first\nnewer\n");
        }

        #[test]
        fn closed_peer_after_reply_yields_eof() {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            server.set_read_timeout(Some(FRAME_IDLE_TIMEOUT)).unwrap();
            write_all_frame(&mut server, b"reply\n").unwrap();
            let mut reply = [0; 6];
            client.read_exact(&mut reply).unwrap();
            drop(client);

            let result =
                read_next_frame(&mut server, &mut FrameBuffer::default(), &mut [0; 8]).unwrap();
            assert!(matches!(result, FrameRead::Eof));
        }

        #[test]
        fn closed_peer_keeps_queued_frames_before_eof() {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            client.write_all(b"first\nsecond\ntail").unwrap();
            drop(client);

            let mut pending = FrameBuffer::default();
            let mut scratch = [0; 8];
            for expected in [b"first\n".as_slice(), b"second\n", b"tail"] {
                let result = read_next_frame(&mut server, &mut pending, &mut scratch).unwrap();
                assert!(matches!(result, FrameRead::Frame(frame) if frame == expected));
            }
            let result = read_next_frame(&mut server, &mut pending, &mut scratch).unwrap();
            assert!(matches!(result, FrameRead::Eof));
        }

        #[test]
        fn closed_peer_with_request_reports_write_error() {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            server
                .set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT))
                .unwrap();
            client
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
                .unwrap();
            drop(client);

            let id = ProfileId::new("local-test-unit01").unwrap();
            let engine = LocalTestExecutor::new(None, None, &id, false);
            let error = serve_local_rpc(&mut server, &engine, None, None).unwrap_err();
            assert_eq!(error.to_string(), "failed to write RPC response");
        }
    }
}

#[cfg(unix)]
pub use imp::{
    fixed_synthetic_envelope, run_local_test_profile, LOCAL_TEST_MODE, LOCAL_TEST_POLICY_VERSION,
};
