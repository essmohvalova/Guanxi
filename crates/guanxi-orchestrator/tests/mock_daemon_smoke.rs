//! End-to-end black-box smoke tests: `guanxi-orchestrator` (`GuanxidRpcClient`) -> `guanxid --mock`.
//!
//! - Zero Cargo dependency on `guanxid` (strictly black-box process invocation).
//! - Resolves `guanxid` fail-closed via `GUANXID_BIN` (must be absolute and exist), or builds a
//!   fresh binary once via `OnceLock` + `cargo build -p guanxid --bin guanxid`.
//! - Keeps Unix socket paths `< 100` bytes (safe for macOS `SUN_LEN <= 104`).
//! - Redirects daemon `stdout`/`stderr` to `<tmp>/guanxid.log` (prevents pipe deadlocks) and
//!   cleans up child processes + temp dirs via RAII `Drop`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use guanxi_contract::agui::{AgUiEvent, PanelActionCallback};
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::governor::{GovernorPhase, PauseCommand};
use guanxi_contract::memory_otel::{MemoryDecayClass, MemoryEntry, MemoryTier};
use guanxi_contract::mesh_ops::{FencingEpoch, LeaseScope, PeerRevokeCommand, TaskLocality};
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, PolicyEffect, PolicyRequestContext,
    SubgrantRequest, TaintLevel, TrustLevel,
};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest, MintSubgrantParams,
    PollEventsRequest, RpcErrorCode, RpcMethod, ShutdownRequest,
};
use guanxi_contract::task_handoff::{
    ActorRole, TaskId, TaskJournalEntry, TaskSpec, TaskState, VerifierOutcome, VerifierVerdict,
};
use guanxi_contract::vault_ipc::{DataSensitivityClass, VaultMode, VaultRef, VaultResolveRequest};
use guanxi_contract::{BANK_CARD_DENY, CONTRACT_PORTS, CONTRACT_VERSION, SCHEMA_NAMESPACE};
use guanxi_orchestrator::{ClientError, GuanxidRpcClient};

const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static BUILT_GUANXID_BIN: OnceLock<PathBuf> = OnceLock::new();

fn resolve_guanxid_bin() -> PathBuf {
    if let Some(raw) = std::env::var_os("GUANXID_BIN") {
        assert!(
            !raw.is_empty(),
            "GUANXID_BIN is set but empty; provide an absolute path to the guanxid binary"
        );
        let path = PathBuf::from(&raw);
        assert!(
            path.is_absolute(),
            "GUANXID_BIN must be an absolute path (test cwd is crate dir), got: {}",
            path.display()
        );
        assert!(
            path.is_file(),
            "GUANXID_BIN does not point to an existing file: {}",
            path.display()
        );
        return path;
    }

    BUILT_GUANXID_BIN
        .get_or_init(|| {
            let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

            let mut cmd = Command::new(&cargo);
            cmd.current_dir(&workspace_root).args([
                "build",
                "-p",
                "guanxid",
                "--bin",
                "guanxid",
                "--message-format=json-render-diagnostics",
            ]);
            if cfg!(not(debug_assertions)) {
                cmd.arg("--release");
            }

            let output = cmd.output().expect("failed to invoke cargo build for guanxid");
            if !output.status.success() {
                panic!(
                    "cargo build -p guanxid --bin guanxid failed ({}):\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut resolved: Option<PathBuf> = None;
            for line in stdout.lines() {
                let trimmed = line.trim();
                if !trimmed.starts_with('{') {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                    continue;
                };
                if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-artifact") {
                    continue;
                }
                let target = val.get("target");
                let is_guanxid = target
                    .and_then(|t| t.get("name"))
                    .and_then(|n| n.as_str())
                    == Some("guanxid");
                let is_bin = target
                    .and_then(|t| t.get("kind"))
                    .and_then(|k| k.as_array())
                    .is_some_and(|kinds| kinds.iter().any(|k| k.as_str() == Some("bin")));
                if is_guanxid && is_bin {
                    if let Some(exe) = val.get("executable").and_then(|e| e.as_str()) {
                        resolved = Some(PathBuf::from(exe));
                    }
                }
            }

            let exe = resolved.unwrap_or_else(|| {
                panic!(
                    "failed to locate guanxid executable in cargo build JSON output:\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
            assert!(
                exe.is_absolute() && exe.is_file(),
                "resolved guanxid executable is invalid: {}",
                exe.display()
            );
            exe
        })
        .clone()
}

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new() -> Self {
        let pid = std::process::id();
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();

        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("gx-{pid}-{seq}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create short smoke temp dir {}: {err}", dir.display()),
            }
        }
        panic!("exhausted unique /tmp directory attempts for guanxid smoke test");
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII child-process harness for `guanxid --mock`.
///
/// Field declaration order is intentional: `child` drops before `_tmp_dir` so the daemon is
/// always terminated and reaped before the temporary directory is deleted.
struct SpawnedDaemon {
    child: Option<Child>,
    log_path: PathBuf,
    ready: serde_json::Value,
    _tmp_dir: ShortTempDir,
}

impl SpawnedDaemon {
    fn spawn(tmp_dir: ShortTempDir, extra_args: &[String]) -> Self {
        let bin = resolve_guanxid_bin();
        let ready_path = tmp_dir.join("ready.json");
        let log_path = tmp_dir.join("guanxid.log");

        let log_stdout = File::create(&log_path).expect("create guanxid.log");
        let log_stderr = log_stdout.try_clone().expect("clone guanxid.log handle");

        let mut cmd = Command::new(&bin);
        cmd.arg("--mock")
            .args(extra_args)
            .arg("--ready-file")
            .arg(&ready_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_stdout))
            .stderr(Stdio::from(log_stderr));

        let child = cmd.spawn().unwrap_or_else(|e| {
            panic!("failed to spawn {}: {e}", bin.display());
        });

        // Attach child to RAII Drop guard immediately so any panic during ready.json polling
        // still kills & reaps the daemon before deleting `_tmp_dir`.
        let mut daemon = Self {
            child: Some(child),
            log_path,
            ready: serde_json::Value::Null,
            _tmp_dir: tmp_dir,
        };

        let deadline = Instant::now() + SMOKE_TIMEOUT;
        let ready = loop {
            if let Some(status) = daemon
                .child
                .as_mut()
                .expect("child present during startup")
                .try_wait()
                .expect("poll child status")
            {
                daemon.child = None;
                let log = read_log(&daemon.log_path);
                panic!(
                    "guanxid exited early with {status} before writing ready.json\n--- guanxid.log ---\n{log}"
                );
            }

            if ready_path.exists() {
                if let Ok(bytes) = fs::read(&ready_path) {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if val.get("status").and_then(|s| s.as_str()) == Some("ready") {
                            break val;
                        }
                    }
                }
            }

            if Instant::now() >= deadline {
                let log = read_log(&daemon.log_path);
                panic!(
                    "timed out waiting for {} within {:?}\n--- guanxid.log ---\n{log}",
                    ready_path.display(),
                    SMOKE_TIMEOUT
                );
            }

            thread::sleep(POLL_INTERVAL);
        };

        daemon.ready = ready;
        daemon
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let status_opt = self
                .child
                .as_mut()
                .expect("daemon child already awaited")
                .try_wait()
                .expect("try_wait on guanxid");
            if let Some(status) = status_opt {
                self.child = None;
                return status;
            }
            if Instant::now() >= deadline {
                let log = read_log(&self.log_path);
                panic!(
                    "guanxid did not exit within {timeout:?} after system.shutdown\n--- guanxid.log ---\n{log}"
                );
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn log_contents(&self) -> String {
        read_log(&self.log_path)
    }
}

impl Drop for SpawnedDaemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(None) | Err(_)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if std::thread::panicking() {
            let excerpt = read_log(&self.log_path);
            eprintln!(
                "--- guanxid.log (panic diagnostics: {}) ---\n{excerpt}\n--- end guanxid.log ---",
                self.log_path.display()
            );
        }
    }
}

const MAX_LOG_TAIL_BYTES: u64 = 4096;

fn read_log(path: &Path) -> String {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return format!("<failed to read log: {e}>"),
    };
    let len = match file.seek(SeekFrom::End(0)) {
        Ok(n) => n,
        Err(e) => return format!("<failed to seek log: {e}>"),
    };
    let truncated = len > MAX_LOG_TAIL_BYTES;
    let start = len.saturating_sub(MAX_LOG_TAIL_BYTES);
    if let Err(e) = file.seek(SeekFrom::Start(start)) {
        return format!("<failed to seek log: {e}>");
    }
    let mut buf = Vec::with_capacity(MAX_LOG_TAIL_BYTES as usize);
    if let Err(e) = file.take(MAX_LOG_TAIL_BYTES).read_to_end(&mut buf) {
        return format!("<failed to read log: {e}>");
    }
    let tail = String::from_utf8_lossy(&buf);
    if truncated {
        format!("...<truncated to last {MAX_LOG_TAIL_BYTES} bytes>\n{tail}")
    } else {
        tail.into_owned()
    }
}

fn sample_budget(usd: u64, tokens: u64, wall_ms: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall_ms,
        max_steps: steps,
    }
}

fn sample_policy_ctx() -> PolicyRequestContext {
    PolicyRequestContext {
        grant_id: None,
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
    }
}

fn make_action(
    action_id: &str,
    task_id: &TaskId,
    action_class: ActionClass,
    required_trust: TrustLevel,
    target_resource: &str,
    context: PolicyRequestContext,
) -> ActionEnvelope {
    ActionEnvelope {
        action_id: action_id.to_owned(),
        task_id: task_id.clone(),
        action_class,
        required_trust,
        target_resource: target_resource.to_owned(),
        vault_refs: vec![],
        context,
        action_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
    }
}

#[test]
fn orchestrator_to_mock_daemon_full_smoke() {
    let tmp_dir = ShortTempDir::new();

    #[cfg(unix)]
    let sock_path = tmp_dir.join("s.sock");
    #[cfg(unix)]
    {
        let sock_len = sock_path.as_os_str().as_encoded_bytes().len();
        assert!(
            sock_len < 100,
            "Unix socket path must be < 100 bytes for macOS SUN_LEN <= 104, got {sock_len}: {}",
            sock_path.display()
        );
    }

    #[cfg(unix)]
    let args = vec![
        "--socket".to_owned(),
        sock_path.to_str().expect("UTF-8 socket path").to_owned(),
    ];
    #[cfg(not(unix))]
    let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];

    let mut daemon = SpawnedDaemon::spawn(tmp_dir, &args);

    #[cfg(unix)]
    let mut client = {
        assert_eq!(daemon.ready["transport"], "unix");
        GuanxidRpcClient::connect_unix(&sock_path, SMOKE_TIMEOUT).expect("connect_unix")
    };
    #[cfg(not(unix))]
    let mut client = {
        assert_eq!(daemon.ready["transport"], "tcp");
        let addr: SocketAddr = daemon.ready["endpoint"]
            .as_str()
            .expect("ready endpoint")
            .parse()
            .expect("parse TCP SocketAddr");
        GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp")
    };

    let mut called: BTreeSet<&'static str> = BTreeSet::new();
    let task_id = TaskId::new("task-smoke-1").expect("valid task id");

    // 1. system.health
    let health = client.health().expect("system.health");
    called.insert(RpcMethod::SystemHealth.as_str());
    assert!(health.ok);
    assert!(health.mock_mode);
    assert_eq!(health.contract_version, CONTRACT_VERSION);
    assert_eq!(health.schema_namespace, SCHEMA_NAMESPACE);
    assert!(!health.governor_paused);

    // 2. system.version
    let version = client.version().expect("system.version");
    called.insert(RpcMethod::SystemVersion.as_str());
    assert_eq!(version.contract_version, CONTRACT_VERSION);
    assert_eq!(version.schema_namespace, SCHEMA_NAMESPACE);
    assert_eq!(version.ports.len(), CONTRACT_PORTS.len());

    // 3. policy.mint_subgrant (valid attenuation + L1 -> L4 escalation rejected)
    let grant_l2 = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "root".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-l2".to_owned(),
                max_trust: TrustLevel::L2,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(1_000_000, 100_000, 60_000, 50),
                expires_at_ms: None,
            },
        })
        .expect("mint valid L2 subgrant");
    called.insert(RpcMethod::PolicyMintSubgrant.as_str());
    assert_eq!(grant_l2.parent_grant_id.as_deref(), Some("root"));
    assert_eq!(grant_l2.max_trust, TrustLevel::L2);

    let grant_l1 = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "grant-smoke-l2".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-l1".to_owned(),
                max_trust: TrustLevel::L1,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(500_000, 50_000, 30_000, 20),
                expires_at_ms: None,
            },
        })
        .expect("mint valid L1 subgrant");
    assert_eq!(grant_l1.max_trust, TrustLevel::L1);

    let esc_err = client
        .mint_subgrant(&MintSubgrantParams {
            parent_grant_id: "grant-smoke-l1".to_owned(),
            request: SubgrantRequest {
                requested_grant_id: "grant-smoke-escalated-l4".to_owned(),
                max_trust: TrustLevel::L4,
                allowed_paths: vec!["/workspace/app".to_owned()],
                budget: sample_budget(100_000, 10_000, 10_000, 5),
                expires_at_ms: None,
            },
        })
        .expect_err("L1 -> L4 escalation must be denied");
    assert!(
        matches!(esc_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::POLICY_DENIED),
        "expected POLICY_DENIED (-32001), got {esc_err:?}"
    );
    assert!(client.is_open());

    // 4. policy.evaluate (grant_id + web_tainted L2 allow / L3 deny, BANK_CARD_DENY, L4 SecUI)
    let mut ctx_l2 = sample_policy_ctx();
    ctx_l2.grant_id = Some("grant-smoke-l2".to_owned());
    ctx_l2.web_tainted = true;
    ctx_l2.worktree_path = Some("/workspace/app".to_owned());
    ctx_l2.canonical_target_path = Some("/workspace/app/src/lib.rs".to_owned());
    let dec_l2 = client
        .evaluate_policy(&make_action(
            "act-tainted-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            ctx_l2,
        ))
        .expect("policy.evaluate tainted L2");
    called.insert(RpcMethod::PolicyEvaluate.as_str());
    assert_eq!(dec_l2.effect, PolicyEffect::Allow);

    // Verify grant_id propagation is actually enforced by guanxid (not silently dropped):
    // (a) unknown grant on an otherwise valid tainted L2 worktree action -> Deny(UNKNOWN_GRANT)
    let mut ctx_unknown_grant = sample_policy_ctx();
    ctx_unknown_grant.grant_id = Some("grant-unknown-smoke".to_owned());
    ctx_unknown_grant.web_tainted = true;
    ctx_unknown_grant.worktree_path = Some("/workspace/app".to_owned());
    ctx_unknown_grant.canonical_target_path = Some("/workspace/app/src/lib.rs".to_owned());
    let dec_unknown_grant = client
        .evaluate_policy(&make_action(
            "act-unknown-grant-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            ctx_unknown_grant,
        ))
        .expect("policy.evaluate unknown grant L2");
    assert_eq!(dec_unknown_grant.effect, PolicyEffect::Deny);
    assert_eq!(dec_unknown_grant.reason_code, "UNKNOWN_GRANT");

    // (b) valid grant_id with target outside grant allowed_paths -> Deny(PATH_OUTSIDE_GRANT)
    let mut ctx_outside_grant = sample_policy_ctx();
    ctx_outside_grant.grant_id = Some("grant-smoke-l2".to_owned());
    ctx_outside_grant.web_tainted = true;
    ctx_outside_grant.worktree_path = Some("/workspace/outside".to_owned());
    ctx_outside_grant.canonical_target_path = Some("/workspace/outside/file.rs".to_owned());
    let dec_outside_grant = client
        .evaluate_policy(&make_action(
            "act-outside-grant-l2",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/outside/file.rs",
            ctx_outside_grant,
        ))
        .expect("policy.evaluate outside grant L2");
    assert_eq!(dec_outside_grant.effect, PolicyEffect::Deny);
    assert_eq!(dec_outside_grant.reason_code, "PATH_OUTSIDE_GRANT");

    let mut ctx_l3 = sample_policy_ctx();
    ctx_l3.web_tainted = true;
    ctx_l3.egress_zone = EgressZone::PublicWeb;
    let dec_l3 = client
        .evaluate_policy(&make_action(
            "act-tainted-l3",
            &task_id,
            ActionClass::ExternalWrite,
            TrustLevel::L3,
            "https://example.com/api",
            ctx_l3,
        ))
        .expect("policy.evaluate tainted L3");
    assert_eq!(dec_l3.effect, PolicyEffect::Deny);

    let mut ctx_card = sample_policy_ctx();
    ctx_card.sensitivity_class = Some(DataSensitivityClass::BankCard);
    ctx_card.input_field_hint = Some("cc-number".to_owned());
    let dec_card = client
        .evaluate_policy(&make_action(
            "act-bank-card",
            &task_id,
            ActionClass::BrowserInput,
            TrustLevel::L2,
            "browser://checkout",
            ctx_card,
        ))
        .expect("policy.evaluate BANK_CARD_DENY");
    assert_eq!(dec_card.effect, PolicyEffect::Deny);
    assert_eq!(dec_card.reason_code, BANK_CARD_DENY);

    let dec_l4 = client
        .evaluate_policy(&make_action(
            "act-l4",
            &task_id,
            ActionClass::CriticalBiometric,
            TrustLevel::L4,
            "vault://prod/signing",
            sample_policy_ctx(),
        ))
        .expect("policy.evaluate L4");
    assert_eq!(dec_l4.effect, PolicyEffect::RequireSecUiApproval);

    // 5. vault.resolve_ref (valid vault://... with 0 raw secrets + invalid ref -> -32004 via call_raw)
    let vault_req = VaultResolveRequest {
        vault_ref: VaultRef::parse("vault://github/smoke_pat").expect("valid VaultRef"),
        requested_mode: VaultMode::ReverseProxyOAuth2,
        target_host: Some("api.github.com".to_owned()),
        target_origin: Some("https://api.github.com".to_owned()),
        sensitivity_class: Some(DataSensitivityClass::SecretCredential),
    };
    let vault_res = client
        .resolve_vault_ref(&vault_req)
        .expect("vault.resolve_ref");
    called.insert(RpcMethod::VaultResolveRef.as_str());
    assert!(vault_res.handle_id.starts_with("mock_handle_"));
    assert_eq!(vault_res.vault_ref.as_str(), "vault://github/smoke_pat");
    assert_eq!(vault_res.mode, VaultMode::ReverseProxyOAuth2);
    assert_eq!(
        vault_res.egress_allowlist,
        vec![
            "api.github.com".to_owned(),
            "https://api.github.com".to_owned(),
        ]
    );
    assert_eq!(vault_res.redacted_hint, "vault-mock:***");

    // Verify raw wire response contains strictly the 5 opaque handle fields (0 raw secret keys).
    let raw_vault_res = client
        .call_raw(
            RpcMethod::VaultResolveRef.as_str(),
            Some(serde_json::to_value(&vault_req).expect("serialize vault_req")),
        )
        .expect("raw vault.resolve_ref");
    let raw_vault_obj = raw_vault_res
        .as_object()
        .expect("vault.resolve_ref result must be JSON object");
    let raw_keys: BTreeSet<&str> = raw_vault_obj.keys().map(String::as_str).collect();
    let expected_keys: BTreeSet<&str> = BTreeSet::from([
        "handle_id",
        "vault_ref",
        "mode",
        "egress_allowlist",
        "redacted_hint",
    ]);
    assert_eq!(
        raw_keys, expected_keys,
        "vault.resolve_ref must expose only opaque handle fields"
    );
    assert_eq!(raw_vault_obj["redacted_hint"], "vault-mock:***");

    let bad_vault_err = client
        .call_raw(
            RpcMethod::VaultResolveRef.as_str(),
            Some(serde_json::json!({
                "vault_ref": "http://evil.example/not-vault",
                "requested_mode": "reverse_proxy_oauth2"
            })),
        )
        .expect_err("invalid vault_ref must fail with -32004");
    assert!(
        matches!(bad_vault_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::INVALID_VAULT_REF),
        "expected INVALID_VAULT_REF (-32004), got {bad_vault_err:?}"
    );
    assert!(client.is_open());

    // 6. memory.put(T2_PROPOSED) -> 0 leaks in memory.query_prompt -> memory.confirm_t2 -> visible
    let put_ack = client
        .put_memory(&MemoryEntry {
            memory_id: "mem-smoke-t2".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Semantic,
            content: "smoke-quarantine-needle".to_owned(),
            source_task_id: Some(task_id.clone()),
            confidence: 0.9,
            created_at_ms: 1_765_900_000_000,
            confirmed_by: None,
        })
        .expect("memory.put");
    called.insert(RpcMethod::MemoryPut.as_str());
    assert!(put_ack.quarantined);
    assert_eq!(put_ack.tier, MemoryTier::T2Proposed);

    let query_before = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: "smoke-quarantine-needle".to_owned(),
            limit: Some(10),
        })
        .expect("memory.query_prompt before confirm");
    called.insert(RpcMethod::MemoryQueryPrompt.as_str());
    assert!(
        query_before.entries.is_empty(),
        "T2_PROPOSED must never leak into memory.query_prompt"
    );

    let confirmed = client
        .confirm_t2_memory(&ConfirmT2Request {
            memory_id: "mem-smoke-t2".to_owned(),
            confirmed_by: "human-reviewer".to_owned(),
        })
        .expect("memory.confirm_t2");
    called.insert(RpcMethod::MemoryConfirmT2.as_str());
    assert_eq!(confirmed.tier, MemoryTier::T2Confirmed);

    let query_after = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: "smoke-quarantine-needle".to_owned(),
            limit: Some(10),
        })
        .expect("memory.query_prompt after confirm");
    assert_eq!(query_after.entries.len(), 1);
    assert_eq!(query_after.entries[0].tier, MemoryTier::T2Confirmed);

    // 7. task.create / acquire_lease (LocalSingleNode + FleetLinearizable CAS -32003) / append_journal / get_handoff
    let task_rec = client
        .create_task(&TaskSpec {
            task_id: task_id.clone(),
            parent_task_id: None,
            goal: "Verify Gate 1 smoke workflow".to_owned(),
            acceptance_criteria: vec!["step-1-verified".to_owned(), "step-2-remaining".to_owned()],
            budget: sample_budget(500_000, 50_000, 30_000, 10),
            locality: TaskLocality::Migratable,
            lease_scope: LeaseScope::LocalSingleNode,
            constraints: vec!["zero-secrets".to_owned()],
        })
        .expect("task.create");
    called.insert(RpcMethod::TaskCreate.as_str());
    assert_eq!(task_rec.state, TaskState::Pending);
    assert_eq!(task_rec.fencing_epoch, FencingEpoch::new(1));

    let local_lease = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::LocalSingleNode,
            expected_epoch: None,
        })
        .expect("task.acquire_lease LocalSingleNode");
    called.insert(RpcMethod::TaskAcquireLease.as_str());
    assert_eq!(local_lease.fencing_epoch, FencingEpoch::new(1));

    let fleet_lease = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(1)),
        })
        .expect("task.acquire_lease FleetLinearizable CAS");
    assert_eq!(fleet_lease.fencing_epoch, FencingEpoch::new(2));

    let stale_cas = client
        .acquire_lease(&AcquireLeaseRequest {
            task_id: task_id.clone(),
            scope: LeaseScope::FleetLinearizable,
            expected_epoch: Some(FencingEpoch::new(1)),
        })
        .expect_err("stale CAS epoch must fail with -32003");
    assert!(
        matches!(stale_cas, ClientError::Rpc(ref e) if e.code == RpcErrorCode::FENCING_CONFLICT),
        "expected FENCING_CONFLICT (-32003), got {stale_cas:?}"
    );
    assert!(client.is_open());

    let journal_ack = client
        .append_journal(&TaskJournalEntry {
            entry_id: "entry-smoke-1".to_owned(),
            task_id: task_id.clone(),
            step_index: 1,
            fencing_epoch: FencingEpoch::new(2),
            actor_role: ActorRole::Verifier,
            summary: "Completed step 1 smoke check".to_owned(),
            artifacts: vec!["artifact://smoke-step-1".to_owned()],
            verdict: Some(VerifierVerdict {
                outcome: VerifierOutcome::Pass,
                reason: "All checks passed".to_owned(),
                checks_passed: vec!["step-1-verified".to_owned()],
                checks_failed: vec![],
                evidence_refs: vec!["evidence://smoke-1".to_owned()],
            }),
            timestamp_ms: 1_765_900_001_000,
        })
        .expect("task.append_journal");
    called.insert(RpcMethod::TaskAppendJournal.as_str());
    assert_eq!(journal_ack.step_index, 1);
    assert_eq!(journal_ack.fencing_epoch, FencingEpoch::new(2));

    let handoff = client.get_handoff(&task_id).expect("task.get_handoff");
    called.insert(RpcMethod::TaskGetHandoff.as_str());
    assert_eq!(handoff.confirmed_progress, vec!["Completed step 1 smoke check"]);
    assert_eq!(handoff.open_requirements, vec!["step-2-remaining"]);
    assert_eq!(handoff.fencing_epoch, FencingEpoch::new(2));

    // 8. governor.pause_all -> -32002 -> governor.snapshot -> governor.resume -> Allow again
    let pause_ack = client
        .pause_all(&PauseCommand {
            reason: "smoke pause test".to_owned(),
            requested_by: "orchestrator-smoke".to_owned(),
            unload_vram: true,
            issued_at_ms: 1_765_900_002_000,
        })
        .expect("governor.pause_all");
    called.insert(RpcMethod::GovernorPauseAll.as_str());
    assert!(pause_ack.paused);
    assert_eq!(pause_ack.phase_reached, GovernorPhase::DrainAndUnload);

    let paused_err = client
        .evaluate_policy(&make_action(
            "act-while-paused",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            sample_policy_ctx(),
        ))
        .expect_err("non-read-only action must fail with -32002 while governor paused");
    assert!(
        matches!(paused_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::GOVERNOR_PAUSED),
        "expected GOVERNOR_PAUSED (-32002), got {paused_err:?}"
    );
    assert!(client.is_open());

    let snap = client.resource_snapshot().expect("governor.snapshot");
    called.insert(RpcMethod::GovernorSnapshot.as_str());
    assert!(snap.governor_paused);
    assert_eq!(snap.vram_used_mb, 0);

    let resume_ack = client.resume().expect("governor.resume");
    called.insert(RpcMethod::GovernorResume.as_str());
    assert!(!resume_ack.paused);

    let post_resume_dec = client
        .evaluate_policy(&make_action(
            "act-after-resume",
            &task_id,
            ActionClass::ReversibleWorktree,
            TrustLevel::L2,
            "/workspace/app/src/lib.rs",
            sample_policy_ctx(),
        ))
        .expect("policy.evaluate after resume");
    assert_eq!(post_resume_dec.effect, PolicyEffect::Allow);

    // 9. capability.list / capability.invoke (mock.echo + mock.browser.input -> -32005)
    let caps = client.list_capabilities().expect("capability.list");
    called.insert(RpcMethod::CapabilityList.as_str());
    let cap_ids: BTreeSet<&str> = caps
        .capabilities
        .iter()
        .map(|c| c.capability_id.as_str())
        .collect();
    assert!(cap_ids.contains("mock.echo"));
    assert!(cap_ids.contains("mock.browser.input"));

    let echo_res = client
        .invoke_capability(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.echo".to_owned(),
            payload: serde_json::json!({"hello": "guanxi"}),
        })
        .expect("capability.invoke mock.echo");
    called.insert(RpcMethod::CapabilityInvoke.as_str());
    assert!(echo_res.ok);
    assert_eq!(echo_res.output["echo"]["hello"], "guanxi");

    let card_cap_err = client
        .invoke_capability(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.browser.input".to_owned(),
            payload: serde_json::json!({"cc_number": "synthetic-placeholder"}),
        })
        .expect_err("mock.browser.input with sensitive card field must return -32005");
    assert!(
        matches!(card_cap_err, ClientError::Rpc(ref e) if e.code == RpcErrorCode::BANK_CARD_DENY),
        "expected BANK_CARD_DENY (-32005), got {card_cap_err:?}"
    );
    assert!(client.is_open());

    // 10. mesh.revoke_peer
    let revoke_ack = client
        .revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "peer-smoke-1".to_owned(),
            reason: "smoke revocation test".to_owned(),
            issued_at_ms: 1_765_900_003_000,
            sla_ms: 500,
        })
        .expect("mesh.revoke_peer");
    called.insert(RpcMethod::MeshRevokePeer.as_str());
    assert!(revoke_ack.revoked);
    assert!(revoke_ack.elapsed_ms < 500);

    let mut ctx_revoked = sample_policy_ctx();
    ctx_revoked.peer_id = Some("peer-smoke-1".to_owned());
    let dec_revoked = client
        .evaluate_policy(&make_action(
            "act-revoked-peer",
            &task_id,
            ActionClass::ReadOnly,
            TrustLevel::L0,
            "/workspace/app/README.md",
            ctx_revoked,
        ))
        .expect("policy.evaluate revoked peer");
    assert_eq!(dec_revoked.effect, PolicyEffect::Deny);

    // 11. agui.poll_events / agui.submit_panel_action
    let polled = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(50),
        })
        .expect("agui.poll_events");
    called.insert(RpcMethod::AgUiPollEvents.as_str());
    assert!(!polled.events.is_empty());
    assert!(polled.next_seq >= 1);
    assert!(matches!(
        polled.events[0].event,
        AgUiEvent::StructuredPanelRendered { .. }
    ));

    let panel_ack = client
        .submit_panel_action(&PanelActionCallback {
            panel_id: "mock-welcome-panel".to_owned(),
            action_id: "confirm-smoke".to_owned(),
            form_values: BTreeMap::from([("note".to_owned(), "ok".to_owned())]),
            submitted_at_ms: 1_765_900_004_000,
        })
        .expect("agui.submit_panel_action");
    called.insert(RpcMethod::AgUiSubmitPanelAction.as_str());
    assert!(panel_ack.accepted);

    // 12. system.shutdown -> explicit drop(client) -> bounded try_wait -> status.success() -> !sock_path.exists()
    let shutdown_ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("smoke test complete".to_owned()),
        })
        .expect("system.shutdown");
    called.insert(RpcMethod::SystemShutdown.as_str());
    assert!(shutdown_ack.shutting_down);
    assert!(!client.is_open());
    assert!(matches!(
        client.health(),
        Err(ClientError::Closed(_))
    ));

    // Confirm all 21/21 RpcMethod variants were exercised end-to-end.
    assert_eq!(
        called.len(),
        RpcMethod::ALL.len(),
        "expected all 21 RpcMethod variants to be exercised, got {}",
        called.len()
    );

    drop(client);

    let status = daemon.wait_for_exit(SMOKE_TIMEOUT);
    assert!(
        status.success(),
        "guanxid exited with non-zero status {status}\n--- guanxid.log ---\n{}",
        daemon.log_contents()
    );

    #[cfg(unix)]
    assert!(
        !sock_path.exists(),
        "Unix socket {} should be removed by guanxid after clean shutdown",
        sock_path.display()
    );
}

#[test]
fn orchestrator_to_mock_daemon_tcp_smoke() {
    let tmp_dir = ShortTempDir::new();
    let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];
    let mut daemon = SpawnedDaemon::spawn(tmp_dir, &args);

    assert_eq!(daemon.ready["transport"], "tcp");
    let endpoint = daemon.ready["endpoint"]
        .as_str()
        .expect("ready.json must contain string endpoint");
    let addr: SocketAddr = endpoint
        .parse()
        .unwrap_or_else(|e| panic!("invalid TCP endpoint {endpoint:?}: {e}"));
    assert!(addr.ip().is_loopback());

    let mut client = GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp");
    let health = client.health().expect("TCP system.health");
    assert!(health.ok);
    assert!(health.mock_mode);
    assert_eq!(health.contract_version, CONTRACT_VERSION);

    let ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("tcp smoke complete".to_owned()),
        })
        .expect("TCP system.shutdown");
    assert!(ack.shutting_down);
    assert!(!client.is_open());

    drop(client);

    let status = daemon.wait_for_exit(SMOKE_TIMEOUT);
    assert!(
        status.success(),
        "guanxid TCP daemon exited with non-zero status {status}\n--- guanxid.log ---\n{}",
        daemon.log_contents()
    );
}

#[test]
fn orchestrator_to_mock_daemon_oversized_response_recovery_and_agui_byte_pagination() {
    let tmp_dir = ShortTempDir::new();
    let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];
    let mut daemon = SpawnedDaemon::spawn(tmp_dir, &args);

    let endpoint = daemon.ready["endpoint"]
        .as_str()
        .expect("ready.json must contain string endpoint");
    let addr: SocketAddr = endpoint
        .parse()
        .unwrap_or_else(|e| panic!("invalid TCP endpoint {endpoint:?}: {e}"));

    let mut client = GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp");
    let big_content = "a".repeat(550_000);

    // 1. Two 550 KB T1 entries each fit under MAX_FRAME_BYTES individually.
    for (idx, mem_id) in ["big-t1-a", "big-t1-b"].into_iter().enumerate() {
        let ack = client
            .put_memory(&MemoryEntry {
                memory_id: mem_id.to_owned(),
                tier: MemoryTier::T1,
                decay_class: MemoryDecayClass::Semantic,
                content: big_content.clone(),
                source_task_id: None,
                confidence: 0.9,
                created_at_ms: 1_734_437_200_000 + idx as u64,
                confirmed_by: None,
            })
            .expect("memory.put 550 KB T1 must succeed");
        assert_eq!(ack.memory_id, mem_id);
    }

    // 2. Aggregated memory.query_prompt(limit: 2) exceeds 1 MiB -> controlled RPC error, NOT disconnect.
    let err = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(2),
        })
        .expect_err("2 x 550 KB memory.query_prompt must return controlled RPC error");
    match err {
        ClientError::Rpc(rpc_err) => {
            assert_eq!(rpc_err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
        }
        other => panic!("expected controlled ClientError::Rpc(CAPACITY_LIMIT_EXCEEDED), got {other:?}"),
    }
    assert!(
        client.is_open(),
        "connection must remain open after controlled oversized-response RPC error"
    );

    // 3. system.health and memory.query_prompt(limit: 1) succeed on the SAME connection.
    let health = client
        .health()
        .expect("system.health must succeed on same connection after controlled error");
    assert!(health.ok);

    let single = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(1),
        })
        .expect("memory.query_prompt(limit: 1) must succeed on same connection");
    assert_eq!(single.entries.len(), 1);
    assert_eq!(single.entries[0].content.len(), 550_000);

    // 4. Two 550 KB T2_PROPOSED entries enqueue two AG-UI events -> agui.poll_events paginates by bytes.
    let baseline = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .expect("baseline agui.poll_events");
    for (idx, mem_id) in ["big-t2-a", "big-t2-b"].into_iter().enumerate() {
        let ack = client
            .put_memory(&MemoryEntry {
                memory_id: mem_id.to_owned(),
                tier: MemoryTier::T2Proposed,
                decay_class: MemoryDecayClass::Episodic,
                content: big_content.clone(),
                source_task_id: None,
                confidence: 0.85,
                created_at_ms: 1_734_437_300_000 + idx as u64,
                confirmed_by: None,
            })
            .expect("memory.put 550 KB T2_PROPOSED must succeed");
        assert_eq!(ack.memory_id, mem_id);
    }

    let page1 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: baseline.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 1");
    assert_eq!(page1.events.len(), 1);
    assert_eq!(page1.next_seq, page1.events[0].seq);

    let page2 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: page1.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 2");
    assert_eq!(page2.events.len(), 1);
    assert!(page2.next_seq > page1.next_seq);

    let page3 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: page2.next_seq,
            limit: Some(10),
        })
        .expect("agui.poll_events page 3");
    assert!(page3.events.is_empty());
    assert_eq!(page3.next_seq, page2.next_seq);

    let ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("oversize recovery smoke complete".to_owned()),
        })
        .expect("system.shutdown");
    assert!(ack.shutting_down);
    drop(client);

    let status = daemon.wait_for_exit(SMOKE_TIMEOUT);
    assert!(
        status.success(),
        "guanxid TCP daemon exited with non-zero status {status}\n--- guanxid.log ---\n{}",
        daemon.log_contents()
    );
}

#[test]
fn orchestrator_to_mock_daemon_rejects_oversized_t2_proposal_without_blocking_agui_queue() {
    let tmp_dir = ShortTempDir::new();
    let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];
    let mut daemon = SpawnedDaemon::spawn(tmp_dir, &args);

    let endpoint = daemon.ready["endpoint"]
        .as_str()
        .expect("ready.json must contain string endpoint");
    let addr: SocketAddr = endpoint
        .parse()
        .unwrap_or_else(|e| panic!("invalid TCP endpoint {endpoint:?}: {e}"));

    let mut client = GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp");
    let baseline = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(100),
        })
        .expect("baseline agui.poll_events");

    // Payload fits in incoming memory.put (< 1 MiB) but exceeds MAX_FRAME_BYTES when wrapped
    // in a single-event AG-UI poll response -> rejected at put-time without mutating state.
    let oversized_entry = MemoryEntry {
        memory_id: "t2-oversize-retry".to_owned(),
        tier: MemoryTier::T2Proposed,
        decay_class: MemoryDecayClass::Episodic,
        content: "x".repeat(guanxi_contract::rpc::MAX_FRAME_BYTES - 250),
        source_task_id: None,
        confidence: 0.9,
        created_at_ms: 1_734_437_400_000,
        confirmed_by: None,
    };
    let err = client
        .put_memory(&oversized_entry)
        .expect_err("oversized T2_PROPOSED must be rejected before AG-UI enqueue");
    match err {
        ClientError::Rpc(rpc_err) => {
            assert_eq!(rpc_err.code, RpcErrorCode::CAPACITY_LIMIT_EXCEEDED);
        }
        other => panic!("expected ClientError::Rpc(CAPACITY_LIMIT_EXCEEDED), got {other:?}"),
    }
    assert!(client.is_open(), "connection must stay open after put rejection");

    // Subsequent valid T2_PROPOSED entry succeeds and does not suffer any cursor gap.
    client
        .put_memory(&MemoryEntry {
            memory_id: "t2-small-second".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "small-valid-proposal".to_owned(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 1_734_437_400_001,
            confirmed_by: None,
        })
        .expect("small valid T2_PROPOSED must succeed");

    // Retry with the SAME memory_id and smaller content succeeds (proving rejected put did not insert).
    client
        .put_memory(&MemoryEntry {
            memory_id: "t2-oversize-retry".to_owned(),
            tier: MemoryTier::T2Proposed,
            decay_class: MemoryDecayClass::Episodic,
            content: "smaller-retry-content".to_owned(),
            source_task_id: None,
            confidence: 0.9,
            created_at_ms: 1_734_437_400_002,
            confirmed_by: None,
        })
        .expect("retry with same memory_id and smaller content must succeed");

    // Poll from original baseline cursor with limit=1 on same connection: zero skips, zero dupes.
    let p1 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: baseline.next_seq,
            limit: Some(1),
        })
        .expect("poll event 1");
    assert_eq!(p1.events.len(), 1);
    assert_eq!(p1.events[0].seq, baseline.next_seq + 1);
    match &p1.events[0].event {
        AgUiEvent::T2ProposalQueued { entry } => assert_eq!(entry.memory_id, "t2-small-second"),
        other => panic!("expected T2ProposalQueued(t2-small-second), got {other:?}"),
    }

    let p2 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: p1.next_seq,
            limit: Some(1),
        })
        .expect("poll event 2");
    assert_eq!(p2.events.len(), 1);
    assert_eq!(p2.events[0].seq, baseline.next_seq + 2);
    match &p2.events[0].event {
        AgUiEvent::T2ProposalQueued { entry } => {
            assert_eq!(entry.memory_id, "t2-oversize-retry");
            assert_eq!(entry.content, "smaller-retry-content");
        }
        other => panic!("expected T2ProposalQueued(t2-oversize-retry), got {other:?}"),
    }

    let p3 = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: p2.next_seq,
            limit: Some(1),
        })
        .expect("poll empty tail");
    assert!(p3.events.is_empty());
    assert_eq!(p3.next_seq, p2.next_seq);

    let ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("t2 oversize non-blocking smoke complete".to_owned()),
        })
        .expect("system.shutdown");
    assert!(ack.shutting_down);
    drop(client);

    let status = daemon.wait_for_exit(SMOKE_TIMEOUT);
    assert!(
        status.success(),
        "guanxid TCP daemon exited with non-zero status {status}\n--- guanxid.log ---\n{}",
        daemon.log_contents()
    );
}
