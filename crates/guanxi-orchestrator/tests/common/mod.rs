//! Shared RAII daemon harness and fixtures for `guanxi-orchestrator` black-box smoke tests.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, PolicyRequestContext, TaintLevel,
    TrustLevel,
};
use guanxi_contract::rpc::ShutdownRequest;
use guanxi_contract::task_handoff::TaskId;
use guanxi_orchestrator::GuanxidRpcClient;

pub const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_LOG_TAIL_BYTES: u64 = 4096;
#[cfg(all(unix, target_os = "macos"))]
const MAX_CANONICAL_SOCK_LEN: usize = 96;
#[cfg(all(unix, not(target_os = "macos")))]
const MAX_CANONICAL_SOCK_LEN: usize = 108;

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

            let output = cmd
                .output()
                .expect("failed to invoke cargo build for guanxid");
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
                let is_guanxid =
                    target.and_then(|t| t.get("name")).and_then(|n| n.as_str()) == Some("guanxid");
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

fn random_suffix_hex(attempt: u64) -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut x = nanos
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ attempt.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    // SplitMix64 finalizer for short non-predictable directory suffixes.
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ (x >> 31)) as u32
}

pub struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    pub fn new() -> Self {
        let pid = std::process::id();
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();

        for attempt in 0..64u64 {
            let suffix = random_suffix_hex(attempt);
            let dir = base.join(format!("gx-{pid:x}-{suffix:08x}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    panic!(
                        "failed to create short smoke temp dir {}: {err}",
                        dir.display()
                    )
                }
            }
        }
        panic!("exhausted unique /tmp directory attempts for guanxid smoke test");
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    #[cfg(unix)]
    pub fn socket_path(&self, name: &str) -> PathBuf {
        let sock_path = self.join(name);
        let canonical_parent =
            fs::canonicalize(&self.path).expect("canonicalize short temp dir for SUN_LEN check");
        let canonical_sock = canonical_parent.join(name);
        let canonical_len = canonical_sock.as_os_str().as_bytes().len();
        assert!(
            canonical_len < MAX_CANONICAL_SOCK_LEN,
            "canonical Unix socket path length {canonical_len} must be < {MAX_CANONICAL_SOCK_LEN}: {}",
            canonical_sock.display()
        );
        sock_path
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
/// always terminated and reaped before the temporary directory is deleted. `logged_on_panic`
/// ensures the tail of `guanxid.log` is dumped at most once when a test panics.
pub struct SpawnedDaemon {
    child: Option<Child>,
    log_path: PathBuf,
    logged_on_panic: bool,
    pub ready: serde_json::Value,
    _tmp_dir: ShortTempDir,
}

impl SpawnedDaemon {
    pub fn spawn(tmp_dir: ShortTempDir, extra_args: &[String]) -> Self {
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

        let mut daemon = Self {
            child: Some(child),
            log_path,
            logged_on_panic: false,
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
                let log = daemon.dump_log_once();
                panic!(
                    "guanxid exited early with {status} before writing ready.json\n--- guanxid.log ---\n{log}"
                );
            }

            if let Ok(bytes) = fs::read(&ready_path) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if val.get("status").and_then(|s| s.as_str()) == Some("ready") {
                        break val;
                    }
                }
            }

            if Instant::now() >= deadline {
                let log = daemon.dump_log_once();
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

    pub fn spawn_default() -> (Self, GuanxidRpcClient, Option<PathBuf>) {
        let tmp_dir = ShortTempDir::new();
        #[cfg(unix)]
        let sock_path = tmp_dir.socket_path("s.sock");
        #[cfg(unix)]
        let args = vec![
            "--socket".to_owned(),
            sock_path.to_str().expect("UTF-8 socket path").to_owned(),
        ];
        #[cfg(not(unix))]
        let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];

        let daemon = Self::spawn(tmp_dir, &args);
        #[cfg(unix)]
        let (client, maybe_sock) = {
            assert_eq!(daemon.ready["transport"], "unix");
            let c =
                GuanxidRpcClient::connect_unix(&sock_path, SMOKE_TIMEOUT).expect("connect_unix");
            (c, Some(sock_path))
        };
        #[cfg(not(unix))]
        let (client, maybe_sock) = {
            assert_eq!(daemon.ready["transport"], "tcp");
            let addr: SocketAddr = daemon.ready["endpoint"]
                .as_str()
                .expect("ready endpoint")
                .parse()
                .expect("parse TCP SocketAddr");
            let c = GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp");
            (c, None)
        };
        (daemon, client, maybe_sock)
    }

    pub fn spawn_tcp() -> (Self, GuanxidRpcClient) {
        let tmp_dir = ShortTempDir::new();
        let args = vec!["--tcp".to_owned(), "127.0.0.1:0".to_owned()];
        let daemon = Self::spawn(tmp_dir, &args);
        assert_eq!(daemon.ready["transport"], "tcp");
        let endpoint = daemon.ready["endpoint"]
            .as_str()
            .expect("ready.json must contain string endpoint");
        let addr: SocketAddr = endpoint
            .parse()
            .unwrap_or_else(|e| panic!("invalid TCP endpoint {endpoint:?}: {e}"));
        assert!(addr.ip().is_loopback());
        let client = GuanxidRpcClient::connect_tcp(addr, SMOKE_TIMEOUT).expect("connect_tcp");
        (daemon, client)
    }

    fn dump_log_once(&mut self) -> String {
        self.logged_on_panic = true;
        read_log(&self.log_path)
    }

    pub fn wait_for_exit(&mut self, timeout: Duration) -> ExitStatus {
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
                let log = self.dump_log_once();
                panic!(
                    "guanxid did not exit within {timeout:?} after system.shutdown\n--- guanxid.log ---\n{log}"
                );
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    pub fn shutdown_and_verify(
        &mut self,
        mut client: GuanxidRpcClient,
        reason: &str,
        sock_path: Option<&Path>,
    ) {
        let ack = client
            .shutdown(&ShutdownRequest {
                reason: Some(reason.to_owned()),
            })
            .expect("system.shutdown");
        assert!(ack.shutting_down);
        assert!(!client.is_open());
        drop(client);

        let status = self.wait_for_exit(SMOKE_TIMEOUT);
        assert!(
            status.success(),
            "guanxid exited with non-zero status {status}"
        );

        #[cfg(unix)]
        if let Some(path) = sock_path {
            assert!(
                !path.exists(),
                "Unix socket {} should be removed by guanxid after clean shutdown",
                path.display()
            );
        }
        #[cfg(not(unix))]
        let _ = sock_path;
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
        if std::thread::panicking() && !self.logged_on_panic {
            self.logged_on_panic = true;
            let excerpt = read_log(&self.log_path);
            eprintln!(
                "--- guanxid.log (panic diagnostics: {}) ---\n{excerpt}\n--- end guanxid.log ---",
                self.log_path.display()
            );
        }
    }
}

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

pub fn sample_budget(usd: u64, tokens: u64, wall_ms: u64, steps: u32) -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: usd,
        max_tokens: tokens,
        max_wall_time_ms: wall_ms,
        max_steps: steps,
    }
}

pub fn sample_policy_ctx() -> PolicyRequestContext {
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

pub fn make_action(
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
        action_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_owned(),
    }
}
