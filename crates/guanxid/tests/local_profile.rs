#![cfg(unix)]

//! Real-process tests for the isolated Unix `--local-test-profile` slice (`#109` part 1).
//!
//! Each test acts as the trusted parent: it creates an anonymous stdin pipe with a bounded
//! bootstrap frame and an unnamed local `AF_UNIX` socketpair on stdout via
//! `CARGO_BIN_EXE_guanxid`, uses synthetic keys/data only, and cleans up children and temporary
//! profile directories through RAII guards.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guanxi_contract::policy::{PolicyDecision, PolicyEffect};
use guanxi_contract::rpc::{RpcErrorCode, RpcId, RpcResponse, MAX_FRAME_BYTES};
use guanxi_contract::CONTRACT_VERSION;
use guanxid::authorization::to_lower_hex;
use guanxid::local_profile::{
    fixed_synthetic_envelope, LOCAL_TEST_MODE, LOCAL_TEST_POLICY_VERSION,
};
use serde_json::{json, Value};

const READY_TIMEOUT: Duration = Duration::from_secs(8);
const EXIT_TIMEOUT: Duration = Duration::from_secs(6);
const RPC_TIMEOUT: Duration = Duration::from_secs(4);
const SUBJECT: &str = "testsubject1";
static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_nonce(tag: &str) -> String {
    let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let raw = format!("{tag}{pid:x}{seq:x}{nanos:x}");
    let mut nonce: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        .take(32)
        .collect();
    while nonce.len() < 8 {
        nonce.push('0');
    }
    nonce
}

fn synthetic_key(tag: &str, nonce: &str) -> [u8; 32] {
    let seed = format!("guanxi-local-test-key-{tag}-{nonce}");
    let bytes = seed.as_bytes();
    let mut key = [0u8; 32];
    for (idx, slot) in key.iter_mut().enumerate() {
        *slot = bytes[idx % bytes.len()].wrapping_add((idx as u8).wrapping_mul(29)) | 1;
    }
    key
}

fn encode_bootstrap(
    key: &[u8; 32],
    nonce: &str,
    open_existing: bool,
    subject: Option<&str>,
) -> Vec<u8> {
    let subject_bytes = subject.unwrap_or("").as_bytes();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"GXLP");
    payload.push(1);
    payload.push(u8::from(open_existing));
    payload.push(u8::from(subject.is_some()));
    payload.push(nonce.len() as u8);
    payload.extend_from_slice(key);
    payload.extend_from_slice(nonce.as_bytes());
    payload.push(subject_bytes.len() as u8);
    payload.extend_from_slice(subject_bytes);
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

struct TestProfile {
    dir: PathBuf,
    nonce: String,
    key: [u8; 32],
}

impl TestProfile {
    fn new(tag: &str) -> Self {
        let nonce = unique_nonce(tag);
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let dir = base.join(format!("guanxi-local-test-profile-{nonce}"));
        let key = synthetic_key("valid", &nonce);
        Self { dir, nonce, key }
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join("profile.db")
    }
}

impl Drop for TestProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(tag: &str) -> Self {
        let nonce = unique_nonce(tag);
        let path = std::env::temp_dir().join(format!("gx-lp-{tag}-{nonce}"));
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct Daemon {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    client: Option<UnixStream>,
    rx: Receiver<String>,
    seen: Vec<String>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl Daemon {
    fn spawn(mut cmd: Command, client: Option<UnixStream>) -> Self {
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn guanxid");
        let stderr = child.stderr.take().expect("stderr piped");
        let stdin = child.stdin.take();
        let (tx, rx) = mpsc::channel::<String>();
        let stderr_thread = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            child: Some(child),
            stdin,
            client,
            rx,
            seen: Vec::new(),
            stderr_thread: Some(stderr_thread),
        }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child active").id()
    }

    fn write_stdin(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin piped");
        stdin.write_all(bytes).expect("write stdin bytes");
        stdin.flush().expect("flush stdin");
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    fn client(&mut self) -> &mut UnixStream {
        self.client.as_mut().expect("client socket present")
    }

    fn close_client(&mut self) {
        self.client.take();
    }

    fn expect_ready(&mut self, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                let seen = &self.seen;
                panic!("timed out waiting for local-test-profile readiness; stderr={seen:?}");
            };
            match self.rx.recv_timeout(remaining) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if let Ok(value) = serde_json::from_str::<Value>(&line) {
                        if value.get("status").and_then(Value::as_str) == Some("ready") {
                            return value;
                        }
                    }
                }
                Err(_) => {
                    let seen = &self.seen;
                    panic!("process exited or stderr closed before readiness; stderr={seen:?}")
                }
            }
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        let start = Instant::now();
        let status = loop {
            let child = self.child.as_mut().expect("child active");
            match child.try_wait().expect("try_wait child") {
                Some(status) => {
                    self.child.take();
                    break status;
                }
                None => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        self.child.take();
                        self.close_client();
                        self.join_stderr();
                        let seen = &self.seen;
                        panic!("child did not exit within {timeout:?}; stderr={seen:?}");
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        };
        self.close_client();
        self.close_stdin();
        self.join_stderr();
        status
    }

    fn join_stderr(&mut self) {
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        while let Ok(line) = self.rx.try_recv() {
            self.seen.push(line);
        }
    }

    fn stderr_text(&self) -> String {
        self.seen.join("\n")
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.close_client();
        self.close_stdin();
        self.join_stderr();
    }
}

fn base_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_guanxid"));
    cmd.arg("--local-test-profile");
    cmd
}

fn spawn_with_pair(mut cmd: Command) -> Daemon {
    let (client, server) = UnixStream::pair().expect("create stdout socketpair");
    cmd.stdout(Stdio::from(OwnedFd::from(server)));
    client
        .set_read_timeout(Some(RPC_TIMEOUT))
        .expect("set client read timeout");
    client
        .set_write_timeout(Some(RPC_TIMEOUT))
        .expect("set client write timeout");
    Daemon::spawn(cmd, Some(client))
}

fn spawn_profile(
    profile: &TestProfile,
    key: &[u8; 32],
    open_existing: bool,
    subject: Option<&str>,
) -> Daemon {
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    let mut daemon = spawn_with_pair(cmd);
    let frame = encode_bootstrap(key, &profile.nonce, open_existing, subject);
    daemon.write_stdin(&frame);
    daemon.close_stdin();
    daemon
}

fn spawn_ready(
    profile: &TestProfile,
    open_existing: bool,
    subject: Option<&str>,
) -> (Daemon, Value) {
    let mut daemon = spawn_profile(profile, &profile.key, open_existing, subject);
    let ready = daemon.expect_ready(READY_TIMEOUT);
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["mode"], LOCAL_TEST_MODE);
    assert_eq!(ready["mock_mode"], false);
    assert_eq!(ready["contract_version"], CONTRACT_VERSION);
    assert_eq!(ready["policy_version"], LOCAL_TEST_POLICY_VERSION);
    assert_eq!(ready["subject_confirmed"], subject.is_some());
    assert_eq!(ready["pid"], json!(daemon.pid()));
    let warning = ready["warning"].as_str().expect("ready warning string");
    assert!(warning.contains("test-only"));
    let key_hex = to_lower_hex(&profile.key);
    assert!(!ready.to_string().contains(&key_hex));
    assert!(!ready.to_string().contains(&profile.nonce));
    (daemon, ready)
}

fn send_raw_line(stream: &mut UnixStream, bytes: &[u8]) {
    stream.write_all(bytes).expect("write request bytes");
    stream.flush().expect("flush request bytes");
}

fn read_json_line(stream: &mut UnixStream) -> Value {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => panic!("EOF while awaiting JSON-RPC response"),
            Ok(1) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                assert!(
                    line.len() <= MAX_FRAME_BYTES,
                    "response exceeded MAX_FRAME_BYTES"
                );
            }
            Ok(_) => unreachable!("single-byte read"),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => panic!("failed reading JSON-RPC response: {err}"),
        }
    }
    let text = String::from_utf8(line).expect("response UTF-8");
    serde_json::from_str(text.trim()).expect("response JSON")
}

fn rpc_call(stream: &mut UnixStream, id: u64, method: &str, params: Option<Value>) -> Value {
    let mut request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
    });
    if let Some(params) = params {
        request["params"] = params;
    }
    let mut wire = serde_json::to_vec(&request).expect("serialize request");
    wire.push(b'\n');
    send_raw_line(stream, &wire);
    read_json_line(stream)
}

fn assert_health(stream: &mut UnixStream, id: u64) {
    let response = rpc_call(stream, id, "system.health", None);
    assert_eq!(response["id"], json!(id));
    assert_eq!(response["result"]["ok"], true);
    assert_eq!(response["result"]["mock_mode"], false);
    assert_eq!(response["result"]["contract_version"], CONTRACT_VERSION);
    assert_eq!(response["result"]["governor_paused"], false);
    assert!(response.get("error").is_none());
}

fn assert_error(response: &Value, id: u64, code: RpcErrorCode) {
    assert_eq!(response["id"], json!(id));
    assert!(response.get("result").is_none());
    assert_eq!(response["error"]["code"], json!(code.code()));
    assert!(response["error"]["message"].is_string());
}

fn fixed_params() -> Value {
    serde_json::to_value(fixed_synthetic_envelope()).expect("fixed envelope JSON")
}

fn assert_positive_policy(stream: &mut UnixStream, id: u64) {
    let response = rpc_call(stream, id, "policy.evaluate", Some(fixed_params()));
    let parsed: RpcResponse =
        serde_json::from_value(response.clone()).expect("v0.9 RpcResponse XOR");
    let RpcResponse::Ok(ok) = parsed else {
        panic!("expected policy.evaluate Ok, got {response}");
    };
    assert_eq!(ok.id, Some(RpcId::Number(id)));
    let decision: PolicyDecision =
        serde_json::from_value(ok.result).expect("v0.9 PolicyDecision DTO");
    assert_eq!(decision.effect, PolicyEffect::Allow);
    assert_eq!(decision.reason_code, "CEDAR_ALLOW");
    assert_eq!(
        decision.matched_rule.as_deref(),
        Some("permit_browser_input_clean")
    );
}

fn assert_ready_failure(daemon: &mut Daemon, timeout: Duration) -> ExitStatus {
    let status = daemon.wait_exit(timeout);
    let stderr = daemon.stderr_text();
    assert!(
        !status.success(),
        "expected non-zero exit; stderr={stderr:?}"
    );
    assert!(
        !stderr.contains("\"status\":\"ready\""),
        "must not emit readiness: {stderr}"
    );
    status
}

fn shutdown_authorized(stream: &mut UnixStream, id: u64) {
    let response = rpc_call(stream, id, "system.shutdown", None);
    assert_eq!(response["id"], json!(id));
    assert_eq!(response["result"]["shutting_down"], true);
    assert!(response.get("error").is_none());
}

fn file_bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| {
        let display = path.display();
        panic!("read {display}: {err}")
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[test]
fn positive_policy_evaluate_shutdown_restart_and_isolated_profile() {
    let profile = TestProfile::new("pos");
    let (mut daemon, _ready) = spawn_ready(&profile, false, Some(SUBJECT));
    let dir_meta = fs::symlink_metadata(&profile.dir).expect("profile dir exists");
    assert!(dir_meta.file_type().is_dir());
    assert!(!dir_meta.file_type().is_symlink());
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    let db_meta = fs::symlink_metadata(profile.db_path()).expect("profile db exists");
    assert!(db_meta.file_type().is_file());
    assert_eq!(db_meta.permissions().mode() & 0o777, 0o600);

    let stream = daemon.client();
    assert_health(stream, 1);
    assert_positive_policy(stream, 2);
    // A notification is neither answered nor executed and must not disturb the session.
    let mut notification = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "policy.evaluate",
        "params": fixed_params(),
    }))
    .expect("serialize notification");
    notification.push(b'\n');
    send_raw_line(stream, &notification);
    assert_health(stream, 3);
    shutdown_authorized(stream, 4);
    let status = daemon.wait_exit(EXIT_TIMEOUT);
    assert!(status.success(), "clean shutdown must exit 0");
    assert!(
        profile.dir.exists(),
        "shutdown must not delete profile files"
    );

    let key_hex = to_lower_hex(&profile.key);
    assert!(!daemon.stderr_text().contains(&key_hex));
    let db = file_bytes(&profile.db_path());
    assert!(!contains_subslice(&db, &profile.key));
    assert!(!contains_subslice(&db, key_hex.as_bytes()));

    // Lawful restart reopens the same isolated profile with explicit OpenExisting.
    let (mut restarted, ready) = spawn_ready(&profile, true, Some(SUBJECT));
    assert_eq!(ready["mode"], LOCAL_TEST_MODE);
    let stream = restarted.client();
    assert_health(stream, 5);
    assert_positive_policy(stream, 6);
    shutdown_authorized(stream, 7);
    let status = restarted.wait_exit(EXIT_TIMEOUT);
    assert!(status.success(), "clean restart shutdown must exit 0");
}

#[test]
fn absent_subject_denies_policy_and_shutdown_while_session_continues() {
    let profile = TestProfile::new("abs");
    let (mut daemon, ready) = spawn_ready(&profile, false, None);
    assert_eq!(ready["subject_confirmed"], false);
    {
        let stream = daemon.client();
        let denied_policy = rpc_call(stream, 1, "policy.evaluate", Some(fixed_params()));
        assert_error(&denied_policy, 1, RpcErrorCode::POLICY_DENIED);
        assert_health(stream, 2);

        let denied_shutdown = rpc_call(stream, 3, "system.shutdown", None);
        assert_error(&denied_shutdown, 3, RpcErrorCode::POLICY_DENIED);
        assert_health(stream, 4);

        let shutdown_notification =
            b"{\"jsonrpc\":\"2.0\",\"method\":\"system.shutdown\"}\n".to_vec();
        send_raw_line(stream, &shutdown_notification);
        // Read only the health response: a shutdown notification must not reply or stop.
        let response = rpc_call(stream, 5, "system.health", None);
        assert_eq!(response["id"], json!(5));
        assert_eq!(response["result"]["ok"], true);
        assert!(response.get("error").is_none());
    }
    daemon.close_client();
    let status = daemon.wait_exit(EXIT_TIMEOUT);
    assert!(
        status.success(),
        "clean client EOF must close profile cleanly"
    );
}

#[test]
fn shutdown_requires_confirmed_request_with_explicit_id() {
    let profile = TestProfile::new("shut");
    let (mut daemon, _ready) = spawn_ready(&profile, false, Some(SUBJECT));
    let stream = daemon.client();
    let mut notification = b"{\"jsonrpc\":\"2.0\",\"method\":\"system.shutdown\"}".to_vec();
    notification.push(b'\n');
    send_raw_line(stream, &notification);
    let response = rpc_call(stream, 11, "system.health", None);
    assert_eq!(response["id"], json!(11));
    assert_eq!(response["result"]["ok"], true);
    shutdown_authorized(stream, 12);
    let status = daemon.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());
}

#[test]
fn rejects_profile_and_authority_override_in_top_level_and_params() {
    let profile = TestProfile::new("sub");
    let (mut daemon, _ready) = spawn_ready(&profile, false, Some(SUBJECT));
    let stream = daemon.client();

    let top_health = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "system.health",
        "profile_id": "other-profile"
    });
    let mut wire = serde_json::to_vec(&top_health).unwrap();
    wire.push(b'\n');
    send_raw_line(stream, &wire);
    let response = read_json_line(stream);
    assert_error(&response, 1, RpcErrorCode::INVALID_REQUEST);
    assert_health(stream, 2);

    let top_policy = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "policy.evaluate",
        "params": fixed_params(),
        "profile": "other-profile"
    });
    wire = serde_json::to_vec(&top_policy).unwrap();
    wire.push(b'\n');
    send_raw_line(stream, &wire);
    let response = read_json_line(stream);
    assert_error(&response, 3, RpcErrorCode::INVALID_REQUEST);
    assert_health(stream, 4);

    let mut bad_params = fixed_params();
    bad_params["profile_id"] = json!("other-profile");
    let response = rpc_call(stream, 5, "policy.evaluate", Some(bad_params));
    assert_error(&response, 5, RpcErrorCode::INVALID_PARAMS);
    assert_health(stream, 6);

    let mut bad_context = fixed_params();
    bad_context["context"]["owner_user_id"] = json!("other-owner");
    let response = rpc_call(stream, 7, "policy.evaluate", Some(bad_context));
    assert_error(&response, 7, RpcErrorCode::INVALID_PARAMS);
    assert_health(stream, 8);

    let mut bad_auth = fixed_params();
    bad_auth["auth"] = json!("bypass");
    let response = rpc_call(stream, 9, "policy.evaluate", Some(bad_auth));
    assert_error(&response, 9, RpcErrorCode::INVALID_PARAMS);
    assert_health(stream, 10);

    let bad_shutdown = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "system.shutdown",
        "params": {"reason": "test", "subject": "other"}
    });
    wire = serde_json::to_vec(&bad_shutdown).unwrap();
    wire.push(b'\n');
    send_raw_line(stream, &wire);
    let response = read_json_line(stream);
    assert_error(&response, 11, RpcErrorCode::INVALID_PARAMS);
    assert_health(stream, 12);

    assert_positive_policy(stream, 13);
    shutdown_authorized(stream, 14);
    let status = daemon.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());
}

#[test]
fn rejects_unsupported_method_and_notification_without_mock_fallback() {
    let profile = TestProfile::new("uns");
    let (mut daemon, _ready) = spawn_ready(&profile, false, Some(SUBJECT));
    let stream = daemon.client();

    let response = rpc_call(stream, 1, "capability.list", None);
    assert_error(&response, 1, RpcErrorCode::METHOD_NOT_FOUND);
    assert!(response.get("result").is_none());
    assert_health(stream, 2);

    let response = rpc_call(
        stream,
        3,
        "task.get_handoff",
        Some(json!({"task_id": "local-test-task-1"})),
    );
    assert_error(&response, 3, RpcErrorCode::METHOD_NOT_FOUND);
    assert_health(stream, 4);

    let response = rpc_call(stream, 5, "system.version", None);
    assert_error(&response, 5, RpcErrorCode::METHOD_NOT_FOUND);
    assert_health(stream, 6);

    let response = rpc_call(stream, 7, "unknown.v2.method", None);
    assert_error(&response, 7, RpcErrorCode::METHOD_NOT_FOUND);
    assert_health(stream, 8);

    let capability_notification =
        b"{\"jsonrpc\":\"2.0\",\"method\":\"capability.list\"}\n".to_vec();
    send_raw_line(stream, &capability_notification);
    let response = rpc_call(stream, 9, "system.health", None);
    assert_eq!(response["id"], json!(9));
    assert_eq!(response["result"]["ok"], true);

    shutdown_authorized(stream, 10);
    let status = daemon.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());
}

#[test]
fn second_owner_denied_until_first_releases_profile() {
    let profile = TestProfile::new("two");
    let (mut first, _ready) = spawn_ready(&profile, false, Some(SUBJECT));

    let mut second = spawn_profile(&profile, &profile.key, true, Some(SUBJECT));
    assert_ready_failure(&mut second, EXIT_TIMEOUT);
    drop(second);
    assert!(profile.dir.exists());

    let stream = first.client();
    assert_health(stream, 1);
    assert_positive_policy(stream, 2);
    shutdown_authorized(stream, 3);
    let status = first.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());

    let (mut third, _ready) = spawn_ready(&profile, true, Some(SUBJECT));
    let stream = third.client();
    assert_health(stream, 4);
    shutdown_authorized(stream, 5);
    let status = third.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());
}

#[test]
fn unavailable_wrong_key_and_corruption_fail_before_ready() {
    let profile = TestProfile::new("key");
    let zero_key = [0u8; 32];
    let mut unavailable = spawn_profile(&profile, &zero_key, false, Some(SUBJECT));
    assert_ready_failure(&mut unavailable, EXIT_TIMEOUT);
    drop(unavailable);
    assert!(
        !profile.dir.exists(),
        "invalid bootstrap key must fail before profile directory creation"
    );

    let mut first = spawn_profile(&profile, &profile.key, false, Some(SUBJECT));
    let ready = first.expect_ready(READY_TIMEOUT);
    assert_eq!(ready["mode"], LOCAL_TEST_MODE);
    shutdown_authorized(first.client(), 1);
    let status = first.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());

    let wrong_key = synthetic_key("wrong", &profile.nonce);
    assert!(
        wrong_key != profile.key,
        "synthetic wrong key must differ from profile key"
    );
    let mut wrong = spawn_profile(&profile, &wrong_key, true, Some(SUBJECT));
    assert_ready_failure(&mut wrong, EXIT_TIMEOUT);
    drop(wrong);
    assert!(
        profile.db_path().exists(),
        "wrong key must not delete profile"
    );

    let (mut reopened, _ready) = spawn_ready(&profile, true, Some(SUBJECT));
    shutdown_authorized(reopened.client(), 2);
    let status = reopened.wait_exit(EXIT_TIMEOUT);
    assert!(status.success());

    fs::write(profile.db_path(), b"corrupted-synthetic-profile-bytes")
        .expect("corrupt synthetic profile");
    fs::set_permissions(profile.db_path(), fs::Permissions::from_mode(0o600)).unwrap();
    let mut corrupted = spawn_profile(&profile, &profile.key, true, Some(SUBJECT));
    assert_ready_failure(&mut corrupted, EXIT_TIMEOUT);
    assert!(
        profile.db_path().exists(),
        "corruption failure must not delete the profile file"
    );
}

#[test]
fn invalid_bootstrap_inputs_fail_closed_without_ready() {
    let profile = TestProfile::new("boot");
    let key_hex = to_lower_hex(&profile.key);
    let valid_frame = encode_bootstrap(&profile.key, &profile.nonce, false, Some(SUBJECT));

    let cases: Vec<(&str, Option<Vec<u8>>, bool)> = vec![
        ("empty", None, false),
        ("partial-prefix", Some(vec![0x00]), false),
        (
            "truncated-payload",
            Some(valid_frame[..valid_frame.len() / 2].to_vec()),
            false,
        ),
        (
            "trailing-input",
            Some({
                let mut bytes = valid_frame.clone();
                bytes.push(b'X');
                bytes
            }),
            false,
        ),
        ("oversized-length", Some(vec![0x00, 0xff]), false),
        (
            "bad-magic",
            Some({
                let mut bytes = valid_frame.clone();
                bytes[2] = b'!';
                bytes
            }),
            false,
        ),
        (
            "zero-key",
            Some(encode_bootstrap(
                &[0u8; 32],
                &profile.nonce,
                false,
                Some(SUBJECT),
            )),
            false,
        ),
        (
            "invalid-nonce",
            Some(encode_bootstrap(
                &profile.key,
                &profile.nonce.to_uppercase(),
                false,
                Some(SUBJECT),
            )),
            false,
        ),
        ("timeout", None, true),
    ];

    for (label, bytes, keep_open) in cases {
        let mut cmd = base_command();
        cmd.stdin(Stdio::piped());
        let mut daemon = spawn_with_pair(cmd);
        if let Some(bytes) = bytes {
            daemon.write_stdin(&bytes);
        }
        if !keep_open {
            daemon.close_stdin();
        }
        let status = assert_ready_failure(&mut daemon, EXIT_TIMEOUT);
        let stderr = daemon.stderr_text();
        assert!(
            !stderr.contains(&key_hex),
            "{label}: stderr leaked synthetic key hex: {stderr}"
        );
        assert!(
            !contains_subslice(stderr.as_bytes(), &profile.key),
            "{label}: stderr leaked synthetic key bytes"
        );
        assert!(
            !profile.dir.exists(),
            "{label}: invalid bootstrap must not create profile directory (status={status:?})"
        );
    }
}

#[test]
fn invalid_inherited_channels_fail_closed_without_ready() {
    let profile = TestProfile::new("chan");

    // 1. stdin is a regular file instead of an anonymous pipe (stdout is a valid socketpair).
    let input_file_guard = TempFileGuard::new("stdinfile");
    fs::write(&input_file_guard.path, b"not-a-pipe").expect("create stdin fixture");
    let input_file = File::open(&input_file_guard.path).expect("open stdin fixture");
    let mut cmd = base_command();
    cmd.stdin(Stdio::from(input_file));
    let mut bad_stdin = spawn_with_pair(cmd);
    assert_ready_failure(&mut bad_stdin, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());

    // 2. stdout is a regular file instead of a Unix socketpair.
    let output_file_guard = TempFileGuard::new("stdoutfile");
    let output_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_file_guard.path)
        .expect("create stdout fixture");
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(output_file));
    let mut bad_stdout_file = Daemon::spawn(cmd, None);
    assert_ready_failure(&mut bad_stdout_file, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());

    // 3. stdout is a connected loopback TCP stream (not AF_UNIX).
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let tcp_addr = tcp_listener.local_addr().expect("listener addr");
    let _tcp_client = TcpStream::connect(tcp_addr).expect("connect loopback");
    let (accepted_tcp, _) = tcp_listener.accept().expect("accept loopback");
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(OwnedFd::from(accepted_tcp)));
    let mut bad_stdout_tcp = Daemon::spawn(cmd, None);
    assert_ready_failure(&mut bad_stdout_tcp, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());

    // 4a. stdout is a named Unix socket (accepted server end), not an unnamed socketpair.
    let named_guard = TempFileGuard::new("named");
    let named_listener = UnixListener::bind(&named_guard.path).expect("bind named unix socket");
    let _named_client = UnixStream::connect(&named_guard.path).expect("connect named unix");
    let (accepted_named, _) = named_listener.accept().expect("accept named unix");
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(OwnedFd::from(accepted_named)));
    let mut bad_stdout_named = Daemon::spawn(cmd, None);
    assert_ready_failure(&mut bad_stdout_named, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());

    // 4b. stdout is a client Unix socket connected to a named peer.
    let named_client2 = UnixStream::connect(&named_guard.path).expect("connect named unix client");
    let (_accepted_named2, _) = named_listener.accept().expect("accept named unix client");
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(OwnedFd::from(named_client2)));
    let mut bad_stdout_named_client = Daemon::spawn(cmd, None);
    assert_ready_failure(&mut bad_stdout_named_client, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());

    // 5. stdout is a Unix datagram socketpair (SOCK_DGRAM, not SOCK_STREAM).
    let (_dgram_client, dgram_server) = UnixDatagram::pair().expect("create unix datagram pair");
    let mut cmd = base_command();
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(OwnedFd::from(dgram_server)));
    let mut bad_stdout_dgram = Daemon::spawn(cmd, None);
    assert_ready_failure(&mut bad_stdout_dgram, EXIT_TIMEOUT);
    assert!(!profile.dir.exists());
}

#[test]
fn incompatible_cli_flags_fail_without_starting_local_profile() {
    let cases: &[&[&str]] = &[
        &["--local-test-profile", "--mock"],
        &["--mock", "--local-test-profile"],
        &["--local-test-profile", "--stdio"],
        &["--local-test-profile", "--socket", "gx.sock"],
        &["--local-test-profile", "--tcp", "127.0.0.1:0"],
        &["--local-test-profile", "--ready-file", "gx.ready"],
        &["--local-test-profile", "--help"],
        &["--local-test-profile", "--local-test-profile"],
        &["--local-test-profile", "positional"],
    ];
    for args in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_guanxid"));
        cmd.args(args.iter().copied());
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        let mut daemon = Daemon::spawn(cmd, None);
        let status = daemon.wait_exit(Duration::from_secs(3));
        let seen = &daemon.seen;
        assert_eq!(status.code(), Some(2), "args={args:?} stderr={seen:?}");
        assert!(!daemon.stderr_text().contains("\"status\":\"ready\""));
    }
}

#[path = "local_profile/atomic_common.rs"]
mod atomic_common;
#[path = "local_profile/atomic_faults.rs"]
mod atomic_faults;
#[path = "local_profile/atomic_negative.rs"]
mod atomic_negative;
#[path = "local_profile/protected_flow.rs"]
mod protected_flow;
