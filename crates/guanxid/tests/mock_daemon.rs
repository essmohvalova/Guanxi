//! Black-box integration tests for the `guanxid --mock` executable (`Issue #57`).
//!
//! - Uses `env!("CARGO_BIN_EXE_guanxid")` strictly as an external process.
//! - Synchronizes strictly via ready-JSON on `stderr` + atomic `--ready-file` (`0 sleep()`).
//! - Keeps Unix socket paths `< 100` bytes (safe for macOS `sun_path < 104`).
//! - Guarantees cleanup of child processes, sockets, and temporary directories via RAII `Drop`.

#[cfg(unix)]
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use guanxi_contract::rpc::RpcMethod;
use guanxi_contract::rpc::{RpcErrorCode, RpcResponse, MAX_FRAME_BYTES};
use guanxi_contract::{BANK_CARD_DENY, CONTRACT_VERSION};
#[cfg(unix)]
use guanxi_contract::{CONTRACT_PORTS, SCHEMA_NAMESPACE};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(unix)]
use std::sync::{Arc, Barrier};

const CI_TIMEOUT: Duration = Duration::from_secs(5);
static TMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn guanxid_bin() -> &'static str {
    env!("CARGO_BIN_EXE_guanxid")
}

/// Short RAII temporary directory (`< 40` bytes on Unix so UDS paths stay well below 100 bytes).
struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let pid = std::process::id();
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();

        for _ in 0..64 {
            let seq = TMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        let mode = fs::symlink_metadata(&dir)
                            .expect("stat short temp dir")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o700, "temp dir must be mode 0700, got {mode:o}");
                    }
                    return Self { path: dir };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create short temp dir {}: {e}", dir.display()),
            }
        }
        panic!("exhausted unique short temp dir attempts for {tag}");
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

/// Spawns `guanxid`, reads the single readiness JSON line from `stderr` within `CI_TIMEOUT`
/// (zero `sleep()` calls), and holds the child process with RAII `Drop` cleanup.
struct RunningDaemon {
    child: Option<Child>,
    ready: serde_json::Value,
    startup_ms: u128,
}

impl RunningDaemon {
    fn spawn(args: &[&str], pipe_stdio: bool) -> Self {
        let start = Instant::now();
        let mut cmd = Command::new(guanxid_bin());
        cmd.args(args).stderr(Stdio::piped());
        if pipe_stdio {
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null()).stdout(Stdio::piped());
        }

        let mut child = cmd.spawn().expect("spawn guanxid");
        let stderr = child.stderr.take().expect("stderr must be piped");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            let res = reader.read_line(&mut line).map(|n| (n, line));
            let _ = tx.send(res);
            // Keep draining stderr in background so daemon never hits SIGPIPE on stderr.
            let mut sink = Vec::new();
            let _ = reader.read_to_end(&mut sink);
        });

        let ready_line = match rx.recv_timeout(CI_TIMEOUT) {
            Ok(Ok((0, _))) => {
                let status = child.wait().ok();
                panic!("guanxid exited before printing readiness JSON (status={status:?})");
            }
            Ok(Ok((_, line))) => line,
            Ok(Err(e)) => panic!("failed reading guanxid stderr: {e}"),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("timed out waiting for guanxid readiness JSON on stderr");
            }
        };

        let startup_ms = start.elapsed().as_millis();
        let ready: serde_json::Value = serde_json::from_str(ready_line.trim())
            .unwrap_or_else(|e| panic!("invalid readiness JSON {ready_line:?}: {e}"));

        assert_eq!(ready["status"], "ready");
        assert_eq!(ready["mock_mode"], true);
        assert_eq!(ready["contract_version"], CONTRACT_VERSION);
        assert_eq!(ready["pid"], u64::from(child.id()));
        assert!(ready["warning"]
            .as_str()
            .is_some_and(|w| w.contains("mock")));

        Self {
            child: Some(child),
            ready,
            startup_ms,
        }
    }

    #[cfg(unix)]
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child still running").id()
    }

    fn take_stdin(&mut self) -> std::process::ChildStdin {
        self.child
            .as_mut()
            .expect("child present")
            .stdin
            .take()
            .expect("stdin piped")
    }

    fn take_stdout(&mut self) -> std::process::ChildStdout {
        self.child
            .as_mut()
            .expect("child present")
            .stdout
            .take()
            .expect("stdout piped")
    }

    #[cfg(unix)]
    fn send_signal(&self, sig: libc::c_int) {
        let pid = self.pid() as libc::pid_t;
        // SAFETY: Valid live child PID owned by this test.
        let rc = unsafe { libc::kill(pid, sig) };
        assert_eq!(rc, 0, "libc::kill({pid}, {sig}) failed");
    }

    fn wait_exit(self, timeout: Duration) -> (ExitStatus, u128) {
        self.wait_exit_inner(timeout)
    }
}

// The concurrent test runner may still have a live listener after a parent-side bind/drop.
// Let only the fixture process own it and prove staleness before starting either challenger.
#[cfg(unix)]
fn create_stale_socket(sock_path: &Path) {
    let sock_str = sock_path.to_str().expect("UTF-8 test path");
    let daemon = RunningDaemon::spawn(&["--mock", "--socket", sock_str], false);
    assert_eq!(daemon.ready["transport"], "unix");
    assert_eq!(daemon.ready["endpoint"], sock_str);
    daemon.send_signal(libc::SIGKILL);
    let (status, _) = daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert!(fs::symlink_metadata(sock_path)
        .unwrap()
        .file_type()
        .is_socket());
    assert_eq!(
        UnixStream::connect(sock_path).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused,
        "expected a stale socket before startup"
    );
}

fn wait_child_with_timeout(mut child: Child, timeout: Duration) -> (ExitStatus, u128) {
    let start = Instant::now();
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let status = child.wait();
        let _ = tx.send(status);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(status)) => (status, start.elapsed().as_millis()),
        Ok(Err(e)) => panic!("error waiting on guanxid pid {pid}: {e}"),
        Err(_) => {
            #[cfg(unix)]
            // SAFETY: Valid child PID owned by this test until wait timeout expired.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            #[cfg(windows)]
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .status();
            panic!("guanxid pid {pid} did not exit within {timeout:?}");
        }
    }
}

impl RunningDaemon {
    fn wait_exit_inner(mut self, timeout: Duration) -> (ExitStatus, u128) {
        let child = self.child.take().expect("child already waited");
        wait_child_with_timeout(child, timeout)
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// Sends one raw JSON line over any Read+Write stream and reads the single NDJSON response line
/// byte-by-byte so pipelined bytes following `\n` are never swallowed by a transient `BufReader`.
fn send_raw_line<S: Read + Write>(stream: &mut S, raw: &[u8]) -> serde_json::Value {
    stream.write_all(raw).expect("write request line");
    stream.flush().expect("flush request");
    let mut resp_bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(1) => {
                resp_bytes.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Ok(_) => unreachable!("1-byte buffer"),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("read response line: {e}"),
        }
    }
    assert!(
        !resp_bytes.is_empty(),
        "unexpected EOF while awaiting JSON-RPC response"
    );
    let resp_line = String::from_utf8(resp_bytes).expect("response line must be valid UTF-8");
    serde_json::from_str(resp_line.trim())
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response {resp_line:?}: {e}"))
}

fn rpc_call<S: Read + Write>(
    stream: &mut S,
    id: u64,
    method: &str,
    params: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
    });
    if let Some(p) = params {
        req["params"] = p;
    }
    let mut wire = serde_json::to_vec(&req).unwrap();
    wire.push(b'\n');
    let resp = send_raw_line(stream, &wire);
    // Validate strict RpcResponse XOR invariants via guanxi-contract on every reply.
    let parsed: RpcResponse = serde_json::from_value(resp.clone())
        .unwrap_or_else(|e| panic!("response failed RpcResponse XOR contract: {resp}: {e}"));
    match parsed {
        RpcResponse::Ok(ok) => assert_eq!(ok.id, Some(guanxi_contract::rpc::RpcId::Number(id))),
        RpcResponse::Err(er) => assert_eq!(er.id, Some(guanxi_contract::rpc::RpcId::Number(id))),
    }
    resp
}

fn verify_ready_file_matches(ready_file: &Path, expected_ready: &serde_json::Value) {
    let content = fs::read_to_string(ready_file).expect("ready-file must exist atomically");
    let parsed: serde_json::Value =
        serde_json::from_str(content.trim()).expect("ready-file must contain valid JSON");
    assert_eq!(&parsed, expected_ready);
    #[cfg(unix)]
    {
        let mode = fs::symlink_metadata(ready_file)
            .expect("stat ready-file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "ready-file must have mode 0600, got {mode:o}");
    }
}

#[cfg(unix)]
#[test]
fn uds_full_21_methods_permissions_stale_live_symlink_and_shutdown() {
    let tmp = ShortTempDir::new("uds");
    let sock_path = tmp.join("s.sock");
    let sock_str = sock_path.to_str().unwrap();
    assert!(
        sock_str.len() < 100,
        "UDS path {} must stay < 100 bytes for macOS sun_path",
        sock_str.len()
    );

    // 1. Refuse regular file at socket path (fail-closed, file preserved).
    let reg_path = tmp.join("reg.sock");
    fs::write(&reg_path, b"do-not-delete").unwrap();
    let out_reg = Command::new(guanxid_bin())
        .args(["--mock", "--socket", reg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out_reg.status.success(),
        "must refuse regular file at socket path"
    );
    assert_eq!(fs::read(&reg_path).unwrap(), b"do-not-delete");

    // 2. Refuse symlink at socket path (fail-closed, symlink & target preserved).
    let sym_target = tmp.join("target.txt");
    fs::write(&sym_target, b"safe").unwrap();
    let sym_path = tmp.join("sym.sock");
    std::os::unix::fs::symlink(&sym_target, &sym_path).unwrap();
    let out_sym = Command::new(guanxid_bin())
        .args(["--mock", "--socket", sym_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out_sym.status.success(),
        "must refuse symlink at socket path"
    );
    assert_eq!(fs::read(&sym_target).unwrap(), b"safe");

    // 3. Create stale socket on disk -> guanxid MUST detect ConnectionRefused, clean it, and bind.
    create_stale_socket(&sock_path);

    let ready_path = tmp.join("ready.json");
    let daemon = RunningDaemon::spawn(
        &[
            "--mock",
            "--socket",
            sock_str,
            "--ready-file",
            ready_path.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(daemon.ready["transport"], "unix");
    assert_eq!(daemon.ready["endpoint"], sock_str);
    verify_ready_file_matches(&ready_path, &daemon.ready);

    // Verify 0600 permissions on created UDS and its sibling flock lock file (F-61).
    let sock_mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        sock_mode, 0o600,
        "UDS socket must be created atomically with mode 0600, got {sock_mode:o}"
    );
    let lock_mode = fs::symlink_metadata(tmp.join(".s.sock.lock"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        lock_mode, 0o600,
        "UDS lock file must have mode 0600, got {lock_mode:o}"
    );

    // 4. Second daemon on same live socket MUST fail closed without disturbing the first.
    let out_live = Command::new(guanxid_bin())
        .args(["--mock", "--socket", sock_str])
        .output()
        .unwrap();
    assert!(
        !out_live.status.success(),
        "must fail closed on live UDS socket"
    );

    // 5. Exercise ALL 21 RpcMethod variants over the live UDS.
    let mut stream = UnixStream::connect(&sock_path).expect("connect to UDS");
    stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();

    let mut called: BTreeSet<&'static str> = BTreeSet::new();
    let mut rpc_latencies_us: Vec<u128> = Vec::new();
    let mut next_id = 1u64;
    let mut call = |stream: &mut UnixStream,
                    method: RpcMethod,
                    params: Option<serde_json::Value>|
     -> serde_json::Value {
        called.insert(method.as_str());
        let id = next_id;
        next_id += 1;
        let t0 = Instant::now();
        let resp = rpc_call(stream, id, method.as_str(), params);
        rpc_latencies_us.push(t0.elapsed().as_micros());
        resp
    };

    // 1) system.health
    let r = call(&mut stream, RpcMethod::SystemHealth, None);
    assert_eq!(r["result"]["ok"], true);
    assert_eq!(r["result"]["mock_mode"], true);
    assert_eq!(r["result"]["contract_version"], CONTRACT_VERSION);
    assert_eq!(r["result"]["schema_namespace"], SCHEMA_NAMESPACE);
    assert_eq!(r["result"]["governor_paused"], false);

    // 2) system.version
    let r = call(
        &mut stream,
        RpcMethod::SystemVersion,
        Some(serde_json::json!({})),
    );
    assert_eq!(r["result"]["contract_version"], CONTRACT_VERSION);
    assert_eq!(
        r["result"]["ports"].as_array().unwrap().len(),
        CONTRACT_PORTS.len()
    );

    // 3) policy.mint_subgrant
    let r = call(
        &mut stream,
        RpcMethod::PolicyMintSubgrant,
        Some(serde_json::json!({
            "parent_grant_id": "root",
            "request": {
                "requested_grant_id": "sub-l2",
                "max_trust": "L2",
                "allowed_paths": ["/workspace/app"],
                "budget": {
                    "max_usd_micros": 100000,
                    "max_tokens": 50000,
                    "max_wall_time_ms": 60000,
                    "max_steps": 20
                }
            }
        })),
    );
    assert_eq!(r["result"]["grant_id"], "sub-l2");

    // 4) policy.evaluate (valid L2 worktree under taint + L4 SecUI)
    let r = call(
        &mut stream,
        RpcMethod::PolicyEvaluate,
        Some(serde_json::json!({
            "action_id": "act-taint-ok",
            "task_id": "task-uds-1",
            "action_class": "reversible_worktree",
            "required_trust": "L2",
            "target_resource": "/workspace/app/src/main.rs",
            "context": {
                "grant_id": "sub-l2",
                "web_tainted": true,
                "egress_zone": "zero_egress",
                "worktree_path": "/workspace/app",
                "canonical_target_path": "/workspace/app/src/main.rs"
            },
            "action_sha256": "deadbeef"
        })),
    );
    assert_eq!(r["result"]["effect"], "allow");
    assert_eq!(r["result"]["reason_code"], "WEB_TAINT_L2_WORKTREE_ALLOW");

    let r_l4 = call(
        &mut stream,
        RpcMethod::PolicyEvaluate,
        Some(serde_json::json!({
            "action_id": "act-l4",
            "task_id": "task-uds-1",
            "action_class": "critical_biometric",
            "required_trust": "L4",
            "target_resource": "policy/update",
            "context": { "egress_zone": "local_only" },
            "action_sha256": "cafebabe"
        })),
    );
    assert_eq!(r_l4["result"]["effect"], "require_sec_ui_approval");

    // 5) vault.resolve_ref
    let r = call(
        &mut stream,
        RpcMethod::VaultResolveRef,
        Some(serde_json::json!({
            "vault_ref": "vault://github/pat_main",
            "requested_mode": "reverse_proxy_oauth2",
            "target_host": "api.github.com",
            "target_origin": "https://api.github.com"
        })),
    );
    assert_eq!(r["result"]["handle_id"], "mock_handle_1");
    assert_eq!(r["result"]["redacted_hint"], "vault-mock:***");

    // 6) task.create
    let r = call(
        &mut stream,
        RpcMethod::TaskCreate,
        Some(serde_json::json!({
            "task_id": "task-uds-1",
            "goal": "Exercise all 21 methods",
            "acceptance_criteria": ["c1", "c2"],
            "budget": {
                "max_usd_micros": 100000,
                "max_tokens": 10000,
                "max_wall_time_ms": 60000,
                "max_steps": 10
            },
            "locality": "migratable",
            "lease_scope": "LocalSingleNode"
        })),
    );
    assert_eq!(r["result"]["state"], "pending");
    assert_eq!(r["result"]["fencing_epoch"], 1);

    // 7) task.acquire_lease (FleetLinearizable CAS 1 -> 2)
    let r = call(
        &mut stream,
        RpcMethod::TaskAcquireLease,
        Some(serde_json::json!({
            "task_id": "task-uds-1",
            "scope": "FleetLinearizable",
            "expected_epoch": 1
        })),
    );
    assert_eq!(r["result"]["fencing_epoch"], 2);

    // 8) task.append_journal
    let r = call(
        &mut stream,
        RpcMethod::TaskAppendJournal,
        Some(serde_json::json!({
            "entry_id": "j-0",
            "task_id": "task-uds-1",
            "step_index": 0,
            "fencing_epoch": 2,
            "actor_role": "verifier",
            "summary": "Verified c1",
            "artifacts": ["artifact://1"],
            "verdict": {
                "outcome": "pass",
                "reason": "all good",
                "checks_passed": ["c1"],
                "checks_failed": [],
                "evidence_refs": ["evidence://1"]
            },
            "timestamp_ms": 1734437201000u64
        })),
    );
    assert_eq!(r["result"]["step_index"], 0);

    // 9) task.get_handoff
    let r = call(
        &mut stream,
        RpcMethod::TaskGetHandoff,
        Some(serde_json::json!({ "task_id": "task-uds-1" })),
    );
    assert_eq!(r["result"]["from_cycle"], 1);
    assert_eq!(r["result"]["to_cycle"], 2);
    assert_eq!(r["result"]["open_requirements"], serde_json::json!(["c2"]));

    // 10) memory.put (T2_PROPOSED quarantined)
    let r = call(
        &mut stream,
        RpcMethod::MemoryPut,
        Some(serde_json::json!({
            "memory_id": "mem-uds-1",
            "tier": "T2_PROPOSED",
            "decay_class": "semantic",
            "content": "User likes deterministic tests",
            "confidence": 0.9,
            "created_at_ms": 1734437202000u64
        })),
    );
    assert_eq!(r["result"]["quarantined"], true);

    // 11) memory.query_prompt (0 T2_PROPOSED visible)
    let r = call(
        &mut stream,
        RpcMethod::MemoryQueryPrompt,
        Some(serde_json::json!({ "query": "deterministic", "limit": 10 })),
    );
    assert_eq!(r["result"]["entries"].as_array().unwrap().len(), 0);

    // 12) memory.confirm_t2
    let r = call(
        &mut stream,
        RpcMethod::MemoryConfirmT2,
        Some(serde_json::json!({
            "memory_id": "mem-uds-1",
            "confirmed_by": "owner-local"
        })),
    );
    assert_eq!(r["result"]["tier"], "T2_CONFIRMED");

    let r_after = call(
        &mut stream,
        RpcMethod::MemoryQueryPrompt,
        Some(serde_json::json!({ "query": "DETERMINISTIC", "limit": 10 })),
    );
    assert_eq!(r_after["result"]["entries"].as_array().unwrap().len(), 1);

    // 13) capability.list
    let r = call(&mut stream, RpcMethod::CapabilityList, None);
    assert!(r["result"]["capabilities"].as_array().unwrap().len() >= 2);

    // 14) capability.invoke
    let r = call(
        &mut stream,
        RpcMethod::CapabilityInvoke,
        Some(serde_json::json!({
            "kind": "typed_invoke",
            "capability_id": "mock.echo",
            "payload": { "hello": "world" }
        })),
    );
    assert_eq!(r["result"]["ok"], true);
    assert_eq!(r["result"]["output"]["echo"]["hello"], "world");

    // 15) governor.snapshot
    let r = call(&mut stream, RpcMethod::GovernorSnapshot, None);
    assert_eq!(r["result"]["governor_paused"], false);
    assert_eq!(r["result"]["active_workers"], 1);

    // 16) governor.pause_all
    let r = call(
        &mut stream,
        RpcMethod::GovernorPauseAll,
        Some(serde_json::json!({
            "reason": "e2e check",
            "requested_by": "test",
            "unload_vram": true,
            "issued_at_ms": 1734437205000u64
        })),
    );
    assert_eq!(r["result"]["paused"], true);
    assert_eq!(r["result"]["active_leases_parked"], 1);
    let pause_gate_ms = r["result"]["gate_latency_ms"].as_u64().unwrap();

    // 17) governor.resume
    let r = call(&mut stream, RpcMethod::GovernorResume, None);
    assert_eq!(r["result"]["paused"], false);

    // 18) mesh.revoke_peer
    let r = call(
        &mut stream,
        RpcMethod::MeshRevokePeer,
        Some(serde_json::json!({
            "peer_endpoint_id": "peer-guest-1",
            "reason": "chaos c6 test",
            "issued_at_ms": 1734437206000u64
        })),
    );
    assert_eq!(r["result"]["revoked"], true);

    // 19) agui.poll_events
    let r = call(
        &mut stream,
        RpcMethod::AgUiPollEvents,
        Some(serde_json::json!({ "since_seq": 0, "limit": 100 })),
    );
    let events = r["result"]["events"].as_array().unwrap();
    assert!(events.len() >= 5);
    assert_eq!(events[0]["seq"], 1);
    assert_eq!(
        events[0]["event"]["event_type"],
        "structured_panel_rendered"
    );

    // 20) agui.submit_panel_action
    let r = call(
        &mut stream,
        RpcMethod::AgUiSubmitPanelAction,
        Some(serde_json::json!({
            "panel_id": "panel-mock-welcome",
            "action_id": "pause_all",
            "form_values": {},
            "submitted_at_ms": 1734437207000u64
        })),
    );
    assert_eq!(r["result"]["accepted"], true);

    // 21) system.shutdown
    let r = call(
        &mut stream,
        RpcMethod::SystemShutdown,
        Some(serde_json::json!({ "reason": "uds test complete" })),
    );
    assert_eq!(r["result"]["shutting_down"], true);
    drop(stream);

    assert_eq!(
        called.len(),
        RpcMethod::ALL.len(),
        "must invoke all 21 RpcMethod variants"
    );

    let startup_ms = daemon.startup_ms;
    let (status, shutdown_ms) = daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(
        status.code(),
        Some(0),
        "daemon must exit 0 on system.shutdown"
    );
    assert!(
        fs::symlink_metadata(&sock_path).is_err(),
        "UDS file must be deleted by RAII Drop upon clean shutdown"
    );

    rpc_latencies_us.sort_unstable();
    let p95_us = rpc_latencies_us[(rpc_latencies_us.len() * 95) / 100];
    eprintln!(
        "[SLA metrics · UDS] startup={}ms, rpc_p95={}us, pause_gate={}ms, shutdown={}ms",
        startup_ms, p95_us, pause_gate_ms, shutdown_ms
    );
}

#[test]
fn tcp_loopback_ephemeral_port_5_concurrent_clients_and_graceful_shutdown() {
    let tmp = ShortTempDir::new("tcp");
    let ready_path = tmp.join("ready.json");
    let daemon = RunningDaemon::spawn(
        &[
            "--mock",
            "--tcp",
            "127.0.0.1:0",
            "--ready-file",
            ready_path.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(daemon.ready["transport"], "tcp");
    verify_ready_file_matches(&ready_path, &daemon.ready);

    let endpoint = daemon.ready["endpoint"]
        .as_str()
        .expect("tcp endpoint string");
    let addr: SocketAddr = endpoint.parse().expect("valid SocketAddr in ready-JSON");
    assert!(addr.ip().is_loopback());
    assert_ne!(
        addr.port(),
        0,
        "ephemeral :0 must resolve to a real non-zero port"
    );

    // 5 concurrent clients executing independent requests simultaneously.
    let mut handles = Vec::new();
    for worker in 0..5u64 {
        handles.push(thread::spawn(move || {
            let mut stream = TcpStream::connect_timeout(&addr, CI_TIMEOUT).expect("tcp connect");
            stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();

            let h = rpc_call(&mut stream, worker * 10 + 1, "system.health", None);
            assert_eq!(h["result"]["ok"], true);

            let task_id = format!("task-conc-{worker}");
            let created = rpc_call(
                &mut stream,
                worker * 10 + 2,
                "task.create",
                Some(serde_json::json!({
                    "task_id": task_id,
                    "goal": "Concurrent client test",
                    "budget": {
                        "max_usd_micros": 10000,
                        "max_tokens": 1000,
                        "max_wall_time_ms": 10000,
                        "max_steps": 5
                    },
                    "locality": "local_bound",
                    "lease_scope": "LocalSingleNode"
                })),
            );
            assert_eq!(created["result"]["spec"]["task_id"], task_id);

            let journal = rpc_call(
                &mut stream,
                worker * 10 + 3,
                "task.append_journal",
                Some(serde_json::json!({
                    "entry_id": format!("e-{worker}-0"),
                    "task_id": task_id,
                    "step_index": 0,
                    "fencing_epoch": 1,
                    "actor_role": "executor",
                    "summary": format!("Step from worker {worker}"),
                    "timestamp_ms": 1734437200000u64
                })),
            );
            assert_eq!(journal["result"]["step_index"], 0);

            let caps = rpc_call(&mut stream, worker * 10 + 4, "capability.list", None);
            assert!(caps["result"]["capabilities"].as_array().unwrap().len() >= 2);
        }));
    }
    for h in handles {
        h.join().expect("concurrent TCP client thread succeeded");
    }

    #[cfg(unix)]
    {
        let startup_ms = daemon.startup_ms;
        daemon.send_signal(libc::SIGTERM);
        let (status, shutdown_ms) = daemon.wait_exit(CI_TIMEOUT);
        assert_eq!(status.code(), Some(0), "SIGTERM must trigger clean exit 0");
        eprintln!(
            "[SLA metrics · TCP] startup={}ms, sigterm_shutdown={}ms, port={}",
            startup_ms,
            shutdown_ms,
            addr.port()
        );
    }
    #[cfg(not(unix))]
    {
        let startup_ms = daemon.startup_ms;
        let mut stream = TcpStream::connect_timeout(&addr, CI_TIMEOUT).unwrap();
        let ack = rpc_call(&mut stream, 999, "system.shutdown", None);
        assert_eq!(ack["result"]["shutting_down"], true);
        let (status, shutdown_ms) = daemon.wait_exit(CI_TIMEOUT);
        assert_eq!(status.code(), Some(0));
        eprintln!(
            "[SLA metrics · TCP] startup={}ms, shutdown={}ms, port={}",
            startup_ms,
            shutdown_ms,
            addr.port()
        );
    }
}

#[test]
fn stdio_default_transport_roundtrip_eof_and_sigint_with_open_stdin() {
    // 1. Default transport (--mock without explicit --stdio): request/response + clean EOF -> exit 0.
    let mut daemon = RunningDaemon::spawn(&["--mock"], true);
    assert_eq!(daemon.ready["transport"], "stdio");
    assert_eq!(daemon.ready["endpoint"], "stdio");

    let mut stdin = daemon.take_stdin();
    let stdout = daemon.take_stdout();
    let mut out_reader = BufReader::new(stdout);

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    out_reader.read_line(&mut line).unwrap();
    let resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["mock_mode"], true);

    // Close stdin (EOF) -> clean exit 0.
    drop(stdin);
    let (status, eof_ms) = daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(status.code(), Some(0), "stdio EOF must exit 0");
    eprintln!("[SLA metrics · stdio EOF] exit={}ms", eof_ms);

    // 2. Oversized frame (> 1 MiB) over --stdio -> -32600 with "id": null and clean exit 0.
    {
        let mut daemon_big = RunningDaemon::spawn(&["--mock", "--stdio"], true);
        let mut stdin_big = daemon_big.take_stdin();
        let stdout_big = daemon_big.take_stdout();
        let writer = thread::spawn(move || {
            let mut oversized = vec![b'a'; MAX_FRAME_BYTES + 2];
            oversized[MAX_FRAME_BYTES + 1] = b'\n';
            let _ = stdin_big.write_all(&oversized);
            let _ = stdin_big.flush();
        });
        let mut out_reader_big = BufReader::new(stdout_big);
        let mut line_big = String::new();
        out_reader_big.read_line(&mut line_big).unwrap();
        let resp_big: serde_json::Value = serde_json::from_str(line_big.trim()).unwrap();
        assert_eq!(resp_big.get("id"), Some(&serde_json::Value::Null));
        assert_eq!(
            resp_big["error"]["code"],
            RpcErrorCode::INVALID_REQUEST.code()
        );
        let (status_big, _) = daemon_big.wait_exit(CI_TIMEOUT);
        let _ = writer.join();
        assert_eq!(
            status_big.code(),
            Some(0),
            "stdio oversized frame must reply -32600 and exit 0"
        );
    }

    // 3. Explicit --stdio + SIGINT while stdin remains OPEN -> exit 0 without hanging!
    #[cfg(unix)]
    {
        let mut daemon2 = RunningDaemon::spawn(&["--mock", "--stdio"], true);
        let mut stdin2 = daemon2.take_stdin();
        let stdout2 = daemon2.take_stdout();
        let mut out_reader2 = BufReader::new(stdout2);

        stdin2
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"system.version\"}\n")
            .unwrap();
        stdin2.flush().unwrap();
        let mut line2 = String::new();
        out_reader2.read_line(&mut line2).unwrap();
        let resp2: serde_json::Value = serde_json::from_str(line2.trim()).unwrap();
        assert_eq!(resp2["id"], "s1");

        // Keep `stdin2` explicitly OPEN across SIGINT!
        daemon2.send_signal(libc::SIGINT);
        let (status2, sigint_ms) = daemon2.wait_exit(CI_TIMEOUT);
        drop(stdin2);
        assert_eq!(
            status2.code(),
            Some(0),
            "SIGINT with open stdin must exit 0 without deadlock"
        );
        eprintln!(
            "[SLA metrics · stdio SIGINT open-stdin] shutdown={}ms",
            sigint_ms
        );

        // 4. Explicit --stdio + large unread mock.echo response filling stdout pipe + SIGINT
        //    while parent keeps BOTH stdin and stdout open without reading -> MUST exit 0 promptly!
        let mut daemon3 = RunningDaemon::spawn(&["--mock", "--stdio"], true);
        let mut stdin3 = daemon3.take_stdin();
        let stdout3 = daemon3.take_stdout();

        // Two 256 KiB mock.echo requests exceed the 64 KiB OS pipe buffer:
        // completing stdin3.write_all proves the daemon read request #1 past the stdin pipe,
        // dispatched mock.echo, and is blocked writing its 256 KiB response to unread stdout3.
        let large_blob = "X".repeat(256 * 1024);
        let req1 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "capability.invoke",
            "params": {
                "kind": "typed_invoke",
                "capability_id": "mock.echo",
                "payload": { "blob": large_blob }
            }
        });
        let req2 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "capability.invoke",
            "params": {
                "kind": "typed_invoke",
                "capability_id": "mock.echo",
                "payload": { "blob": large_blob }
            }
        });
        let mut batch_wire = serde_json::to_vec(&req1).unwrap();
        batch_wire.push(b'\n');
        batch_wire.extend_from_slice(&serde_json::to_vec(&req2).unwrap());
        batch_wire.push(b'\n');

        stdin3.write_all(&batch_wire).unwrap();
        stdin3.flush().unwrap();

        // Wait via kernel poll(POLLIN) on stdout3 WITHOUT reading a single byte so we are
        // kernel-guaranteed that guanxid dequeued req1, dispatched mock.echo, filled the 64 KiB
        // unread stdout pipe buffer, and is actively blocked in write(fd, ~262 KiB).
        let poll_deadline = Instant::now() + CI_TIMEOUT;
        loop {
            let remaining_ms = poll_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as libc::c_int;
            assert!(
                remaining_ms > 0,
                "timed out waiting for POLLIN on unread stdout3 before sending SIGINT"
            );
            let mut pfd = libc::pollfd {
                fd: stdout3.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Valid pointer to a single `pollfd` with an owned live pipe fd.
            let rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if rc > 0 {
                assert_ne!(
                    pfd.revents & libc::POLLIN,
                    0,
                    "expected POLLIN on unread stdout3, got revents={:#x}",
                    pfd.revents
                );
                break;
            }
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("libc::poll on stdout3 failed: {err}");
            }
            panic!("libc::poll on stdout3 timed out without data");
        }

        // Keep BOTH `stdin3` and `stdout3` open and completely unread across SIGINT!
        daemon3.send_signal(libc::SIGINT);
        let (status3, full_stdout_ms) = daemon3.wait_exit(CI_TIMEOUT);
        drop(stdin3);
        drop(stdout3);
        assert_eq!(
            status3.code(),
            Some(0),
            "SIGINT with full unread stdout pipe must exit 0 promptly without hanging"
        );
        eprintln!(
            "[SLA metrics · stdio SIGINT full-stdout] shutdown={}ms",
            full_stdout_ms
        );
    }
}

#[cfg(unix)]
#[test]
fn uds_ready_file_rejects_same_path_aliases_and_existing_socket() {
    let tmp = ShortTempDir::new("rf");
    let sock_path = tmp.join("s.sock");
    let sock_str = sock_path.to_str().unwrap();

    // 1. Exact same path in --socket and --ready-file -> fail without printing `ready`.
    let out_same = Command::new(guanxid_bin())
        .args(["--mock", "--socket", sock_str, "--ready-file", sock_str])
        .output()
        .unwrap();
    assert!(
        !out_same.status.success(),
        "identical --socket and --ready-file must fail"
    );
    let stderr_same = String::from_utf8_lossy(&out_same.stderr);
    assert!(
        !stderr_same.contains("\"status\":\"ready\""),
        "must not emit ready JSON when --ready-file matches --socket: {stderr_same}"
    );
    assert!(
        fs::symlink_metadata(&sock_path).is_err(),
        "socket must not be created when --ready-file matches --socket"
    );

    // 2. Relative vs absolute spelling of the same path -> fail without printing `ready`.
    let out_rel_abs = Command::new(guanxid_bin())
        .current_dir(&tmp.path)
        .args(["--mock", "--socket", "s.sock", "--ready-file", sock_str])
        .output()
        .unwrap();
    assert!(
        !out_rel_abs.status.success(),
        "relative --socket and absolute --ready-file for the same path must fail"
    );
    assert!(
        !String::from_utf8_lossy(&out_rel_abs.stderr).contains("\"status\":\"ready\""),
        "must not emit ready JSON on aliased --socket / --ready-file"
    );

    let dot_sock = format!("{}/./s.sock", tmp.path.display());
    let out_dot = Command::new(guanxid_bin())
        .args(["--mock", "--socket", &dot_sock, "--ready-file", sock_str])
        .output()
        .unwrap();
    assert!(
        !out_dot.status.success(),
        "dot-normalized alias of --socket and --ready-file must fail"
    );
    assert!(
        !String::from_utf8_lossy(&out_dot.stderr).contains("\"status\":\"ready\""),
        "must not emit ready JSON on dot-aliased --socket / --ready-file"
    );

    // 3. Existing live separate socket at --ready-file target -> fail without `ready`,
    //    leaving the existing live socket untouched and reachable.
    let live_sock = tmp.join("live.sock");
    let live_str = live_sock.to_str().unwrap();
    let live_daemon = RunningDaemon::spawn(&["--mock", "--socket", live_str], false);

    let other_sock = tmp.join("other.sock");
    let out_uds_clash = Command::new(guanxid_bin())
        .args([
            "--mock",
            "--socket",
            other_sock.to_str().unwrap(),
            "--ready-file",
            live_str,
        ])
        .output()
        .unwrap();
    assert!(
        !out_uds_clash.status.success(),
        "must refuse to publish --ready-file over an existing live Unix socket"
    );
    assert!(
        !String::from_utf8_lossy(&out_uds_clash.stderr).contains("\"status\":\"ready\""),
        "must not emit ready JSON when --ready-file targets an existing socket"
    );

    let out_tcp_clash = Command::new(guanxid_bin())
        .args(["--mock", "--tcp", "127.0.0.1:0", "--ready-file", live_str])
        .output()
        .unwrap();
    assert!(
        !out_tcp_clash.status.success(),
        "TCP daemon must refuse to publish --ready-file over an existing live Unix socket"
    );
    assert!(
        !String::from_utf8_lossy(&out_tcp_clash.stderr).contains("\"status\":\"ready\""),
        "TCP daemon must not emit ready JSON when --ready-file targets an existing socket"
    );

    // Verify existing live socket is still healthy and shuts down cleanly.
    let mut stream =
        UnixStream::connect(&live_sock).expect("existing live socket must stay reachable");
    stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();
    let health = rpc_call(&mut stream, 1, "system.health", None);
    assert_eq!(health["result"]["ok"], true);
    let sd = rpc_call(&mut stream, 2, "system.shutdown", None);
    assert_eq!(sd["result"]["shutting_down"], true);
    drop(stream);

    let (status, _) = live_daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(status.code(), Some(0));
    assert!(fs::symlink_metadata(&live_sock).is_err());
}

#[cfg(unix)]
#[test]
fn uds_concurrent_stale_socket_startup_serializes_cleanly() {
    struct ChildGuard(Option<Child>);
    impl ChildGuard {
        fn wait_exit(mut self) -> ExitStatus {
            let child = self.0.take().expect("child present");
            wait_child_with_timeout(child, CI_TIMEOUT).0
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                if let Ok(None) = c.try_wait() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
    }

    let tmp = ShortTempDir::new("race");

    for round in 0..5u32 {
        let sock_path = tmp.join(&format!("r{round}.sock"));
        let sock_str = sock_path.to_str().unwrap().to_owned();

        // Create a stale socket on disk and verify ConnectionRefused before starting the race.
        create_stale_socket(&sock_path);

        let barrier = Arc::new(Barrier::new(2));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let b = Arc::clone(&barrier);
            let s = sock_str.clone();
            workers.push(thread::spawn(move || {
                b.wait();
                let mut child = Command::new(guanxid_bin())
                    .args(["--mock", "--socket", &s])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn racing guanxid");

                let stderr = child.stderr.take().expect("stderr piped");
                let guard = ChildGuard(Some(child));
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    let mut reader = BufReader::new(stderr);
                    let mut line = String::new();
                    let res = reader.read_line(&mut line).map(|n| (n, line));
                    let _ = tx.send(res);
                    let mut sink = Vec::new();
                    let _ = reader.read_to_end(&mut sink);
                });

                let first_line = match rx.recv_timeout(CI_TIMEOUT) {
                    Ok(Ok((_, l))) => l,
                    other => {
                        drop(guard);
                        panic!("round {round}: unexpected stderr read {other:?}");
                    }
                };

                let is_ready = serde_json::from_str::<serde_json::Value>(first_line.trim())
                    .ok()
                    .is_some_and(|v| v["status"] == "ready");

                (guard, is_ready, first_line)
            }));
        }

        let mut winners = Vec::new();
        let mut losers = Vec::new();
        let mut diag_lines = Vec::new();
        for (idx, h) in workers.into_iter().enumerate() {
            let (guard, is_ready, first_line) = h.join().expect("worker thread joined");
            diag_lines.push(format!(
                "daemon[{idx}] ready={is_ready}: {:?}",
                first_line.trim().chars().take(256).collect::<String>()
            ));
            if is_ready {
                winners.push(guard);
            } else {
                losers.push((guard, first_line));
            }
        }
        let diag = diag_lines.join("; ");

        assert_eq!(
            winners.len(),
            1,
            "round {round}: expected exactly 1 winning daemon, got {} winners and {} losers ({diag})",
            winners.len(),
            losers.len()
        );
        assert_eq!(
            losers.len(),
            1,
            "round {round}: expected exactly 1 losing daemon ({diag})"
        );

        // Wait for the losing process to exit completely and verify non-zero exit without `ready`.
        let (loser, loser_line) = losers.pop().unwrap();
        let loser_status = loser.wait_exit();
        assert!(
            !loser_status.success(),
            "round {round}: losing daemon must exit with error, got {loser_status:?}"
        );
        assert!(
            !loser_line.contains("\"status\":\"ready\""),
            "round {round}: losing daemon must not emit ready JSON"
        );

        // After loser has completely exited, verify the winning daemon's socket is alive & healthy!
        let winner = winners.pop().unwrap();
        let mut stream = UnixStream::connect(&sock_path).unwrap_or_else(|e| {
            panic!("round {round}: winning socket unreachable after loser exit: {e}")
        });
        stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();
        let health = rpc_call(&mut stream, 1, "system.health", None);
        assert_eq!(health["result"]["ok"], true);
        let sd = rpc_call(&mut stream, 2, "system.shutdown", None);
        assert_eq!(sd["result"]["shutting_down"], true);
        drop(stream);

        let win_status = winner.wait_exit();
        assert_eq!(win_status.code(), Some(0));
        assert!(
            fs::symlink_metadata(&sock_path).is_err(),
            "round {round}: winning socket must be removed on clean shutdown"
        );
    }
}

#[test]
fn negative_cli_protocol_oversized_frame_and_domain_error_codes() {
    // 1. CLI negative & metadata cases.
    let help = Command::new(guanxid_bin()).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let ver = Command::new(guanxid_bin())
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(ver.status.code(), Some(0));

    for bad_args in [
        vec![],
        vec!["--stdio"],
        vec!["--mock", "--stdio", "--tcp", "127.0.0.1:0"],
        vec!["--mock", "--tcp", "0.0.0.0:0"],
        vec!["--mock", "--socket", ""],
        vec!["--mock", "--ready-file", ""],
        vec!["--mock", "--no-such-flag"],
    ] {
        let out = Command::new(guanxid_bin())
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for args {bad_args:?}, got {:?}",
            out.status.code()
        );
    }

    // 2. Live server negative protocol & domain cases on loopback TCP :0.
    let daemon = RunningDaemon::spawn(&["--mock", "--tcp", "127.0.0.1:0"], false);
    let addr: SocketAddr = daemon.ready["endpoint"].as_str().unwrap().parse().unwrap();

    let mut stream = TcpStream::connect_timeout(&addr, CI_TIMEOUT).unwrap();
    stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();

    // Parse errors (-32700, id: null): empty line, broken JSON, invalid UTF-8.
    for raw in [
        b"\n".as_slice(),
        b"{bad json\n".as_slice(),
        &[0xff, 0xfe, b'\n'],
    ] {
        let resp = send_raw_line(&mut stream, raw);
        assert_eq!(resp.get("id"), Some(&serde_json::Value::Null));
        assert_eq!(resp["error"]["code"], RpcErrorCode::PARSE_ERROR.code());
    }

    // Batch array -> -32600, id: null.
    let batch = send_raw_line(
        &mut stream,
        b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}]\n",
    );
    assert_eq!(batch.get("id"), Some(&serde_json::Value::Null));
    assert_eq!(batch["error"]["code"], RpcErrorCode::INVALID_REQUEST.code());

    // Unknown method -> -32601 preserving id.
    let unk = rpc_call(&mut stream, 100, "nonexistent.method", None);
    assert_eq!(unk["error"]["code"], RpcErrorCode::METHOD_NOT_FOUND.code());

    // Invalid params -> -32602 preserving id.
    let bad_p = rpc_call(&mut stream, 101, "task.create", Some(serde_json::json!({})));
    assert_eq!(bad_p["error"]["code"], RpcErrorCode::INVALID_PARAMS.code());

    // Oversized frame (> 1 MiB) on separate connection -> -32600, id: null, server stays healthy.
    {
        let mut big_stream = TcpStream::connect_timeout(&addr, CI_TIMEOUT).unwrap();
        big_stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
        big_stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();
        let mut oversized = vec![b'x'; MAX_FRAME_BYTES + 2];
        oversized[MAX_FRAME_BYTES + 1] = b'\n';
        let _ = big_stream.write_all(&oversized);
        let _ = big_stream.flush();
        let mut reader = BufReader::new(big_stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(resp.get("id"), Some(&serde_json::Value::Null));
        assert_eq!(resp["error"]["code"], RpcErrorCode::INVALID_REQUEST.code());
    }

    // L1 -> L4 subgrant escalation -> -32001 POLICY_DENIED.
    let mint_l1 = rpc_call(
        &mut stream,
        102,
        "policy.mint_subgrant",
        Some(serde_json::json!({
            "parent_grant_id": "root",
            "request": {
                "requested_grant_id": "g-l1",
                "max_trust": "L1",
                "allowed_paths": ["/workspace"],
                "budget": {
                    "max_usd_micros": 1000,
                    "max_tokens": 1000,
                    "max_wall_time_ms": 1000,
                    "max_steps": 5
                }
            }
        })),
    );
    assert_eq!(mint_l1["result"]["max_trust"], "L1");

    let escalate = rpc_call(
        &mut stream,
        103,
        "policy.mint_subgrant",
        Some(serde_json::json!({
            "parent_grant_id": "g-l1",
            "request": {
                "requested_grant_id": "g-l4-illegal",
                "max_trust": "L4",
                "allowed_paths": ["/workspace"],
                "budget": {
                    "max_usd_micros": 500,
                    "max_tokens": 500,
                    "max_wall_time_ms": 500,
                    "max_steps": 2
                }
            }
        })),
    );
    assert_eq!(
        escalate["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );

    // Direct T2_CONFIRMED insert -> -32001 POLICY_DENIED.
    let direct_t2 = rpc_call(
        &mut stream,
        104,
        "memory.put",
        Some(serde_json::json!({
            "memory_id": "mem-illegal",
            "tier": "T2_CONFIRMED",
            "decay_class": "semantic",
            "content": "bypass",
            "confidence": 0.9,
            "created_at_ms": 1734437200000u64
        })),
    );
    assert_eq!(
        direct_t2["error"]["code"],
        RpcErrorCode::POLICY_DENIED.code()
    );

    // T2_PROPOSED quarantine -> invisible in query_prompt.
    let put_t2 = rpc_call(
        &mut stream,
        105,
        "memory.put",
        Some(serde_json::json!({
            "memory_id": "mem-quar",
            "tier": "T2_PROPOSED",
            "decay_class": "episodic",
            "content": "unverified preference",
            "confidence": 0.5,
            "created_at_ms": 1734437200000u64
        })),
    );
    assert_eq!(put_t2["result"]["quarantined"], true);
    let q_t2 = rpc_call(
        &mut stream,
        106,
        "memory.query_prompt",
        Some(serde_json::json!({ "query": "unverified" })),
    );
    assert!(q_t2["result"]["entries"].as_array().unwrap().is_empty());

    // INVALID_VAULT_REF (-32004).
    let bad_vault = rpc_call(
        &mut stream,
        107,
        "vault.resolve_ref",
        Some(serde_json::json!({
            "vault_ref": "vault://../../etc/passwd",
            "requested_mode": "reverse_proxy_oauth2"
        })),
    );
    assert_eq!(
        bad_vault["error"]["code"],
        RpcErrorCode::INVALID_VAULT_REF.code()
    );

    // BANK_CARD_DENY: -32005 on vault & capability.invoke + PolicyDecision::Deny on policy.evaluate.
    let card_vault = rpc_call(
        &mut stream,
        108,
        "vault.resolve_ref",
        Some(serde_json::json!({
            "vault_ref": "vault://payments/card_pan",
            "requested_mode": "reverse_proxy_oauth2"
        })),
    );
    assert_eq!(
        card_vault["error"]["code"],
        RpcErrorCode::BANK_CARD_DENY.code()
    );

    let card_cap = rpc_call(
        &mut stream,
        109,
        "capability.invoke",
        Some(serde_json::json!({
            "kind": "typed_invoke",
            "capability_id": "mock.browser.input",
            "payload": { "text": "4111 1111 1111 1111" }
        })),
    );
    assert_eq!(
        card_cap["error"]["code"],
        RpcErrorCode::BANK_CARD_DENY.code()
    );

    let card_pol = rpc_call(
        &mut stream,
        110,
        "policy.evaluate",
        Some(serde_json::json!({
            "action_id": "act-card",
            "task_id": "task-neg",
            "action_class": "browser_input",
            "required_trust": "L2",
            "target_resource": "https://checkout.example.com",
            "context": {
                "egress_zone": "public_web",
                "input_field_hint": "cc-number",
                "input_text_preview": "4111-1111-1111-1111"
            },
            "action_sha256": "aaa"
        })),
    );
    assert_eq!(card_pol["result"]["effect"], "deny");
    assert_eq!(card_pol["result"]["reason_code"], BANK_CARD_DENY);

    // FENCING_CONFLICT (-32003) & NOT_FOUND (-32006).
    let nf = rpc_call(
        &mut stream,
        111,
        "task.get_handoff",
        Some(serde_json::json!({ "task_id": "does-not-exist" })),
    );
    assert_eq!(nf["error"]["code"], RpcErrorCode::NOT_FOUND.code());

    rpc_call(
        &mut stream,
        112,
        "task.create",
        Some(serde_json::json!({
            "task_id": "task-fence",
            "goal": "Fence test",
            "budget": {
                "max_usd_micros": 1000,
                "max_tokens": 1000,
                "max_wall_time_ms": 1000,
                "max_steps": 5
            },
            "locality": "migratable",
            "lease_scope": "FleetLinearizable"
        })),
    );
    let fence = rpc_call(
        &mut stream,
        113,
        "task.acquire_lease",
        Some(serde_json::json!({
            "task_id": "task-fence",
            "scope": "FleetLinearizable",
            "expected_epoch": 77
        })),
    );
    assert_eq!(
        fence["error"]["code"],
        RpcErrorCode::FENCING_CONFLICT.code()
    );
    assert_eq!(fence["error"]["data"]["current_epoch"], 1);

    // mesh.revoke_peer + verify PEER_REVOKED deny.
    rpc_call(
        &mut stream,
        114,
        "mesh.revoke_peer",
        Some(serde_json::json!({
            "peer_endpoint_id": "peer-evil",
            "reason": "revoked in negative test",
            "issued_at_ms": 1734437200000u64
        })),
    );
    let rev_eval = rpc_call(
        &mut stream,
        115,
        "policy.evaluate",
        Some(serde_json::json!({
            "action_id": "act-peer",
            "task_id": "task-fence",
            "action_class": "read_only",
            "required_trust": "L0",
            "target_resource": "/workspace/a",
            "context": {
                "egress_zone": "zero_egress",
                "peer_id": "peer-evil"
            },
            "action_sha256": "bbb"
        })),
    );
    assert_eq!(rev_eval["result"]["effect"], "deny");
    assert_eq!(rev_eval["result"]["reason_code"], "PEER_REVOKED");

    // GOVERNOR_PAUSED (-32002).
    rpc_call(
        &mut stream,
        116,
        "governor.pause_all",
        Some(serde_json::json!({
            "reason": "pause test",
            "requested_by": "test",
            "issued_at_ms": 1734437200000u64
        })),
    );
    let paused_task = rpc_call(
        &mut stream,
        117,
        "task.create",
        Some(serde_json::json!({
            "task_id": "task-while-paused",
            "goal": "Should fail",
            "budget": {
                "max_usd_micros": 1000,
                "max_tokens": 1000,
                "max_wall_time_ms": 1000,
                "max_steps": 5
            },
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode"
        })),
    );
    assert_eq!(
        paused_task["error"]["code"],
        RpcErrorCode::GOVERNOR_PAUSED.code()
    );

    // Shutdown cleanly even while paused.
    let sd = rpc_call(&mut stream, 118, "system.shutdown", None);
    assert_eq!(sd["result"]["shutting_down"], true);
    drop(stream);

    let (status, _) = daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn uds_lock_rejects_fifo_and_hardlink_and_sigterm_cleans_socket() {
    let tmp = ShortTempDir::new("lock");

    // 1. Reject FIFO at sibling lock path.
    let fifo_sock = tmp.join("fifo.sock");
    let fifo_lock = tmp.join(".fifo.sock.lock");
    let c_fifo = std::ffi::CString::new(fifo_lock.to_str().unwrap()).unwrap();
    // SAFETY: Valid NUL-terminated path pointing into owned temp directory.
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    let out_fifo = Command::new(guanxid_bin())
        .args(["--mock", "--socket", fifo_sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_fifo.status.success(), "must refuse FIFO lock file");

    // 2. Reject hardlinked sibling lock file.
    let hl_sock = tmp.join("hl.sock");
    let hl_lock = tmp.join(".hl.sock.lock");
    let hl_other = tmp.join("hl.other");
    fs::write(&hl_lock, b"").unwrap();
    fs::set_permissions(&hl_lock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&hl_lock, &hl_other).unwrap();
    let out_hl = Command::new(guanxid_bin())
        .args(["--mock", "--socket", hl_sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_hl.status.success(), "must refuse hardlinked lock file");

    // 3. SIGTERM on live UDS daemon exits 0 and removes the socket file.
    let term_sock = tmp.join("term.sock");
    let daemon = RunningDaemon::spawn(&["--mock", "--socket", term_sock.to_str().unwrap()], false);
    assert!(fs::symlink_metadata(&term_sock).is_ok());
    daemon.send_signal(libc::SIGTERM);
    let (status, _) = daemon.wait_exit(CI_TIMEOUT);
    assert_eq!(status.code(), Some(0));
    assert!(fs::symlink_metadata(&term_sock).is_err());
}

#[test]
fn tcp_ipv6_loopback_and_64_idle_connections_do_not_starve_health() {
    // 1. Optional IPv6 loopback check (skips gracefully if host lacks ::1).
    if std::net::TcpListener::bind("[::1]:0").is_ok() {
        let daemon_v6 = RunningDaemon::spawn(&["--mock", "--tcp", "[::1]:0"], false);
        let addr_v6: SocketAddr = daemon_v6.ready["endpoint"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(addr_v6.is_ipv6() && addr_v6.ip().is_loopback());
        let mut s = TcpStream::connect_timeout(&addr_v6, CI_TIMEOUT).unwrap();
        s.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
        assert_eq!(
            rpc_call(&mut s, 1, "system.health", None)["result"]["ok"],
            true
        );
        assert_eq!(
            rpc_call(&mut s, 2, "system.shutdown", None)["result"]["shutting_down"],
            true
        );
        drop(s);
        assert_eq!(daemon_v6.wait_exit(CI_TIMEOUT).0.code(), Some(0));
    }

    // 2. F-07: Saturating max_connections (64) with 0-byte idle TCP sockets MUST NOT lock out
    //    `system.health` or `system.shutdown`.
    let daemon = RunningDaemon::spawn(&["--mock", "--tcp", "127.0.0.1:0"], false);
    let addr: SocketAddr = daemon.ready["endpoint"].as_str().unwrap().parse().unwrap();

    let mut idle_sockets = Vec::with_capacity(64);
    for _ in 0..64 {
        let s = TcpStream::connect_timeout(&addr, CI_TIMEOUT).expect("open idle socket");
        idle_sockets.push(s);
    }

    let mut health_stream = TcpStream::connect_timeout(&addr, CI_TIMEOUT).expect("65th connect");
    health_stream.set_read_timeout(Some(CI_TIMEOUT)).unwrap();
    health_stream.set_write_timeout(Some(CI_TIMEOUT)).unwrap();
    let health = rpc_call(&mut health_stream, 1, "system.health", None);
    assert_eq!(health["result"]["ok"], true);

    // 3. Stalled unread response + SIGTERM still exits 0 promptly (F-59).
    #[cfg(unix)]
    {
        let mut stall = TcpStream::connect_timeout(&addr, CI_TIMEOUT).unwrap();
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "capability.invoke",
            "params": {
                "kind": "typed_invoke",
                "capability_id": "mock.echo",
                "payload": { "blob": "Q".repeat(256 * 1024) }
            }
        });
        let mut wire = serde_json::to_vec(&req).unwrap();
        wire.push(b'\n');
        let _ = stall.write_all(&wire);
        let _ = stall.flush();
        daemon.send_signal(libc::SIGTERM);
        let (status, _) = daemon.wait_exit(CI_TIMEOUT);
        drop(stall);
        drop(health_stream);
        drop(idle_sockets);
        assert_eq!(status.code(), Some(0));
    }
    #[cfg(not(unix))]
    {
        let _ = rpc_call(&mut health_stream, 2, "system.shutdown", None);
        drop(health_stream);
        drop(idle_sockets);
        assert_eq!(daemon.wait_exit(CI_TIMEOUT).0.code(), Some(0));
    }
}

#[test]
fn stdio_exact_max_frame_trailing_frame_and_shutdown() {
    let mut daemon = RunningDaemon::spawn(&["--mock", "--stdio"], true);
    let mut stdin = daemon.take_stdin();
    let stdout = daemon.take_stdout();
    let mut out_reader = BufReader::new(stdout);

    let prefix = r#"{"jsonrpc":"2.0","id":1,"method":"system.health"}"#;
    let mut exact = Vec::with_capacity(MAX_FRAME_BYTES);
    exact.extend_from_slice(prefix.as_bytes());
    exact.resize(MAX_FRAME_BYTES - 1, b' ');
    exact.push(b'\n');
    assert_eq!(exact.len(), MAX_FRAME_BYTES);

    stdin.write_all(&exact).unwrap();
    stdin.flush().unwrap();
    let mut line1 = String::new();
    out_reader.read_line(&mut line1).unwrap();
    let r1: serde_json::Value = serde_json::from_str(line1.trim()).unwrap();
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["ok"], true);

    // Trailing frame without newline followed by EOF.
    stdin
        .write_all(br#"{"jsonrpc":"2.0","id":2,"method":"system.shutdown"}"#)
        .unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut line2 = String::new();
    out_reader.read_line(&mut line2).unwrap();
    let r2: serde_json::Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"]["shutting_down"], true);
    assert_eq!(daemon.wait_exit(CI_TIMEOUT).0.code(), Some(0));
}

#[test]
fn short_temp_dir_parallel_creation_is_unique() {
    let handles: Vec<_> = (0..8)
        .map(|i| {
            thread::spawn(move || {
                let d = ShortTempDir::new(&format!("p{i}"));
                d.path.clone()
            })
        })
        .collect();
    let paths: std::collections::BTreeSet<PathBuf> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(paths.len(), 8);
}
