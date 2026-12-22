//! Transport, deadline, normalization, canonical `SUN_LEN`, and Unix permit isolation tests.

use std::io::{BufRead, Write};
use std::net::{Shutdown, SocketAddr};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{mpsc, Mutex};

use super::{read_one_line, spawn_scripted_tcp_server};
use crate::rpc_client::error::ClientError;
#[cfg(unix)]
use crate::rpc_client::framing::write_bounded_frame;
#[cfg(unix)]
use crate::rpc_client::transport::{
    normalize_raw_unix_path, resolve_canonical_unix_target, validate_canonical_sun_len,
    UnixConnectPermit, MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH, MAX_PENDING_CANONICALIZE,
    MAX_SUN_PATH_BYTES,
};
use crate::rpc_client::GuanxidRpcClient;

#[cfg(unix)]
static UNIX_TRACKER_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
fn lock_unix_tracker_tests() -> std::sync::MutexGuard<'static, ()> {
    match UNIX_TRACKER_TEST_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(unix)]
struct TempSockDir(PathBuf);

#[cfg(unix)]
impl TempSockDir {
    fn new(prefix: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        for attempt in 0..64u64 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut x = nanos
                ^ u64::from(pid).wrapping_mul(0xd1b5_4a32_d192_ed03)
                ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ attempt.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            // SplitMix64 finalizer for short non-predictable directory suffixes.
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let suffix = (x ^ (x >> 31)) as u32;
            let candidate = PathBuf::from(format!("/tmp/{prefix}-{pid:x}-{suffix:08x}"));
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => return Self(candidate),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp socket dir: {err}"),
            }
        }
        panic!("exhausted unique temp socket dir attempts for {prefix}");
    }
}

#[cfg(unix)]
impl Drop for TempSockDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rejects_non_loopback_tcp_before_opening_socket() {
    for raw in ["0.0.0.0:9000", "192.0.2.1:9000", "[::]:9000"] {
        let addr: SocketAddr = raw.parse().expect("valid SocketAddr");
        let err = GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(200))
            .expect_err("non-loopback address must be rejected");
        assert!(
            matches!(err, ClientError::InvalidConfig(_)),
            "expected InvalidConfig for {raw}, got {err:?}"
        );
    }
}

#[test]
fn rejects_zero_and_overflowing_timeout_before_opening_socket() {
    let addr: SocketAddr = "127.0.0.1:9".parse().expect("valid loopback addr");
    for bad_timeout in [Duration::ZERO, Duration::MAX] {
        let err = GuanxidRpcClient::connect_tcp(addr, bad_timeout)
            .expect_err("invalid TCP timeout must be rejected");
        assert!(matches!(err, ClientError::InvalidConfig(_)));

        #[cfg(unix)]
        {
            let err_unix = GuanxidRpcClient::connect_unix("/tmp/nonexistent-gx.sock", bad_timeout)
                .expect_err("invalid Unix timeout must be rejected");
            assert!(matches!(err_unix, ClientError::InvalidConfig(_)));
        }
    }
}

#[cfg(unix)]
#[test]
fn unix_normalize_raw_path_collapses_slashes_and_dot_but_preserves_parent() {
    assert_eq!(
        normalize_raw_unix_path(Path::new("/mnt/hung/./s.sock")),
        PathBuf::from("/mnt/hung/s.sock")
    );
    assert_eq!(
        normalize_raw_unix_path(Path::new("/mnt/hung//s.sock")),
        PathBuf::from("/mnt/hung/s.sock")
    );
    assert_eq!(
        normalize_raw_unix_path(Path::new("/mnt/hung/./sub//./s.sock")),
        PathBuf::from("/mnt/hung/sub/s.sock")
    );
    assert_eq!(
        normalize_raw_unix_path(Path::new("./s.sock")),
        PathBuf::from("s.sock")
    );
    assert_eq!(normalize_raw_unix_path(Path::new(".")), PathBuf::from("."));
    assert_eq!(normalize_raw_unix_path(Path::new("")), PathBuf::from(""));
    // `..` must NEVER be lexically collapsed across potential symlinks.
    assert_eq!(
        normalize_raw_unix_path(Path::new("/mnt/hung/a/../s.sock")),
        PathBuf::from("/mnt/hung/a/../s.sock")
    );
}

#[cfg(unix)]
#[test]
fn unix_validate_canonical_sun_len_enforces_exact_platform_limit() {
    let exact_max_minus_one = format!("/{}", "a".repeat(MAX_SUN_PATH_BYTES - 2));
    assert_eq!(exact_max_minus_one.len(), MAX_SUN_PATH_BYTES - 1);
    assert!(validate_canonical_sun_len(Path::new(&exact_max_minus_one)).is_ok());

    let exact_limit = format!("/{}", "a".repeat(MAX_SUN_PATH_BYTES - 1));
    assert_eq!(exact_limit.len(), MAX_SUN_PATH_BYTES);
    let err = validate_canonical_sun_len(Path::new(&exact_limit))
        .expect_err("canonical path length == MAX_SUN_PATH_BYTES must overflow SUN_LEN");
    assert!(
        err.contains("canonical SUN_LEN overflow"),
        "expected canonical SUN_LEN overflow message, got {err}"
    );
}

#[cfg(unix)]
#[test]
fn unix_connect_permit_isolates_stalled_path_and_releases_on_drop() {
    let _serial = lock_unix_tracker_tests();
    let stalled = Path::new("/tmp/nonexistent-gx-stalled-isolation.sock");
    let healthy = Path::new("/tmp/nonexistent-gx-healthy-isolation.sock");

    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
        held.push(UnixConnectPermit::try_acquire_raw(stalled).expect("acquire per-path permit"));
    }

    let err = GuanxidRpcClient::connect_unix(stalled, Duration::from_millis(50))
        .expect_err("saturated stalled path must fail closed");
    assert!(matches!(err, ClientError::Timeout));

    let other_permit =
        UnixConnectPermit::try_acquire_raw(healthy).expect("unrelated path must remain unblocked");
    drop(other_permit);

    drop(held);
    assert!(UnixConnectPermit::try_acquire_raw(stalled).is_some());
}

#[cfg(unix)]
#[test]
fn unix_connect_permit_normalizes_dot_and_double_slash_aliases() {
    let _serial = lock_unix_tracker_tests();
    let p_base = Path::new("/mnt/hung-gx/s.sock");
    let p_dot = Path::new("/mnt/hung-gx/./s.sock");
    let p_double_slash = Path::new("/mnt/hung-gx//s.sock");
    let p_parent = Path::new("/mnt/hung-gx/a/../s.sock");

    let permit1 = UnixConnectPermit::try_acquire_raw(p_dot).expect("dot alias permit 1");
    let permit2 =
        UnixConnectPermit::try_acquire_raw(p_double_slash).expect("double-slash alias permit 2");

    // Canonical lexical path `/mnt/hung-gx/s.sock` already holds 2 permits via aliases.
    assert!(
        UnixConnectPermit::try_acquire_raw(p_base).is_none(),
        "normalized /./ and // aliases must share the same per_raw_path slot"
    );

    // `..` is intentionally NOT collapsed across potential symlinks, so it remains distinct.
    let permit_parent =
        UnixConnectPermit::try_acquire_raw(p_parent).expect("parent segment stays distinct");

    drop(permit1);
    drop(permit2);
    drop(permit_parent);
    assert!(UnixConnectPermit::try_acquire_raw(p_base).is_some());
}

#[cfg(unix)]
#[test]
fn unix_connect_permit_enforces_pending_canonicalize_sub_budget() {
    let _serial = lock_unix_tracker_tests();
    let mut pending = Vec::new();
    for i in 0..MAX_PENDING_CANONICALIZE {
        let path = PathBuf::from(format!("/mnt/hung-sub-budget-{i}/s.sock"));
        pending.push(
            UnixConnectPermit::try_acquire_raw(&path)
                .expect("pending canonicalize slot must be available"),
        );
    }

    // 9th unverified pre-canonicalization connect MUST fail closed before exhausting all 32 slots.
    let extra_path = Path::new("/mnt/hung-sub-budget-extra/s.sock");
    assert!(
        UnixConnectPermit::try_acquire_raw(extra_path).is_none(),
        "MAX_PENDING_CANONICALIZE sub-budget must cap unverified threads"
    );

    // Moving one permit past canonicalization via try_claim_target frees a pending slot.
    let key = crate::rpc_client::transport::UnixConnectKey::Inode { dev: 1, ino: 42 };
    assert!(pending[0].try_claim_target(key));
    let healthy = UnixConnectPermit::try_acquire_raw(extra_path)
        .expect("freed pending slot must allow connect");
    drop(healthy);
    drop(pending);

    // After drop, all MAX_PENDING_CANONICALIZE slots must be cleanly recovered.
    let mut reacquired = Vec::new();
    for i in 0..MAX_PENDING_CANONICALIZE {
        let path = PathBuf::from(format!("/mnt/hung-sub-budget-re-{i}/s.sock"));
        reacquired.push(UnixConnectPermit::try_acquire_raw(&path).expect("reacquire slot"));
    }
    drop(reacquired);
}

#[cfg(unix)]
#[test]
fn unix_resolve_canonical_target_rejects_non_socket_regular_file() {
    let _serial = lock_unix_tracker_tests();
    let tmp = TempSockDir::new("gx-ns");
    let regular_file = tmp.0.join("not-a-socket.txt");
    std::fs::write(&regular_file, b"hello").expect("write regular file");

    let err = resolve_canonical_unix_target(&regular_file)
        .expect_err("regular file must be rejected before claiming target permit");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let client_err = GuanxidRpcClient::connect_unix(&regular_file, Duration::from_secs(1))
        .expect_err("connect_unix must reject non-socket regular file");
    match client_err {
        ClientError::Io(io_err) => assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput),
        other => panic!("expected ClientError::Io(InvalidInput), got {other:?}"),
    }
}

#[cfg(all(unix, target_os = "macos"))]
#[test]
fn unix_socket_connect_canonical_sun_len_overflow_returns_invalid_config() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;

    let _serial = lock_unix_tracker_tests();
    let tmp = TempSockDir::new("gx-sl");
    let base_len = tmp.0.as_os_str().as_bytes().len();
    // Target raw `/tmp/gx-sl-.../<pad>/s.sock` length = 100 (< 104 so bind succeeds on macOS),
    // while canonical `/private/tmp/...` length = 108 (>= 104 -> canonical SUN_LEN overflow!).
    let suffix_overhead = "/s.sock".len() + 1; // slash before pad + "/s.sock"
    let pad_len = 100usize.saturating_sub(base_len + suffix_overhead);
    let pad_dir = tmp.0.join("p".repeat(pad_len));
    std::fs::create_dir(&pad_dir).expect("create pad dir");
    let sock_path = pad_dir.join("s.sock");
    assert!(
        sock_path.as_os_str().as_bytes().len() < MAX_SUN_PATH_BYTES,
        "raw path must fit macOS bind limit"
    );
    let _listener = UnixListener::bind(&sock_path).expect("bind raw socket path < 104 B");
    let canonical = std::fs::canonicalize(&sock_path).expect("canonicalize socket");
    assert!(canonical.as_os_str().as_bytes().len() >= MAX_SUN_PATH_BYTES);

    let err = GuanxidRpcClient::connect_unix(&sock_path, Duration::from_secs(1))
        .expect_err("canonical SUN_LEN overflow must fail with InvalidConfig");
    match err {
        ClientError::InvalidConfig(msg) => {
            assert!(
                msg.contains("canonical SUN_LEN overflow"),
                "expected canonical SUN_LEN overflow error, got: {msg}"
            );
        }
        other => panic!("expected ClientError::InvalidConfig, got {other:?}"),
    }
}

#[test]
fn tcp_maps_socket_timeout_to_client_timeout_and_poisons_connection() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        thread::sleep(Duration::from_millis(300));
    });

    let mut client =
        GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(80)).expect("connect tcp");
    let err = client
        .call_raw("system.health", None)
        .expect_err("must time out");
    assert!(
        matches!(err, ClientError::Timeout),
        "expected Timeout, got {err:?}"
    );
    assert!(!client.is_open());

    let second = client
        .call_raw("system.health", None)
        .expect_err("poisoned client must fail closed");
    assert!(matches!(second, ClientError::Closed(_)));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_enforces_overall_deadline_against_slow_drip_peer_and_poisons() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        for _ in 0..20 {
            if stream.write_all(b"{").is_err() {
                break;
            }
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(35));
        }
    });

    let start = Instant::now();
    let mut client =
        GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(100)).expect("connect tcp");
    let err = client
        .call_raw("system.health", None)
        .expect_err("slow-drip peer must time out within overall deadline");
    assert!(
        matches!(err, ClientError::Timeout),
        "expected Timeout on slow-drip peer, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "slow-drip timeout took too long: {:?}",
        start.elapsed()
    );
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_enforces_shared_deadline_across_write_and_read_on_first_fill() {
    let (addr, handle) = spawn_scripted_tcp_server(|_stream| {
        thread::sleep(Duration::from_millis(600));
    });

    let mut client =
        GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(250)).expect("connect tcp");
    let narrowed_deadline = Instant::now() + Duration::from_millis(70);
    let start = Instant::now();
    let err = client
        .read_bounded_frame_poisoning(narrowed_deadline)
        .expect_err("first fill must obey remaining shared deadline");
    assert!(
        matches!(err, ClientError::Timeout),
        "expected Timeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "read_bounded_frame ignored remaining shared deadline: elapsed {:?}",
        start.elapsed()
    );
    assert!(!client.is_open());

    handle.join().expect("server thread join");
}

#[cfg(unix)]
#[test]
fn tcp_enforces_write_timeout_on_expired_deadline() {
    let (addr, handle) = spawn_scripted_tcp_server(|_stream| {
        thread::sleep(Duration::from_millis(200));
    });
    let mut stream = crate::rpc_client::transport::connect_tcp_stream(addr, Duration::from_secs(1))
        .expect("connect tcp")
        .1;
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let err = write_bounded_frame(&mut stream, b"{\"jsonrpc\":\"2.0\"}\n", expired)
        .expect_err("expired write deadline must time out");
    assert!(matches!(err, ClientError::Timeout));
    handle.join().expect("server thread join");
}

#[test]
fn tcp_poisons_connection_on_write_failure() {
    let (addr, handle) = spawn_scripted_tcp_server(|stream| {
        let _ = stream.shutdown(Shutdown::Both);
        drop(stream);
    });

    let mut client =
        GuanxidRpcClient::connect_tcp(addr, Duration::from_millis(200)).expect("connect tcp");
    handle.join().expect("server thread join");

    thread::sleep(Duration::from_millis(20));
    let big_payload = serde_json::json!({ "pad": "x".repeat(512 * 1024) });
    let err = client
        .call_raw("system.health", Some(big_payload))
        .expect_err("write to closed peer must fail");
    assert!(
        matches!(err, ClientError::Disconnected(_) | ClientError::Io(_)),
        "expected Disconnected or Io on write failure, got {err:?}"
    );
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));
}

#[test]
fn tcp_enforces_expired_deadline_even_for_prebuffered_response() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        stream
            .write_all(
                concat!(
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                    "\n",
                    r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#,
                    "\n"
                )
                .as_bytes(),
            )
            .expect("write coalesced frames");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let first = client
        .read_bounded_frame_poisoning(Instant::now() + Duration::from_secs(2))
        .expect("first frame");
    assert!(!first.is_empty());
    let prebuffered = client.reader.fill_buf().expect("prebuffer second frame");
    assert!(!prebuffered.is_empty());

    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let err = client
        .read_bounded_frame_poisoning(expired)
        .expect_err("expired deadline must fail even with prebuffered bytes");
    assert!(matches!(err, ClientError::Timeout));
    assert!(!client.is_open());

    handle.join().expect("server thread join");
}

#[cfg(unix)]
#[test]
fn unix_socket_connect_permit_isolates_symlink_aliases_by_inode() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    let _serial = lock_unix_tracker_tests();
    let tmp = TempSockDir::new("gx-rc");
    let stalled_sock = tmp.0.join("st.sock");
    let healthy_sock = tmp.0.join("ok.sock");
    let alias1 = tmp.0.join("a1.sock");
    let alias2 = tmp.0.join("a2.sock");
    let alias3 = tmp.0.join("a3.sock");

    let stalled_listener = UnixListener::bind(&stalled_sock).expect("bind stalled");
    let healthy_listener = UnixListener::bind(&healthy_sock).expect("bind healthy");
    symlink(&stalled_sock, &alias1).expect("symlink alias1");
    symlink(&stalled_sock, &alias2).expect("symlink alias2");
    symlink(&stalled_sock, &alias3).expect("symlink alias3");

    let mut p1 = UnixConnectPermit::try_acquire_raw(&alias1).expect("raw p1");
    let (_, key1) = resolve_canonical_unix_target(&alias1).expect("resolve alias1");
    assert!(p1.try_claim_target(key1));
    let mut p2 = UnixConnectPermit::try_acquire_raw(&alias2).expect("raw p2");
    let (_, key2) = resolve_canonical_unix_target(&alias2).expect("resolve alias2");
    assert!(p2.try_claim_target(key2));

    let err = GuanxidRpcClient::connect_unix(&alias3, Duration::from_millis(200))
        .expect_err("third alias to same saturated socket inode must fail closed");
    assert!(matches!(err, ClientError::Timeout));

    let (healthy_done_tx, healthy_done_rx) = mpsc::channel();
    let healthy_accept = thread::spawn(move || {
        let _accepted = healthy_listener.accept();
        let _ = healthy_done_rx.recv();
    });
    let healthy_client = GuanxidRpcClient::connect_unix(&healthy_sock, Duration::from_secs(1))
        .expect("unrelated healthy socket must not be starved by saturated aliases");
    drop(healthy_client);
    let _ = healthy_done_tx.send(());
    healthy_accept.join().expect("healthy accept join");

    drop(p1);
    drop(p2);
    let (stalled_done_tx, stalled_done_rx) = mpsc::channel();
    let stalled_accept = thread::spawn(move || {
        let _accepted = stalled_listener.accept();
        let _ = stalled_done_rx.recv();
    });
    let recovered_client = GuanxidRpcClient::connect_unix(&alias3, Duration::from_secs(1))
        .expect("alias3 must succeed once permits are released");
    drop(recovered_client);
    let _ = stalled_done_tx.send(());
    stalled_accept.join().expect("stalled accept join");
}

#[cfg(unix)]
#[test]
fn unix_socket_connect_canonical_target_resists_symlink_retargeting() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::{UnixListener, UnixStream};

    let _serial = lock_unix_tracker_tests();
    let tmp = TempSockDir::new("gx-rt");
    let sock_a = tmp.0.join("a.sock");
    let sock_b = tmp.0.join("b.sock");
    let alias = tmp.0.join("alias.sock");

    let listener_a = UnixListener::bind(&sock_a).expect("bind sock_a");
    let listener_b = UnixListener::bind(&sock_b).expect("bind sock_b");
    symlink(&sock_a, &alias).expect("symlink alias -> sock_a");

    let (connect_path, key_a) =
        resolve_canonical_unix_target(&alias).expect("resolve canonical sock_a");

    std::fs::remove_file(&alias).expect("remove old alias");
    symlink(&sock_b, &alias).expect("retarget alias -> sock_b");

    let (a_done_tx, a_done_rx) = mpsc::channel();
    let accept_a = thread::spawn(move || {
        let _accepted = listener_a.accept().expect("sock_a must receive connect");
        let _ = a_done_rx.recv();
    });
    let stream_a = UnixStream::connect(&connect_path).expect("connect to canonical sock_a");
    drop(stream_a);
    let _ = a_done_tx.send(());
    accept_a.join().expect("accept_a join");

    let mut p1 = UnixConnectPermit::try_acquire_raw(&sock_a).expect("p1");
    assert!(p1.try_claim_target(key_a));
    let mut p2 = UnixConnectPermit::try_acquire_raw(&sock_a).expect("p2");
    assert!(p2.try_claim_target(key_a));

    let (b_done_tx, b_done_rx) = mpsc::channel();
    let accept_b = thread::spawn(move || {
        let _accepted = listener_b.accept().expect("sock_b must receive connect");
        let _ = b_done_rx.recv();
    });
    let client_b = GuanxidRpcClient::connect_unix(&alias, Duration::from_secs(1))
        .expect("retargeted alias must resolve to sock_b and connect cleanly");
    drop(client_b);
    let _ = b_done_tx.send(());
    accept_b.join().expect("accept_b join");
    drop(p1);
    drop(p2);
}
