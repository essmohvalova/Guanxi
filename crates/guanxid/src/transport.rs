//! Two-phase safe IPC transport startup, bounded NDJSON framing, mid-frame timeout,
//! and graceful shutdown for `guanxid --mock`.
//!
//! - **Phase 1 (single-threaded, strictly before `Runtime::build()`):**
//!   - UDS (`#[cfg(unix)]`): `sun_path` length check (`< 104` macOS / `< 108` Linux),
//!     `symlink_metadata` fail-closed on non-sockets (symlinks/files/dirs), stale-socket check
//!     (`ConnectionRefused` only), parent dir setup outside umask, RAII `libc::umask(0o177)`
//!     around `StdUnixListener::bind`, RAII `(dev, ino)` cleanup guard, and `set_nonblocking(true)`.
//!   - TCP: loopback check, `StdTcpListener::bind`, `set_nonblocking(true)`, actual `local_addr()`.
//! - **Phase 2 (inside `Runtime::block_on`):**
//!   1. Synchronously register `SIGINT` / (`#[cfg(unix)]`) `SIGTERM` signal handlers.
//!   2. Convert pre-bound listeners via `tokio::net::{UnixListener, TcpListener}::from_std`.
//!   3. Atomically write `--ready-file` (`create_new(true)`, `0600`, `sync_all`, `rename`).
//!   4. Emit one readiness JSON line to `stderr` (never `stdout`).

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use guanxi_contract::rpc::{RpcErrorCode, RpcErrorObject, RpcResponse, MAX_FRAME_BYTES};
use guanxi_contract::CONTRACT_VERSION;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinSet;

use crate::cli::TransportMode;
use crate::engine::MockEngine;
use crate::rpc::dispatch_frame;

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
#[cfg(unix)]
use std::path::Component;
#[cfg(unix)]
use tokio::net::UnixListener;

/// Maximum `sun_path` byte length (including trailing NUL) on macOS (`104`) and Linux (`108`).
#[cfg(all(unix, target_os = "macos"))]
const MAX_SUN_PATH_BYTES: usize = 104;
#[cfg(all(unix, not(target_os = "macos")))]
const MAX_SUN_PATH_BYTES: usize = 108;

/// Bounded wait for draining active connection tasks after shutdown signal.
const TASK_DRAIN_TIMEOUT: Duration = Duration::from_millis(400);
/// Bounded write/flush timeout per network response so a stalled peer cannot hang shutdown.
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded write/flush timeout for normal `--stdio` responses (immediately cancelled on signal).
const STDIO_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded write/flush timeout for `--stdio` shutdown ACK / oversize error frames.
const STDIO_SHUTDOWN_ACK_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded channel capacity for dedicated `stdin`/`stdout` threads in `--stdio` mode.
const STDIO_CHANNEL_CAPACITY: usize = 16;

static READY_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII guard restoring process `umask` when Phase 1 UDS bind completes or fails.
#[cfg(unix)]
struct UmaskGuard {
    previous: libc::mode_t,
}

#[cfg(unix)]
impl UmaskGuard {
    /// Sets the process umask.
    ///
    /// Caller MUST invoke this strictly single-threaded in Phase 1 before `Runtime::build()`.
    fn set(mask: libc::mode_t) -> Self {
        // SAFETY: Called strictly single-threaded in Phase 1 before spawning worker threads.
        let previous = unsafe { libc::umask(mask) };
        Self { previous }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the original process umask before returning from Phase 1.
        unsafe {
            libc::umask(self.previous);
        }
    }
}

/// RAII guard removing the Unix domain socket created by this process on exit,
/// strictly after verifying `symlink_metadata` + `is_socket()` + matching `(dev, ino)`,
/// while holding the exclusive sibling `flock` lock until after socket cleanup completes.
#[cfg(unix)]
#[derive(Debug)]
pub struct UnixSocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
    _lock_file: fs::File,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        // `_lock_file` remains open and locked until after `Drop::drop` finishes.
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket()
                && meta.dev() == self.dev
                && meta.ino() == self.ino
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Opaque resource cleanup guard returned from Phase 1 and held in `main` until after
/// `Runtime::shutdown_timeout`, ensuring `Drop` runs cleanly without `std::process::exit`.
#[derive(Debug, Default)]
pub struct CleanupGuard {
    #[cfg(unix)]
    _unix_socket: Option<UnixSocketGuard>,
}

/// Pre-bound Phase 1 listener ready to be adopted inside Tokio Runtime (Phase 2).
pub enum PreparedListener {
    Stdio,
    #[cfg(unix)]
    Unix {
        listener: StdUnixListener,
        endpoint: String,
    },
    Tcp {
        listener: StdTcpListener,
        endpoint: String,
    },
}

/// Phase 1 (single-threaded, before `Runtime::build()`): validates `--ready-file` target safety
/// and pre-binds the selected transport.
pub fn prepare_transport(
    mode: &TransportMode,
    ready_file: Option<&Path>,
) -> io::Result<(PreparedListener, CleanupGuard)> {
    if let Some(rf) = ready_file {
        validate_ready_file_target(rf)?;
    }

    match mode {
        TransportMode::Stdio => Ok((PreparedListener::Stdio, CleanupGuard::default())),
        TransportMode::UnixSocket(path) => prepare_unix_socket(path, ready_file),
        TransportMode::Tcp(addr) => {
            if !addr.ip().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing non-loopback TCP bind address {addr}"),
                ));
            }
            let listener = StdTcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            let local_addr = listener.local_addr()?;
            Ok((
                PreparedListener::Tcp {
                    listener,
                    endpoint: local_addr.to_string(),
                },
                CleanupGuard::default(),
            ))
        }
    }
}

#[cfg(not(unix))]
fn prepare_unix_socket(
    _path: &Path,
    _ready_file: Option<&Path>,
) -> io::Result<(PreparedListener, CleanupGuard)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix domain sockets (--socket) are only supported on Unix platforms",
    ))
}

#[cfg(unix)]
fn socket_lock_path(socket_path: &Path) -> io::Result<PathBuf> {
    let file_name = socket_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unix socket path {} must specify a file name",
                socket_path.display()
            ),
        )
    })?;
    let mut lock_name = OsString::from(".");
    lock_name.push(file_name);
    lock_name.push(".lock");
    Ok(normalized_parent(socket_path).join(lock_name))
}

#[cfg(unix)]
fn acquire_socket_lock(lock_path: &Path, socket_path: &Path) -> io::Result<fs::File> {
    match fs::symlink_metadata(lock_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("failed to inspect socket lock {}: {err}", lock_path.display()),
            ));
        }
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to use non-regular file {} as socket lock",
                        lock_path.display()
                    ),
                ));
            }
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;

    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another guanxid instance already holds the lock for Unix socket {}",
                    socket_path.display()
                ),
            ));
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn prepare_unix_socket(
    path: &Path,
    ready_file: Option<&Path>,
) -> io::Result<(PreparedListener, CleanupGuard)> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket path must be non-empty and contain no NUL bytes",
        ));
    }
    if raw_bytes.len() >= MAX_SUN_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unix socket path length {} bytes must be strictly less than sun_path limit {}",
                raw_bytes.len(),
                MAX_SUN_PATH_BYTES
            ),
        ));
    }

    let lock_path = socket_lock_path(path)?;

    // Reject identical or aliased (relative vs absolute, symlinked parent) `--socket` and
    // `--ready-file` paths BEFORE creating directories, taking locks, or binding the socket.
    if let Some(rf) = ready_file {
        let norm_sock = resolve_normalized_target(path)?;
        let norm_ready = resolve_normalized_target(rf)?;
        if norm_sock == norm_ready {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "--ready-file ({}) must not point to the same path as --socket ({})",
                    rf.display(),
                    path.display()
                ),
            ));
        }
        let norm_lock = resolve_normalized_target(&lock_path)?;
        if norm_lock == norm_ready {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "--ready-file ({}) must not point to the socket lock file ({})",
                    rf.display(),
                    lock_path.display()
                ),
            ));
        }
    }

    // Ensure parent directory exists BEFORE acquiring the sibling lock and BEFORE umask(0o177)
    // so newly created directories keep `+x`.
    let parent = normalized_parent(path);
    fs::create_dir_all(parent)?;

    // Serialize startup and lifetime on this socket path via an exclusive non-blocking flock.
    let lock_file = acquire_socket_lock(&lock_path, path)?;

    // Fail-closed pre-inspection via symlink_metadata (does NOT follow symlinks).
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("failed to inspect socket path {}: {err}", path.display()),
            ));
        }
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to bind over non-socket path {} (symlink, regular file, or directory)",
                        path.display()
                    ),
                ));
            }
            let orig_dev = meta.dev();
            let orig_ino = meta.ino();
            // Existing entry is a socket: connect to distinguish stale vs live daemon.
            match StdUnixStream::connect(path) {
                Ok(_stream) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to overwrite live Unix socket at {}",
                            path.display()
                        ),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    // Re-verify type and (dev, ino) right before unlink (defense-in-depth).
                    let recheck = fs::symlink_metadata(path)?;
                    if !recheck.file_type().is_socket()
                        || recheck.dev() != orig_dev
                        || recheck.ino() != orig_ino
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!(
                                "Unix socket {} changed identity during stale check; aborting fail-closed",
                                path.display()
                            ),
                        ));
                    }
                    fs::remove_file(path)?;
                }
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "refusing to remove existing Unix socket {} after probe error: {err}",
                            path.display()
                        ),
                    ));
                }
            }
        }
    }

    // Bind strictly under RAII umask(0o177) -> atomic 0600 permissions, zero bind->chmod TOCTOU.
    let listener = {
        let _umask = UmaskGuard::set(0o177);
        StdUnixListener::bind(path)?
    };

    // Immediately record (dev, ino) and lock handle inside RAII cleanup guard before set_nonblocking.
    let bound_meta = fs::symlink_metadata(path)?;
    if !bound_meta.file_type().is_socket() {
        return Err(io::Error::other(format!(
            "bound path {} is not a Unix socket",
            path.display()
        )));
    }
    let guard = UnixSocketGuard {
        path: path.to_path_buf(),
        dev: bound_meta.dev(),
        ino: bound_meta.ino(),
        _lock_file: lock_file,
    };

    listener.set_nonblocking(true)?;

    Ok((
        PreparedListener::Unix {
            listener,
            endpoint: path.to_string_lossy().into_owned(),
        },
        CleanupGuard {
            _unix_socket: Some(guard),
        },
    ))
}

/// Validates that `--ready-file` either does not exist yet or is strictly a regular file
/// (refusing to overwrite sockets, symlinks, directories, FIFOs, or device nodes).
fn validate_ready_file_target(target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(target) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io::Error::new(
            err.kind(),
            format!(
                "failed to inspect --ready-file target {}: {err}",
                target.display()
            ),
        )),
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to overwrite non-regular file at --ready-file {} (socket, symlink, directory, or special file)",
                        target.display()
                    ),
                ));
            }
            Ok(())
        }
    }
}

/// Resolves a target path into a canonicalized-parent + normalized-tail form so relative vs
/// absolute spellings and symlinked parent directories (e.g. `/tmp` vs `/private/tmp`) compare
/// equal without following a symlink at the final path component.
#[cfg(unix)]
fn resolve_normalized_target(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // First try canonicalizing the parent directly when it exists (accurately resolves symlinks
    // and `..` across real directory entries).
    if let (Some(parent), Some(file_name)) = (abs.parent(), abs.file_name()) {
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new("/")
        } else {
            parent
        };
        if let Ok(canon_parent) = fs::canonicalize(parent_dir) {
            return Ok(canon_parent.join(file_name));
        }
    }

    // Fallback when intermediate directories do not exist yet: lexically normalize `.`/`..`,
    // then canonicalize the deepest existing ancestor directory.
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = fs::canonicalize(&normalized) {
                    normalized = canon;
                }
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let Some(file_name) = normalized.file_name().map(OsString::from) else {
        return Ok(normalized);
    };
    let mut ancestor = normalized
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    let mut suffix: Vec<OsString> = Vec::new();
    while !ancestor.exists() {
        let Some(name) = ancestor.file_name().map(OsString::from) else {
            break;
        };
        suffix.push(name);
        if !ancestor.pop() {
            break;
        }
    }

    let mut resolved = fs::canonicalize(&ancestor).unwrap_or(ancestor);
    for seg in suffix.into_iter().rev() {
        resolved.push(seg);
    }
    resolved.push(file_name);
    Ok(resolved)
}

fn normalized_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// RAII cleanup for sibling temp files created during atomic `--ready-file` writes.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_ready_file_atomic(target: &Path, ready_json: &str) -> io::Result<()> {
    validate_ready_file_target(target)?;

    let parent = normalized_parent(target);
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let mut last_err = None;
    let mut created: Option<(fs::File, PathBuf)> = None;

    for _ in 0..64 {
        let seq = READY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".guanxid-ready-{pid}-{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((file, candidate));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }

    let (mut file, tmp_path) = created.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate unique temp file for --ready-file",
            )
        })
    })?;

    let mut guard = TempFileGuard::new(tmp_path.clone());
    file.write_all(ready_json.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);

    // Re-check target immediately prior to rename so a socket/special file created after Phase 1
    // cannot be silently replaced.
    validate_ready_file_target(target)?;
    fs::rename(&tmp_path, target)?;
    guard.disarm();
    Ok(())
}

fn format_ready_json(transport: &str, endpoint: &str) -> String {
    serde_json::json!({
        "status": "ready",
        "mock_mode": true,
        "contract_version": CONTRACT_VERSION,
        "transport": transport,
        "endpoint": endpoint,
        "pid": std::process::id(),
        "warning": "in-memory mock mode without SQLCipher or AWS Cedar",
    })
    .to_string()
}

/// Phase 2 (inside `Runtime::block_on`): registers OS signals, adopts pre-bound listener,
/// publishes readiness, and serves JSON-RPC 2.0 requests until graceful shutdown.
pub async fn run_server(
    prepared: PreparedListener,
    engine: Arc<MockEngine>,
    ready_file: Option<PathBuf>,
) -> io::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Step 1: Synchronously install signal handlers BEFORE publishing readiness.
    let signal_task = spawn_signal_watcher(shutdown_tx.clone(), shutdown_rx.clone())?;

    // Step 2: Adopt pre-bound non-blocking std listeners into Tokio.
    enum ActiveTransport {
        Stdio,
        #[cfg(unix)]
        Unix {
            listener: UnixListener,
            endpoint: String,
        },
        Tcp {
            listener: TcpListener,
            endpoint: String,
        },
    }

    let active = match prepared {
        PreparedListener::Stdio => ActiveTransport::Stdio,
        #[cfg(unix)]
        PreparedListener::Unix { listener, endpoint } => ActiveTransport::Unix {
            listener: UnixListener::from_std(listener)?,
            endpoint,
        },
        PreparedListener::Tcp { listener, endpoint } => ActiveTransport::Tcp {
            listener: TcpListener::from_std(listener)?,
            endpoint,
        },
    };

    let (transport_name, endpoint_str) = match &active {
        ActiveTransport::Stdio => ("stdio", "stdio"),
        #[cfg(unix)]
        ActiveTransport::Unix { endpoint, .. } => ("unix", endpoint.as_str()),
        ActiveTransport::Tcp { endpoint, .. } => ("tcp", endpoint.as_str()),
    };

    // Step 3: Atomically write --ready-file (if requested).
    let ready_json = format_ready_json(transport_name, endpoint_str);
    if let Some(ref ready_path) = ready_file {
        write_ready_file_atomic(ready_path, &ready_json)?;
    }

    // Step 4: Emit exactly one readiness JSON line to stderr (never stdout).
    {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{ready_json}")?;
        stderr.flush()?;
    }

    let result = match active {
        ActiveTransport::Stdio => run_stdio_loop(engine, shutdown_tx, shutdown_rx).await,
        #[cfg(unix)]
        ActiveTransport::Unix { listener, .. } => {
            run_unix_loop(listener, engine, shutdown_tx, shutdown_rx).await
        }
        ActiveTransport::Tcp { listener, .. } => {
            run_tcp_loop(listener, engine, shutdown_tx, shutdown_rx).await
        }
    };

    signal_task.abort();
    let _ = signal_task.await;
    result
}

fn spawn_signal_watcher(
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        Ok(tokio::spawn(async move {
            tokio::select! {
                _ = sigint.recv() => {
                    let _ = shutdown_tx.send(true);
                }
                _ = sigterm.recv() => {
                    let _ = shutdown_tx.send(true);
                }
                _ = wait_shutdown(&mut shutdown_rx) => {}
            }
        }))
    }
    #[cfg(windows)]
    {
        let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
        Ok(tokio::spawn(async move {
            tokio::select! {
                _ = ctrl_c.recv() => {
                    let _ = shutdown_tx.send(true);
                }
                _ = wait_shutdown(&mut shutdown_rx) => {}
            }
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(tokio::spawn(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    let _ = shutdown_tx.send(true);
                }
                _ = wait_shutdown(&mut shutdown_rx) => {}
            }
        }))
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(unix)]
async fn run_unix_loop(
    listener: UnixListener,
    engine: Arc<MockEngine>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(engine.config().max_connections));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = Arc::clone(&semaphore).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let stream = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => {
                drop(permit);
                break;
            }
            res = listener.accept() => match res {
                Ok((s, _addr)) => s,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            }
        };

        let conn_engine = Arc::clone(&engine);
        let conn_tx = shutdown_tx.clone();
        let conn_rx = shutdown_rx.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let (read_half, write_half) = stream.into_split();
            serve_connection(read_half, write_half, conn_engine, conn_tx, conn_rx).await;
        });
    }

    drop(listener);
    drain_tasks(&mut tasks).await;
    Ok(())
}

async fn run_tcp_loop(
    listener: TcpListener,
    engine: Arc<MockEngine>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(engine.config().max_connections));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = Arc::clone(&semaphore).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let stream = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => {
                drop(permit);
                break;
            }
            res = listener.accept() => match res {
                Ok((s, _addr)) => s,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let conn_engine = Arc::clone(&engine);
        let conn_tx = shutdown_tx.clone();
        let conn_rx = shutdown_rx.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let (read_half, write_half) = stream.into_split();
            serve_connection(read_half, write_half, conn_engine, conn_tx, conn_rx).await;
        });
    }

    drop(listener);
    drain_tasks(&mut tasks).await;
    Ok(())
}

async fn drain_tasks(tasks: &mut JoinSet<()>) {
    let _ = tokio::time::timeout(TASK_DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
}

enum FrameRead {
    Frame { bytes: Vec<u8>, hit_eof: bool },
    Eof,
    TooLarge,
    MidFrameTimeout,
    Shutdown,
}

async fn read_next_frame<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    mid_frame_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<FrameRead> {
    // Stage 1: Idle wait for the 1st byte of the next frame (NO timeout; interrupted only by
    // EOF or shutdown).
    let first_chunk_len = tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => return Ok(FrameRead::Shutdown),
        res = reader.fill_buf() => res?.len(),
    };
    if first_chunk_len == 0 {
        return Ok(FrameRead::Eof);
    }

    // Stage 2: First byte arrived — enforce bounded frame length AND mid-frame timeout.
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + mid_frame_timeout;
    let read_res = tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => return Ok(FrameRead::Shutdown),
        _ = tokio::time::sleep_until(deadline) => return Ok(FrameRead::MidFrameTimeout),
        res = async {
            let mut limited = reader.take((MAX_FRAME_BYTES + 1) as u64);
            limited.read_until(b'\n', &mut buf).await
        } => res?,
    };

    if buf.len() > MAX_FRAME_BYTES {
        return Ok(FrameRead::TooLarge);
    }
    if read_res == 0 {
        return Ok(FrameRead::Eof);
    }
    let hit_eof = !buf.ends_with(b"\n");
    Ok(FrameRead::Frame {
        bytes: buf,
        hit_eof,
    })
}

fn encode_bounded_response_frame(resp: &RpcResponse) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(resp).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to serialize RPC response: {e}"),
        )
    })?;
    line.push(b'\n');
    if line.len() <= MAX_FRAME_BYTES {
        return Ok(line);
    }

    let orig_id = match resp {
        RpcResponse::Ok(ok) => ok.id.clone(),
        RpcResponse::Err(err) => err.id.clone(),
    };
    let with_id = RpcResponse::err(
        orig_id,
        RpcErrorObject {
            code: RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
            message: format!(
                "serialized RPC response exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) limit"
            ),
            data: None,
        },
    );
    if let Ok(mut fallback) = serde_json::to_vec(&with_id) {
        fallback.push(b'\n');
        if fallback.len() <= MAX_FRAME_BYTES {
            return Ok(fallback);
        }
    }

    let without_id = RpcResponse::err(
        None,
        RpcErrorObject {
            code: RpcErrorCode::CAPACITY_LIMIT_EXCEEDED,
            message: format!(
                "serialized RPC response exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) limit"
            ),
            data: None,
        },
    );
    let mut fallback = serde_json::to_vec(&without_id).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to serialize fallback RPC error: {e}"),
        )
    })?;
    fallback.push(b'\n');
    Ok(fallback)
}

async fn write_async_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &RpcResponse,
    shutdown_write: bool,
) -> io::Result<()> {
    let line = encode_bounded_response_frame(resp)?;

    tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
        writer.write_all(&line).await?;
        writer.flush().await?;
        if shutdown_write {
            writer.shutdown().await?;
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response write timed out"))??;
    Ok(())
}

/// Bounded drain cap after oversized frame write to prevent premature TCP RST on Linux.
const OVERSIZE_DRAIN_MAX_BYTES: usize = 64 * 1024;
/// Bounded drain duration after oversized frame write (interrupted immediately by shutdown).
const OVERSIZE_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

async fn drain_after_oversize<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let deadline = tokio::time::Instant::now() + OVERSIZE_DRAIN_TIMEOUT;
    let mut scratch = [0u8; 4096];
    let mut drained: usize = 0;

    while drained < OVERSIZE_DRAIN_MAX_BYTES {
        let n = tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => break,
            _ = tokio::time::sleep_until(deadline) => break,
            res = reader.read(&mut scratch) => match res {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            }
        };
        drained = drained.saturating_add(n);
    }
}

/// Serves NDJSON JSON-RPC 2.0 frames over any bidirectional async stream (UDS, TCP, or duplex).
pub async fn serve_connection<R, W>(
    read_half: R,
    mut write_half: W,
    engine: Arc<MockEngine>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(read_half);
    let mid_frame_timeout = engine.config().mid_frame_timeout;

    loop {
        match read_next_frame(&mut reader, mid_frame_timeout, &mut shutdown_rx).await {
            Ok(FrameRead::Eof) | Ok(FrameRead::Shutdown) => break,
            Ok(FrameRead::TooLarge) => {
                let resp = RpcResponse::err(
                    None,
                    RpcErrorObject {
                        code: RpcErrorCode::INVALID_REQUEST,
                        message: format!(
                            "frame exceeds maximum allowed size of {MAX_FRAME_BYTES} bytes"
                        ),
                        data: None,
                    },
                );
                let _ = write_async_response(&mut write_half, &resp, true).await;
                drain_after_oversize(&mut reader, &mut shutdown_rx).await;
                break;
            }
            Ok(FrameRead::MidFrameTimeout) => {
                let resp = RpcResponse::err(
                    None,
                    RpcErrorObject {
                        code: RpcErrorCode::INVALID_REQUEST,
                        message: "incomplete JSON-RPC frame timed out before newline".to_owned(),
                        data: None,
                    },
                );
                let _ = write_async_response(&mut write_half, &resp, true).await;
                break;
            }
            Ok(FrameRead::Frame { bytes, hit_eof }) => {
                let outcome = dispatch_frame(&engine, &bytes);
                let finish_write = outcome.shutdown_requested || hit_eof;
                if let Some(ref resp) = outcome.response {
                    if write_async_response(&mut write_half, resp, finish_write)
                        .await
                        .is_err()
                    {
                        if outcome.shutdown_requested {
                            let _ = shutdown_tx.send(true);
                        }
                        break;
                    }
                } else if outcome.shutdown_requested {
                    let _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write_half.shutdown()).await;
                }

                if outcome.shutdown_requested {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                if hit_eof {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

enum StdinFrame {
    Bytes(Vec<u8>),
    TooLarge,
    Eof,
    IoError,
}

struct StdoutWriteJob {
    payload: Vec<u8>,
    ack: oneshot::Sender<io::Result<()>>,
}

enum StdioWriteStatus {
    Written,
    Shutdown,
    TimedOut,
    BrokenPipe,
}

#[cfg(unix)]
fn open_dedicated_stdout() -> io::Result<fs::File> {
    // SAFETY: `F_DUPFD_CLOEXEC` with min_fd=3 duplicates stdout (fd 1) into an owned file
    // descriptor that never collides with stdin/stdout/stderr (0/1/2) and avoids locking Rust's
    // global `std::io::stdout()` mutex.
    let fd = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid, owned file descriptor returned by `fcntl`.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn spawn_stdout_writer() -> io::Result<mpsc::Sender<StdoutWriteJob>> {
    let (out_tx, mut out_rx) = mpsc::channel::<StdoutWriteJob>(STDIO_CHANNEL_CAPACITY);

    #[cfg(unix)]
    let mut dedicated_out = open_dedicated_stdout()?;

    // Dedicated OS writer thread (intentionally detached — never `.join()`ed on shutdown so a
    // full unread stdout pipe cannot hang SIGINT/SIGTERM or lock global std::io::stdout()).
    std::thread::Builder::new()
        .name("guanxid-stdout".to_owned())
        .spawn(move || {
            while let Some(job) = out_rx.blocking_recv() {
                #[cfg(unix)]
                let res = dedicated_out
                    .write_all(&job.payload)
                    .and_then(|()| dedicated_out.flush());
                #[cfg(not(unix))]
                let res = {
                    let mut stdout = io::stdout();
                    stdout
                        .write_all(&job.payload)
                        .and_then(|()| stdout.flush())
                };
                let failed = res.is_err();
                let _ = job.ack.send(res);
                if failed {
                    break;
                }
            }
        })?;

    Ok(out_tx)
}

async fn send_stdio_response(
    out_tx: &mpsc::Sender<StdoutWriteJob>,
    resp: &RpcResponse,
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> io::Result<StdioWriteStatus> {
    let line = encode_bounded_response_frame(resp)?;

    let (ack_tx, ack_rx) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + timeout;

    let permit = tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => return Ok(StdioWriteStatus::Shutdown),
        _ = tokio::time::sleep_until(deadline) => return Ok(StdioWriteStatus::TimedOut),
        res = out_tx.reserve() => match res {
            Ok(p) => p,
            Err(_) => return Ok(StdioWriteStatus::BrokenPipe),
        }
    };
    permit.send(StdoutWriteJob {
        payload: line,
        ack: ack_tx,
    });

    tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => Ok(StdioWriteStatus::Shutdown),
        _ = tokio::time::sleep_until(deadline) => Ok(StdioWriteStatus::TimedOut),
        res = ack_rx => match res {
            Ok(Ok(())) => Ok(StdioWriteStatus::Written),
            Ok(Err(_)) | Err(_) => Ok(StdioWriteStatus::BrokenPipe),
        }
    }
}

async fn run_stdio_loop(
    engine: Arc<MockEngine>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let out_tx = spawn_stdout_writer()?;
    let (tx, mut rx) = mpsc::channel::<StdinFrame>(STDIO_CHANNEL_CAPACITY);

    // Spawn a dedicated OS thread for stdin (no tokio::io::stdin / io-std feature).
    // Intentionally detached — never `.join()`ed on shutdown so open stdin cannot deadlock SIGINT.
    std::thread::Builder::new()
        .name("guanxid-stdin".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut lock = stdin.lock();
            loop {
                let mut buf = Vec::new();
                let read_res = {
                    let mut limited = io::Read::take(&mut lock, (MAX_FRAME_BYTES + 1) as u64);
                    limited.read_until(b'\n', &mut buf)
                };
                match read_res {
                    Ok(0) => {
                        let _ = tx.blocking_send(StdinFrame::Eof);
                        break;
                    }
                    Ok(_) => {
                        if buf.len() > MAX_FRAME_BYTES {
                            let _ = tx.blocking_send(StdinFrame::TooLarge);
                            break;
                        }
                        let hit_eof = !buf.ends_with(b"\n");
                        if tx.blocking_send(StdinFrame::Bytes(buf)).is_err() {
                            break;
                        }
                        if hit_eof {
                            let _ = tx.blocking_send(StdinFrame::Eof);
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = tx.blocking_send(StdinFrame::IoError);
                        break;
                    }
                }
            }
        })?;

    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            msg = rx.recv() => match msg {
                Some(f) => f,
                None => break,
            }
        };

        match frame {
            StdinFrame::Eof | StdinFrame::IoError => break,
            StdinFrame::TooLarge => {
                let resp = RpcResponse::err(
                    None,
                    RpcErrorObject {
                        code: RpcErrorCode::INVALID_REQUEST,
                        message: format!(
                            "frame exceeds maximum allowed size of {MAX_FRAME_BYTES} bytes"
                        ),
                        data: None,
                    },
                );
                let _ = send_stdio_response(
                    &out_tx,
                    &resp,
                    &mut shutdown_rx,
                    STDIO_SHUTDOWN_ACK_TIMEOUT,
                )
                .await;
                break;
            }
            StdinFrame::Bytes(raw) => {
                let outcome = dispatch_frame(&engine, &raw);
                if let Some(ref resp) = outcome.response {
                    let timeout = if outcome.shutdown_requested {
                        STDIO_SHUTDOWN_ACK_TIMEOUT
                    } else {
                        STDIO_WRITE_TIMEOUT
                    };
                    match send_stdio_response(&out_tx, resp, &mut shutdown_rx, timeout).await? {
                        StdioWriteStatus::Written => {}
                        StdioWriteStatus::Shutdown
                        | StdioWriteStatus::TimedOut
                        | StdioWriteStatus::BrokenPipe => {
                            if outcome.shutdown_requested {
                                let _ = shutdown_tx.send(true);
                            }
                            break;
                        }
                    }
                }
                if outcome.shutdown_requested {
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
        }
    }

    drop(out_tx);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::MockServerConfig;

    #[tokio::test]
    async fn idle_connection_survives_longer_than_mid_frame_timeout_while_partial_frame_times_out() {
        let cfg = MockServerConfig {
            mid_frame_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

        // 1. Stay idle for > 2x mid_frame_timeout (200ms vs 80ms) -> connection MUST stay alive.
        tokio::time::sleep(Duration::from_millis(200)).await;
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
            .await
            .unwrap();
        let mut client_reader = BufReader::new(client);
        let mut line = String::new();
        client_reader.read_line(&mut line).await.unwrap();
        let ok_resp: RpcResponse = serde_json::from_str(&line).unwrap();
        assert!(matches!(ok_resp, RpcResponse::Ok(_)));

        // 2. Send 1st byte of an incomplete frame and stall -> MUST time out with -32600 + id:null.
        let mut client = client_reader.into_inner();
        client.write_all(b"{\"jsonrpc\":\"2.0\"").await.unwrap();
        client.flush().await.unwrap();

        let mut client_reader = BufReader::new(client);
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(2), client_reader.read_line(&mut line))
            .await
            .expect("mid-frame timeout response must arrive promptly")
            .unwrap();
        assert!(n > 0);
        let err_resp: RpcResponse = serde_json::from_str(&line).unwrap();
        match err_resp {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, None);
                assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
            }
            other => panic!("expected Err(-32600), got {other:?}"),
        }

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn mid_frame_wait_is_cancelled_immediately_on_shutdown() {
        let cfg = MockServerConfig {
            mid_frame_timeout: Duration::from_secs(30),
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server);
        let handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx.clone(), shutdown_rx));

        client.write_all(b"{\"jsonrpc\":").await.unwrap();
        client.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("shutdown must interrupt mid-frame wait immediately")
            .unwrap();
    }

    #[tokio::test]
    async fn oversized_frame_returns_invalid_request_and_closes() {
        let engine = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (client, server) = tokio::io::duplex(256 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let server_handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

        let (cr, mut cw) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..17 {
                if cw.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = cw.write_all(b"\n").await;
        });

        let mut reader = BufReader::new(cr);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: RpcResponse = serde_json::from_str(&line).unwrap();
        match resp {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, None);
                assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
            }
            other => panic!("expected Err(-32600), got {other:?}"),
        }

        let _ = writer.await;
        server_handle.await.unwrap();
    }

    #[tokio::test]
    async fn clean_eof_closes_silently_without_parse_error() {
        let engine = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (client, server) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server);
        let server_handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

        let (mut cr, mut cw) = tokio::io::split(client);
        cw.shutdown().await.unwrap();
        let mut out = Vec::new();
        cr.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty(), "clean EOF must not emit -32700 error");
        server_handle.await.unwrap();
    }

    #[tokio::test]
    async fn exact_max_frame_boundary_and_trailing_frame_before_eof() {
        // 1. Exact MAX_FRAME_BYTES (1_048_576 wire bytes including '\n') MUST be accepted.
        let engine = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (client, server) = tokio::io::duplex(256 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let server_handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

        let prefix = r#"{"jsonrpc":"2.0","id":7,"method":"system.health"}"#;
        let pad_len = MAX_FRAME_BYTES - prefix.len() - 1;
        let mut exact_frame = Vec::with_capacity(MAX_FRAME_BYTES);
        exact_frame.extend_from_slice(prefix.as_bytes());
        exact_frame.resize(MAX_FRAME_BYTES - 1, b' ');
        exact_frame.push(b'\n');
        assert_eq!(exact_frame.len(), MAX_FRAME_BYTES);
        assert!(pad_len > 0);

        let (cr, mut cw) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            cw.write_all(&exact_frame).await.unwrap();
            // 2. Trailing frame WITHOUT '\n' followed immediately by EOF MUST also be processed.
            cw.write_all(br#"{"jsonrpc":"2.0","id":8,"method":"system.version"}"#)
                .await
                .unwrap();
            cw.shutdown().await.unwrap();
        });

        let mut reader = BufReader::new(cr);
        let mut line1 = String::new();
        reader.read_line(&mut line1).await.unwrap();
        let resp1: RpcResponse = serde_json::from_str(&line1).unwrap();
        assert!(matches!(resp1, RpcResponse::Ok(_)));

        let mut line2 = String::new();
        reader.read_line(&mut line2).await.unwrap();
        let resp2: RpcResponse = serde_json::from_str(&line2).unwrap();
        assert!(matches!(resp2, RpcResponse::Ok(_)));

        writer.await.unwrap();
        server_handle.await.unwrap();

        // 3. MAX_FRAME_BYTES + 1 (1_048_577 wire bytes including '\n') MUST be rejected (-32600).
        let engine2 = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx2, shutdown_rx2) = watch::channel(false);
        let (client2, server2) = tokio::io::duplex(256 * 1024);
        let (sr2, sw2) = tokio::io::split(server2);
        let server_handle2 =
            tokio::spawn(serve_connection(sr2, sw2, engine2, shutdown_tx2, shutdown_rx2));

        let mut over_by_one = Vec::with_capacity(MAX_FRAME_BYTES + 1);
        over_by_one.extend_from_slice(prefix.as_bytes());
        over_by_one.resize(MAX_FRAME_BYTES, b' ');
        over_by_one.push(b'\n');
        assert_eq!(over_by_one.len(), MAX_FRAME_BYTES + 1);

        let (cr2, mut cw2) = tokio::io::split(client2);
        let writer2 = tokio::spawn(async move {
            let _ = cw2.write_all(&over_by_one).await;
            let _ = cw2.shutdown().await;
        });

        let mut reader2 = BufReader::new(cr2);
        let mut line3 = String::new();
        reader2.read_line(&mut line3).await.unwrap();
        let resp3: RpcResponse = serde_json::from_str(&line3).unwrap();
        match resp3 {
            RpcResponse::Err(e) => {
                assert_eq!(e.id, None);
                assert_eq!(e.error.code, RpcErrorCode::INVALID_REQUEST);
            }
            other => panic!("expected Err(-32600) for MAX_FRAME_BYTES + 1, got {other:?}"),
        }

        let _ = writer2.await;
        server_handle2.await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_sun_path_limit_and_guard_dev_ino_mismatch_safety() {
        // 1. sun_path >= MAX_SUN_PATH_BYTES MUST be rejected before bind().
        let too_long = format!("/tmp/{}", "a".repeat(MAX_SUN_PATH_BYTES));
        let err = prepare_transport(&TransportMode::UnixSocket(PathBuf::from(too_long)), None)
            .err()
            .expect("path >= sun_path limit must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 2. UnixSocketGuard::drop MUST NOT unlink a replaced file/socket with a different (dev, ino).
        let dir = PathBuf::from(format!("/tmp/gx-guard-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("g.sock");

        let (_prepared, guard) =
            prepare_transport(&TransportMode::UnixSocket(sock_path.clone()), None).unwrap();
        // Simulate external replacement with a different inode at the same path.
        fs::remove_file(&sock_path).unwrap();
        fs::write(&sock_path, b"replaced-file").unwrap();

        drop(guard);
        assert_eq!(
            fs::read(&sock_path).unwrap(),
            b"replaced-file",
            "UnixSocketGuard must not remove replaced file whose (dev, ino) / type does not match"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
