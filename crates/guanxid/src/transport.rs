//! Two-phase safe IPC transport startup, bounded NDJSON framing, idle/mid-frame timeouts,
//! and graceful shutdown for `guanxid`.
//!
//! - **Phase 1 (single-threaded, before `Runtime::build()`):**
//!   - UDS (`#[cfg(unix)]`): raw and canonical `sun_path` length checks (`< 104` macOS /
//!     `< 108` Linux), `0o700` parent directory creation, post-`open()` `fstat` verification on the
//!     sibling `flock` lock (`is_file`, `nlink == 1`, `uid == geteuid`, `mode & 0o077 == 0`),
//!     `symlink_metadata` fail-closed stale check (`ConnectionRefused` only), atomic bind inside a
//!     sibling `0o700` staging directory + `set_permissions(0o600)` + `rename()` (zero global
//!     `umask` mutation!), RAII `(dev, ino)` cleanup guard, and `set_nonblocking(true)`.
//!   - TCP: loopback check, `StdTcpListener::bind`, `set_nonblocking(true)`, actual `local_addr()`.
//! - **Phase 2 (inside `Runtime::block_on`):**
//!   1. Reject `max_connections == 0`; register `SIGINT` / (`#[cfg(unix)]`) `SIGTERM` handlers
//!      wrapped in an RAII [`AbortOnDrop`] guard.
//!   2. Convert pre-bound listeners via `tokio::net::{UnixListener, TcpListener}::from_std`.
//!   3. Atomically write `--ready-file` (via `spawn_blocking`, `0o700` parent, `0o600` file,
//!      `sync_all`, `rename`, best-effort parent dir `fsync`).
//!   4. Emit one readiness JSON line to `stderr` (never `stdout`).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::rpc::{RpcErrorCode, MAX_FRAME_BYTES};
use guanxi_contract::CONTRACT_VERSION;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::cli::TransportMode;
use crate::rpc::RpcExecutor;
use crate::rpc::{dispatch_frame_encoded, encode_error_frame};

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
#[cfg(unix)]
use std::path::Component;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Maximum `sun_path` byte length (including trailing NUL) on macOS (`104`) and Linux (`108`).
#[cfg(all(unix, target_os = "macos"))]
const MAX_SUN_PATH_BYTES: usize = 104;
#[cfg(all(unix, not(target_os = "macos")))]
const MAX_SUN_PATH_BYTES: usize = 108;

/// Bounded wait for draining active connection tasks after shutdown signal
/// (strictly `>= RESPONSE_WRITE_TIMEOUT`).
const TASK_DRAIN_TIMEOUT: Duration = Duration::from_millis(600);
/// Bounded write/flush timeout per network response so a stalled peer cannot hang shutdown.
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded write/flush timeout for normal `--stdio` responses (immediately cancelled on signal).
const STDIO_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded write/flush timeout for `--stdio` shutdown ACK / oversize error frames.
const STDIO_SHUTDOWN_ACK_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded channel capacity for dedicated `stdin`/`stdout` threads in `--stdio` mode.
const STDIO_CHANNEL_CAPACITY: usize = 16;
/// Read buffer capacity for async NDJSON streams (`64 KiB`).
const STREAM_BUF_CAPACITY: usize = 64 * 1024;

static READY_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
#[cfg(unix)]
static STAGE_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII guard aborting a spawned background task if dropped before clean shutdown.
struct AbortOnDrop {
    handle: Option<JoinHandle<()>>,
}

impl AbortOnDrop {
    fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    async fn shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Tracks connections currently waiting in Stage 1 (0 bytes received) so saturating
/// `max_connections` with idle sockets evicts the oldest idle connection instead of
/// locking out `system.health` or `system.shutdown`.
#[derive(Default)]
struct IdleConnTracker {
    next_id: AtomicU64,
    waiters: Mutex<VecDeque<(u64, oneshot::Sender<()>)>>,
    accept_waiting: AtomicBool,
    wake_accept: Notify,
}

impl IdleConnTracker {
    fn register_owned(self: &Arc<Self>) -> (IdleRegistration, oneshot::Receiver<()>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.waiters.lock() {
            guard.push_back((id, tx));
        }
        // Check strictly after releasing `waiters` lock so a saturated accept loop
        // always either observes this waiter in `evict_oldest()` or receives this wakeup.
        self.notify_accept_if_waiting();
        (
            IdleRegistration {
                tracker: Arc::clone(self),
                id,
            },
            rx,
        )
    }

    fn notify_accept_if_waiting(&self) {
        if self.accept_waiting.load(Ordering::SeqCst) {
            self.wake_accept.notify_waiters();
        }
    }

    fn unregister(&self, id: u64) {
        if let Ok(mut guard) = self.waiters.lock() {
            if let Some(pos) = guard.iter().position(|(entry_id, _)| *entry_id == id) {
                guard.remove(pos);
            }
        }
    }

    fn evict_oldest(&self) -> bool {
        let mut guard = match self.waiters.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        while let Some((_id, tx)) = guard.pop_front() {
            if tx.send(()).is_ok() {
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    fn waiter_count(&self) -> usize {
        self.waiters.lock().map_or(0, |g| g.len())
    }

    #[cfg(test)]
    fn is_accept_waiting(&self) -> bool {
        self.accept_waiting.load(Ordering::SeqCst)
    }
}

/// RAII guard ensuring `IdleConnTracker::accept_waiting` is cleared even if the accept
/// loop future is cancelled or dropped mid-await.
struct AcceptWaitingGuard<'a> {
    tracker: &'a IdleConnTracker,
}

impl<'a> AcceptWaitingGuard<'a> {
    fn arm(tracker: &'a IdleConnTracker) -> Self {
        tracker.accept_waiting.store(true, Ordering::SeqCst);
        Self { tracker }
    }
}

impl Drop for AcceptWaitingGuard<'_> {
    fn drop(&mut self) {
        self.tracker.accept_waiting.store(false, Ordering::SeqCst);
    }
}

struct IdleRegistration {
    tracker: Arc<IdleConnTracker>,
    id: u64,
}

impl Drop for IdleRegistration {
    fn drop(&mut self) {
        self.tracker.unregister(self.id);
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
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// RAII cleanup for a temporary sibling `0o700` staging directory used during UDS bind.
#[cfg(unix)]
struct TempDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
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

/// Phase 1: validates `--ready-file` target safety and pre-binds the selected transport
/// without mutating process-global `umask`.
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

fn create_dir_all_private(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)
}

#[cfg(unix)]
fn fsync_dir(dir: &Path) {
    if let Ok(file) = fs::File::open(dir) {
        let _ = file.sync_all();
    }
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) {}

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
                format!(
                    "failed to inspect socket lock {}: {err}",
                    lock_path.display()
                ),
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
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;

    // Post-open() fstat verification BEFORE flock: reject FIFOs/devices, hardlinks, wrong owner,
    // or relaxed group/other permission bits.
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing non-regular file descriptor for socket lock {}",
                lock_path.display()
            ),
        ));
    }
    if meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing hardlinked socket lock {} (nlink={})",
                lock_path.display(),
                meta.nlink()
            ),
        ));
    }
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing socket lock {} owned by uid {} (expected {euid})",
                lock_path.display(),
                meta.uid()
            ),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing socket lock {} with unsafe permissions {:o} (must have 0077 bits clear)",
                lock_path.display(),
                meta.mode() & 0o777
            ),
        ));
    }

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
fn splitmix64_stage_suffix(seq: u64, attempt: u64) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let pid = u64::from(std::process::id());
    let mut x = nanos
        ^ pid.wrapping_mul(0xd1b5_4a32_d192_ed03)
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ attempt.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(unix)]
fn is_verified_private_dir(parent: &Path, canon_parent: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    let Ok(canon_meta) = fs::symlink_metadata(canon_parent) else {
        return false;
    };
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    meta.file_type().is_dir()
        && canon_meta.file_type().is_dir()
        && meta.dev() == canon_meta.dev()
        && meta.ino() == canon_meta.ino()
        && meta.uid() == euid
        && (meta.mode() & 0o077) == 0
        && canon_meta.uid() == euid
        && (canon_meta.mode() & 0o077) == 0
}

#[cfg(unix)]
fn restrict_and_verify_socket(sock_path: &Path) -> io::Result<()> {
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    let meta = fs::symlink_metadata(sock_path)?;
    if !meta.file_type().is_socket() || (meta.mode() & 0o777) != 0o600 {
        return Err(io::Error::other(format!(
            "Unix socket {} failed type/permission check",
            sock_path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn stage_dir_hex_digits(parent: &Path, canon_parent: &Path) -> Option<usize> {
    for (hex_digits, sample) in [(6usize, ".g000000"), (4usize, ".g0000")] {
        let stage_sock = parent.join(sample).join("s");
        let canon_stage_sock = canon_parent.join(sample).join("s");
        if stage_sock.as_os_str().as_bytes().len() < MAX_SUN_PATH_BYTES
            && canon_stage_sock.as_os_str().as_bytes().len() < MAX_SUN_PATH_BYTES
        {
            return Some(hex_digits);
        }
    }
    None
}

#[cfg(unix)]
fn bind_private_unix_socket(
    parent: &Path,
    canon_parent: &Path,
    target_path: &Path,
) -> io::Result<StdUnixListener> {
    let Some(hex_digits) = stage_dir_hex_digits(parent, canon_parent) else {
        if is_verified_private_dir(parent, canon_parent) {
            // Direct bind is safe inside an already-verified 0700 parent owned by euid (zero
            // global umask mutation and zero other-user exposure), preserving exact sun_path limit.
            let listener = StdUnixListener::bind(target_path)?;
            if let Err(err) = restrict_and_verify_socket(target_path) {
                if let Ok(meta) = fs::symlink_metadata(target_path) {
                    if meta.file_type().is_socket() {
                        let _ = fs::remove_file(target_path);
                    }
                }
                return Err(err);
            }
            fsync_dir(parent);
            return Ok(listener);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unix socket staging path length exceeds sun_path limit {MAX_SUN_PATH_BYTES}; shared parent directory {} lacks staging-dir headroom (use a shorter path or a private 0700 parent directory)",
                parent.display()
            ),
        ));
    };

    let mut created: Option<(PathBuf, TempDirGuard)> = None;
    let mut last_err = None;

    for attempt in 0..64u64 {
        let seq = STAGE_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = splitmix64_stage_suffix(seq, attempt);
        let stage_name = if hex_digits == 6 {
            format!(".g{:06x}", mixed & 0x00ff_ffff)
        } else {
            format!(".g{:04x}", mixed & 0xffff)
        };
        let stage_dir = parent.join(&stage_name);
        let stage_sock = stage_dir.join("s");

        match fs::DirBuilder::new().mode(0o700).create(&stage_dir) {
            Ok(()) => {
                created = Some((stage_sock, TempDirGuard { path: stage_dir }));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }

    let (stage_sock, _stage_guard) = created.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate sibling 0700 staging directory for Unix socket",
            )
        })
    })?;

    // Bind strictly inside the freshly created 0700 staging dir, restrict socket mode to 0600,
    // and atomically rename into place (zero process-global umask mutation).
    let listener = StdUnixListener::bind(&stage_sock)?;
    restrict_and_verify_socket(&stage_sock)?;
    fs::rename(&stage_sock, target_path)?;
    fsync_dir(parent);
    Ok(listener)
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

    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unix socket path {} must specify a file name",
                path.display()
            ),
        )
    })?;
    let lock_path = socket_lock_path(path)?;

    // Reject identical or aliased `--socket`, lock, and `--ready-file` paths before creating dirs.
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

    // Create missing parent directories with 0700 (never modifying existing /tmp 1777).
    let parent = normalized_parent(path);
    create_dir_all_private(parent)?;

    // Enforce canonicalized sun_path parity with guanxi-orchestrator's rpc_client (e.g. macOS
    // /tmp -> /private/tmp adds 8 bytes).
    let canon_parent = fs::canonicalize(parent)?;
    let canon_sock = canon_parent.join(file_name);
    let canon_bytes = canon_sock.as_os_str().as_bytes();
    if canon_bytes.len() >= MAX_SUN_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "canonical Unix socket path length {} bytes must be strictly less than sun_path limit {}",
                canon_bytes.len(),
                MAX_SUN_PATH_BYTES
            ),
        ));
    }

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

    let listener = bind_private_unix_socket(parent, &canon_parent, path)?;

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

/// Validates that `--ready-file` either does not exist yet or is strictly a regular file.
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

#[cfg(unix)]
fn resolve_normalized_target(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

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
    create_dir_all_private(parent)?;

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

    validate_ready_file_target(target)?;
    fs::rename(&tmp_path, target)?;
    guard.disarm();
    fsync_dir(parent);
    Ok(())
}

/// Only transport settings cross this boundary, never storage or policy configuration.
#[derive(Clone, Copy)]
pub struct TransportLimits {
    pub max_connections: usize,
    pub idle_connection_timeout: Duration,
    pub mid_frame_timeout: Duration,
}

pub trait Server: RpcExecutor + 'static {
    fn transport_limits(&self) -> TransportLimits;
    fn is_mock(&self) -> bool;
}

// Freeze settings once before advertising readiness. Later connections inherit
// exactly the validated limits, even if the provider is reconfigured.
struct ServerSnapshot<S> {
    engine: Arc<S>,
    limits: TransportLimits,
}

impl<S: Server> ServerSnapshot<S> {
    fn capture(engine: Arc<S>) -> Self {
        let limits = engine.transport_limits();
        Self { engine, limits }
    }
}

fn format_ready_json(transport: &str, endpoint: &str, mock_mode: bool) -> String {
    let mut ready = serde_json::json!({
        "status": "ready",
        "mock_mode": mock_mode,
        "contract_version": CONTRACT_VERSION,
        "transport": transport,
        "endpoint": endpoint,
        "pid": std::process::id(),
    });
    if mock_mode {
        ready["warning"] = "in-memory mock mode without SQLCipher or AWS Cedar".into();
    }
    ready.to_string()
}

/// Phase 2 (inside `Runtime::block_on`): validates config, registers OS signals, adopts
/// pre-bound listener, publishes readiness off-worker, and serves JSON-RPC 2.0 requests.
pub async fn run_server(
    prepared: PreparedListener,
    engine: Arc<impl Server>,
    ready_file: Option<PathBuf>,
) -> io::Result<()> {
    let server = ServerSnapshot::capture(engine);
    if !(1..=Semaphore::MAX_PERMITS).contains(&server.limits.max_connections) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_connections outside supported semaphore range",
        ));
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Step 1: Install signal handlers wrapped in AbortOnDrop so early `?` never leaks the task.
    let signal_task = AbortOnDrop::new(spawn_signal_watcher(
        shutdown_tx.clone(),
        shutdown_rx.clone(),
    )?);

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

    // Step 3: Atomically write --ready-file on blocking pool (avoiding fsync on Tokio workers).
    let ready_json = format_ready_json(transport_name, endpoint_str, server.engine.is_mock());
    if let Some(ready_path) = ready_file {
        let ready_payload = ready_json.clone();
        tokio::task::spawn_blocking(move || write_ready_file_atomic(&ready_path, &ready_payload))
            .await
            .map_err(io::Error::other)??;
    }

    // Step 4: Emit exactly one readiness JSON line to stderr (never stdout).
    let stderr_payload = ready_json;
    tokio::task::spawn_blocking(move || {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{stderr_payload}")?;
        stderr.flush()
    })
    .await
    .map_err(io::Error::other)??;

    let result = match active {
        ActiveTransport::Stdio => run_stdio_loop(server.engine, shutdown_tx, shutdown_rx).await,
        #[cfg(unix)]
        ActiveTransport::Unix { listener, .. } => {
            run_accept_loop(listener, server, shutdown_tx, shutdown_rx).await
        }
        ActiveTransport::Tcp { listener, .. } => {
            run_accept_loop(listener, server, shutdown_tx, shutdown_rx).await
        }
    };

    signal_task.shutdown().await;
    result
}

fn spawn_signal_watcher(
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<JoinHandle<()>> {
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

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(ts) => tokio::time::sleep_until(ts).await,
        None => std::future::pending::<()>().await,
    }
}

trait AcceptListener {
    type ReadHalf: AsyncRead + Unpin + Send + 'static;
    type WriteHalf: AsyncWrite + Unpin + Send + 'static;

    async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)>;
}

#[cfg(unix)]
impl AcceptListener for UnixListener {
    type ReadHalf = tokio::net::unix::OwnedReadHalf;
    type WriteHalf = tokio::net::unix::OwnedWriteHalf;

    async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
        let (stream, _addr): (UnixStream, _) = self.accept().await?;
        Ok(stream.into_split())
    }
}

impl AcceptListener for TcpListener {
    type ReadHalf = tokio::net::tcp::OwnedReadHalf;
    type WriteHalf = tokio::net::tcp::OwnedWriteHalf;

    async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
        let (stream, _addr): (TcpStream, _) = self.accept().await?;
        let _ = stream.set_nodelay(true);
        Ok(stream.into_split())
    }
}

async fn run_accept_loop<L: AcceptListener>(
    listener: L,
    server: ServerSnapshot<impl Server>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let idle_tracker = Arc::new(IdleConnTracker::default());
    run_accept_loop_with_tracker(listener, server, idle_tracker, shutdown_tx, shutdown_rx).await
}

async fn run_accept_loop_with_tracker<L: AcceptListener>(
    listener: L,
    server: ServerSnapshot<impl Server>,
    idle_tracker: Arc<IdleConnTracker>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let ServerSnapshot { engine, limits } = server;
    let semaphore = Arc::new(Semaphore::new(limits.max_connections));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}

        let (read_half, write_half) = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = listener.accept_split() => match res {
                Ok(halves) => halves,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            }
        };

        let permit = match Arc::clone(&semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                // Evict oldest 0-byte idle connection ONLY after a new incoming connection has
                // actually been accepted and needs a slot, so reaching `max_connections` by itself
                // never drops an existing client. At most one accepted socket waits here at a time
                // (bounded resource budget), and it is dropped immediately on shutdown.
                let waiting = AcceptWaitingGuard::arm(&idle_tracker);
                let acquired = loop {
                    if let Ok(p) = Arc::clone(&semaphore).try_acquire_owned() {
                        break Some(p);
                    }
                    // Register `notified` with `enable()` BEFORE `evict_oldest()` so a
                    // `notify_waiters()` call cannot be missed and no stale permit lingers.
                    let notified = idle_tracker.wake_accept.notified();
                    tokio::pin!(notified);
                    let _ = notified.as_mut().enable();
                    let _ = idle_tracker.evict_oldest();
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => break None,
                        res = Arc::clone(&semaphore).acquire_owned() => match res {
                            Ok(p) => break Some(p),
                            Err(_) => break None,
                        },
                        _ = &mut notified => continue,
                    }
                };
                drop(waiting);
                match acquired {
                    Some(p) => p,
                    None => {
                        drop((read_half, write_half));
                        break;
                    }
                }
            }
        };

        if *shutdown_rx.borrow() {
            drop((read_half, write_half, permit));
            break;
        }

        let conn_engine = Arc::clone(&engine);
        let conn_tx = shutdown_tx.clone();
        let conn_rx = shutdown_rx.clone();
        // Register in IdleConnTracker BEFORE spawning so burst accepts of `max_connections`
        // sockets are immediately evictable with zero task-scheduling race window.
        let initial_idle = idle_tracker.register_owned();
        let conn_idle = Arc::clone(&idle_tracker);
        tasks.spawn(async move {
            let _permit = permit;
            serve_connection_with_tracker(
                read_half,
                write_half,
                ServerSnapshot {
                    engine: conn_engine,
                    limits,
                },
                conn_tx,
                conn_rx,
                Some(conn_idle),
                Some(initial_idle),
            )
            .await;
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
    IdleTimeout,
    Evicted,
    MidFrameTimeout,
    Shutdown,
}

async fn read_next_frame<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    idle_connection_timeout: Duration,
    mid_frame_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
    idle_tracker: Option<&Arc<IdleConnTracker>>,
    initial_idle: Option<(IdleRegistration, oneshot::Receiver<()>)>,
) -> io::Result<FrameRead> {
    // Stage 1: Idle wait for 1st byte, bounded by idle_connection_timeout and evictable when
    // max_connections saturates with 0-byte sockets. Ready buffered/socket data always wins over
    // eviction so active connections are never spuriously dropped.
    let idle_deadline = tokio::time::Instant::now().checked_add(idle_connection_timeout);
    let first_chunk_len = if !reader.buffer().is_empty() {
        if let Some((reg, mut evict_rx)) = initial_idle {
            // Linearize against `evict_oldest()`: closing prevents a late send, and if a send
            // already landed, wake the saturated accept loop so it evicts another idle slot.
            evict_rx.close();
            if evict_rx.try_recv().is_ok() {
                reg.tracker.notify_accept_if_waiting();
            }
        }
        reader.buffer().len()
    } else if let Some((reg, mut evict_rx)) =
        initial_idle.or_else(|| idle_tracker.map(IdleConnTracker::register_owned))
    {
        tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => return Ok(FrameRead::Shutdown),
            res = reader.fill_buf() => {
                let len = res?.len();
                evict_rx.close();
                if evict_rx.try_recv().is_ok() {
                    reg.tracker.notify_accept_if_waiting();
                }
                len
            }
            _ = &mut evict_rx => return Ok(FrameRead::Evicted),
            _ = sleep_until_opt(idle_deadline) => return Ok(FrameRead::IdleTimeout),
        }
    } else {
        tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => return Ok(FrameRead::Shutdown),
            _ = sleep_until_opt(idle_deadline) => return Ok(FrameRead::IdleTimeout),
            res = reader.fill_buf() => res?.len(),
        }
    };
    if first_chunk_len == 0 {
        return Ok(FrameRead::Eof);
    }

    // Stage 2: First byte arrived (IdleRegistration already dropped!) — enforce bounded frame
    // length AND overflow-safe mid-frame timeout.
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now().checked_add(mid_frame_timeout);
    let read_res = tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => return Ok(FrameRead::Shutdown),
        _ = sleep_until_opt(deadline) => return Ok(FrameRead::MidFrameTimeout),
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

async fn write_async_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    shutdown_write: bool,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
) -> io::Result<()> {
    let write_fut = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
        writer.write_all(frame).await?;
        writer.flush().await?;
        if shutdown_write {
            writer.shutdown().await?;
        }
        Ok::<(), io::Error>(())
    });

    let res = if let Some(rx) = cancel_rx {
        tokio::select! {
            biased;
            _ = wait_shutdown(rx) => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "server shutting down"));
            }
            r = write_fut => r,
        }
    } else {
        write_fut.await
    };

    res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response write timed out"))??;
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
    let deadline = tokio::time::Instant::now().checked_add(OVERSIZE_DRAIN_TIMEOUT);
    let mut scratch = [0u8; 4096];
    let mut drained: usize = 0;

    while drained < OVERSIZE_DRAIN_MAX_BYTES {
        let n = tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => break,
            _ = sleep_until_opt(deadline) => break,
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
    write_half: W,
    engine: Arc<impl Server>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_connection_with_tracker(
        read_half,
        write_half,
        ServerSnapshot::capture(engine),
        shutdown_tx,
        shutdown_rx,
        None,
        None,
    )
    .await;
}

async fn serve_connection_with_tracker<R, W>(
    read_half: R,
    mut write_half: W,
    server: ServerSnapshot<impl Server>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    idle_tracker: Option<Arc<IdleConnTracker>>,
    mut initial_idle: Option<(IdleRegistration, oneshot::Receiver<()>)>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, read_half);
    let ServerSnapshot { engine, limits } = server;
    let idle_connection_timeout = limits.idle_connection_timeout;
    let mid_frame_timeout = limits.mid_frame_timeout;

    loop {
        match read_next_frame(
            &mut reader,
            idle_connection_timeout,
            mid_frame_timeout,
            &mut shutdown_rx,
            idle_tracker.as_ref(),
            initial_idle.take(),
        )
        .await
        {
            Ok(FrameRead::Eof)
            | Ok(FrameRead::Shutdown)
            | Ok(FrameRead::IdleTimeout)
            | Ok(FrameRead::Evicted) => break,
            Ok(FrameRead::TooLarge) => {
                let frame = encode_error_frame(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    format!("frame exceeds maximum allowed size of {MAX_FRAME_BYTES} bytes"),
                    None,
                );
                let _ =
                    write_async_frame(&mut write_half, &frame, true, Some(&mut shutdown_rx)).await;
                drain_after_oversize(&mut reader, &mut shutdown_rx).await;
                break;
            }
            Ok(FrameRead::MidFrameTimeout) => {
                let frame = encode_error_frame(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    "incomplete JSON-RPC frame timed out before newline".to_owned(),
                    None,
                );
                let _ =
                    write_async_frame(&mut write_half, &frame, true, Some(&mut shutdown_rx)).await;
                break;
            }
            Ok(FrameRead::Frame { bytes, hit_eof }) => {
                let outcome = dispatch_frame_encoded(engine.as_ref(), &bytes);
                let finish_write = outcome.shutdown_requested || hit_eof;
                if let Some(ref frame) = outcome.frame {
                    // Normal responses cancel immediately on external shutdown; shutdown ACK gets
                    // RESPONSE_WRITE_TIMEOUT so the caller reliably observes `shutting_down: true`.
                    let cancel = if outcome.shutdown_requested {
                        None
                    } else {
                        Some(&mut shutdown_rx)
                    };
                    if write_async_frame(&mut write_half, frame, finish_write, cancel)
                        .await
                        .is_err()
                    {
                        if outcome.shutdown_requested {
                            let _ = shutdown_tx.send(true);
                        }
                        break;
                    }
                } else if outcome.shutdown_requested {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => (),
                        _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write_half.shutdown()) => (),
                    };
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
    // descriptor that avoids locking Rust's global `std::io::stdout()` mutex.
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
                    stdout.write_all(&job.payload).and_then(|()| stdout.flush())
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

async fn send_stdio_frame(
    out_tx: &mpsc::Sender<StdoutWriteJob>,
    frame: Vec<u8>,
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> StdioWriteStatus {
    let (ack_tx, ack_rx) = oneshot::channel();
    let deadline = tokio::time::Instant::now().checked_add(timeout);

    let permit = tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => return StdioWriteStatus::Shutdown,
        _ = sleep_until_opt(deadline) => return StdioWriteStatus::TimedOut,
        res = out_tx.reserve() => match res {
            Ok(p) => p,
            Err(_) => return StdioWriteStatus::BrokenPipe,
        }
    };
    permit.send(StdoutWriteJob {
        payload: frame,
        ack: ack_tx,
    });

    tokio::select! {
        biased;
        _ = wait_shutdown(shutdown_rx) => StdioWriteStatus::Shutdown,
        _ = sleep_until_opt(deadline) => StdioWriteStatus::TimedOut,
        res = ack_rx => match res {
            Ok(Ok(())) => StdioWriteStatus::Written,
            Ok(Err(_)) | Err(_) => StdioWriteStatus::BrokenPipe,
        }
    }
}

async fn run_stdio_loop(
    engine: Arc<impl Server>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let out_tx = spawn_stdout_writer()?;
    let (tx, mut rx) = mpsc::channel::<StdinFrame>(STDIO_CHANNEL_CAPACITY);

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
                let err_frame = encode_error_frame(
                    None,
                    RpcErrorCode::INVALID_REQUEST,
                    format!("frame exceeds maximum allowed size of {MAX_FRAME_BYTES} bytes"),
                    None,
                );
                let _ = send_stdio_frame(
                    &out_tx,
                    err_frame,
                    &mut shutdown_rx,
                    STDIO_SHUTDOWN_ACK_TIMEOUT,
                )
                .await;
                break;
            }
            StdinFrame::Bytes(raw) => {
                let outcome = dispatch_frame_encoded(engine.as_ref(), &raw);
                if let Some(resp_frame) = outcome.frame {
                    let timeout = if outcome.shutdown_requested {
                        STDIO_SHUTDOWN_ACK_TIMEOUT
                    } else {
                        STDIO_WRITE_TIMEOUT
                    };
                    match send_stdio_frame(&out_tx, resp_frame, &mut shutdown_rx, timeout).await {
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
    use crate::engine::{MockEngine, MockServerConfig};
    use guanxi_contract::rpc::RpcResponse;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn readiness_identifies_the_selected_backend() {
        for is_mock in [false, true] {
            let frame = format_ready_json("stdio", "stdio", is_mock);
            let ready: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert_eq!(ready["status"], "ready");
            assert_eq!(ready["mock_mode"], is_mock);
            assert_eq!(ready.get("warning").is_some(), is_mock);
        }
    }

    struct PrivateTestDir {
        path: PathBuf,
    }

    impl PrivateTestDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let pid = std::process::id();
            #[cfg(unix)]
            let base = PathBuf::from("/tmp");
            #[cfg(not(unix))]
            let base = std::env::temp_dir();

            for _ in 0..64 {
                let seq = SEQ.fetch_add(1, Ordering::Relaxed);
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos());
                let dir = base.join(format!("gx-{tag}-{pid}-{seq}-{nanos:x}"));
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                builder.mode(0o700);
                match builder.create(&dir) {
                    Ok(()) => return Self { path: dir },
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create private test dir {}: {e}", dir.display()),
                }
            }
            panic!("exhausted private test dir attempts for {tag}");
        }
    }

    impl Drop for PrivateTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test]
    async fn idle_connection_survives_longer_than_mid_frame_timeout_while_partial_frame_times_out()
    {
        let cfg = MockServerConfig {
            mid_frame_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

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
    async fn f07_idle_timeout_and_oldest_idle_eviction_prevent_lockout() {
        // 1. Short idle_connection_timeout closes a 0-byte connection silently.
        let cfg = MockServerConfig {
            idle_connection_timeout: Duration::from_millis(60),
            mid_frame_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (client, server) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server);
        let handle = tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));
        let (mut cr, _cw) = tokio::io::split(client);
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), cr.read_to_end(&mut out))
            .await
            .expect("idle connection must close on idle_connection_timeout")
            .unwrap();
        assert!(out.is_empty());
        handle.await.unwrap();

        // 2. Oldest-idle eviction wakes up the oldest 0-byte waiter when permits saturate.
        let tracker = Arc::new(IdleConnTracker::default());
        let engine2 = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (tx2, rx2) = watch::channel(false);
        let (client2, server2) = tokio::io::duplex(4096);
        let (sr2, sw2) = tokio::io::split(server2);
        let handle2 = tokio::spawn(serve_connection_with_tracker(
            sr2,
            sw2,
            ServerSnapshot::capture(engine2),
            tx2,
            rx2,
            Some(Arc::clone(&tracker)),
            None,
        ));
        let (mut cr2, _cw2) = tokio::io::split(client2);
        // Wait until registration completes, then evict oldest.
        for _ in 0..50 {
            if tracker.evict_oldest() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mut out2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), cr2.read_to_end(&mut out2))
            .await
            .expect("evicted idle connection must close promptly")
            .unwrap();
        assert!(out2.is_empty());
        handle2.await.unwrap();
    }

    #[tokio::test]
    async fn f58_duration_max_does_not_panic_and_zero_max_connections_errors() {
        let cfg = MockServerConfig {
            idle_connection_timeout: Duration::MAX,
            mid_frame_timeout: Duration::MAX,
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server);
        let handle = tokio::spawn(serve_connection(
            sr,
            sw,
            engine,
            shutdown_tx.clone(),
            shutdown_rx,
        ));

        client.write_all(b"{\"jsonrpc\":").await.unwrap();
        client.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = shutdown_tx.send(true);
        handle.await.unwrap();

        let bad_cfg = MockServerConfig {
            max_connections: 0,
            ..Default::default()
        };
        let err = run_server(
            PreparedListener::Stdio,
            Arc::new(MockEngine::new(bad_cfg)),
            None,
        )
        .await
        .expect_err("max_connections == 0 must fail cleanly");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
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
        let handle = tokio::spawn(serve_connection(
            sr,
            sw,
            engine,
            shutdown_tx.clone(),
            shutdown_rx,
        ));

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
        let server_handle =
            tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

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
        let server_handle =
            tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

        let (mut cr, mut cw) = tokio::io::split(client);
        cw.shutdown().await.unwrap();
        let mut out = Vec::new();
        cr.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty(), "clean EOF must not emit -32700 error");
        server_handle.await.unwrap();
    }

    #[tokio::test]
    async fn exact_max_frame_boundary_multi_chunk_slow_drip_and_trailing_frame() {
        let engine = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (client, server) = tokio::io::duplex(256 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let server_handle =
            tokio::spawn(serve_connection(sr, sw, engine, shutdown_tx, shutdown_rx));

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
            // Slow-drip valid frame in two chunks across a short delay.
            cw.write_all(br#"{"jsonrpc":"2.0","id":8,"#).await.unwrap();
            cw.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cw.write_all(br#""method":"system.version"}"#)
                .await
                .unwrap();
            cw.shutdown().await.unwrap();
        });

        let mut reader = BufReader::new(cr);
        let mut line1 = String::new();
        reader.read_line(&mut line1).await.unwrap();
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(&line1).unwrap(),
            RpcResponse::Ok(_)
        ));

        let mut line2 = String::new();
        reader.read_line(&mut line2).await.unwrap();
        assert!(matches!(
            serde_json::from_str::<RpcResponse>(&line2).unwrap(),
            RpcResponse::Ok(_)
        ));

        writer.await.unwrap();
        server_handle.await.unwrap();

        let engine2 = Arc::new(MockEngine::new(MockServerConfig::default()));
        let (shutdown_tx2, shutdown_rx2) = watch::channel(false);
        let (client2, server2) = tokio::io::duplex(256 * 1024);
        let (sr2, sw2) = tokio::io::split(server2);
        let server_handle2 = tokio::spawn(serve_connection(
            sr2,
            sw2,
            engine2,
            shutdown_tx2,
            shutdown_rx2,
        ));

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
    fn unix_sun_path_canonical_parity_lock_fstat_private_dirs_and_guard_safety() {
        // 1. Raw sun_path >= MAX_SUN_PATH_BYTES rejected.
        let too_long = format!("/tmp/{}", "a".repeat(MAX_SUN_PATH_BYTES));
        let err = prepare_transport(&TransportMode::UnixSocket(PathBuf::from(too_long)), None)
            .err()
            .expect("path >= sun_path limit must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 2. Canonical /tmp -> /private/tmp (+8 bytes on macOS) parity check (F-32).
        #[cfg(target_os = "macos")]
        {
            let dir = PrivateTestDir::new("c");
            let base_len = dir.path.as_os_str().as_bytes().len();
            let raw_target_len = MAX_SUN_PATH_BYTES - 4; // raw < 104, canonical >= 104
            let pad = raw_target_len.saturating_sub(base_len + 1);
            let sock = dir
                .path
                .join(format!("{}.s", "p".repeat(pad.saturating_sub(2))));
            assert!(sock.as_os_str().as_bytes().len() < MAX_SUN_PATH_BYTES);
            let err_canon = prepare_transport(&TransportMode::UnixSocket(sock), None)
                .err()
                .expect("canonical path >= 104 must fail on macOS");
            assert_eq!(err_canon.kind(), io::ErrorKind::InvalidInput);
        }

        // 3. Nested missing parent dir created with mode 0700 and socket/lock with mode 0600
        //    (F-31 + F-57).
        let dir = PrivateTestDir::new("g");
        assert_eq!(
            fs::symlink_metadata(&dir.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let nested_parent = dir.path.join("sub");
        let sock_path = nested_parent.join("g.sock");
        let lock_path = nested_parent.join(".g.sock.lock");
        let (_prepared, guard) =
            prepare_transport(&TransportMode::UnixSocket(sock_path.clone()), None).unwrap();
        assert_eq!(
            fs::symlink_metadata(&nested_parent)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&sock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&lock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 4. UnixSocketGuard::drop MUST NOT unlink a replaced file/socket with different (dev, ino).
        fs::remove_file(&sock_path).unwrap();
        fs::write(&sock_path, b"replaced-file").unwrap();
        drop(guard);
        assert_eq!(fs::read(&sock_path).unwrap(), b"replaced-file");

        // 5. F-31: acquire_socket_lock rejects hardlinked and world-writable (0666) lock files.
        let lock_a = dir.path.join(".hl.lock");
        let lock_b = dir.path.join("hl.other");
        fs::write(&lock_a, b"").unwrap();
        fs::set_permissions(&lock_a, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&lock_a, &lock_b).unwrap();
        assert_eq!(
            acquire_socket_lock(&lock_a, &dir.path.join("hl.sock"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );

        let wide_lock = dir.path.join(".wide.lock");
        fs::write(&wide_lock, b"").unwrap();
        fs::set_permissions(&wide_lock, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            acquire_socket_lock(&wide_lock, &dir.path.join("wide.sock"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(unix)]
    #[test]
    fn cr1_b01_precreated_g1_through_g64_staging_dirs_do_not_block_startup() {
        let dir = PrivateTestDir::new("s");
        for seq in 1..=64 {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.path.join(format!(".g{seq}")))
                .unwrap();
        }
        let sock_path = dir.path.join("ok.sock");
        let (_prepared, guard) =
            prepare_transport(&TransportMode::UnixSocket(sock_path.clone()), None)
                .expect("pre-created .g1..=.g64 must not block UDS bind");
        assert_eq!(
            fs::symlink_metadata(&sock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(guard);
        assert!(fs::symlink_metadata(&sock_path).is_err());
        assert!(fs::symlink_metadata(dir.path.join(".g1")).is_ok());
        assert!(fs::symlink_metadata(dir.path.join(".g64")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn cr1_b02_near_sun_path_limit_allows_private_parent_and_rejects_shared_parent() {
        // Construct a directory whose canonical path has length MAX_SUN_PATH_BYTES - 7, so:
        // - canonical socket `<dir>/s.sk` has length MAX_SUN_PATH_BYTES - 2 (< limit),
        // - canonical socket `<dir>/s.sck` has length MAX_SUN_PATH_BYTES - 1 (< limit),
        // - even compact staging socket `<dir>/.g0000/s` has length MAX_SUN_PATH_BYTES + 2 (>= limit).
        let base = PrivateTestDir::new("b2");
        let canon_base = fs::canonicalize(&base.path).unwrap();
        let target_canon_parent_len = MAX_SUN_PATH_BYTES - 7;
        let pad_len = target_canon_parent_len
            .checked_sub(canon_base.as_os_str().as_bytes().len() + 1)
            .expect("PrivateTestDir canonical path must leave room for padding");

        let priv_parent = base.path.join("p".repeat(pad_len));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&priv_parent)
            .unwrap();
        let canon_priv = fs::canonicalize(&priv_parent).unwrap();
        assert_eq!(
            canon_priv.as_os_str().as_bytes().len(),
            target_canon_parent_len
        );
        assert!(
            canon_priv
                .join(".g0000")
                .join("s")
                .as_os_str()
                .as_bytes()
                .len()
                >= MAX_SUN_PATH_BYTES
        );
        let priv_sock = priv_parent.join("s.sck");
        assert_eq!(
            canon_priv.join("s.sck").as_os_str().as_bytes().len(),
            MAX_SUN_PATH_BYTES - 1
        );
        let (_prepared, guard) =
            prepare_transport(&TransportMode::UnixSocket(priv_sock.clone()), None)
                .expect("private 0700 parent near MAX_SUN_PATH_BYTES - 1 must succeed");
        assert_eq!(
            fs::symlink_metadata(&priv_sock)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(guard);

        let shared_parent = base.path.join("w".repeat(pad_len));
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&shared_parent)
            .unwrap();
        // Ensure explicit mode 0755 regardless of process umask.
        fs::set_permissions(&shared_parent, fs::Permissions::from_mode(0o755)).unwrap();
        let shared_sock = shared_parent.join("s.sck");
        let err = prepare_transport(&TransportMode::UnixSocket(shared_sock), None)
            .err()
            .expect("shared 0755 parent lacking staging-dir headroom must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let msg = err.to_string();
        assert!(
            msg.contains("staging-dir headroom") && msg.contains("shared"),
            "unexpected error message: {msg}"
        );
    }

    #[tokio::test]
    async fn cr1_b03_ready_data_beats_eviction_and_burst_64_idle_allows_65th_health() {
        // 1. Ready data on a connection MUST win over an already-signaled eviction token.
        let tracker = Arc::new(IdleConnTracker::default());
        let (reg, evict_rx) = tracker.register_owned();
        assert!(
            tracker.evict_oldest(),
            "registered waiter must receive eviction signal"
        );
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        let (sr, _sw) = tokio::io::split(server);
        let mut reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, sr);
        let (_tx, mut shutdown_rx) = watch::channel(false);
        let frame = read_next_frame(
            &mut reader,
            Duration::from_secs(5),
            Duration::from_secs(5),
            &mut shutdown_rx,
            Some(&tracker),
            Some((reg, evict_rx)),
        )
        .await
        .unwrap();
        assert!(
            matches!(frame, FrameRead::Frame { .. }),
            "ready data must beat eviction without spurious drop"
        );

        // 2. Burst-accept of 64 idle connections via run_accept_loop immediately registers every
        //    connection before spawning, so the 65th system.health request succeeds immediately.
        struct ChannelAcceptListener {
            rx: tokio::sync::Mutex<
                mpsc::Receiver<(
                    tokio::io::ReadHalf<tokio::io::DuplexStream>,
                    tokio::io::WriteHalf<tokio::io::DuplexStream>,
                )>,
            >,
        }
        impl AcceptListener for ChannelAcceptListener {
            type ReadHalf = tokio::io::ReadHalf<tokio::io::DuplexStream>;
            type WriteHalf = tokio::io::WriteHalf<tokio::io::DuplexStream>;

            async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
                let mut rx = self.rx.lock().await;
                rx.recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))
            }
        }

        let (conn_tx, conn_rx) = mpsc::channel(128);
        let listener = ChannelAcceptListener {
            rx: tokio::sync::Mutex::new(conn_rx),
        };
        let cfg = MockServerConfig {
            max_connections: 64,
            idle_connection_timeout: Duration::from_secs(30),
            mid_frame_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let engine = Arc::new(MockEngine::new(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_accept_loop(
            listener,
            ServerSnapshot::capture(engine),
            shutdown_tx.clone(),
            shutdown_rx,
        ));

        let mut idle_clients = Vec::with_capacity(64);
        for _ in 0..64 {
            let (c, s) = tokio::io::duplex(4096);
            conn_tx.send(tokio::io::split(s)).await.unwrap();
            idle_clients.push(c);
        }

        let (mut health_client, health_server) = tokio::io::duplex(4096);
        conn_tx.send(tokio::io::split(health_server)).await.unwrap();
        health_client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":65,\"method\":\"system.health\"}\n")
            .await
            .unwrap();
        health_client.flush().await.unwrap();

        let mut health_reader = BufReader::new(health_client);
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), health_reader.read_line(&mut line))
            .await
            .expect("65th system.health must not stall behind 64 burst idle connections")
            .unwrap();
        assert!(n > 0);
        let resp: RpcResponse = serde_json::from_str(&line).unwrap();
        assert!(matches!(resp, RpcResponse::Ok(_)));

        let _ = shutdown_tx.send(true);
        drop(conn_tx);
        drop(idle_clients);
        drop(health_reader);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("accept loop shuts down cleanly")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn cr2_b01_accept_loop_wakes_on_ready_beat_and_busy_to_idle_transition() {
        struct ChannelAcceptListener {
            rx: tokio::sync::Mutex<
                mpsc::Receiver<(
                    tokio::io::ReadHalf<tokio::io::DuplexStream>,
                    tokio::io::WriteHalf<tokio::io::DuplexStream>,
                )>,
            >,
        }
        impl AcceptListener for ChannelAcceptListener {
            type ReadHalf = tokio::io::ReadHalf<tokio::io::DuplexStream>;
            type WriteHalf = tokio::io::WriteHalf<tokio::io::DuplexStream>;

            async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
                let mut rx = self.rx.lock().await;
                rx.recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))
            }
        }

        // Fast-path unit check: `!reader.buffer().is_empty()` with pre-evicted `initial_idle`
        // wakes an armed accept waiter via `wake_accept`.
        {
            let tracker = Arc::new(IdleConnTracker::default());
            let _waiting = AcceptWaitingGuard::arm(&tracker);
            let notified = tracker.wake_accept.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();

            let (mut client, server) = tokio::io::duplex(4096);
            client
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            client.flush().await.unwrap();
            let (sr, _sw) = tokio::io::split(server);
            let mut reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, sr);
            assert!(!reader.fill_buf().await.unwrap().is_empty());

            let (reg, evict_rx) = tracker.register_owned();
            assert!(tracker.evict_oldest());
            let (_tx, mut shutdown_rx) = watch::channel(false);
            let frame = read_next_frame(
                &mut reader,
                Duration::from_secs(120),
                Duration::from_secs(10),
                &mut shutdown_rx,
                Some(&tracker),
                Some((reg, evict_rx)),
            )
            .await
            .unwrap();
            assert!(matches!(frame, FrameRead::Frame { .. }));
            tokio::time::timeout(Duration::from_millis(200), notified)
                .await
                .expect("pre-buffered ready frame beating eviction must wake accept loop");
        }

        // Case A: #1 is a ready persistent connection (bytes pre-written), #2..=#64 are 0-byte
        // idle connections. When #65 saturates max_connections, #1 wins over eviction and serves
        // its request (and a follow-up request), #2 is evicted immediately, and #65 succeeds
        // without waiting 120 s.
        {
            let (conn_tx, conn_rx) = mpsc::channel(128);
            let listener = ChannelAcceptListener {
                rx: tokio::sync::Mutex::new(conn_rx),
            };
            let cfg = MockServerConfig {
                max_connections: 64,
                idle_connection_timeout: Duration::from_secs(120),
                mid_frame_timeout: Duration::from_secs(10),
                ..Default::default()
            };
            let engine = Arc::new(MockEngine::new(cfg));
            let tracker = Arc::new(IdleConnTracker::default());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_task = tokio::spawn(run_accept_loop_with_tracker(
                listener,
                ServerSnapshot::capture(engine),
                Arc::clone(&tracker),
                shutdown_tx.clone(),
                shutdown_rx,
            ));

            let (mut c1, s1) = tokio::io::duplex(4096);
            c1.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c1.flush().await.unwrap();
            conn_tx.send(tokio::io::split(s1)).await.unwrap();

            let mut idle_clients = Vec::with_capacity(63);
            for _ in 2..=64 {
                let (c, s) = tokio::io::duplex(4096);
                conn_tx.send(tokio::io::split(s)).await.unwrap();
                idle_clients.push(c);
            }

            let (mut c65, s65) = tokio::io::duplex(4096);
            c65.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":65,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c65.flush().await.unwrap();
            conn_tx.send(tokio::io::split(s65)).await.unwrap();

            // #65 must succeed promptly.
            let mut r65 = BufReader::new(c65);
            let mut line65 = String::new();
            let n65 = tokio::time::timeout(Duration::from_secs(2), r65.read_line(&mut line65))
                .await
                .expect("Case A: #65 must evict #2 immediately without waiting 120 s")
                .unwrap();
            assert!(n65 > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line65).unwrap(),
                RpcResponse::Ok(_)
            ));

            // #1 must NOT have been evicted and serves both request 1 and a follow-up request.
            let mut r1 = BufReader::new(c1);
            let mut line1 = String::new();
            let n1 = tokio::time::timeout(Duration::from_secs(2), r1.read_line(&mut line1))
                .await
                .expect("Case A: #1 must serve its ready request")
                .unwrap();
            assert!(n1 > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line1).unwrap(),
                RpcResponse::Ok(_)
            ));
            let mut c1 = r1.into_inner();
            c1.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c1.flush().await.unwrap();
            let mut r1 = BufReader::new(c1);
            line1.clear();
            let n1b = tokio::time::timeout(Duration::from_secs(2), r1.read_line(&mut line1))
                .await
                .expect("Case A: #1 must remain open as a persistent connection")
                .unwrap();
            assert!(n1b > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line1).unwrap(),
                RpcResponse::Ok(_)
            ));

            // #2 (oldest 0-byte idle connection) must have been evicted with clean EOF.
            let (mut c2_read, _c2_write) = tokio::io::split(idle_clients.remove(0));
            let mut eof_buf = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), c2_read.read_to_end(&mut eof_buf))
                .await
                .expect("Case A: #2 must be evicted with clean EOF")
                .unwrap();
            assert!(eof_buf.is_empty());

            let _ = shutdown_tx.send(true);
            drop(conn_tx);
            drop(idle_clients);
            drop(r1);
            drop(r65);
            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("Case A accept loop shuts down cleanly")
                .unwrap()
                .unwrap();
        }

        // Case B: All 64 connections are busy in Stage 2 (partial frames received, so
        // IdleConnTracker is empty) while #65 waits for a permit. Once all 64 finish and
        // transition back to Stage 1 idle, #65 wakes immediately and evicts one without
        // waiting 120 s.
        {
            let (conn_tx, conn_rx) = mpsc::channel(128);
            let listener = ChannelAcceptListener {
                rx: tokio::sync::Mutex::new(conn_rx),
            };
            let cfg = MockServerConfig {
                max_connections: 64,
                idle_connection_timeout: Duration::from_secs(120),
                mid_frame_timeout: Duration::from_secs(10),
                ..Default::default()
            };
            let engine = Arc::new(MockEngine::new(cfg));
            let tracker = Arc::new(IdleConnTracker::default());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_task = tokio::spawn(run_accept_loop_with_tracker(
                listener,
                ServerSnapshot::capture(engine),
                Arc::clone(&tracker),
                shutdown_tx.clone(),
                shutdown_rx,
            ));

            let mut busy_clients = Vec::with_capacity(64);
            for _ in 0..64 {
                let (mut c, s) = tokio::io::duplex(4096);
                c.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":")
                    .await
                    .unwrap();
                c.flush().await.unwrap();
                conn_tx.send(tokio::io::split(s)).await.unwrap();
                busy_clients.push(c);
            }

            // Send #65 once all 64 busy clients have been queued; accept_split() runs BEFORE
            // semaphore acquisition, so reaching max_connections alone does NOT arm accept_waiting
            // until #65 actually arrives and needs a permit.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if conn_tx.capacity() == 128 && tracker.waiter_count() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("Case B: all 64 busy connections must be accepted into Stage 2");
            assert!(
                !tracker.is_accept_waiting(),
                "Case B: reaching max_connections without a waiting 65th client must not arm eviction"
            );

            let (mut c65, s65) = tokio::io::duplex(4096);
            c65.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":65,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c65.flush().await.unwrap();
            conn_tx.send(tokio::io::split(s65)).await.unwrap();

            // Wait until #65 is accepted and blocked inside the saturation wake-up loop with
            // `accept_waiting == true` and 0 idle waiters.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if conn_tx.is_closed()
                        || (tracker.is_accept_waiting() && tracker.waiter_count() == 0)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("Case B: accept loop must enter saturation once #65 connects");
            assert!(tracker.is_accept_waiting());
            assert_eq!(tracker.waiter_count(), 0);

            // Finish all 64 requests so they return to Stage 1 idle.
            let mut busy_readers = Vec::with_capacity(64);
            for mut c in busy_clients {
                c.write_all(b"\"system.health\"}\n").await.unwrap();
                c.flush().await.unwrap();
                busy_readers.push(BufReader::new(c));
            }
            let mut kept_readers = Vec::with_capacity(64);
            for mut r in busy_readers {
                let mut line = String::new();
                let n = tokio::time::timeout(Duration::from_secs(2), r.read_line(&mut line))
                    .await
                    .expect("Case B: busy connection must finish its request")
                    .unwrap();
                assert!(n > 0);
                assert!(matches!(
                    serde_json::from_str::<RpcResponse>(&line).unwrap(),
                    RpcResponse::Ok(_)
                ));
                // Keep client alive so it transitions back to Stage 1 idle instead of EOF.
                kept_readers.push(r);
            }

            let mut r65 = BufReader::new(c65);
            let mut line65 = String::new();
            let n65 = tokio::time::timeout(Duration::from_secs(2), r65.read_line(&mut line65))
                .await
                .expect("Case B: #65 must wake immediately once busy connections return to idle")
                .unwrap();
            assert!(n65 > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line65).unwrap(),
                RpcResponse::Ok(_)
            ));

            let _ = shutdown_tx.send(true);
            drop(conn_tx);
            drop(kept_readers);
            drop(r65);
            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("Case B accept loop shuts down cleanly")
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn max_connections_one_preserves_persistent_client_evicts_idle_on_arrival_and_shuts_down_cleanly(
    ) {
        struct ChannelAcceptListener {
            rx: tokio::sync::Mutex<
                mpsc::Receiver<(
                    tokio::io::ReadHalf<tokio::io::DuplexStream>,
                    tokio::io::WriteHalf<tokio::io::DuplexStream>,
                )>,
            >,
        }
        impl AcceptListener for ChannelAcceptListener {
            type ReadHalf = tokio::io::ReadHalf<tokio::io::DuplexStream>;
            type WriteHalf = tokio::io::WriteHalf<tokio::io::DuplexStream>;

            async fn accept_split(&self) -> io::Result<(Self::ReadHalf, Self::WriteHalf)> {
                let mut rx = self.rx.lock().await;
                rx.recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))
            }
        }

        // 1. With max_connections = 1 and no competing client, a single client can sit idle before
        //    its first RPC AND between two sequential RPCs without being evicted.
        {
            let (conn_tx, conn_rx) = mpsc::channel(8);
            let listener = ChannelAcceptListener {
                rx: tokio::sync::Mutex::new(conn_rx),
            };
            let cfg = MockServerConfig {
                max_connections: 1,
                idle_connection_timeout: Duration::from_secs(30),
                mid_frame_timeout: Duration::from_secs(5),
                ..Default::default()
            };
            let engine = Arc::new(MockEngine::new(cfg));
            let tracker = Arc::new(IdleConnTracker::default());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_task = tokio::spawn(run_accept_loop_with_tracker(
                listener,
                ServerSnapshot::capture(engine),
                Arc::clone(&tracker),
                shutdown_tx.clone(),
                shutdown_rx,
            ));

            let (c1, s1) = tokio::io::duplex(4096);
            conn_tx.send(tokio::io::split(s1)).await.unwrap();

            // Wait deterministically for client 1 to register in Stage 1 idle, then hold 50ms
            // with 0 bytes: limit is full, yet client 1 must stay alive with no pending accept.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 1 must register in Stage 1 idle");
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!tracker.is_accept_waiting());
            assert_eq!(tracker.waiter_count(), 1);

            let (c1_r, mut c1_w) = tokio::io::split(c1);
            let mut c1_reader = BufReader::new(c1_r);

            // First RPC after initial idle window.
            c1_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c1_w.flush().await.unwrap();
            let mut line = String::new();
            let n1 = tokio::time::timeout(Duration::from_secs(2), c1_reader.read_line(&mut line))
                .await
                .expect("RPC #1 must succeed")
                .unwrap();
            assert!(
                n1 > 0,
                "client must not receive premature EOF before RPC #1"
            );
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line).unwrap(),
                RpcResponse::Ok(_)
            ));

            // Idle pause between sequential RPCs: wait deterministically for client 1 to re-enter
            // Stage 1 idle, then hold 50ms and verify it stays alive with no pending accept.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 1 must re-enter Stage 1 idle after RPC #1");
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!tracker.is_accept_waiting());
            assert_eq!(tracker.waiter_count(), 1);

            // Second sequential RPC on the same persistent connection.
            line.clear();
            c1_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"system.version\"}\n")
                .await
                .unwrap();
            c1_w.flush().await.unwrap();
            let n2 = tokio::time::timeout(Duration::from_secs(2), c1_reader.read_line(&mut line))
                .await
                .expect("RPC #2 must succeed")
                .unwrap();
            assert!(
                n2 > 0,
                "client must not receive EOF between sequential RPCs"
            );
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line).unwrap(),
                RpcResponse::Ok(_)
            ));

            // 2. Now wait deterministically for client 1 to re-enter Stage 1 idle, then connect
            //    client 2 -> client 1 is evicted with clean EOF and client 2 succeeds immediately.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 1 must re-enter Stage 1 idle after RPC #2");
            let (mut c2, s2) = tokio::io::duplex(4096);
            c2.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c2.flush().await.unwrap();
            conn_tx.send(tokio::io::split(s2)).await.unwrap();

            let mut c2_reader = BufReader::new(c2);
            let mut line2 = String::new();
            let n_c2 =
                tokio::time::timeout(Duration::from_secs(2), c2_reader.read_line(&mut line2))
                    .await
                    .expect("client 2 must evict idle client 1 and succeed")
                    .unwrap();
            assert!(n_c2 > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line2).unwrap(),
                RpcResponse::Ok(_)
            ));

            let mut eof_buf = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), c1_reader.read_to_end(&mut eof_buf))
                .await
                .expect("evicted idle client 1 must observe clean EOF")
                .unwrap();
            assert!(eof_buf.is_empty());

            // 3. While client 2 is actively mid-frame (Stage 2) and client 3 connects into the
            //    single pending slot, client 2 is NOT evicted; once client 2 finishes its RPC and
            //    returns to Stage 1 idle, client 3 promotes cleanly.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 2 must enter Stage 1 idle after RPC #3");

            let mut c2_inner = c2_reader.into_inner();
            c2_inner
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":")
                .await
                .unwrap();
            c2_inner.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 2 must transition to active Stage 2");

            let (c3, s3) = tokio::io::duplex(4096);
            conn_tx.send(tokio::io::split(s3)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.is_accept_waiting() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 3 must wait in single pending accept slot");

            // Active client 2 completes its frame despite client 3 waiting.
            c2_inner.write_all(b"\"system.health\"}\n").await.unwrap();
            c2_inner.flush().await.unwrap();
            let mut c2_reader = BufReader::new(c2_inner);
            line2.clear();
            let n_c2_active =
                tokio::time::timeout(Duration::from_secs(2), c2_reader.read_line(&mut line2))
                    .await
                    .expect("active client 2 must not be evicted mid-frame")
                    .unwrap();
            assert!(n_c2_active > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line2).unwrap(),
                RpcResponse::Ok(_)
            ));

            // After RPC #4, client 2 re-enters Stage 1 idle and is evicted in favor of client 3.
            let mut c2_eof = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), c2_reader.read_to_end(&mut c2_eof))
                .await
                .expect("client 2 must be evicted once idle while client 3 waits")
                .unwrap();
            assert!(c2_eof.is_empty());

            // Client 3 promotes, serves RPC #5, then enters active Stage 2 mid-frame while
            // client 4 parks in the single pending accept slot; shutdown fires WHILE client 4
            // is parked so the `None => drop((read_half, write_half)); break;` branch is exercised.
            let (c3_r, mut c3_w) = tokio::io::split(c3);
            let mut c3_reader = BufReader::new(c3_r);
            c3_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"system.health\"}\n")
                .await
                .unwrap();
            c3_w.flush().await.unwrap();
            let mut line3 = String::new();
            let n_c3 =
                tokio::time::timeout(Duration::from_secs(2), c3_reader.read_line(&mut line3))
                    .await
                    .expect("promoted client 3 must succeed on RPC #5")
                    .unwrap();
            assert!(n_c3 > 0);
            assert!(matches!(
                serde_json::from_str::<RpcResponse>(&line3).unwrap(),
                RpcResponse::Ok(_)
            ));

            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 3 must enter Stage 1 idle after RPC #5");
            c3_w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":")
                .await
                .unwrap();
            c3_w.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.waiter_count() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 3 must transition to active Stage 2");

            let (mut c4, s4) = tokio::io::duplex(4096);
            conn_tx.send(tokio::io::split(s4)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if tracker.is_accept_waiting() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("client 4 must park in single pending accept slot");

            // Trigger shutdown while client 4 is parked in the pending accept slot and client 3
            // is mid-frame; both must observe clean EOF and the accept loop must exit cleanly.
            let _ = shutdown_tx.send(true);

            let mut c4_eof = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), c4.read_to_end(&mut c4_eof))
                .await
                .expect("pending client 4 must observe clean EOF when dropped on shutdown")
                .unwrap();
            assert!(c4_eof.is_empty());

            let mut c3_eof = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), c3_reader.read_to_end(&mut c3_eof))
                .await
                .expect("active mid-frame client 3 must observe clean EOF on shutdown")
                .unwrap();
            assert!(c3_eof.is_empty());

            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("accept loop shuts down cleanly")
                .unwrap()
                .unwrap();
            assert!(!tracker.is_accept_waiting());

            drop(conn_tx);
            drop(c1_w);
            drop(c1_reader);
            drop(c2_reader);
            drop(c3_w);
            drop(c3_reader);
            drop(c4);
        }

        // 4. Idle timeout still closes a lone 0-byte client under max_connections = 1.
        {
            let (conn_tx, conn_rx) = mpsc::channel(4);
            let listener = ChannelAcceptListener {
                rx: tokio::sync::Mutex::new(conn_rx),
            };
            let cfg = MockServerConfig {
                max_connections: 1,
                idle_connection_timeout: Duration::from_millis(60),
                mid_frame_timeout: Duration::from_secs(5),
                ..Default::default()
            };
            let engine = Arc::new(MockEngine::new(cfg));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_task = tokio::spawn(run_accept_loop(
                listener,
                ServerSnapshot::capture(engine),
                shutdown_tx.clone(),
                shutdown_rx,
            ));

            let (mut idle_client, idle_server) = tokio::io::duplex(4096);
            conn_tx.send(tokio::io::split(idle_server)).await.unwrap();

            let mut eof_buf = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                idle_client.read_to_end(&mut eof_buf),
            )
            .await
            .expect("idle_connection_timeout must still close 0-byte client")
            .unwrap();
            assert!(eof_buf.is_empty());

            let _ = shutdown_tx.send(true);
            drop(conn_tx);
            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("idle-timeout accept loop shuts down cleanly")
                .unwrap()
                .unwrap();
        }
    }
}
