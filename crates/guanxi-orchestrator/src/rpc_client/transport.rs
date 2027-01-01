//! Transport stream abstraction, deadline validation, and Unix socket connect isolation guards.

#[cfg(unix)]
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::{mpsc, Mutex, OnceLock};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

use super::error::{map_connect_io_error, ClientError};

#[cfg(unix)]
pub(crate) const MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH: usize = 2;
#[cfg(unix)]
pub(crate) const MAX_CONCURRENT_UNIX_CONNECTS_TOTAL: usize = 32;
#[cfg(unix)]
pub(crate) const MAX_PENDING_CANONICALIZE: usize = 8;

/// Maximum `sun_path` byte length (including trailing NUL) on macOS (`104`) and Linux (`108`).
#[cfg(all(unix, target_os = "macos"))]
pub(crate) const MAX_SUN_PATH_BYTES: usize = 104;
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) const MAX_SUN_PATH_BYTES: usize = 108;

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnixConnectKey {
    Inode { dev: u64, ino: u64 },
}

/// Normalizes redundant `/` and `.` segments without lexically collapsing `..` across symlinks.
#[cfg(unix)]
pub(crate) fn normalize_raw_unix_path(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg(unix)]
pub(crate) fn validate_canonical_sun_len(canonical: &Path) -> Result<(), String> {
    let canonical_len = canonical.as_os_str().as_bytes().len();
    if canonical_len >= MAX_SUN_PATH_BYTES {
        return Err(format!(
            "canonical Unix socket path length {canonical_len} bytes causes canonical SUN_LEN overflow (limit {MAX_SUN_PATH_BYTES})"
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn resolve_canonical_unix_target(path: &Path) -> io::Result<(PathBuf, UnixConnectKey)> {
    let canonical = std::fs::canonicalize(path)?;
    let meta = std::fs::symlink_metadata(&canonical)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket target changed to a symlink during connect",
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket path does not refer to a Unix domain socket",
        ));
    }
    Ok((
        canonical,
        UnixConnectKey::Inode {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    ))
}

#[cfg(unix)]
#[derive(Default)]
struct UnixConnectTracker {
    total: usize,
    pending_canonicalize: usize,
    per_raw_path: BTreeMap<PathBuf, usize>,
    per_target: BTreeMap<UnixConnectKey, usize>,
}

#[cfg(unix)]
fn unix_connect_tracker() -> &'static Mutex<UnixConnectTracker> {
    static TRACKER: OnceLock<Mutex<UnixConnectTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(UnixConnectTracker::default()))
}

#[cfg(unix)]
pub(crate) struct UnixConnectPermit {
    raw_path: PathBuf,
    target: Option<UnixConnectKey>,
    canonicalize_pending: bool,
}

#[cfg(unix)]
impl UnixConnectPermit {
    pub(crate) fn try_acquire_raw(path: &Path) -> Option<Self> {
        let raw_path = normalize_raw_unix_path(path);
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.total >= MAX_CONCURRENT_UNIX_CONNECTS_TOTAL
            || guard.pending_canonicalize >= MAX_PENDING_CANONICALIZE
        {
            return None;
        }
        let current = guard.per_raw_path.get(&raw_path).copied().unwrap_or(0);
        if current >= MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
            return None;
        }
        guard.per_raw_path.insert(raw_path.clone(), current + 1);
        guard.total += 1;
        guard.pending_canonicalize += 1;
        Some(Self {
            raw_path,
            target: None,
            canonicalize_pending: true,
        })
    }

    pub(crate) fn try_claim_target(&mut self, key: UnixConnectKey) -> bool {
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.canonicalize_pending {
            guard.pending_canonicalize = guard.pending_canonicalize.saturating_sub(1);
            self.canonicalize_pending = false;
        }
        let current = guard.per_target.get(&key).copied().unwrap_or(0);
        if current >= MAX_CONCURRENT_UNIX_CONNECTS_PER_PATH {
            return false;
        }
        guard.per_target.insert(key, current + 1);
        self.target = Some(key);
        true
    }
}

#[cfg(unix)]
impl Drop for UnixConnectPermit {
    fn drop(&mut self) {
        let mut guard = match unix_connect_tracker().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.total = guard.total.saturating_sub(1);
        if self.canonicalize_pending {
            guard.pending_canonicalize = guard.pending_canonicalize.saturating_sub(1);
            self.canonicalize_pending = false;
        }
        if let Some(count) = guard.per_raw_path.get_mut(&self.raw_path) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_raw_path.remove(&self.raw_path);
            }
        }
        if let Some(ref target) = self.target {
            if let Some(count) = guard.per_target.get_mut(target) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.per_target.remove(target);
                }
            }
        }
    }
}

#[cfg(unix)]
enum UnixConnectOutcome {
    Connected(UnixStream),
    InvalidConfig(String),
    Io(io::Error),
}

pub(crate) enum TransportStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl TransportStream {
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_read_timeout(timeout),
            Self::Tcp(s) => s.set_read_timeout(timeout),
        }
    }

    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_write_timeout(timeout),
            Self::Tcp(s) => s.set_write_timeout(timeout),
        }
    }

    pub(crate) fn shutdown_both(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

pub(crate) fn validate_timeout(timeout: Duration) -> Result<Instant, ClientError> {
    if timeout.is_zero() {
        return Err(ClientError::InvalidConfig(
            "timeout must be non-zero".into(),
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ClientError::InvalidConfig("timeout overflows monotonic clock".into()))
}

#[cfg(unix)]
pub(crate) fn connect_unix_stream(
    path: &Path,
    timeout: Duration,
) -> Result<(TransportStream, TransportStream), ClientError> {
    let deadline = validate_timeout(timeout)?;
    let path_owned = path.to_path_buf();
    let mut permit = UnixConnectPermit::try_acquire_raw(&path_owned).ok_or(ClientError::Timeout)?;
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("guanxid-unix-connect".into())
        .spawn(move || {
            if Instant::now() >= deadline {
                let _ = tx.send(UnixConnectOutcome::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Unix connect deadline expired before path resolution",
                )));
                return;
            }
            let (connect_path, target_key) = match resolve_canonical_unix_target(&path_owned) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = tx.send(UnixConnectOutcome::Io(err));
                    return;
                }
            };
            if let Err(msg) = validate_canonical_sun_len(&connect_path) {
                let _ = tx.send(UnixConnectOutcome::InvalidConfig(msg));
                return;
            }
            if Instant::now() >= deadline {
                let _ = tx.send(UnixConnectOutcome::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Unix connect deadline expired after path resolution",
                )));
                return;
            }
            if !permit.try_claim_target(target_key) {
                let _ = tx.send(UnixConnectOutcome::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "too many concurrent Unix connects to target socket",
                )));
                return;
            }
            if Instant::now() >= deadline {
                let _ = tx.send(UnixConnectOutcome::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Unix connect deadline expired before socket connect",
                )));
                return;
            }
            let res = UnixStream::connect(&connect_path);
            if Instant::now() >= deadline {
                drop(res);
                let _ = tx.send(UnixConnectOutcome::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Unix connect completed after deadline",
                )));
                return;
            }
            let outcome = match res {
                Ok(stream) => UnixConnectOutcome::Connected(stream),
                Err(err) => UnixConnectOutcome::Io(err),
            };
            // If the caller already timed out, dropping the SendError closes the socket.
            let _ = tx.send(outcome);
            drop(permit);
        })
        .map_err(ClientError::Io)?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ClientError::Timeout);
    }
    let stream = match rx.recv_timeout(remaining) {
        Ok(outcome) => {
            if Instant::now() >= deadline {
                drop(outcome);
                return Err(ClientError::Timeout);
            }
            match outcome {
                UnixConnectOutcome::Connected(stream) => stream,
                UnixConnectOutcome::InvalidConfig(msg) => {
                    return Err(ClientError::InvalidConfig(msg))
                }
                UnixConnectOutcome::Io(err) => return Err(map_connect_io_error(err)),
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(ClientError::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(ClientError::Io(io::Error::other(
                "Unix connect helper thread terminated unexpectedly",
            )));
        }
    };
    stream
        .set_read_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    let writer = stream.try_clone().map_err(ClientError::Io)?;
    if Instant::now() >= deadline {
        return Err(ClientError::Timeout);
    }
    Ok((TransportStream::Unix(stream), TransportStream::Unix(writer)))
}

pub(crate) fn connect_tcp_stream(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(TransportStream, TransportStream), ClientError> {
    let deadline = validate_timeout(timeout)?;
    if !addr.ip().is_loopback() {
        return Err(ClientError::InvalidConfig(format!(
            "refusing non-loopback TCP address {addr}: only loopback addresses are permitted"
        )));
    }
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(map_connect_io_error)?;
    stream.set_nodelay(true).map_err(ClientError::Io)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    let writer = stream.try_clone().map_err(ClientError::Io)?;
    if Instant::now() >= deadline {
        return Err(ClientError::Timeout);
    }
    Ok((TransportStream::Tcp(stream), TransportStream::Tcp(writer)))
}
