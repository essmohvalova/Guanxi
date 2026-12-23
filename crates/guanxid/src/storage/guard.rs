//! Single-owner registry (in-process) and OS advisory file lock (cross-process) for profiles.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use super::key::ProfileId;
use super::StorageError;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

static ACTIVE_OWNERS: LazyLock<Mutex<OwnerRegistry>> =
    LazyLock::new(|| Mutex::new(OwnerRegistry::default()));

#[derive(Default)]
struct OwnerRegistry {
    profile_ids: BTreeSet<String>,
    canonical_paths: BTreeSet<PathBuf>,
    #[cfg(unix)]
    inodes: BTreeSet<(u64, u64)>,
}

/// Exclusive ownership guard held strictly for the lifetime of an open `ProfileStorage`.
///
/// Must be stored **after** the SQLite `Connection` field so Rust drops (closes) the database
/// handle strictly before releasing the OS lock and in-process registry entry.
pub(crate) struct OwnerGuard {
    profile_id: String,
    canonical_path: PathBuf,
    #[cfg(unix)]
    inode: Option<(u64, u64)>,
    _lock_file: File,
}

impl OwnerGuard {
    /// Acquires both the cross-process advisory lock on the sibling `.<file>.gxlock` file
    /// and the in-process owner registry slots (profile ID, canonical path, and Unix `(dev, ino)`).
    pub(crate) fn acquire(
        profile_id: &ProfileId,
        canonical_path: PathBuf,
        #[cfg(unix)] existing_inode: Option<(u64, u64)>,
    ) -> Result<Self, StorageError> {
        let lock_path = sibling_lock_path(&canonical_path)?;
        // Reserve in-process owner slots first so AlreadyOwned never creates an orphan .gxlock.
        {
            let mut reg = ACTIVE_OWNERS.lock().unwrap_or_else(|e| e.into_inner());
            if reg.profile_ids.contains(profile_id.as_str())
                || reg.canonical_paths.contains(&canonical_path)
            {
                return Err(StorageError::AlreadyOwned);
            }
            #[cfg(unix)]
            if let Some(ino) = existing_inode {
                if reg.inodes.contains(&ino) {
                    return Err(StorageError::AlreadyOwned);
                }
            }
            reg.profile_ids.insert(profile_id.as_str().to_owned());
            reg.canonical_paths.insert(canonical_path.clone());
            #[cfg(unix)]
            if let Some(ino) = existing_inode {
                reg.inodes.insert(ino);
            }
        }

        let lock_file = match acquire_os_lock(&lock_path) {
            Ok(file) => file,
            Err(err) => {
                release_registry_slots(
                    profile_id.as_str(),
                    &canonical_path,
                    #[cfg(unix)]
                    existing_inode,
                );
                return Err(err);
            }
        };

        Ok(Self {
            profile_id: profile_id.as_str().to_owned(),
            canonical_path,
            #[cfg(unix)]
            inode: existing_inode,
            _lock_file: lock_file,
        })
    }

    #[cfg(unix)]
    pub(crate) fn register_created_inode(&mut self, inode: (u64, u64)) -> Result<(), StorageError> {
        let mut reg = ACTIVE_OWNERS.lock().unwrap_or_else(|e| e.into_inner());
        if reg.inodes.contains(&inode) {
            return Err(StorageError::AlreadyOwned);
        }
        reg.inodes.insert(inode);
        self.inode = Some(inode);
        Ok(())
    }
}

impl Drop for OwnerGuard {
    fn drop(&mut self) {
        release_registry_slots(
            &self.profile_id,
            &self.canonical_path,
            #[cfg(unix)]
            self.inode,
        );
    }
}

fn release_registry_slots(
    profile_id: &str,
    canonical_path: &Path,
    #[cfg(unix)] inode: Option<(u64, u64)>,
) {
    let mut reg = ACTIVE_OWNERS.lock().unwrap_or_else(|e| e.into_inner());
    reg.profile_ids.remove(profile_id);
    reg.canonical_paths.remove(canonical_path);
    #[cfg(unix)]
    if let Some(ino) = inode {
        reg.inodes.remove(&ino);
    }
}

/// Verifies a Unix file descriptor or symlink-free metadata belongs to a private regular file.
#[cfg(unix)]
pub(crate) fn verify_private_unix_meta(meta: &fs::Metadata) -> Result<(), StorageError> {
    if !meta.file_type().is_file() {
        return Err(StorageError::ForeignFile(
            "path must be a regular non-symlink file",
        ));
    }
    if meta.nlink() != 1 {
        return Err(StorageError::ForeignFile("file must not be hardlinked"));
    }
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(StorageError::ForeignFile(
            "file is owned by a different user",
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(StorageError::ForeignFile(
            "file permissions must clear group/other bits",
        ));
    }
    Ok(())
}

/// Verifies Unix metadata belongs to a private non-symlink directory owned by `euid`.
#[cfg(unix)]
pub(crate) fn verify_private_unix_dir_meta(meta: &fs::Metadata) -> Result<(), StorageError> {
    if !meta.file_type().is_dir() {
        return Err(StorageError::ForeignFile(
            "parent path must be a non-symlink directory",
        ));
    }
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(StorageError::ForeignFile(
            "parent directory is owned by a different user",
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(StorageError::ForeignFile(
            "parent directory permissions must clear group/other bits",
        ));
    }
    Ok(())
}

/// Ensures `parent` exists and is a real non-symlink directory owned by `euid` with `0o700`-safe
/// permissions (`(mode & 0o077) == 0`) on Unix. Returns `(dev, ino)` on Unix.
pub(crate) fn ensure_private_parent_dir(
    parent: &Path,
    create: bool,
) -> Result<Option<(u64, u64)>, StorageError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::ForeignFile(
                    "parent directory must not be a symlink",
                ));
            }
            #[cfg(unix)]
            {
                verify_private_unix_dir_meta(&meta)?;
                Ok(Some((meta.dev(), meta.ino())))
            }
            #[cfg(not(unix))]
            {
                if meta.file_type().is_dir() {
                    Ok(None)
                } else {
                    Err(StorageError::ForeignFile("parent path is not a directory"))
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Err(StorageError::DatabaseNotFound);
            }
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(parent)
                .map_err(|e| StorageError::Io(format!("create parent dir: {}", e.kind())))?;
            #[cfg(unix)]
            {
                let meta = fs::symlink_metadata(parent).map_err(|e| {
                    StorageError::Io(format!("inspect created parent dir: {}", e.kind()))
                })?;
                verify_private_unix_dir_meta(&meta)?;
                Ok(Some((meta.dev(), meta.ino())))
            }
            #[cfg(not(unix))]
            Ok(None)
        }
        Err(err) => Err(StorageError::Io(format!(
            "inspect parent dir: {}",
            err.kind()
        ))),
    }
}

/// Returns sibling sidecar paths (`-wal`, `-shm`, `-journal`).
pub(crate) fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub(crate) fn sibling_lock_path(db_path: &Path) -> Result<PathBuf, StorageError> {
    let file_name = db_path
        .file_name()
        .ok_or(StorageError::ForeignFile("database path lacks a file name"))?;
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(StorageError::ForeignFile(
            "database path lacks a parent directory",
        ))?;
    let mut name = OsString::from(".");
    name.push(file_name);
    name.push(".gxlock");
    Ok(parent.join(name))
}

#[cfg(unix)]
fn acquire_os_lock(lock_path: &Path) -> Result<File, StorageError> {
    match fs::symlink_metadata(lock_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StorageError::Io(format!(
                "inspect profile lock: {}",
                err.kind()
            )));
        }
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(StorageError::ForeignFile(
                    "profile lock path is not a regular file",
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
        .open(lock_path)
        .map_err(|e| StorageError::Io(format!("open profile lock: {}", e.kind())))?;

    let meta = file
        .metadata()
        .map_err(|e| StorageError::Io(format!("fstat profile lock: {}", e.kind())))?;
    verify_private_unix_meta(&meta)?;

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
            return Err(StorageError::AlreadyOwned);
        }
        return Err(StorageError::Io(format!(
            "flock profile lock: {}",
            err.kind()
        )));
    }
}

#[cfg(not(unix))]
fn acquire_os_lock(lock_path: &Path) -> Result<File, StorageError> {
    match fs::symlink_metadata(lock_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StorageError::Io(format!(
                "inspect profile lock: {}",
                err.kind()
            )));
        }
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(StorageError::ForeignFile(
                    "profile lock path is not a regular file",
                ));
            }
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| StorageError::Io(format!("open profile lock: {}", e.kind())))?;

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(StorageError::AlreadyOwned),
        Err(std::fs::TryLockError::Error(err)) => Err(StorageError::Io(format!(
            "lock profile file: {}",
            err.kind()
        ))),
    }
}
