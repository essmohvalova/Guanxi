//! Canonical `realpath` containment and TOCTOU-resistant [`VerifiedTarget`] handles (`#85`, `ADR-0009`).
//!
//! - On Unix, walks the canonical parent directory component-by-component with
//!   `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, rejects symlinks/hardlinks/non-regular files and
//!   trailing `/`, and uses `openat(..., O_NOFOLLOW | O_NONBLOCK)` with post-open `(dev, ino)`
//!   verification for existing targets (`ReadOnly`, `WriteExisting`).
//! - `CreateNew` is fail-closed with [`TargetError::CreateNewUnsupported`] because POSIX/macOS
//!   cannot atomically guarantee canonical parent containment against concurrent parent `rename(2)`
//!   across the `evaluate_action -> write_all` boundary (no `openat2(RESOLVE_BENEATH)`).
//! - On non-Unix targets (including Windows without native handle/reparse verification), fails
//!   closed with [`TargetError::UnsupportedPlatform`].
//! - [`VerifiedTarget`] is non-`Clone` and single-use (consumed on read/write), so neither a
//!   returned path string nor a prior `PolicyDecision` grants repeat access.

#[cfg(unix)]
use std::ffi::CString;
use std::fmt;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;
#[cfg(unix)]
use std::path::{Component, PathBuf};

#[cfg(unix)]
use guanxi_contract::policy::{is_non_root_posix_path, is_path_within_allowed};

use super::providers::FileAccessIntent;

/// Maximum leaf filename length in UTF-8 bytes (POSIX `NAME_MAX`).
#[cfg(unix)]
const MAX_LEAF_NAME_BYTES: usize = 255;
/// Safety ceiling on bytes read through [`VerifiedTarget::read_all`].
#[cfg(unix)]
const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Sanitized error returned by target normalization, TOCTOU verification, or handle use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    UnsupportedPlatform,
    UnsafePath,
    PathOutsideAllowed,
    SymlinkRejected,
    TargetNotRegularFile,
    TargetAlreadyExists,
    CreateNewUnsupported,
    TargetChanged,
    WrongAccessIntent,
    OpenFailed,
    IoFailed,
}

impl TargetError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "TARGET_UNSUPPORTED_PLATFORM",
            Self::UnsafePath => "INVALID_PATH",
            Self::PathOutsideAllowed => "PATH_OUTSIDE_ALLOWED",
            Self::SymlinkRejected => "TARGET_SYMLINK_REJECTED",
            Self::TargetNotRegularFile => "TARGET_NOT_REGULAR_FILE",
            Self::TargetAlreadyExists => "TARGET_ALREADY_EXISTS",
            Self::CreateNewUnsupported => "TARGET_CREATE_NEW_UNSUPPORTED",
            Self::TargetChanged => "TARGET_TOCTOU_CHANGED",
            Self::WrongAccessIntent => "TARGET_WRONG_INTENT",
            Self::OpenFailed => "TARGET_OPEN_FAILED",
            Self::IoFailed => "TARGET_IO_FAILED",
        }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for TargetError {}

/// Pre-Cedar verified target metadata holding a pinned parent directory handle on Unix.
#[cfg(unix)]
pub(crate) struct PreparedTarget {
    canonical_target: String,
    canonical_parent: PathBuf,
    canonical_parent_str: String,
    canonical_root_str: String,
    canonical_worktree_str: Option<String>,
    within_worktree: bool,
    leaf_name: CString,
    parent_dir: File,
    parent_id: (u64, u64),
    target_id: (u64, u64),
    intent: FileAccessIntent,
}

#[cfg(not(unix))]
pub(crate) struct PreparedTarget {
    _private: (),
}

impl PreparedTarget {
    #[cfg(unix)]
    pub(crate) fn canonical_target_str(&self) -> &str {
        &self.canonical_target
    }

    #[cfg(unix)]
    pub(crate) fn canonical_worktree_str(&self) -> Option<&str> {
        self.canonical_worktree_str.as_deref()
    }

    #[cfg(unix)]
    pub(crate) fn within_worktree(&self) -> bool {
        self.within_worktree
    }

    #[cfg(unix)]
    pub(crate) fn intent(&self) -> FileAccessIntent {
        self.intent
    }

    #[cfg(not(unix))]
    pub(crate) fn canonical_target_str(&self) -> &str {
        ""
    }

    #[cfg(not(unix))]
    pub(crate) fn canonical_worktree_str(&self) -> Option<&str> {
        None
    }

    #[cfg(not(unix))]
    pub(crate) fn within_worktree(&self) -> bool {
        false
    }

    #[cfg(not(unix))]
    pub(crate) fn intent(&self) -> FileAccessIntent {
        FileAccessIntent::ReadOnly
    }
}

#[cfg(unix)]
enum SealedHandle {
    ReadOnly { file: File, expected_id: (u64, u64) },
    WriteExisting { file: File, expected_id: (u64, u64) },
}

/// Sealed, single-use, non-`Clone` handle handed to an executor only after Cedar `Allow`,
/// post-evaluation fence checks, and (when required) bound `SecUiApproval`.
pub struct VerifiedTarget {
    #[cfg(unix)]
    handle: SealedHandle,
    #[cfg(unix)]
    canonical_target: String,
    #[cfg(unix)]
    canonical_root_str: String,
    generation: u64,
    revocation_epoch: u64,
    create_new: bool,
}

impl fmt::Debug for VerifiedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedTarget")
            .field("generation", &self.generation)
            .field("revocation_epoch", &self.revocation_epoch)
            .field("create_new", &self.create_new)
            .finish_non_exhaustive()
    }
}

impl VerifiedTarget {
    /// Policy generation under which this target handle was authorized.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Revocation epoch verified when this target handle was sealed.
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Returns `true` when this handle will create a new file.
    ///
    /// Currently always `false` because `CreateNew` fails closed with
    /// [`TargetError::CreateNewUnsupported`] pending OS-level atomic parent containment (`#33`).
    pub const fn is_create_new(&self) -> bool {
        self.create_new
    }

    /// Checks the closed canonical target captured before Cedar `Allow` against both the original
    /// allowed root and the caller's fixed allowed roots using segment-aware containment.
    ///
    /// Does not resolve any path by name again and never exposes the path in errors or `Debug`.
    /// Fails closed on unsupported platforms.
    pub(crate) fn is_within_allowed_roots(&self, allowed_roots: &[String]) -> bool {
        #[cfg(unix)]
        {
            is_path_within_allowed(&self.canonical_target, &self.canonical_root_str)
                && allowed_roots
                    .iter()
                    .any(|root| is_path_within_allowed(&self.canonical_target, root))
        }
        #[cfg(not(unix))]
        {
            let _ = allowed_roots;
            false
        }
    }

    /// Consumes the handle and reads the verified regular file (single-use).
    #[cfg(unix)]
    pub fn read_all(self) -> Result<Vec<u8>, TargetError> {
        let SealedHandle::ReadOnly {
            mut file,
            expected_id,
        } = self.handle
        else {
            return Err(TargetError::WrongAccessIntent);
        };
        verify_regular_file_id(&file, expected_id)?;
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_READ_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| TargetError::IoFailed)?;
        if buf.len() as u64 > MAX_READ_BYTES {
            return Err(TargetError::IoFailed);
        }
        Ok(buf)
    }

    #[cfg(not(unix))]
    pub fn read_all(self) -> Result<Vec<u8>, TargetError> {
        Err(TargetError::UnsupportedPlatform)
    }

    /// Consumes the handle and writes `bytes` without following symlinks or escaping the verified
    /// inode (single-use).
    #[cfg(unix)]
    pub fn write_all(self, bytes: &[u8]) -> Result<(), TargetError> {
        match self.handle {
            SealedHandle::ReadOnly { .. } => Err(TargetError::WrongAccessIntent),
            SealedHandle::WriteExisting {
                mut file,
                expected_id,
            } => {
                verify_regular_file_id(&file, expected_id)?;
                file.seek(SeekFrom::Start(0))
                    .map_err(|_| TargetError::IoFailed)?;
                file.set_len(0).map_err(|_| TargetError::IoFailed)?;
                file.write_all(bytes).map_err(|_| TargetError::IoFailed)?;
                file.sync_all().map_err(|_| TargetError::IoFailed)?;
                Ok(())
            }
        }
    }

    #[cfg(not(unix))]
    pub fn write_all(self, _bytes: &[u8]) -> Result<(), TargetError> {
        Err(TargetError::UnsupportedPlatform)
    }
}

/// Performs pre-Cedar `realpath` resolution, allowed-root/worktree containment, symlink rejection,
/// and parent directory pinning via `O_DIRECTORY | O_NOFOLLOW` traversal.
#[cfg(unix)]
pub(crate) fn prepare_target(
    raw_target: &Path,
    allowed_roots: &[String],
    trusted_worktree_root: Option<&Path>,
    requested_intent: Option<FileAccessIntent>,
) -> Result<PreparedTarget, TargetError> {
    if allowed_roots.is_empty() {
        return Err(TargetError::PathOutsideAllowed);
    }
    let raw_str = raw_target.to_str().ok_or(TargetError::UnsafePath)?;
    if !is_non_root_posix_path(raw_str) || raw_str.ends_with('/') {
        return Err(TargetError::UnsafePath);
    }

    // Canonicalize allowed roots first (handles macOS `/var -> /private/var`, `/tmp -> /private/tmp`).
    let mut canonical_roots = Vec::with_capacity(allowed_roots.len());
    for root in allowed_roots {
        if !is_non_root_posix_path(root) {
            return Err(TargetError::UnsafePath);
        }
        let Ok(canon) = fs::canonicalize(root) else {
            continue;
        };
        if let Some(s) = canon.to_str() {
            if is_non_root_posix_path(s) {
                canonical_roots.push(s.to_owned());
            }
        }
    }
    if canonical_roots.is_empty() {
        return Err(TargetError::PathOutsideAllowed);
    }

    let canonical_worktree_str = match trusted_worktree_root {
        Some(wt) => {
            let wt_raw = wt.to_str().ok_or(TargetError::UnsafePath)?;
            if !is_non_root_posix_path(wt_raw) {
                return Err(TargetError::UnsafePath);
            }
            let canon_wt = fs::canonicalize(wt).map_err(|_| TargetError::PathOutsideAllowed)?;
            let wt_str = canon_wt.to_str().ok_or(TargetError::UnsafePath)?;
            if !is_non_root_posix_path(wt_str) {
                return Err(TargetError::UnsafePath);
            }
            Some(wt_str.to_owned())
        }
        None => None,
    };

    // Split parent and single validated leaf filename.
    let raw_parent = raw_target.parent().ok_or(TargetError::UnsafePath)?;
    let leaf_os = raw_target.file_name().ok_or(TargetError::UnsafePath)?;
    let leaf_str = validate_leaf_name(leaf_os)?;
    let leaf_name = CString::new(leaf_str.as_bytes()).map_err(|_| TargetError::UnsafePath)?;

    // Canonicalize parent strictly BEFORE checking `is_path_within_allowed` (realpath before like).
    let canonical_parent =
        fs::canonicalize(raw_parent).map_err(|_| TargetError::PathOutsideAllowed)?;
    let canonical_parent_str = canonical_parent
        .to_str()
        .ok_or(TargetError::UnsafePath)?
        .to_owned();
    if !is_non_root_posix_path(&canonical_parent_str) {
        return Err(TargetError::PathOutsideAllowed);
    }
    let canonical_target_path = canonical_parent.join(leaf_str);
    let canonical_target = canonical_target_path
        .to_str()
        .ok_or(TargetError::UnsafePath)?
        .to_owned();
    if !is_non_root_posix_path(&canonical_target) {
        return Err(TargetError::UnsafePath);
    }

    let matched_root = canonical_roots
        .iter()
        .find(|root| is_path_within_allowed(&canonical_target, root))
        .cloned()
        .ok_or(TargetError::PathOutsideAllowed)?;
    let within_worktree = canonical_worktree_str
        .as_deref()
        .is_some_and(|wt| is_path_within_allowed(&canonical_target, wt));

    // Reject symlinks (including dangling symlinks) at the leaf before inspecting parent.
    let leaf_meta = match fs::symlink_metadata(raw_target) {
        Ok(m) => Some(m),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(TargetError::OpenFailed),
    };
    if let Some(ref meta) = leaf_meta {
        if meta.file_type().is_symlink() {
            return Err(TargetError::SymlinkRejected);
        }
        if !meta.file_type().is_file() {
            return Err(TargetError::TargetNotRegularFile);
        }
    }

    let intent = match (requested_intent, leaf_meta.as_ref()) {
        (Some(FileAccessIntent::CreateNew), Some(_)) => {
            return Err(TargetError::TargetAlreadyExists);
        }
        (Some(i), _) => i,
        (None, Some(_)) => FileAccessIntent::WriteExisting,
        (None, None) => FileAccessIntent::CreateNew,
    };
    if matches!(
        intent,
        FileAccessIntent::ReadOnly | FileAccessIntent::WriteExisting
    ) && leaf_meta.is_none()
    {
        return Err(TargetError::OpenFailed);
    }

    // Walk the canonical parent directory component-by-component with O_DIRECTORY | O_NOFOLLOW.
    let (parent_dir, parent_id) = walk_dir_nofollow(&canonical_parent)?;

    let target_id = match intent {
        FileAccessIntent::CreateNew => {
            if !path_entry_absent_nofollow(parent_dir.as_raw_fd(), &leaf_name)? {
                return Err(TargetError::SymlinkRejected);
            }
            // Fail closed: POSIX/macOS cannot atomically verify canonical parent containment
            // against concurrent parent `rename(2)` across `evaluate_action -> write_all`.
            return Err(TargetError::CreateNewUnsupported);
        }
        FileAccessIntent::ReadOnly | FileAccessIntent::WriteExisting => {
            let probe = openat_nofollow(parent_dir.as_raw_fd(), &leaf_name, libc::O_RDONLY)?;
            let meta = probe.metadata().map_err(|_| TargetError::IoFailed)?;
            if !meta.file_type().is_file() || meta.nlink() != 1 {
                return Err(TargetError::TargetNotRegularFile);
            }
            (meta.dev(), meta.ino())
        }
    };

    Ok(PreparedTarget {
        canonical_target,
        canonical_parent,
        canonical_parent_str,
        canonical_root_str: matched_root,
        canonical_worktree_str,
        within_worktree,
        leaf_name,
        parent_dir,
        parent_id,
        target_id,
        intent,
    })
}

#[cfg(not(unix))]
pub(crate) fn prepare_target(
    _raw_target: &Path,
    _allowed_roots: &[String],
    _trusted_worktree_root: Option<&Path>,
    _requested_intent: Option<FileAccessIntent>,
) -> Result<PreparedTarget, TargetError> {
    Err(TargetError::UnsupportedPlatform)
}

/// Seals a [`PreparedTarget`] into a single-use [`VerifiedTarget`] strictly after Cedar `Allow`
/// and post-fence validation, re-verifying the parent chain and leaf identity against TOCTOU swaps.
#[cfg(unix)]
pub(crate) fn finalize_after_allow(
    prepared: PreparedTarget,
    generation: u64,
    revocation_epoch: u64,
) -> Result<VerifiedTarget, TargetError> {
    // Defense-in-depth containment check on canonical strings.
    if !is_path_within_allowed(&prepared.canonical_target, &prepared.canonical_root_str)
        || !is_path_within_allowed(&prepared.canonical_parent_str, &prepared.canonical_root_str)
    {
        return Err(TargetError::PathOutsideAllowed);
    }

    // Re-walk canonical parent with O_NOFOLLOW to catch directory symlink swaps between check & use.
    let (rechecked_parent, rechecked_parent_id) = walk_dir_nofollow(&prepared.canonical_parent)?;
    if rechecked_parent_id != prepared.parent_id {
        return Err(TargetError::TargetChanged);
    }
    verify_dir_id(&prepared.parent_dir, prepared.parent_id)?;

    match prepared.intent {
        FileAccessIntent::CreateNew => Err(TargetError::CreateNewUnsupported),
        FileAccessIntent::ReadOnly => {
            let expected_id = prepared.target_id;
            let file = openat_nofollow(
                rechecked_parent.as_raw_fd(),
                &prepared.leaf_name,
                libc::O_RDONLY,
            )?;
            verify_regular_file_id(&file, expected_id)?;
            Ok(VerifiedTarget {
                handle: SealedHandle::ReadOnly { file, expected_id },
                canonical_target: prepared.canonical_target,
                canonical_root_str: prepared.canonical_root_str,
                generation,
                revocation_epoch,
                create_new: false,
            })
        }
        FileAccessIntent::WriteExisting => {
            let expected_id = prepared.target_id;
            let file = openat_nofollow(
                rechecked_parent.as_raw_fd(),
                &prepared.leaf_name,
                libc::O_RDWR,
            )?;
            verify_regular_file_id(&file, expected_id)?;
            Ok(VerifiedTarget {
                handle: SealedHandle::WriteExisting { file, expected_id },
                canonical_target: prepared.canonical_target,
                canonical_root_str: prepared.canonical_root_str,
                generation,
                revocation_epoch,
                create_new: false,
            })
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn finalize_after_allow(
    _prepared: PreparedTarget,
    _generation: u64,
    _revocation_epoch: u64,
) -> Result<VerifiedTarget, TargetError> {
    Err(TargetError::UnsupportedPlatform)
}

#[cfg(unix)]
fn validate_leaf_name(os_name: &std::ffi::OsStr) -> Result<&str, TargetError> {
    let s = os_name.to_str().ok_or(TargetError::UnsafePath)?;
    if s.is_empty()
        || s.len() > MAX_LEAF_NAME_BYTES
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.bytes().any(|b| b.is_ascii_control())
    {
        return Err(TargetError::UnsafePath);
    }
    Ok(s)
}

#[cfg(unix)]
fn walk_dir_nofollow(canonical_dir: &Path) -> Result<(File, (u64, u64)), TargetError> {
    let root_c = CString::new("/").map_err(|_| TargetError::UnsafePath)?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(TargetError::OpenFailed);
    }
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    let mut components = canonical_dir.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(TargetError::UnsafePath);
    }
    for comp in components {
        let Component::Normal(seg) = comp else {
            return Err(TargetError::UnsafePath);
        };
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| TargetError::UnsafePath)?;
        let next_fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let errno = io::Error::last_os_error().raw_os_error();
            return if errno == Some(libc::ELOOP) {
                Err(TargetError::SymlinkRejected)
            } else {
                Err(TargetError::OpenFailed)
            };
        }
        current = unsafe { File::from_raw_fd(next_fd) };
    }
    let meta = current.metadata().map_err(|_| TargetError::IoFailed)?;
    if !meta.file_type().is_dir() {
        return Err(TargetError::TargetChanged);
    }
    Ok((current, (meta.dev(), meta.ino())))
}

#[cfg(unix)]
fn openat_nofollow(
    dir_fd: libc::c_int,
    leaf: &CString,
    access_flag: libc::c_int,
) -> Result<File, TargetError> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            leaf.as_ptr(),
            access_flag | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let errno = io::Error::last_os_error().raw_os_error();
        return if errno == Some(libc::ELOOP) {
            Err(TargetError::SymlinkRejected)
        } else {
            Err(TargetError::OpenFailed)
        };
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn path_entry_absent_nofollow(dir_fd: libc::c_int, leaf: &CString) -> Result<bool, TargetError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            leaf.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(false);
    }
    if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        Ok(true)
    } else {
        Err(TargetError::OpenFailed)
    }
}

#[cfg(unix)]
fn verify_dir_id(dir: &File, expected: (u64, u64)) -> Result<(), TargetError> {
    let meta = dir.metadata().map_err(|_| TargetError::IoFailed)?;
    if !meta.file_type().is_dir() || (meta.dev(), meta.ino()) != expected {
        return Err(TargetError::TargetChanged);
    }
    Ok(())
}

#[cfg(unix)]
fn verify_regular_file_id(file: &File, expected: (u64, u64)) -> Result<(), TargetError> {
    let meta = file.metadata().map_err(|_| TargetError::IoFailed)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || (meta.dev(), meta.ino()) != expected {
        return Err(TargetError::TargetChanged);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn sealed_target_predicate_uses_captured_canonical_path_not_name_resolution() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("gx-target-guard-{}-{seq}", std::process::id()));
        let root_a = tmp.join("root-a");
        let root_b = tmp.join("root-b");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();
        fs::write(root_a.join("target.txt"), b"synthetic-a").unwrap();
        fs::write(root_b.join("target.txt"), b"synthetic-b-foreign").unwrap();
        let root_a = fs::canonicalize(&root_a).unwrap();
        let root_b = fs::canonicalize(&root_b).unwrap();
        let root_a_str = root_a.to_str().unwrap().to_owned();
        let root_b_str = root_b.to_str().unwrap().to_owned();
        let raw_target = root_a.join("target.txt");

        let prepared = prepare_target(
            &raw_target,
            std::slice::from_ref(&root_a_str),
            None,
            Some(FileAccessIntent::ReadOnly),
        )
        .unwrap();
        let sealed = finalize_after_allow(prepared, 7, 3).unwrap();

        // Swap the root path name to point at a foreign directory after sealing.
        let moved_a = tmp.join("root-a-moved");
        fs::rename(&root_a, &moved_a).unwrap();
        std::os::unix::fs::symlink(&root_b, &root_a).unwrap();

        // Predicate checks the captured canonical path and its original allowed root; it must not
        // re-resolve the root/target by name after the check (a fresh prepare now sees root-b).
        assert!(sealed.is_within_allowed_roots(std::slice::from_ref(&root_a_str)));
        assert!(!sealed.is_within_allowed_roots(std::slice::from_ref(&root_b_str)));
        let fresh = prepare_target(
            &raw_target,
            std::slice::from_ref(&root_a_str),
            None,
            Some(FileAccessIntent::ReadOnly),
        )
        .unwrap();
        assert!(fresh.canonical_target_str().starts_with(&root_b_str));
        assert_ne!(
            fresh.canonical_target_str(),
            sealed.canonical_target.as_str()
        );

        // The sealed descriptor still reads the original inode, not the foreign path target.
        assert_eq!(sealed.read_all().unwrap(), b"synthetic-a");
        let _ = fs::remove_dir_all(&tmp);
    }
}
