//! Content-addressed local object store for verified build artifacts.
//!
//! Publication and SQL are deliberately not atomic together: objects are published first with
//! no-replace/no-overwrite semantics, and a failed outer SQL transaction leaves only unreferenced
//! immutable objects. On Apple (`renameatx_np` with `RENAME_EXCL`) and Linux (`renameat2` with
//! `RENAME_NOREPLACE`), publication atomically renames a private temp file into place without ever
//! creating a second directory link (`nlink` stays `1`) and fails closed on syscall errors without
//! falling back to `hard_link`. On other Unix platforms without those APIs (and on Windows),
//! `hard_link` provides a no-clobber fallback; an interruption between `hard_link` and removing
//! the freshly created temp file can leave `nlink = 2`, which fails closed until cleaned
//! externally. Any existing object with `nlink != 1` is rejected without modifying or deleting
//! any link; no temp-name heuristics or automatic legacy hardlink recovery exist.
//! Artifact paths are derived exclusively from the trusted profile id and SHA-256 digest, never
//! from manifest fields.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::StorageError;
use super::types::{
    fail, safe_generation_id, ArtifactDigest, ArtifactPart, MAX_ARTIFACT_BYTES,
    MAX_TOTAL_ARTIFACT_BYTES,
};
use crate::authorization::{sha256_bytes, to_lower_hex};
use guanxi_contract::is_lower_sha256_hex;

#[cfg(unix)]
use super::super::guard::{verify_private_unix_dir_meta, verify_private_unix_meta};
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
use std::os::unix::io::AsRawFd;

const OBJECTS_DIR: &str = "restore-objects";
const TEMP_PREFIX: &str = ".restore-tmp-";
const MAX_TEMP_ATTEMPTS: u32 = 32;

fn io_fail(code: &str, err: io::Error) -> StorageError {
    StorageError::Io(format!("restore:{code}:{:?}", err.kind()))
}

fn open_read(path: &Path) -> Result<File, io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    opts.open(path)
}

fn verify_dir_meta(meta: &fs::Metadata) -> Result<(), StorageError> {
    if !meta.file_type().is_dir() {
        return Err(fail("store_dir_not_directory"));
    }
    #[cfg(unix)]
    verify_private_unix_dir_meta(meta).map_err(|_| fail("store_dir_unsafe"))?;
    Ok(())
}

fn verify_file_meta(meta: &fs::Metadata) -> Result<(), StorageError> {
    if !meta.file_type().is_file() {
        return Err(fail("artifact_not_regular_file"));
    }
    #[cfg(unix)]
    verify_private_unix_meta(meta).map_err(|_| fail("artifact_unsafe"))?;
    Ok(())
}

fn require_dir(path: &Path, missing_code: &str) -> Result<(), StorageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(fail(missing_code)),
        Err(err) => return Err(io_fail("stat_store_dir", err)),
    };
    verify_dir_meta(&meta)
}

fn create_private_dir(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(io_fail("create_store_dir", err)),
        }
    }
    #[cfg(not(unix))]
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(io_fail("create_store_dir", err)),
    }
    require_dir(path, "store_dir_missing")
}

fn ensure_store_layout(
    root: &Path,
    profile_id: &str,
    create: bool,
) -> Result<PathBuf, StorageError> {
    if !safe_generation_id(profile_id) {
        return Err(fail("invalid_store_profile"));
    }
    require_dir(
        root,
        if create {
            "store_root_missing"
        } else {
            "artifact_missing"
        },
    )?;
    let objects_dir = root.join(OBJECTS_DIR);
    if create {
        create_private_dir(&objects_dir)?;
    } else {
        require_dir(&objects_dir, "artifact_missing")?;
    }
    let profile_dir = objects_dir.join(profile_id);
    if create {
        create_private_dir(&profile_dir)?;
    } else {
        require_dir(&profile_dir, "artifact_missing")?;
    }
    Ok(profile_dir)
}

struct TempFileInfo {
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    name: String,
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

fn create_temp_file(dir: &Path) -> Result<(TempFileInfo, File), StorageError> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let name = format!("{TEMP_PREFIX}{pid}-{nanos}-{attempt}");
        let path = dir.join(&name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        match opts.open(&path) {
            Ok(file) => {
                #[cfg(unix)]
                let identity = {
                    let meta = match file.metadata() {
                        Ok(meta) => meta,
                        Err(err) => {
                            let _ = fs::remove_file(&path);
                            return Err(io_fail("fstat_temp", err));
                        }
                    };
                    if let Err(err) = verify_file_meta(&meta) {
                        let _ = fs::remove_file(&path);
                        return Err(err);
                    }
                    (meta.dev(), meta.ino())
                };
                return Ok((
                    TempFileInfo {
                        name,
                        path,
                        #[cfg(unix)]
                        identity,
                    },
                    file,
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(io_fail("create_temp", err)),
        }
    }
    Err(fail("temp_name_exhausted"))
}

fn remove_owned_temp(temp: &TempFileInfo) {
    #[cfg(unix)]
    {
        let Ok(meta) = fs::symlink_metadata(&temp.path) else {
            return;
        };
        if verify_file_meta(&meta).is_err() || (meta.dev(), meta.ino()) != temp.identity {
            return;
        }
        let _ = fs::remove_file(&temp.path);
    }
    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(&temp.path);
    }
}

#[cfg(all(unix, not(any(target_vendor = "apple", target_os = "linux"))))]
fn verify_private_nlink2_meta(meta: &fs::Metadata) -> Result<(), StorageError> {
    if !meta.file_type().is_file() {
        return Err(fail("artifact_not_regular_file"));
    }
    if meta.nlink() != 2 {
        return Err(fail("artifact_unsafe"));
    }
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(fail("artifact_unsafe"));
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_vendor = "apple", target_os = "linux"))))]
fn remove_hardlinked_temp_after_publish(temp: &TempFileInfo) -> Result<(), StorageError> {
    let meta = match fs::symlink_metadata(&temp.path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_fail("stat_temp", err)),
    };
    verify_private_nlink2_meta(&meta)?;
    if (meta.dev(), meta.ino()) != temp.identity {
        return Err(fail("artifact_unsafe"));
    }
    match fs::remove_file(&temp.path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_fail("remove_temp", err)),
    }
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
fn open_verified_dir(dir: &Path) -> Result<File, StorageError> {
    let pre = fs::symlink_metadata(dir).map_err(|err| io_fail("stat_store_dir", err))?;
    verify_dir_meta(&pre)?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC);
    let file = opts
        .open(dir)
        .map_err(|err| io_fail("open_dir_sync", err))?;
    let post = file
        .metadata()
        .map_err(|err| io_fail("fstat_store_dir", err))?;
    verify_dir_meta(&post)?;
    if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
        return Err(fail("store_dir_identity_changed"));
    }
    Ok(file)
}

#[cfg(target_vendor = "apple")]
fn publish_no_replace(dir_file: &File, temp_name: &str, final_name: &str) -> Result<(), io::Error> {
    let from = CString::new(temp_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid temp name"))?;
    let to = CString::new(final_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid final name"))?;
    let dir_fd = dir_file.as_raw_fd();
    // SAFETY: `dir_fd` is a valid open directory fd owned by `dir_file`; `from` and `to`
    // are valid NUL-terminated strings alive for the call. `RENAME_EXCL` guarantees atomic
    // no-replace semantics without creating a hard link (`nlink` remains 1).
    let rc = unsafe {
        libc::renameatx_np(
            dir_fd,
            from.as_ptr(),
            dir_fd,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn publish_no_replace(dir_file: &File, temp_name: &str, final_name: &str) -> Result<(), io::Error> {
    let from = CString::new(temp_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid temp name"))?;
    let to = CString::new(final_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid final name"))?;
    let dir_fd = dir_file.as_raw_fd();
    // SAFETY: `dir_fd` is a valid open directory fd owned by `dir_file`; `from` and `to`
    // are valid NUL-terminated strings alive for the call. `RENAME_NOREPLACE` guarantees atomic
    // no-replace semantics without creating a hard link (`nlink` remains 1).
    let rc = unsafe {
        libc::renameat2(
            dir_fd,
            from.as_ptr(),
            dir_fd,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).map_err(|err| io_fail("open_dir_sync", err))?;
        handle.sync_all().map_err(|err| io_fail("sync_dir", err))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Reads one published object by its trusted digest into owned verified bytes.
pub(super) fn read_artifact(
    root: &Path,
    profile_id: &str,
    digest_sha256: &str,
    expected_size: u64,
) -> Result<Vec<u8>, StorageError> {
    if !is_lower_sha256_hex(digest_sha256) {
        return Err(fail("invalid_artifact_digest"));
    }
    if expected_size > MAX_ARTIFACT_BYTES as u64 {
        return Err(fail("artifact_too_large"));
    }
    let profile_dir = ensure_store_layout(root, profile_id, false)?;
    let path = profile_dir.join(digest_sha256);
    let pre = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(fail("artifact_missing")),
        Err(err) => return Err(io_fail("stat_artifact", err)),
    };
    verify_file_meta(&pre)?;
    if pre.len() != expected_size {
        return Err(fail("artifact_corrupt"));
    }
    let file = match open_read(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(fail("artifact_missing")),
        Err(err) => return Err(io_fail("open_artifact", err)),
    };
    let post = file
        .metadata()
        .map_err(|err| io_fail("fstat_artifact", err))?;
    verify_file_meta(&post)?;
    #[cfg(unix)]
    if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
        return Err(fail("artifact_identity_changed"));
    }
    if post.len() != expected_size {
        return Err(fail("artifact_corrupt"));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take((MAX_ARTIFACT_BYTES as u64) + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|err| io_fail("read_artifact", err))?;
    if bytes.len() != expected_size as usize {
        return Err(fail("artifact_corrupt"));
    }
    if to_lower_hex(&sha256_bytes(&bytes)) != digest_sha256 {
        return Err(fail("artifact_digest_mismatch"));
    }
    Ok(bytes)
}

fn check_existing(
    root: &Path,
    profile_id: &str,
    digest_sha256: &str,
    expected_bytes: &[u8],
) -> Result<(), StorageError> {
    let existing = read_artifact(root, profile_id, digest_sha256, expected_bytes.len() as u64)?;
    if existing.as_slice() != expected_bytes {
        return Err(fail("artifact_publish_conflict"));
    }
    Ok(())
}

fn verify_or_publish_one(
    root: &Path,
    profile_id: &str,
    bytes: &[u8],
    digest_sha256: &str,
    profile_dir: &Path,
) -> Result<(), StorageError> {
    let final_path = profile_dir.join(digest_sha256);
    match fs::symlink_metadata(&final_path) {
        Ok(_) => {
            return check_existing(root, profile_id, digest_sha256, bytes);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_fail("stat_artifact", err)),
    }

    let (temp, mut temp_file) = create_temp_file(profile_dir)?;
    let write_result = temp_file
        .write_all(bytes)
        .map_err(|err| io_fail("write_temp", err))
        .and_then(|()| {
            temp_file
                .sync_all()
                .map_err(|err| io_fail("sync_temp", err))
        });
    drop(temp_file);
    if let Err(err) = write_result {
        remove_owned_temp(&temp);
        return Err(err);
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    {
        let dir_file = match open_verified_dir(profile_dir) {
            Ok(file) => file,
            Err(err) => {
                remove_owned_temp(&temp);
                return Err(err);
            }
        };
        match publish_no_replace(&dir_file, &temp.name, digest_sha256) {
            Ok(()) => {
                dir_file
                    .sync_all()
                    .map_err(|err| io_fail("sync_dir", err))?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                remove_owned_temp(&temp);
                return check_existing(root, profile_id, digest_sha256, bytes);
            }
            Err(err) => {
                remove_owned_temp(&temp);
                return Err(io_fail("publish_no_replace", err));
            }
        }
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
    {
        match fs::hard_link(&temp.path, &final_path) {
            Ok(()) => {
                #[cfg(unix)]
                remove_hardlinked_temp_after_publish(&temp)?;
                #[cfg(not(unix))]
                let _ = fs::remove_file(&temp.path);
                sync_dir(profile_dir)?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                remove_owned_temp(&temp);
                return check_existing(root, profile_id, digest_sha256, bytes);
            }
            Err(err) => {
                remove_owned_temp(&temp);
                return Err(io_fail("publish_link", err));
            }
        }
    }

    let readback = read_artifact(root, profile_id, digest_sha256, bytes.len() as u64)?;
    if readback.as_slice() != bytes {
        return Err(fail("artifact_publish_readback"));
    }
    Ok(())
}

/// Publishes all seven immutable artifacts without overwriting existing objects.
pub(super) fn publish_generation(
    root: &Path,
    profile_id: &str,
    artifacts: &BTreeMap<ArtifactPart, Vec<u8>>,
) -> Result<BTreeMap<ArtifactPart, ArtifactDigest>, StorageError> {
    let profile_dir = ensure_store_layout(root, profile_id, true)?;
    let mut total: u64 = 0;
    let mut digests = BTreeMap::new();
    for part in ArtifactPart::ALL {
        let bytes = artifacts
            .get(&part)
            .ok_or_else(|| fail("incomplete_artifacts"))?;
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(fail("artifact_too_large"));
        }
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| fail("artifact_too_large"))?;
        if total > MAX_TOTAL_ARTIFACT_BYTES as u64 {
            return Err(fail("artifacts_too_large"));
        }
        let digest = to_lower_hex(&sha256_bytes(bytes));
        verify_or_publish_one(root, profile_id, bytes, &digest, &profile_dir)?;
        digests.insert(
            part,
            ArtifactDigest {
                sha256: digest,
                size_bytes: bytes.len() as u64,
            },
        );
    }
    Ok(digests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct StoreTestDir {
        path: PathBuf,
    }

    impl StoreTestDir {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir();
            for _ in 0..64 {
                let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("gx-store-{}-{seq}-{tag}", std::process::id()));
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&dir) {
                    Ok(()) => return Self { path: dir },
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create store test dir: {err}"),
                }
            }
            panic!("exhausted store test dir attempts for {tag}");
        }
    }

    impl Drop for StoreTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_artifacts() -> BTreeMap<ArtifactPart, Vec<u8>> {
        let mut map = BTreeMap::new();
        for part in ArtifactPart::ALL {
            map.insert(
                part,
                format!("{{\"part\":\"{}\"}}", part.as_str()).into_bytes(),
            );
        }
        map
    }

    fn list_temp_files(profile_dir: &Path) -> Vec<String> {
        fs::read_dir(profile_dir)
            .expect("read profile dir")
            .filter_map(|e| {
                let name = e.ok()?.file_name().into_string().ok()?;
                name.starts_with(TEMP_PREFIX).then_some(name)
            })
            .collect()
    }

    #[test]
    fn publish_generation_keeps_single_link_and_leaves_no_temp_files() {
        let tmp = StoreTestDir::new("single-link");
        let profile = "prof-store-unit";
        let artifacts = sample_artifacts();
        let digests = publish_generation(&tmp.path, profile, &artifacts).expect("publish");
        let profile_dir = tmp.path.join(OBJECTS_DIR).join(profile);
        assert!(list_temp_files(&profile_dir).is_empty());
        for part in ArtifactPart::ALL {
            let digest = digests.get(&part).expect("digest");
            let path = profile_dir.join(&digest.sha256);
            let meta = fs::symlink_metadata(&path).expect("stat artifact");
            #[cfg(unix)]
            assert_eq!(meta.nlink(), 1, "artifact {part} must have nlink=1");
            assert_eq!(meta.len(), digest.size_bytes);
            let readback =
                read_artifact(&tmp.path, profile, &digest.sha256, digest.size_bytes).expect("read");
            assert_eq!(&readback, artifacts.get(&part).expect("expected bytes"));
        }
    }

    #[test]
    fn concurrent_publish_is_no_clobber_and_keeps_nlink_one() {
        let tmp = StoreTestDir::new("concurrent");
        let root = Arc::new(tmp.path.clone());
        let profile = "prof-store-race";
        let artifacts = Arc::new(sample_artifacts());
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let r = Arc::clone(&root);
                let a = Arc::clone(&artifacts);
                let b = Arc::clone(&barrier);
                thread::spawn(move || {
                    b.wait();
                    publish_generation(&r, profile, &a)
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("join").expect("concurrent publish ok"))
            .collect();
        for res in &results[1..] {
            assert_eq!(res, &results[0]);
        }
        let profile_dir = tmp.path.join(OBJECTS_DIR).join(profile);
        assert!(list_temp_files(&profile_dir).is_empty());
        for part in ArtifactPart::ALL {
            let digest = results[0].get(&part).expect("digest");
            let path = profile_dir.join(&digest.sha256);
            #[cfg(unix)]
            assert_eq!(
                fs::symlink_metadata(&path).expect("stat").nlink(),
                1,
                "concurrent publish must leave nlink=1"
            );
            let got =
                read_artifact(&tmp.path, profile, &digest.sha256, digest.size_bytes).expect("read");
            assert_eq!(&got, artifacts.get(&part).expect("bytes"));
        }
    }

    #[test]
    fn publish_never_overwrites_corrupt_existing_object_and_cleans_temp() {
        let tmp = StoreTestDir::new("no-clobber-corrupt");
        let profile = "prof-store-corrupt";
        let profile_dir = ensure_store_layout(&tmp.path, profile, true).expect("layout");
        let artifacts = sample_artifacts();
        let theme = artifacts.get(&ArtifactPart::Theme).expect("theme");
        let digest = to_lower_hex(&sha256_bytes(theme));
        let final_path = profile_dir.join(&digest);
        let existing_bytes = b"pre-existing-different-content";
        fs::write(&final_path, existing_bytes).expect("seed existing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let err = publish_generation(&tmp.path, profile, &artifacts).expect_err("must reject");
        assert_eq!(err, fail("artifact_corrupt"));
        assert_eq!(fs::read(&final_path).expect("read final"), existing_bytes);
        assert!(list_temp_files(&profile_dir).is_empty());
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn publish_no_replace_syscall_refuses_existing_target_without_overwrite() {
        let tmp = StoreTestDir::new("noreplace-syscall");
        let profile_dir = ensure_store_layout(&tmp.path, "prof-syscall", true).expect("layout");
        let dir_file = open_verified_dir(&profile_dir).expect("open verified dir");
        let (temp, mut f) = create_temp_file(&profile_dir).expect("create temp");
        f.write_all(b"new-payload").expect("write temp");
        f.sync_all().expect("sync temp");
        drop(f);
        let target_name = "0".repeat(64);
        let target_path = profile_dir.join(&target_name);
        fs::write(&target_path, b"existing-payload").expect("seed target");
        let err =
            publish_no_replace(&dir_file, &temp.name, &target_name).expect_err("must not replace");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&target_path).expect("target preserved"),
            b"existing-payload"
        );
        assert_eq!(
            fs::read(&temp.path).expect("temp preserved"),
            b"new-payload"
        );
        remove_owned_temp(&temp);
        assert!(!temp.path.exists());
        assert_eq!(
            fs::read(&target_path).expect("target still preserved"),
            b"existing-payload"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_existing_nlink_gt_one_with_temp_like_name_without_deletion() {
        let tmp = StoreTestDir::new("reject-nlink-gt-one");
        let profile = "prof-store-unsafe";
        let artifacts = sample_artifacts();
        let digests = publish_generation(&tmp.path, profile, &artifacts).expect("publish");
        let profile_dir = tmp.path.join(OBJECTS_DIR).join(profile);
        let theme_digest = digests.get(&ArtifactPart::Theme).expect("theme digest");
        let final_path = profile_dir.join(&theme_digest.sha256);
        let orig_ino = fs::symlink_metadata(&final_path).expect("stat").ino();

        // Even a link matching the historical temp naming format must never be deleted.
        let temp_like_link = profile_dir.join(".restore-tmp-42424-1700000000000-0");
        fs::hard_link(&final_path, &temp_like_link).expect("create temp-like hardlink");
        assert_eq!(fs::symlink_metadata(&final_path).expect("stat").nlink(), 2);

        assert_eq!(
            read_artifact(
                &tmp.path,
                profile,
                &theme_digest.sha256,
                theme_digest.size_bytes
            )
            .expect_err("read must reject nlink != 1"),
            fail("artifact_unsafe")
        );
        assert_eq!(
            publish_generation(&tmp.path, profile, &artifacts)
                .expect_err("publish must reject nlink != 1 without cleanup"),
            fail("artifact_unsafe")
        );
        let after_meta = fs::symlink_metadata(&final_path).expect("stat final after reject");
        assert_eq!(after_meta.nlink(), 2);
        assert_eq!(after_meta.ino(), orig_ino);
        assert!(temp_like_link.exists(), "existing link must not be deleted");
        assert_eq!(
            list_temp_files(&profile_dir),
            [".restore-tmp-42424-1700000000000-0"]
        );
    }
}
