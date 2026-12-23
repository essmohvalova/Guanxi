//! Content-addressed local object store for verified build artifacts.
//!
//! Publication and SQL are deliberately not atomic together: objects are published first with
//! create-new/no-overwrite semantics, and a failed outer SQL transaction leaves only unreferenced
//! immutable objects. Artifact paths are derived exclusively from the trusted profile id and
//! SHA-256 digest, never from manifest fields.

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
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const OBJECTS_DIR: &str = "restore-objects";
const TEMP_PREFIX: &str = ".restore-tmp-";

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

fn create_temp_file(dir: &Path) -> Result<(PathBuf, File), StorageError> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0..32u32 {
        let path = dir.join(format!("{TEMP_PREFIX}{pid}-{nanos}-{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(io_fail("create_temp", err)),
        }
    }
    Err(fail("temp_name_exhausted"))
}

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

fn verify_or_publish_one(
    root: &Path,
    profile_id: &str,
    bytes: &[u8],
    digest_sha256: &str,
    profile_dir: &Path,
) -> Result<(), StorageError> {
    let final_path = profile_dir.join(digest_sha256);
    if fs::symlink_metadata(&final_path).is_ok() {
        let existing = read_artifact(root, profile_id, digest_sha256, bytes.len() as u64)?;
        if existing.as_slice() != bytes {
            return Err(fail("artifact_publish_conflict"));
        }
        return Ok(());
    }

    let (temp_path, mut temp_file) = create_temp_file(profile_dir)?;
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
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    match fs::hard_link(&temp_path, &final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&temp_path);
            sync_dir(profile_dir)?;
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temp_path);
            let existing = read_artifact(root, profile_id, digest_sha256, bytes.len() as u64)?;
            if existing.as_slice() != bytes {
                return Err(fail("artifact_publish_conflict"));
            }
            return Ok(());
        }
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            return Err(io_fail("publish_link", err));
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
