//! Symlink-safe, FIFO-safe, atomic filesystem I/O for `generate_contract`.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::artifact_paths::{SCHEMA_DIR_REL, SCHEMA_FILE_NAME, SCHEMA_REL, TS_REL};

use crate::GeneratedArtifacts;

const TS_DIR_REL: &str = "packages/contract-ts/src";
const TS_FILE_NAME: &str = "index.ts";

static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn validate_root_dir(root: &Path) -> Result<(), String> {
    let meta = fs::metadata(root).map_err(|e| {
        format!(
            "root directory `{}` does not exist or is unreadable: {e}",
            root.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!("root path `{}` is not a directory", root.display()));
    }
    Ok(())
}

/// Validates every component strictly **beneath** `root` via `symlink_metadata`, refusing
/// symlinks at any level below `root` without rejecting OS symlinks above `root`
/// (such as macOS `/var -> /private/var`).
fn validate_path_below_root(
    root: &Path,
    rel_str: &str,
    must_exist_as_file: bool,
) -> Result<PathBuf, String> {
    let rel = Path::new(rel_str);
    let parts: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => Ok(s),
            _ => Err(format!(
                "artifact path `{rel_str}` must be a normalized relative path"
            )),
        })
        .collect::<Result<_, _>>()?;
    if parts.is_empty() {
        return Err(format!("artifact path `{rel_str}` must not be empty"));
    }

    let mut cur = root.to_path_buf();
    let last_idx = parts.len() - 1;
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(format!(
                        "refusing symlink at `{}` beneath root",
                        cur.strip_prefix(root).unwrap_or(&cur).display()
                    ));
                }
                if idx < last_idx {
                    if !ft.is_dir() {
                        return Err(format!(
                            "expected directory at `{}` beneath root",
                            cur.strip_prefix(root).unwrap_or(&cur).display()
                        ));
                    }
                } else if !ft.is_file() {
                    return Err(format!(
                        "expected regular file at `{}` beneath root",
                        cur.strip_prefix(root).unwrap_or(&cur).display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if must_exist_as_file {
                    return Err(format!("missing artifact `{rel_str}`"));
                }
                // Stop walking missing suffix on --write; ensure_dir_no_symlink creates missing dirs.
                let mut full = root.to_path_buf();
                for remaining in &parts {
                    full.push(remaining);
                }
                return Ok(full);
            }
            Err(e) => {
                return Err(format!("failed to inspect `{rel_str}`: {e}"));
            }
        }
    }

    Ok(cur)
}

fn ensure_dir_no_symlink_below_root(root: &Path, rel_dir_str: &str) -> Result<PathBuf, String> {
    let rel = Path::new(rel_dir_str);
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(format!(
                "directory path `{rel_dir_str}` must be a normalized relative path"
            ));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(format!(
                        "refusing symlink directory at `{}` beneath root",
                        cur.strip_prefix(root).unwrap_or(&cur).display()
                    ));
                }
                if !ft.is_dir() {
                    return Err(format!(
                        "expected directory at `{}` beneath root",
                        cur.strip_prefix(root).unwrap_or(&cur).display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|create_err| {
                    format!(
                        "failed to create directory `{}`: {create_err}",
                        cur.display()
                    )
                })?;
                let meta = fs::symlink_metadata(&cur).map_err(|meta_err| {
                    format!(
                        "failed to inspect created directory `{}`: {meta_err}",
                        cur.display()
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "created path `{}` is not a real directory",
                        cur.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "failed to inspect directory `{}`: {e}",
                    cur.display()
                ));
            }
        }
    }
    Ok(cur)
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> i32 {
    // Pure-std POSIX flags (no `libc` dependency in `guanxi-contract`).
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100 | 0x0004 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        0x20000 | 0x0800 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000 | 0x0800 // O_NOFOLLOW | O_NONBLOCK (powerpc: 0x20000 is O_DIRECT)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64"),
        not(all(target_arch = "mips", target_env = "musl"))
    ))]
    {
        0x20000 | 0x80 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "mips",
        target_env = "musl"
    ))]
    {
        0o400000 | 0o200 // O_NOFOLLOW | O_NONBLOCK (musl 32-bit mips)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0o400000 | 0x4000 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        )
    )))]
    {
        0
    }
}

fn read_regular_file_safe(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_nonblock_flags());
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("missing or unreadable artifact `{label}`: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to fstat artifact `{label}`: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file for artifact `{label}`"));
    }

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| format!("failed to read artifact `{label}`: {e}"))?;
    Ok(buf)
}

fn stage_temp_file(parent: &Path, content: &[u8]) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for _ in 0..32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".guanxi_tmp_{pid}_{nanos}_{seq}"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_nofollow_nonblock_flags());
        }

        match opts.open(&tmp_path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "failed to write staged file `{}`: {e}",
                        tmp_path.display()
                    ));
                }
                return Ok(tmp_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create staged file `{}`: {e}",
                    tmp_path.display()
                ));
            }
        }
    }

    Err(format!(
        "exhausted unique temp file attempts in `{}`",
        parent.display()
    ))
}

fn rollback_first_file(target: &Path, parent: &Path, previous: Option<&[u8]>) {
    match previous {
        Some(bytes) => {
            if let Ok(restore_tmp) = stage_temp_file(parent, bytes) {
                if fs::rename(&restore_tmp, target).is_err() {
                    let _ = fs::remove_file(&restore_tmp);
                }
            }
        }
        None => {
            let _ = fs::remove_file(target);
        }
    }
}

pub(crate) fn write_artifacts(root: &Path, artifacts: &GeneratedArtifacts) -> Result<(), String> {
    validate_root_dir(root)?;

    let schema_parent = ensure_dir_no_symlink_below_root(root, SCHEMA_DIR_REL)?;
    let ts_parent = ensure_dir_no_symlink_below_root(root, TS_DIR_REL)?;

    let schema_path = validate_path_below_root(root, SCHEMA_REL, false)?;
    let ts_path = validate_path_below_root(root, TS_REL, false)?;

    // Snapshot previous schema bytes so we can roll back best-effort if the second rename fails.
    let prev_schema = match fs::symlink_metadata(&schema_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular file `{SCHEMA_REL}`"
                ));
            }
            Some(read_regular_file_safe(&schema_path, SCHEMA_REL)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("failed to inspect `{SCHEMA_REL}`: {e}")),
    };

    let tmp_schema = stage_temp_file(&schema_parent, artifacts.schema_json.as_bytes())?;
    let tmp_ts = match stage_temp_file(&ts_parent, artifacts.contract_ts.as_bytes()) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&tmp_schema);
            return Err(e);
        }
    };

    if let Err(e) = fs::rename(&tmp_schema, &schema_path) {
        let _ = fs::remove_file(&tmp_schema);
        let _ = fs::remove_file(&tmp_ts);
        return Err(format!("failed to replace `{SCHEMA_REL}`: {e}"));
    }

    if let Err(e) = fs::rename(&tmp_ts, &ts_path) {
        let _ = fs::remove_file(&tmp_ts);
        rollback_first_file(&schema_path, &schema_parent, prev_schema.as_deref());
        return Err(format!("failed to replace `{TS_REL}`: {e}"));
    }

    Ok(())
}

fn scan_dir_allowlist(
    root: &Path,
    dir: &Path,
    dir_rel: &str,
    allowed_file_name: &str,
    unexpected: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) => {
            errors.push(format!("missing or unreadable directory `{dir_rel}`: {e}"));
            return;
        }
    };

    for entry in entries {
        let ent = match entry {
            Ok(ent) => ent,
            Err(e) => {
                errors.push(format!("failed to read entry in `{dir_rel}`: {e}"));
                continue;
            }
        };
        let path = ent.path();
        let rel_display = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("failed to inspect `{rel_display}`: {e}"));
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            unexpected.insert(format!("{rel_display} (symlink)"));
            continue;
        }
        if ft.is_dir() {
            unexpected.insert(format!("{rel_display}/ (unexpected directory)"));
            scan_dir_allowlist(root, &path, &rel_display, "", unexpected, errors);
            continue;
        }
        if !ft.is_file() {
            unexpected.insert(format!("{rel_display} (non-regular file)"));
            continue;
        }
        let is_exact_allowed = !allowed_file_name.is_empty()
            && ent.file_name() == std::ffi::OsStr::new(allowed_file_name);
        if !is_exact_allowed {
            unexpected.insert(rel_display);
        }
    }
}

pub(crate) fn check_artifacts(
    root: &Path,
    artifacts: &GeneratedArtifacts,
) -> Result<(), Vec<String>> {
    if let Err(e) = validate_root_dir(root) {
        return Err(vec![e]);
    }

    let mut errors = Vec::new();

    for (rel, expected) in [
        (SCHEMA_REL, &artifacts.schema_json),
        (TS_REL, &artifacts.contract_ts),
    ] {
        match validate_path_below_root(root, rel, true)
            .and_then(|path| read_regular_file_safe(&path, rel))
        {
            Err(e) => errors.push(e),
            Ok(actual_bytes) => {
                if actual_bytes != expected.as_bytes() {
                    let preview = summarize_byte_diff(&actual_bytes, expected.as_bytes());
                    errors.push(format!("drift detected in `{rel}`:\n{preview}"));
                }
            }
        }
    }

    for (dir_rel, allowed_name) in [
        (SCHEMA_DIR_REL, SCHEMA_FILE_NAME),
        (TS_DIR_REL, TS_FILE_NAME),
    ] {
        let dir_path = match validate_dir_below_root(root, dir_rel) {
            Ok(p) => p,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let mut unexpected = BTreeSet::new();
        scan_dir_allowlist(
            root,
            &dir_path,
            dir_rel,
            allowed_name,
            &mut unexpected,
            &mut errors,
        );
        for extra in unexpected {
            errors.push(format!(
                "unexpected entry `{extra}` in `{dir_rel}` (only `{allowed_name}` is allowed)"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_dir_below_root(root: &Path, rel_dir_str: &str) -> Result<PathBuf, String> {
    let rel = Path::new(rel_dir_str);
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(format!(
                "directory path `{rel_dir_str}` must be a normalized relative path"
            ));
        };
        cur.push(part);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("missing or unreadable directory `{rel_dir_str}`: {e}"))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "refusing symlink directory at `{}` beneath root",
                cur.strip_prefix(root).unwrap_or(&cur).display()
            ));
        }
        if !ft.is_dir() {
            return Err(format!(
                "expected directory at `{}` beneath root",
                cur.strip_prefix(root).unwrap_or(&cur).display()
            ));
        }
    }
    Ok(cur)
}

fn summarize_byte_diff(actual: &[u8], expected: &[u8]) -> String {
    let mut lines = Vec::new();
    let has_crlf = actual.windows(2).any(|w| w == b"\r\n");
    if has_crlf {
        lines.push("  note: file on disk contains CRLF (\\r\\n); LF (\\n) is required".to_owned());
    }
    if !actual.ends_with(b"\n") {
        lines.push("  note: file on disk is missing a trailing LF (\\n)".to_owned());
    } else if actual.ends_with(b"\n\n") {
        lines.push("  note: file on disk has extra trailing blank newline(s)".to_owned());
    }

    let actual_str = String::from_utf8_lossy(actual);
    let expected_str = String::from_utf8_lossy(expected);
    let actual_lines: Vec<&str> = actual_str.split('\n').collect();
    let expected_lines: Vec<&str> = expected_str.split('\n').collect();
    let max_len = actual_lines.len().max(expected_lines.len());

    let mut shown = 0usize;
    for idx in 0..max_len {
        let a = actual_lines.get(idx).copied();
        let e = expected_lines.get(idx).copied();
        if a != e {
            lines.push(format!("  line {}:", idx + 1));
            if let Some(exp) = e {
                lines.push(format!("    expected: {exp:?}"));
            }
            if let Some(act) = a {
                lines.push(format!("    actual:   {act:?}"));
            }
            shown += 1;
            if shown >= 5 {
                lines.push("  ... (diff truncated)".to_owned());
                break;
            }
        }
    }

    if lines.is_empty() {
        lines.push(format!(
            "  byte length mismatch: actual={} bytes, expected={} bytes",
            actual.len(),
            expected.len()
        ));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_constants_match_contract_artifact_paths() {
        assert_eq!(TS_REL, format!("{TS_DIR_REL}/{TS_FILE_NAME}"));
        assert_eq!(SCHEMA_REL, format!("{SCHEMA_DIR_REL}/{SCHEMA_FILE_NAME}"));
    }
}
