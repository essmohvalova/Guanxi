"""Crate boundary verification: cargo metadata (--no-deps), Cargo.lock, patch/replace/source, and Rust source includes."""
from __future__ import annotations

from collections import Counter, deque
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any

from .paths import (
    DEFAULT_SYMLINK_BUDGET,
    DirEntriesCache,
    SymlinkCache,
    _list_dir_entries_cached,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    _safe_exists_or_symlink,
    _safe_is_dir,
    _safe_is_file,
    _safe_is_symlink,
    _safe_iterdir,
    record_check,
)

# Core crates must depend only on guanxi-contract, never cross-import each other's internals,
# and guanxi-contract must never depend on any subsystem crate.
ISOLATED_FORBIDDEN: dict[str, set[str]] = {
    "guanxi-contract": {"guanxid", "guanxi-dendrem", "guanxi-orchestrator"},
    "guanxid": {"guanxi-dendrem", "guanxi-orchestrator"},
    "guanxi-dendrem": {"guanxid", "guanxi-orchestrator"},
    "guanxi-orchestrator": {"guanxid", "guanxi-dendrem"},
}

CARGO_METADATA_TIMEOUT_SECONDS = 60

_RUST_INCLUDE_MACRO_NAMES = frozenset({"include", "include_str", "include_bytes"})
_RUST_CODE_INCLUDE_KINDS = frozenset({"#[path]", "#[cfg_attr(..., path)]", "include!", "mod"})
_RUST_PATTERN_WHITE_SPACE = frozenset(
    (" ", "\t", "\r", "\n", "\x0b", "\x0c", "\u0085", "\u200e", "\u200f", "\u2028", "\u2029")
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_CFG_ATTR_PATHS = frozenset({("cfg_attr",), ("core", "cfg_attr"), ("std", "cfg_attr")})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_SKIP_WALK_DIRS = frozenset({".git", "target", "node_modules"})


def _is_absolute_or_invalid_raw_path(raw: str) -> bool:
    """Reject NUL bytes, POSIX/UNC/backslash roots, and Windows drive-prefixed paths on every OS."""
    return (
        "\x00" in raw
        or raw.startswith(("/", "\\"))
        or _WINDOWS_DRIVE_RE.match(raw) is not None
        or Path(raw).is_absolute()
    )


def _has_symlink_component(start_dir: Path, raw_rel_posix: str, root_resolved: Path) -> bool:
    """Return True if any traversed path component from `start_dir` along `raw_rel_posix` is a symlink."""
    cur = start_dir
    for seg in raw_rel_posix.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if cur == root_resolved:
                return False
            cur = cur.parent
            if not cur.is_relative_to(root_resolved):
                return False
            continue
        candidate = cur / seg
        is_sym = _safe_is_symlink(candidate)
        if is_sym is None or is_sym:
            return True
        cur = candidate
    return False


def _lexical_relative_target(base_dir: Path, rel_posix: str) -> Path | None:
    """Resolve `.` and `..` purely lexically from `base_dir` without touching the filesystem."""
    parts = list(base_dir.parts)
    for seg in rel_posix.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if len(parts) <= 1:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return Path(*parts) if parts else None


def _resolve_relative_repo_path_strict(
    root_resolved: Path,
    root: Path,
    base_dir: Path,
    raw_rel_path: str,
    errors: list[str],
    *,
    label: str,
    require_dir: bool,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    forbid_symlinks: bool = False,
) -> Path | None:
    """Resolve a relative manifest/config path component-by-component without `os.path.normpath`."""
    if _is_absolute_or_invalid_raw_path(raw_rel_path):
        errors.append(f"Boundary violation: absolute or invalid path in {label}: {raw_rel_path}")
        return None
    rel_posix = raw_rel_path.replace("\\", "/")
    resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        base_dir,
        rel_posix,
        require_dir=require_dir,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if err_kind == "symlink_budget":
        errors.append(f"Symlink expansion budget exceeded while checking {label}: {raw_rel_path}")
        return None
    if err_kind == "escape":
        errors.append(f"Boundary violation: {label} escapes repository root: {raw_rel_path}")
        return None
    if resolved is None:
        errors.append(f"Invalid or missing {label}: {raw_rel_path}")
        return None
    if forbid_symlinks and _has_symlink_component(base_dir, rel_posix, root_resolved):
        errors.append(f"Forbidden symlinked {label}: {raw_rel_path}")
        return None
    return resolved


def find_cargo() -> str | None:
    cargo = shutil.which("cargo")
    if cargo:
        p = Path(cargo)
        if _safe_is_file(p) and os.access(cargo, os.X_OK):
            return cargo
    cargo_name = "cargo.exe" if os.name == "nt" else "cargo"
    candidate = Path.home() / ".cargo" / "bin" / cargo_name
    if _safe_is_file(candidate) and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _run_cargo_metadata(cargo: str, manifest: Path, timeout: float) -> tuple[dict | None, str | None]:
    try:
        proc = subprocess.run(
            [cargo, "metadata", "--format-version", "1", "--no-deps", "--manifest-path", str(manifest)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, f"cargo metadata timed out after {timeout}s for {manifest}"
    except UnicodeDecodeError as exc:
        return None, f"failed to decode cargo metadata output as UTF-8 for {manifest}: {exc}"
    except OSError as exc:
        return None, f"failed to invoke cargo metadata for {manifest}: {exc}"

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        return None, f"cargo metadata failed for {manifest}: {detail}"

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"Failed to parse cargo metadata JSON for {manifest}: {exc}"
    if not isinstance(data, dict):
        return None, f"Unexpected cargo metadata root type for {manifest}: {type(data).__name__}"
    return data, None


def _validate_manifest_contained(
    root_resolved: Path,
    root: Path,
    manifest_path: Path,
    errors: list[str],
    *,
    label: str,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> Path | None:
    """Ensure a Cargo.toml manifest is a regular non-symlink file strictly inside `root_resolved`."""
    try:
        if manifest_path.is_absolute():
            if manifest_path.is_relative_to(root_resolved):
                rel = manifest_path.relative_to(root_resolved).as_posix()
            elif manifest_path.is_relative_to(root):
                rel = manifest_path.relative_to(root).as_posix()
            else:
                # Try resolving only if lexical path is under root via symlink? Refuse directly.
                errors.append(f"{label} escapes repository root: {manifest_path}")
                return None
        else:
            rel = manifest_path.as_posix()
    except ValueError:
        errors.append(f"{label} escapes repository root: {manifest_path}")
        return None

    resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        root_resolved,
        rel,
        require_dir=False,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if err_kind == "symlink_budget":
        errors.append(f"Symlink expansion budget exceeded while checking {label}: {rel}")
        return None
    if err_kind == "escape":
        errors.append(f"{label} escapes repository root: {rel}")
        return None
    if resolved is None or not _safe_is_file(resolved):
        errors.append(f"Missing or invalid {label}: {rel}")
        return None

    cur = root_resolved
    for part in Path(rel).parts:
        cur = cur / part
        is_sym = _safe_is_symlink(cur)
        if is_sym is None:
            errors.append(f"Unreadable {label}: {rel}")
            return None
        if is_sym:
            errors.append(f"Forbidden symlinked {label}: {rel}")
            return None
    return resolved


def _read_toml_safe(
    root_resolved: Path,
    root: Path,
    toml_path: Path,
    errors: list[str],
    *,
    label: str,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> dict | None:
    resolved = _validate_manifest_contained(
        root_resolved,
        root,
        toml_path,
        errors,
        label=label,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if resolved is None:
        return None
    try:
        raw = resolved.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"Failed to parse {label} ({toml_path}): {exc}")
        return None
    if not isinstance(data, dict):
        errors.append(f"Unexpected TOML root in {label}: {toml_path}")
        return None
    return data


def _extract_manifest_deps(data: dict) -> list[tuple[str, str, dict]]:
    """Return `(dep_key, target_pkg_name, spec_dict)` across normal/dev/build/target dependency tables."""
    deps: list[tuple[str, str, dict]] = []

    def _collect(tbl: object) -> None:
        if not isinstance(tbl, dict):
            return
        for key, raw_spec in tbl.items():
            if isinstance(raw_spec, dict):
                target_name = raw_spec.get("package") if isinstance(raw_spec.get("package"), str) else key
                deps.append((key, target_name, raw_spec))
            elif isinstance(raw_spec, str):
                deps.append((key, key, {"version": raw_spec}))

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        _collect(data.get(section))
    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg_tbl in targets.values():
            if isinstance(cfg_tbl, dict):
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    _collect(cfg_tbl.get(section))
    return deps


def _extract_workspace_deps(data: dict) -> dict[str, tuple[str, dict]]:
    """Return `{dep_key: (target_pkg_name, spec_dict)}` from `[workspace.dependencies]`."""
    out: dict[str, tuple[str, dict]] = {}
    ws = data.get("workspace")
    if not isinstance(ws, dict):
        return out
    ws_deps = ws.get("dependencies")
    if not isinstance(ws_deps, dict):
        return out
    for key, raw_spec in ws_deps.items():
        if isinstance(raw_spec, dict):
            target_name = raw_spec.get("package") if isinstance(raw_spec.get("package"), str) else key
            out[key] = (target_name, raw_spec)
        elif isinstance(raw_spec, str):
            out[key] = (key, {"version": raw_spec})
    return out


def _rel_posix(path: Path, root_resolved: Path, root: Path) -> str:
    """Return a repository-relative POSIX path without crashing when `root` differs from `root_resolved`."""
    if path.is_relative_to(root_resolved):
        return path.relative_to(root_resolved).as_posix()
    if path.is_relative_to(root):
        return path.relative_to(root).as_posix()
    return path.as_posix()


def _manifest_has_package_or_targets(manifest_data: dict | None) -> bool:
    """Return True if a Cargo.toml defines a package or target table (not merely a virtual workspace)."""
    if manifest_data is None:
        return False
    return any(key in manifest_data for key in ("package", "lib", "bin", "test", "bench", "example"))


def _strip_ntfs_ads(segment: str) -> str:
    """Strip Windows NTFS Alternate Data Stream suffixes (`name:stream[:$DATA]`)."""
    return segment.split(":", 1)[0]


def _has_ntfs_ads_segment(target_posix: str) -> bool:
    """Return True if any non-drive relative path segment contains `:` (NTFS ADS)."""
    for idx, seg in enumerate(target_posix.split("/")):
        if not seg:
            continue
        if idx == 0 and _WINDOWS_DRIVE_RE.match(seg):
            seg = seg[2:]
        if ":" in seg:
            return True
    return False


def _has_trailing_dot_or_space_segment(target_posix: str) -> bool:
    """Return True if any relative path segment has Windows-ambiguous trailing `.` or ` `."""
    return any(
        seg not in ("", ".", "..") and seg != seg.rstrip(". ")
        for seg in target_posix.split("/")
    )


_MAX_NONCANONICAL_FRONTIER = 64


def _extend_unique_errors(errors: list[str], err_mark: int, new_errors: list[str]) -> None:
    """Append `new_errors` to `errors` while suppressing exact duplicates already emitted since `err_mark`."""
    existing = set(errors[err_mark:])
    for msg in new_errors:
        if msg not in existing:
            existing.add(msg)
            errors.append(msg)


def _find_case_colliding_ancestor_sibling(
    root_resolved: Path,
    target_resolved: Path,
    dir_entries_cache: DirEntriesCache,
) -> tuple[Path, str, str] | None:
    """Return `(parent_dir, seg, other)` if any path component from `root_resolved` to
    `target_resolved` has a case-colliding sibling entry (e.g. `fixtures/Sub` vs `fixtures/sub`)."""
    try:
        rel_parts = target_resolved.relative_to(root_resolved).parts
    except ValueError:
        return None
    cur = root_resolved
    for seg in rel_parts:
        entries = _list_dir_entries_cached(cur, dir_entries_cache)
        if entries is not None:
            seg_cf = seg.casefold()
            for other in sorted(entries):
                if other != seg and other.casefold() == seg_cf:
                    return (cur, seg, other)
        cur = cur / seg
    return None


def _find_case_colliding_traversed_sibling(
    root_resolved: Path,
    start_dir: Path,
    rel_posix: str,
    dir_entries_cache: DirEntriesCache,
) -> tuple[Path, str, str] | None:
    """Walk `rel_posix` from `start_dir` (inside `root_resolved`) and return `(parent_dir, seg, other)`
    if any traversed segment has a case-colliding sibling entry (including segments later collapsed by `..`)."""
    cur = start_dir
    for seg in rel_posix.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if cur == root_resolved or not _safe_is_dir(cur):
                return None
            parent = cur.parent
            if not parent.is_relative_to(root_resolved):
                return None
            cur = parent
            continue
        if not _safe_is_dir(cur):
            return None
        entries = _list_dir_entries_cached(cur, dir_entries_cache)
        if entries is None:
            return None
        seg_cf = seg.casefold()
        for other in sorted(entries):
            if other != seg and other.casefold() == seg_cf:
                return (cur, seg, other)
        if seg not in entries:
            return None
        cur = cur / seg
    return None


def _find_any_case_colliding_sibling(
    root_resolved: Path,
    start_dir: Path,
    rel_posix: str,
    target_resolved: Path,
    dir_entries_cache: DirEntriesCache,
) -> tuple[Path, str, str] | None:
    """Check both traversed segments in `rel_posix` (before `..` collapse) and canonical
    ancestors of `target_resolved` for any case-colliding sibling entry."""
    return _find_case_colliding_traversed_sibling(
        root_resolved, start_dir, rel_posix, dir_entries_cache
    ) or _find_case_colliding_ancestor_sibling(
        root_resolved, target_resolved, dir_entries_cache
    )


def _check_dir_case_collisions(
    directory: Path,
    root_resolved: Path,
    root: Path,
    errors: list[str],
    dir_entries_cache: DirEntriesCache,
    seen_collisions: set[tuple[Path, str, str]],
) -> None:
    """Report any case-colliding sibling entries (e.g. `Crates` vs `crates`) in `directory`."""
    entries = _list_dir_entries_cached(directory, dir_entries_cache)
    if entries is None:
        return
    seen_cf: dict[str, str] = {}
    for entry_name in sorted(entries):
        cf = entry_name.casefold()
        prev = seen_cf.get(cf)
        if prev is not None and prev != entry_name:
            key = (directory, prev, entry_name)
            if key not in seen_collisions:
                seen_collisions.add(key)
                rel_dir = _rel_posix(directory, root_resolved, root)
                errors.append(
                    f"Boundary violation: case-colliding sibling entries '{prev}' and '{entry_name}' in {rel_dir}/"
                )
        else:
            seen_cf[cf] = entry_name


def _check_noncanonical_in_crate_target(
    root_resolved: Path,
    crate_resolved: Path,
    base_resolved: Path,
    target_posix: str,
    raw_target: str,
    errors: list[str],
    *,
    label: str,
    context: str,
    dir_entries_cache: DirEntriesCache,
    report_symlink: bool = True,
    report_syntax_issues: bool = True,
) -> list[Path]:
    """Fail closed on in-crate NTFS ADS (`:stream`), Windows trailing `.`/` `, or APFS/NTFS case mismatch.

    Explores ALL casefold-matching directory entries per segment (bounded by `_MAX_NONCANONICAL_FRONTIER`)
    so case-colliding sibling directories on Linux ext4 (e.g. `Sub/` and `sub/`) cannot hide cross-crate
    targets from case-insensitive macOS/Windows builds.

    Returns all canonical symlink-free in-crate regular file paths reached via non-canonical casing so
    callers can still enqueue them for transitive include scanning (defense in depth).
    """
    if report_syntax_issues:
        if _has_ntfs_ads_segment(target_posix):
            errors.append(
                f"Boundary violation: {label} contains NTFS alternate data stream / ':' in {context}: '{raw_target}'"
            )
        if _has_trailing_dot_or_space_segment(target_posix):
            errors.append(
                f"Boundary violation: {label} contains Windows-ambiguous trailing dot/space in {context}: '{raw_target}'"
            )

    frontier: list[tuple[Path, bool]] = [(base_resolved, False)]
    reported_sym_err = False
    for seg in target_posix.split("/"):
        if not seg or seg == ".":
            continue
        next_map: dict[Path, bool] = {}
        if seg == "..":
            for cur, had_mismatch in frontier:
                if cur == root_resolved or not _safe_is_dir(cur):
                    continue
                parent = cur.parent
                if not parent.is_relative_to(root_resolved):
                    continue
                next_map[parent] = next_map.get(parent, False) or had_mismatch
        else:
            seg_cf = seg.casefold()
            for cur, had_mismatch in frontier:
                if not _safe_is_dir(cur):
                    continue
                entries = _list_dir_entries_cached(cur, dir_entries_cache)
                if entries is None:
                    continue
                for entry in sorted(entries):
                    if entry.casefold() != seg_cf:
                        continue
                    next_mismatch = had_mismatch or (entry != seg)
                    candidate = cur / entry
                    is_sym = _safe_is_symlink(candidate)
                    if is_sym is None or is_sym:
                        if next_mismatch and report_symlink and not reported_sym_err:
                            reported_sym_err = True
                            errors.append(
                                f"Forbidden symlinked {label} via non-canonical path casing in {context}: '{raw_target}'"
                            )
                        continue
                    next_map[candidate] = next_map.get(candidate, False) or next_mismatch
                    if len(next_map) > _MAX_NONCANONICAL_FRONTIER:
                        errors.append(
                            f"Boundary violation: {label} matches excessively many case-colliding paths in {context}: '{raw_target}'"
                        )
                        return []
        if not next_map:
            return []
        frontier = sorted(next_map.items(), key=lambda item: str(item[0]))

    crates_resolved = root_resolved / "crates"
    matched_files: list[Path] = []
    seen_matched: set[Path] = set()
    reported_case_err = False
    for cur, had_mismatch in frontier:
        if not had_mismatch:
            continue
        if not cur.is_relative_to(root_resolved):
            continue
        try:
            cur_resolved = cur.resolve(strict=True)
        except OSError:
            continue
        if not cur_resolved.is_relative_to(root_resolved):
            continue
        if not reported_case_err:
            reported_case_err = True
            errors.append(
                f"Boundary violation: {label} uses non-canonical path casing in {context}: '{raw_target}'"
            )
        if (
            not target_posix.endswith("/")
            and cur_resolved.is_relative_to(crate_resolved)
            and not (crate_resolved == root_resolved and cur_resolved.is_relative_to(crates_resolved))
            and _safe_is_file(cur_resolved)
            and cur_resolved not in seen_matched
        ):
            seen_matched.add(cur_resolved)
            matched_files.append(cur_resolved)
    return matched_files


def _looks_like_rust_source_path(target_name: str, target_posix: str) -> bool:
    """Detect `.rs` targets including Windows NTFS ADS (`foo.rs::$DATA`) and trailing dot/space (`foo.rs.`)."""
    if _strip_ntfs_ads(target_name).rstrip(". ").lower().endswith(".rs"):
        return True
    segments = [seg for seg in target_posix.split("/") if seg]
    return bool(segments and _strip_ntfs_ads(segments[-1]).rstrip(". ").lower().endswith(".rs"))


def _validate_manifest_target_paths(
    root_resolved: Path,
    root: Path,
    crate_resolved: Path,
    manifest_data: dict,
    rel_manifest: str,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> list[Path]:
    """Validate `[package].build`, `[lib].path`, and `[[bin|test|bench|example]][].path` stay inside the crate.
    Returns all safe, symlink-free, in-crate regular file targets for transitive include scanning."""
    referenced_targets: list[Path] = []
    crates_resolved = root_resolved / "crates"
    entries: list[tuple[str, object]] = []
    pkg_tbl = manifest_data.get("package")
    if isinstance(pkg_tbl, dict) and "build" in pkg_tbl:
        build_val = pkg_tbl["build"]
        if not isinstance(build_val, bool):
            entries.append(("[package].build", build_val))

    lib_tbl = manifest_data.get("lib")
    if isinstance(lib_tbl, dict) and "path" in lib_tbl:
        entries.append(("[lib].path", lib_tbl["path"]))
    elif lib_tbl is not None and not isinstance(lib_tbl, dict):
        errors.append(f"Invalid [lib] section in {rel_manifest}: expected table")

    for section in ("bin", "test", "bench", "example"):
        raw_targets = manifest_data.get(section)
        if raw_targets is None:
            continue
        if not isinstance(raw_targets, list):
            errors.append(f"Invalid [[{section}]] section in {rel_manifest}: expected array of tables")
            continue
        for idx, item in enumerate(raw_targets):
            if isinstance(item, dict) and "path" in item:
                entries.append((f"[[{section}]][{idx}].path", item["path"]))

    for field_label, raw_val in entries:
        if not isinstance(raw_val, str):
            errors.append(f"Invalid {field_label} in {rel_manifest}: expected string path")
            continue
        if _is_absolute_or_invalid_raw_path(raw_val):
            errors.append(
                f"Boundary violation: absolute or invalid {field_label} in {rel_manifest}: '{raw_val}'"
            )
            continue
        target_posix = raw_val.replace("\\", "/")
        resolved_target, err_kind = _resolve_repo_path_strict(
            root_resolved,
            root,
            crate_resolved,
            target_posix,
            require_dir=False,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if err_kind == "symlink_budget":
            errors.append(f"Symlink expansion budget exceeded while checking {field_label} in {rel_manifest}")
            return referenced_targets
        if err_kind == "escape":
            errors.append(
                f"Boundary violation: {field_label} escapes repository root in {rel_manifest}: '{raw_val}'"
            )
            continue
        if resolved_target is None:
            lex_target = _lexical_relative_target(crate_resolved, target_posix)
            escapes_crate = (
                lex_target is None
                or (crate_resolved == root_resolved and lex_target.is_relative_to(crates_resolved))
                or not lex_target.is_relative_to(crate_resolved)
            )
            if escapes_crate:
                errors.append(
                    f"Boundary violation: {field_label} escapes owning crate directory in {rel_manifest}: '{raw_val}'"
                )
            has_sym = _has_symlink_component(crate_resolved, target_posix, root_resolved)
            if has_sym:
                errors.append(
                    f"Forbidden symlinked {field_label} in {rel_manifest}: '{raw_val}'"
                )
            if not escapes_crate:
                err_mark = len(errors)
                matched = _check_noncanonical_in_crate_target(
                    root_resolved,
                    crate_resolved,
                    crate_resolved,
                    target_posix,
                    raw_val,
                    errors,
                    label=field_label,
                    context=rel_manifest,
                    dir_entries_cache=dir_entries_cache,
                    report_symlink=not has_sym,
                )
                if matched:
                    referenced_targets.extend(matched)
                elif (
                    not has_sym
                    and lex_target is not None
                    and ".." in target_posix.split("/")
                ):
                    lex_rel = lex_target.relative_to(crate_resolved).as_posix()
                    if lex_rel and lex_rel != ".":
                        lex_errs: list[str] = []
                        lex_has_sym = _has_symlink_component(crate_resolved, lex_rel, root_resolved)
                        if lex_has_sym:
                            lex_errs.append(
                                f"Forbidden symlinked {field_label} in {rel_manifest}: '{raw_val}'"
                            )
                        resolved_lex, lex_err_kind = _resolve_repo_path_strict(
                            root_resolved,
                            root,
                            crate_resolved,
                            lex_rel,
                            require_dir=False,
                            symlink_cache=symlink_cache,
                            symlink_budget=symlink_budget,
                            dir_entries_cache=dir_entries_cache,
                        )
                        if lex_err_kind == "symlink_budget":
                            lex_errs.append(
                                f"Symlink expansion budget exceeded while checking {field_label} in {rel_manifest}"
                            )
                            _extend_unique_errors(errors, err_mark, lex_errs)
                            return referenced_targets
                        if lex_err_kind == "escape":
                            lex_errs.append(
                                f"Boundary violation: {field_label} escapes repository root in {rel_manifest}: '{raw_val}'"
                            )
                        elif resolved_lex is not None:
                            if crate_resolved == root_resolved and resolved_lex.is_relative_to(crates_resolved):
                                lex_errs.append(
                                    f"Boundary violation: {field_label} crosses into crates/ in {rel_manifest}: '{raw_val}'"
                                )
                            elif not resolved_lex.is_relative_to(crate_resolved):
                                lex_errs.append(
                                    f"Boundary violation: {field_label} escapes owning crate directory in {rel_manifest}: '{raw_val}'"
                                )
                            elif not lex_has_sym:
                                collision = _find_any_case_colliding_sibling(
                                    root_resolved,
                                    crate_resolved,
                                    target_posix,
                                    resolved_lex,
                                    dir_entries_cache,
                                )
                                if collision is not None:
                                    col_dir, col_seg, col_other = collision
                                    rel_col = _rel_posix(col_dir, root_resolved, root)
                                    lex_errs.append(
                                        f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {field_label} in {rel_manifest}: '{raw_val}'"
                                    )
                                if _safe_is_file(resolved_lex):
                                    referenced_targets.append(resolved_lex)
                        else:
                            lex_matched = _check_noncanonical_in_crate_target(
                                root_resolved,
                                crate_resolved,
                                crate_resolved,
                                lex_rel,
                                raw_val,
                                lex_errs,
                                label=field_label,
                                context=rel_manifest,
                                dir_entries_cache=dir_entries_cache,
                                report_symlink=not lex_has_sym,
                                report_syntax_issues=False,
                            )
                            if lex_matched:
                                referenced_targets.extend(lex_matched)
                        _extend_unique_errors(errors, err_mark, lex_errs)
            continue
        if _has_symlink_component(crate_resolved, target_posix, root_resolved):
            errors.append(
                f"Forbidden symlinked {field_label} in {rel_manifest}: '{raw_val}'"
            )
        elif crate_resolved == root_resolved and resolved_target.is_relative_to(crates_resolved):
            errors.append(
                f"Boundary violation: {field_label} crosses into crates/ in {rel_manifest}: '{raw_val}'"
            )
        elif not resolved_target.is_relative_to(crate_resolved):
            errors.append(
                f"Boundary violation: {field_label} escapes owning crate directory in {rel_manifest}: '{raw_val}'"
            )
        elif _safe_is_file(resolved_target):
            referenced_targets.append(resolved_target)
        in_crate = (
            resolved_target.is_relative_to(crate_resolved)
            and not (crate_resolved == root_resolved and resolved_target.is_relative_to(crates_resolved))
        )
        if in_crate:
            if _has_ntfs_ads_segment(target_posix):
                errors.append(
                    f"Boundary violation: {field_label} contains NTFS alternate data stream / ':' in {rel_manifest}: '{raw_val}'"
                )
            if _has_trailing_dot_or_space_segment(target_posix):
                errors.append(
                    f"Boundary violation: {field_label} contains Windows-ambiguous trailing dot/space in {rel_manifest}: '{raw_val}'"
                )
            collision = _find_any_case_colliding_sibling(
                root_resolved,
                crate_resolved,
                target_posix,
                resolved_target,
                dir_entries_cache,
            )
            if collision is not None:
                col_dir, col_seg, col_other = collision
                rel_col = _rel_posix(col_dir, root_resolved, root)
                errors.append(
                    f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {field_label} in {rel_manifest}: '{raw_val}'"
                )
    return referenced_targets


def _check_cargo_lock(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    patch_redirect_nodes: dict[str, set[tuple[str, str, str]]],
    patch_edges: dict[tuple[str, str, str], set[tuple[str, str, str]]],
    patch_dep_names: dict[tuple[str, str, str], set[str]],
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> None:
    lock_path = root / "Cargo.lock"
    exists_or_sym = _safe_exists_or_symlink(lock_path)
    if exists_or_sym is None:
        errors.append("Unreadable Cargo.lock")
        return
    if not exists_or_sym:
        return

    lock_data = _read_toml_safe(
        root_resolved,
        root,
        lock_path,
        errors,
        label="Cargo.lock",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if lock_data is None:
        return

    raw_packages = lock_data.get("package", [])
    if not isinstance(raw_packages, list):
        errors.append("Invalid Cargo.lock: 'package' must be an array of tables")
        return

    NodeKey = tuple[str, str, str]
    nodes: dict[NodeKey, list[str]] = {}
    by_name: dict[str, list[NodeKey]] = {}
    by_name_ver: dict[tuple[str, str], list[NodeKey]] = {}

    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        source = pkg.get("source") if isinstance(pkg.get("source"), str) else ""
        key: NodeKey = (name, version, source)
        deps_raw = pkg.get("dependencies", [])
        deps = [d for d in deps_raw if isinstance(d, str)] if isinstance(deps_raw, list) else []
        nodes[key] = deps
        by_name.setdefault(name, []).append(key)
        by_name_ver.setdefault((name, version), []).append(key)

    def _resolve_dep_spec(dep_spec: str) -> list[NodeKey]:
        parts = dep_spec.split()
        if not parts:
            return []
        dep_name = parts[0]
        if len(parts) == 1:
            return by_name.get(dep_name, [])
        dep_ver = parts[1]
        if len(parts) >= 3:
            src_tok = parts[2].strip("()")
            exact = (dep_name, dep_ver, src_tok)
            if exact in nodes:
                return [exact]
        return by_name_ver.get((dep_name, dep_ver), by_name.get(dep_name, []))

    adj: dict[NodeKey, set[NodeKey]] = {k: set() for k in nodes}
    for k, targets in patch_edges.items():
        adj.setdefault(k, set()).update(targets)
    for k, dep_names in patch_dep_names.items():
        adj.setdefault(k, set())
        for dep_name in dep_names:
            known = by_name.get(dep_name, [])
            if known:
                adj[k].update(known)
            else:
                adj[k].add((dep_name, "*", ""))
            if dep_name in patch_redirect_nodes:
                adj[k].update(patch_redirect_nodes[dep_name])

    for key, deps in nodes.items():
        for dep_spec in deps:
            dep_name = dep_spec.split()[0] if dep_spec.split() else ""
            for target_key in _resolve_dep_spec(dep_spec):
                adj[key].add(target_key)
                if dep_name in patch_redirect_nodes:
                    adj[key].update(patch_redirect_nodes[dep_name])
                if target_key[0] in patch_redirect_nodes:
                    adj[key].update(patch_redirect_nodes[target_key[0]])
            if dep_name in patch_redirect_nodes:
                adj[key].update(patch_redirect_nodes[dep_name])

    reported: set[tuple[str, str]] = set()
    for start_key in sorted(nodes):
        crate = start_key[0]
        forbidden = ISOLATED_FORBIDDEN.get(crate)
        if not forbidden:
            continue
        queue: deque[list[NodeKey]] = deque([[start_key]])
        visited: set[NodeKey] = {start_key}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            for nxt in sorted(adj.get(curr, ())):
                nxt_name = nxt[0]
                if nxt_name in forbidden and (crate, nxt_name) not in reported:
                    chain = " -> ".join(f"{k[0]}@{k[1]}" for k in path + [nxt])
                    errors.append(
                        f"Boundary violation in Cargo.lock: crate '{crate}' reaches forbidden crate '{nxt_name}' via {chain}"
                    )
                    reported.add((crate, nxt_name))
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])


def _discover_cargo_configs(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> list[tuple[Path, str, Path]]:
    """Discover root and nested `.cargo/config.toml` / `.cargo/config` files without following symlinks."""
    candidates: list[tuple[Path, str, Path]] = [
        (root / "Cargo.toml", "workspace Cargo.toml", root_resolved),
    ]

    def _on_walk_error(exc: OSError) -> None:
        errors.append(f"Failed to scan repository directory for .cargo configs: {exc}")

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=_on_walk_error):
        cur_dir = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        for fname in filenames:
            if fname.lower() == ".cargo":
                sym_cfg = cur_dir / fname
                rel_cfg = sym_cfg.relative_to(root).as_posix()
                is_sym_cfg = _safe_is_symlink(sym_cfg)
                if is_sym_cfg is None:
                    errors.append(f"Unreadable entry: {rel_cfg}")
                elif is_sym_cfg:
                    errors.append(f"Forbidden symlinked directory: {rel_cfg}")
                else:
                    errors.append(f"Invalid .cargo entry (expected directory): {rel_cfg}")

        kept_dirs: list[str] = []
        for d in dirnames:
            child = cur_dir / d
            is_sym = _safe_is_symlink(child)
            if is_sym is None:
                errors.append(f"Unreadable directory: {child.relative_to(root).as_posix()}")
                continue
            if d.lower() == ".cargo":
                rel_cargo = child.relative_to(root).as_posix()
                if is_sym:
                    errors.append(f"Forbidden symlinked directory: {rel_cargo}")
                    continue
                if symlink_budget[0] < 0:
                    return candidates
                safe_cargo_dir = _resolve_safe_repo_dir(
                    root_resolved,
                    root,
                    rel_cargo,
                    errors,
                    f"Missing {rel_cargo}/",
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                )
                if safe_cargo_dir is None:
                    continue
                if cur_dir == root:
                    base_dir = root_resolved
                else:
                    rel_base = cur_dir.relative_to(root).as_posix()
                    resolved_base, base_err = _resolve_repo_path_strict(
                        root_resolved,
                        root,
                        root_resolved,
                        rel_base,
                        require_dir=True,
                        symlink_cache=symlink_cache,
                        symlink_budget=symlink_budget,
                        dir_entries_cache=dir_entries_cache,
                    )
                    if base_err is not None or resolved_base is None:
                        errors.append(f"Invalid parent directory for {rel_cargo}: {base_err or 'unresolvable'}")
                        continue
                    base_dir = resolved_base
                cargo_entries = _safe_iterdir(safe_cargo_dir, errors, f"{rel_cargo}/")
                if cargo_entries is None:
                    continue
                for entry in cargo_entries:
                    if entry.name.lower() in ("config.toml", "config"):
                        candidates.append((entry, f"{rel_cargo}/{entry.name}", base_dir))
                continue
            if d in _SKIP_WALK_DIRS and not is_sym:
                continue
            if is_sym:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
    return candidates


def _inspect_patch_and_source_configs(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    workspace_deps: dict[str, tuple[str, dict]],
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    discovered_manifest_dirs: set[Path] | None = None,
) -> tuple[
    dict[str, set[tuple[str, str, str]]],
    dict[tuple[str, str, str], set[tuple[str, str, str]]],
    dict[tuple[str, str, str], set[str]],
]:
    """Inspect root Cargo.toml and all nested `.cargo/config(.toml)` files for `[patch.*]`, `[replace]`,
    and `[source.*.replace-with]`. Returns `(patch_redirect_nodes, patch_edges, patch_dep_names)`."""
    NodeKey = tuple[str, str, str]
    patch_redirect_nodes: dict[str, set[NodeKey]] = {}
    patch_edges: dict[NodeKey, set[NodeKey]] = {}
    patch_dep_names: dict[NodeKey, set[str]] = {}
    visited_patch_manifests: dict[Path, NodeKey] = {}

    def _walk_local_manifest(manifest_path: Path, source_label: str) -> NodeKey | None:
        if manifest_path in visited_patch_manifests:
            return visited_patch_manifests[manifest_path]
        if discovered_manifest_dirs is not None and manifest_path.is_relative_to(root_resolved):
            discovered_manifest_dirs.add(manifest_path.parent)
        data = _read_toml_safe(
            root_resolved,
            root,
            manifest_path,
            errors,
            label=source_label,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if data is None:
            return None
        pkg_tbl = data.get("package")
        pkg_name = (
            pkg_tbl.get("name")
            if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("name"), str)
            else manifest_path.parent.name
        )
        pkg_ver = (
            pkg_tbl.get("version")
            if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("version"), str)
            else "0.0.0"
        )
        node_key: NodeKey = (pkg_name, pkg_ver, f"path+{manifest_path}")
        visited_patch_manifests[manifest_path] = node_key
        patch_edges.setdefault(node_key, set())
        patch_dep_names.setdefault(node_key, set())

        manifest_dir = manifest_path.parent
        for dep_key, target_name, spec in _extract_manifest_deps(data):
            effective_target = target_name
            dep_path = spec.get("path")
            dep_base_dir = manifest_dir

            if spec.get("workspace") is True:
                ws_entry = workspace_deps.get(dep_key)
                if ws_entry is None:
                    errors.append(
                        f"Boundary violation: unresolved workspace dependency '{dep_key}' in {source_label} ({manifest_path})"
                    )
                    patch_dep_names[node_key].add(effective_target)
                    continue
                ws_target_name, ws_spec = ws_entry
                if not isinstance(spec.get("package"), str):
                    effective_target = ws_target_name
                if not isinstance(dep_path, str) and isinstance(ws_spec.get("path"), str):
                    dep_path = ws_spec["path"]
                    dep_base_dir = root_resolved

            if isinstance(dep_path, str):
                child_rel = f"{dep_path}/Cargo.toml" if dep_path else "Cargo.toml"
                child_manifest = _resolve_relative_repo_path_strict(
                    root_resolved,
                    root,
                    dep_base_dir,
                    child_rel,
                    errors,
                    label=f"patched local dependency ({dep_path})",
                    require_dir=False,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                    forbid_symlinks=True,
                )
                if child_manifest is not None:
                    child_key = _walk_local_manifest(child_manifest, f"patched local dependency ({dep_path})")
                    if child_key is not None:
                        patch_edges[node_key].add(child_key)
                    else:
                        patch_dep_names[node_key].add(effective_target)
                else:
                    patch_dep_names[node_key].add(effective_target)
            else:
                patch_dep_names[node_key].add(effective_target)
        return node_key

    def _process_patch_entry(
        section_label: str,
        entry_key: str,
        raw_spec: object,
        base_dir: Path,
        *,
        is_replace: bool = False,
    ) -> None:
        raw_name = entry_key.split(":", 1)[0] if is_replace else entry_key
        target_pkg = raw_name
        if isinstance(raw_spec, dict) and isinstance(raw_spec.get("package"), str):
            target_pkg = raw_spec["package"]

        if raw_name in ISOLATED_FORBIDDEN or target_pkg in ISOLATED_FORBIDDEN:
            errors.append(
                f"Boundary violation: forbidden {section_label} override for isolated crate '{entry_key}' -> '{target_pkg}'"
            )

        if not isinstance(raw_spec, dict):
            errors.append(
                f"Boundary violation: invalid {section_label} entry '{entry_key}': "
                "expected inline table with local 'path' string"
            )
            return

        forbidden_external_keys = sorted(k for k in ("git", "registry", "branch", "tag", "rev") if k in raw_spec)
        if forbidden_external_keys:
            errors.append(
                f"Boundary violation: {section_label} entry '{entry_key}' uses external override keys "
                f"{forbidden_external_keys} (bypasses local manifest verification)"
            )
            return

        rel_path = raw_spec.get("path")
        if not isinstance(rel_path, str):
            errors.append(
                f"Boundary violation: {section_label} entry '{entry_key}' lacks a valid local 'path' string "
                "(external/registry overrides bypass local manifest verification)"
            )
            return

        manifest_rel = f"{rel_path}/Cargo.toml" if rel_path else "Cargo.toml"
        manifest_path = _resolve_relative_repo_path_strict(
            root_resolved,
            root,
            base_dir,
            manifest_rel,
            errors,
            label=f"{section_label} manifest '{entry_key}'",
            require_dir=False,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            forbid_symlinks=True,
        )
        if manifest_path is None:
            return
        node_key = _walk_local_manifest(manifest_path, f"{section_label} manifest '{entry_key}'")
        if node_key is None:
            return
        for alias in {raw_name, target_pkg, node_key[0]}:
            patch_redirect_nodes.setdefault(alias, set()).add(node_key)
        if node_key[0] in ISOLATED_FORBIDDEN:
            errors.append(
                f"Boundary violation: {section_label} entry '{entry_key}' redirects to isolated crate '{node_key[0]}'"
            )

    config_candidates = _discover_cargo_configs(
        root,
        root_resolved,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )

    for toml_path, label, base_dir in config_candidates:
        data = _read_toml_safe(
            root_resolved,
            root,
            toml_path,
            errors,
            label=label,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if data is None:
            continue

        paths_val = data.get("paths")
        if paths_val is not None:
            if not isinstance(paths_val, list) or not all(isinstance(item, str) for item in paths_val):
                errors.append(
                    f"Boundary violation: invalid top-level 'paths' override in {label}: expected list of strings"
                )
            elif paths_val:
                errors.append(
                    f"Boundary violation: forbidden top-level 'paths' override in {label} "
                    "(local path overrides bypass manifest verification)"
                )

        patch_tbl = data.get("patch")
        if patch_tbl is not None:
            if not isinstance(patch_tbl, dict):
                errors.append(f"Invalid [patch] section in {label}")
            else:
                for registry_name, entries in patch_tbl.items():
                    if not isinstance(entries, dict):
                        errors.append(f"Invalid [patch.{registry_name}] section in {label}")
                        continue
                    for entry_key, spec in entries.items():
                        _process_patch_entry(f"[patch.{registry_name}] in {label}", entry_key, spec, base_dir)

        replace_tbl = data.get("replace")
        if replace_tbl is not None:
            if not isinstance(replace_tbl, dict):
                errors.append(f"Invalid [replace] section in {label}")
            else:
                for entry_key, spec in replace_tbl.items():
                    _process_patch_entry(f"[replace] in {label}", entry_key, spec, base_dir, is_replace=True)

        source_tbl = data.get("source")
        if source_tbl is not None:
            if not isinstance(source_tbl, dict):
                errors.append(f"Invalid [source] section in {label}")
            else:
                for src_name, src_spec in source_tbl.items():
                    if not isinstance(src_spec, dict):
                        continue
                    if "replace-with" in src_spec:
                        errors.append(
                            f"Boundary violation: forbidden [source.{src_name}.replace-with] in {label} (source replacement bypasses manifest verification)"
                        )
                    src_dir = src_spec.get("directory")
                    if isinstance(src_dir, str):
                        _resolve_relative_repo_path_strict(
                            root_resolved,
                            root,
                            base_dir,
                            src_dir,
                            errors,
                            label=f"[source.{src_name}].directory in {label}",
                            require_dir=True,
                            symlink_cache=symlink_cache,
                            symlink_budget=symlink_budget,
                            dir_entries_cache=dir_entries_cache,
                            forbid_symlinks=True,
                        )

    return patch_redirect_nodes, patch_edges, patch_dep_names


def _parse_rust_normal_string(
    src: str,
    quote_pos: int,
    *,
    is_byte: bool = False,
) -> tuple[str | None, int]:
    """Parse a Rust normal/C/byte string literal starting at `quote_pos` (`"`).
    Decodes `\\xHH` and `\\u{H...}` (1-6 hex digits) and fails closed on unknown/malformed escapes."""
    n = len(src)
    i = quote_pos + 1
    out: list[str] = []
    failed = False
    while i < n:
        ch = src[i]
        if ch == "\\":
            if i + 1 >= n:
                return None, n
            nxt = src[i + 1]
            if nxt == "n":
                out.append("\n")
                i += 2
            elif nxt == "r":
                out.append("\r")
                i += 2
            elif nxt == "t":
                out.append("\t")
                i += 2
            elif nxt == "0":
                out.append("\x00")
                i += 2
            elif nxt in ("\\", '"', "'"):
                out.append(nxt)
                i += 2
            elif nxt == "\r":
                if i + 2 < n and src[i + 2] == "\n":
                    i += 3
                    while i < n and src[i] in (" ", "\t", "\r", "\n"):
                        i += 1
                else:
                    failed = True
                    i += 2
            elif nxt == "\n":
                i += 2
                while i < n and src[i] in (" ", "\t", "\r", "\n"):
                    i += 1
            elif nxt == "x":
                if (
                    i + 3 < n
                    and src[i + 2] in _HEX_DIGITS
                    and src[i + 3] in _HEX_DIGITS
                ):
                    val = int(src[i + 2 : i + 4], 16)
                    if not is_byte and val > 0x7F:
                        failed = True
                    else:
                        out.append(chr(val))
                    i += 4
                else:
                    failed = True
                    i += 2
            elif nxt == "u":
                if is_byte or i + 2 >= n or src[i + 2] != "{":
                    failed = True
                    i += 2
                else:
                    j = i + 3
                    while j < n and src[j] not in ("}", '"', "\n") and (j - (i + 3)) <= 8:
                        j += 1
                    if j < n and src[j] == "}":
                        hex_part = src[i + 3 : j]
                        if 1 <= len(hex_part) <= 6 and all(c in _HEX_DIGITS for c in hex_part):
                            code = int(hex_part, 16)
                            if code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                                out.append(chr(code))
                            else:
                                failed = True
                        else:
                            failed = True
                        i = j + 1
                    else:
                        failed = True
                        i += 2
            else:
                failed = True
                i += 2
            continue
        if ch == '"':
            return (None if failed else "".join(out)), i + 1
        out.append(ch)
        i += 1
    return None, n


def _parse_rust_raw_string(src: str, pos: int) -> tuple[str | None, int]:
    """Parse `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#` starting at the `r`."""
    n = len(src)
    i = pos + 1
    hashes = 0
    while i < n and src[i] == "#":
        hashes += 1
        i += 1
    if i >= n or src[i] != '"':
        return None, pos + 1
    closing = '"' + ("#" * hashes)
    end_idx = src.find(closing, i + 1)
    if end_idx == -1:
        return None, n
    return src[i + 1 : end_idx], end_idx + len(closing)


def _skip_rust_ws_and_comments(src: str, idx: int, limit: int) -> int:
    while idx < limit:
        ch = src[idx]
        if ch in _RUST_PATTERN_WHITE_SPACE:
            idx += 1
        elif ch == "/" and idx + 1 < limit and src[idx + 1] == "/":
            nl = src.find("\n", idx + 2, limit)
            idx = limit if nl == -1 else nl + 1
        elif ch == "/" and idx + 1 < limit and src[idx + 1] == "*":
            depth = 1
            idx += 2
            while idx < limit and depth > 0:
                if src[idx] == "/" and idx + 1 < limit and src[idx + 1] == "*":
                    depth += 1
                    idx += 2
                elif src[idx] == "*" and idx + 1 < limit and src[idx + 1] == "/":
                    depth -= 1
                    idx += 2
                else:
                    idx += 1
        else:
            break
    return idx


def _skip_rust_ws_and_nondoc_comments(src: str, idx: int, limit: int) -> int:
    """Skip Rust whitespace and non-doc comments (`//`, `////...`, `/*...*/`, `/**/`, `/***/`,
    `/*** */`) per `rustc_lexer::strip_shebang`, stopping before doc comments (`///`, `//!`,
    `/** ... */`, `/*! ... */`)."""
    while idx < limit:
        ch = src[idx]
        if ch in _RUST_PATTERN_WHITE_SPACE:
            idx += 1
        elif ch == "/" and idx + 1 < limit and src[idx + 1] == "/":
            if idx + 2 < limit and src[idx + 2] == "!":
                break
            if idx + 2 < limit and src[idx + 2] == "/" and (idx + 3 >= limit or src[idx + 3] != "/"):
                break
            nl = src.find("\n", idx + 2, limit)
            idx = limit if nl == -1 else nl + 1
        elif ch == "/" and idx + 1 < limit and src[idx + 1] == "*":
            if idx + 2 < limit and src[idx + 2] == "!":
                break
            if (
                idx + 2 < limit
                and src[idx + 2] == "*"
                and (idx + 3 >= limit or src[idx + 3] not in ("*", "/"))
            ):
                break
            depth = 1
            idx += 2
            while idx < limit and depth > 0:
                if src[idx] == "/" and idx + 1 < limit and src[idx + 1] == "*":
                    depth += 1
                    idx += 2
                elif src[idx] == "*" and idx + 1 < limit and src[idx + 1] == "/":
                    depth -= 1
                    idx += 2
                else:
                    idx += 1
        else:
            break
    return idx


def _skip_rust_char_literal(src: str, i: int, limit: int) -> int | None:
    """If `src[i:]` starts with a valid Rust char literal (`'a'`, `'\\n'`, `'\\x41'`, `'\\u{0___0}'`),
    return the index immediately past the closing `'`; otherwise return `None` (e.g. lifetime `'a`)."""
    if i >= limit or src[i] != "'":
        return None
    if i + 1 < limit and src[i + 1] == "\\":
        if i + 3 < limit and src[i + 2] == "u" and src[i + 3] == "{":
            j = i + 4
            has_hex = False
            while j < limit and (src[j] in _HEX_DIGITS or src[j] == "_"):
                if src[j] in _HEX_DIGITS:
                    has_hex = True
                j += 1
            if has_hex and j + 1 < limit and src[j] == "}" and src[j + 1] == "'":
                return j + 2
            return None
        if (
            i + 5 < limit
            and src[i + 2] == "x"
            and src[i + 3] in _HEX_DIGITS
            and src[i + 4] in _HEX_DIGITS
            and src[i + 5] == "'"
        ):
            return i + 6
        if i + 3 < limit and src[i + 2] in ("n", "r", "t", "\\", "0", "'", '"') and src[i + 3] == "'":
            return i + 4
        return None
    if i + 2 < limit and src[i + 1] not in ("'", "\\", "\n", "\r") and src[i + 2] == "'":
        return i + 3
    return None


def _scan_rust_normal_string_end(src: str, quote_pos: int, limit: int) -> tuple[int, bool]:
    """Scan a Rust normal/byte/C string literal starting at `quote_pos` (`"`). Returns `(next_idx, closed)`."""
    i = quote_pos + 1
    while i < limit:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1, True
        i += 1
    return limit, False


def _scan_rust_raw_string_end(src: str, r_pos: int, limit: int) -> tuple[int, bool, bool]:
    """Check if `src[r_pos:]` is a Rust raw string (`r"..."` / `r#"..."#`).
    Returns `(next_idx, is_raw_string, closed)`."""
    i = r_pos + 1
    hashes = 0
    while i < limit and src[i] == "#":
        hashes += 1
        i += 1
    if i >= limit or src[i] != '"':
        return r_pos + 1, False, False
    closing = '"' + ("#" * hashes)
    end_idx = src.find(closing, i + 1, limit)
    if end_idx == -1:
        return limit, True, False
    return end_idx + len(closing), True, True


def _consume_rust_ident(src: str, i: int, limit: int) -> int:
    """If `src[i:]` starts with a Rust identifier start char, return the index past the full identifier."""
    if i < limit and _is_rust_ident_start(src[i]):
        i += 1
        while i < limit and _is_rust_ident_continue(src[i]):
            i += 1
    return i


def _consume_rust_number(src: str, i: int, limit: int) -> int:
    """Consume a Rust numeric literal starting at an ASCII digit `src[i]` (base prefix, float
    fraction/exponent, and trailing identifier suffix) following `rustc_lexer` rules."""
    first = src[i]
    i += 1
    if first == "0" and i < limit and src[i] in ("b", "o", "x"):
        base_ch = src[i]
        i += 1
        if base_ch == "x":
            while i < limit and (src[i] in _HEX_DIGITS or src[i] == "_"):
                i += 1
        else:
            while i < limit and (("0" <= src[i] <= "9") or src[i] == "_"):
                i += 1
        return _consume_rust_ident(src, i, limit)

    while i < limit and (("0" <= src[i] <= "9") or src[i] == "_"):
        i += 1
    if (
        i < limit
        and src[i] == "."
        and (i + 1 >= limit or (src[i + 1] != "." and not _is_rust_ident_start(src[i + 1])))
    ):
        i += 1
        while i < limit and (("0" <= src[i] <= "9") or src[i] == "_"):
            i += 1
        if i < limit and src[i] in ("e", "E"):
            i += 1
            if i < limit and src[i] in ("+", "-"):
                i += 1
            while i < limit and (("0" <= src[i] <= "9") or src[i] == "_"):
                i += 1
    elif i < limit and src[i] in ("e", "E"):
        i += 1
        if i < limit and src[i] in ("+", "-"):
            i += 1
        while i < limit and (("0" <= src[i] <= "9") or src[i] == "_"):
            i += 1
    return _consume_rust_ident(src, i, limit)


def _skip_rust_token_atom(src: str, i: int, limit: int) -> int:
    """Advance past a single Rust lexical atom (comment, string/raw string/char literal with
    optional suffix, lifetime/raw lifetime, numeric literal with suffix, raw ident, or ident)."""
    ch = src[i]
    if ch == "/" and i + 1 < limit and src[i + 1] == "/":
        nl = src.find("\n", i + 2, limit)
        return limit if nl == -1 else nl + 1
    if ch == "/" and i + 1 < limit and src[i + 1] == "*":
        depth = 1
        i += 2
        while i < limit and depth > 0:
            if src[i] == "/" and i + 1 < limit and src[i + 1] == "*":
                depth += 1
                i += 2
            elif src[i] == "*" and i + 1 < limit and src[i + 1] == "/":
                depth -= 1
                i += 2
            else:
                i += 1
        return i
    if ch == '"':
        nxt, closed = _scan_rust_normal_string_end(src, i, limit)
        return _consume_rust_ident(src, nxt, limit) if closed else nxt
    if ch in ("b", "c") and i + 1 < limit and src[i + 1] == '"':
        nxt, closed = _scan_rust_normal_string_end(src, i + 1, limit)
        return _consume_rust_ident(src, nxt, limit) if closed else nxt
    if ch in ("b", "c") and i + 2 < limit and src[i + 1] == "r" and src[i + 2] in ('"', "#"):
        nxt, is_raw, closed = _scan_rust_raw_string_end(src, i + 1, limit)
        if is_raw:
            return _consume_rust_ident(src, nxt, limit) if closed else nxt
    if ch == "r" and i + 2 < limit and src[i + 1] == "#" and _is_rust_ident_start(src[i + 2]):
        return _consume_rust_ident(src, i + 2, limit)
    if ch == "r" and i + 1 < limit and src[i + 1] in ('"', "#"):
        nxt, is_raw, closed = _scan_rust_raw_string_end(src, i, limit)
        if is_raw:
            return _consume_rust_ident(src, nxt, limit) if closed else nxt
    if ch == "b" and i + 1 < limit and src[i + 1] == "'":
        char_end = _skip_rust_char_literal(src, i + 1, limit)
        if char_end is not None:
            return _consume_rust_ident(src, char_end, limit)
    if ch == "'":
        char_end = _skip_rust_char_literal(src, i, limit)
        if char_end is not None:
            return _consume_rust_ident(src, char_end, limit)
        if i + 3 < limit and src[i + 1] == "r" and src[i + 2] == "#" and _is_rust_ident_start(src[i + 3]):
            return _consume_rust_ident(src, i + 3, limit)
        if i + 1 < limit and _is_rust_ident_start(src[i + 1]):
            return _consume_rust_ident(src, i + 1, limit)
        return i + 1
    if "0" <= ch <= "9":
        return _consume_rust_number(src, i, limit)
    if _is_rust_ident_start(ch):
        return _consume_rust_ident(src, i, limit)
    return i + 1


def _find_matching_delim(src: str, open_pos: int, open_ch: str, close_ch: str, limit: int | None = None) -> int | None:
    end = len(src) if limit is None else limit
    i = open_pos + 1
    depth = 1
    while i < end:
        ch = src[i]
        if ch == open_ch:
            depth += 1
            i += 1
            continue
        if ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
            i += 1
            continue
        i = _skip_rust_token_atom(src, i, end)
    return None


def _split_top_level_commas(src: str, start: int, end: int) -> list[tuple[int, int]]:
    parts: list[tuple[int, int]] = []
    seg_start = start
    i = start
    depth_paren = 0
    depth_bracket = 0
    depth_brace = 0
    while i < end:
        ch = src[i]
        if ch == "(":
            depth_paren += 1
            i += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
            i += 1
        elif ch == "[":
            depth_bracket += 1
            i += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
            i += 1
        elif ch == "{":
            depth_brace += 1
            i += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
            i += 1
        elif ch == "," and depth_paren == 0 and depth_bracket == 0 and depth_brace == 0:
            parts.append((seg_start, i))
            seg_start = i + 1
            i += 1
        else:
            i = _skip_rust_token_atom(src, i, end)
    parts.append((seg_start, end))
    return parts


def _read_rust_string_literal(src: str, idx: int, limit: int) -> tuple[str | None, int]:
    if idx >= limit:
        return None, idx
    if src[idx] == '"':
        return _parse_rust_normal_string(src, idx)
    if src[idx] == "r" and idx + 1 < limit and src[idx + 1] in ('"', "#"):
        return _parse_rust_raw_string(src, idx)
    if src[idx] in ("b", "c") and idx + 1 < limit:
        if src[idx + 1] == '"':
            return _parse_rust_normal_string(src, idx + 1, is_byte=(src[idx] == "b"))
        if src[idx + 1] == "r" and idx + 2 < limit and src[idx + 2] in ('"', "#"):
            return _parse_rust_raw_string(src, idx + 1)
    return None, idx


def _is_rust_ident_start(ch: str) -> bool:
    """Return True if `ch` can start a Rust identifier (Unicode-version-agnostic).

    Outside strings/chars/comments, every Rust delimiter, operator, digit, quote, and keyword is
    ASCII (< 0x80), and all Rust whitespace is in `_RUST_PATTERN_WHITE_SPACE`. Treating any
    non-ASCII non-whitespace scalar (excluding UTF-8 BOM U+FEFF) as identifier-capable prevents
    Python vs `rustc` Unicode version skew (e.g. Unicode 14.0/16.0 vs 17.0 `U+088F`)."""
    return (
        ch == "_"
        or ("a" <= ch <= "z")
        or ("A" <= ch <= "Z")
        or (ord(ch) >= 0x80 and ch != "\ufeff" and ch not in _RUST_PATTERN_WHITE_SPACE)
    )


def _is_rust_ident_continue(ch: str) -> bool:
    """Return True if `ch` can continue a Rust identifier (Unicode-version-agnostic)."""
    return _is_rust_ident_start(ch) or ("0" <= ch <= "9")


def _read_rust_attr_path(src: str, idx: int, limit: int) -> tuple[tuple[str, ...], int]:
    segs: list[str] = []
    j = _skip_rust_ws_and_comments(src, idx, limit)
    if j + 1 < limit and src[j : j + 2] == "::":
        j = _skip_rust_ws_and_comments(src, j + 2, limit)
    while j < limit:
        if src.startswith("r#", j) and j + 2 < limit and _is_rust_ident_start(src[j + 2]):
            j += 2
        if j >= limit or not _is_rust_ident_start(src[j]):
            break
        start = j
        j += 1
        while j < limit and _is_rust_ident_continue(src[j]):
            j += 1
        segs.append(src[start:j])
        after = _skip_rust_ws_and_comments(src, j, limit)
        if after + 1 < limit and src[after : after + 2] == "::":
            j = _skip_rust_ws_and_comments(src, after + 2, limit)
            continue
        return tuple(segs), after
    return tuple(segs), j


def _inspect_rust_meta_item(
    src: str,
    start: int,
    end: int,
    findings: list[tuple[str, str]],
    directive_errors: list[str],
    *,
    via_cfg_attr: bool = False,
) -> None:
    segs, j = _read_rust_attr_path(src, start, end)
    if not segs:
        return
    if segs == ("path",):
        if j < end and src[j] == "=":
            kind = "#[cfg_attr(..., path)]" if via_cfg_attr else "#[path]"
            val_start = _skip_rust_ws_and_comments(src, j + 1, end)
            lit, after_lit = _read_rust_string_literal(src, val_start, end)
            if lit is None or after_lit > end or _skip_rust_ws_and_comments(src, after_lit, end) < end:
                directive_errors.append(f"non-literal or malformed {kind} directive")
            else:
                findings.append((kind, lit))
        return
    if segs in _CFG_ATTR_PATHS:
        if j >= end or src[j] != "(":
            directive_errors.append("malformed #[cfg_attr] directive")
            return
        close_p = _find_matching_delim(src, j, "(", ")", limit=end)
        if close_p is None:
            directive_errors.append("unclosed #[cfg_attr(...)] directive")
            return
        parts = _split_top_level_commas(src, j + 1, close_p)
        for arg_start, arg_end in parts[1:]:
            if _skip_rust_ws_and_comments(src, arg_start, arg_end) < arg_end:
                _inspect_rust_meta_item(
                    src,
                    arg_start,
                    arg_end,
                    findings,
                    directive_errors,
                    via_cfg_attr=True,
                )


def _read_rust_use_ident(src: str, idx: int, limit: int) -> tuple[str | None, bool, int]:
    """Read a Rust identifier (stripping optional `r#`) or `_`. Returns `(name, is_raw, next_idx)`."""
    j = _skip_rust_ws_and_comments(src, idx, limit)
    is_raw = False
    if src.startswith("r#", j) and j + 2 < limit and _is_rust_ident_start(src[j + 2]):
        is_raw = True
        j += 2
    if j >= limit or not _is_rust_ident_start(src[j]):
        return None, False, idx
    start = j
    j += 1
    while j < limit and _is_rust_ident_continue(src[j]):
        j += 1
    return src[start:j], is_raw, j


def _scan_rust_use_tree(
    src: str,
    idx: int,
    limit: int,
    imported_macros: list[str],
    *,
    parent_last_seg: str | None = None,
    allow_leading_colon: bool = True,
    depth: int = 0,
) -> tuple[bool, int, bool]:
    """Parse a Rust `use` tree item and record leaf imports of built-in `include*!` macros.

    Returns `(ok, next_idx, too_deep)`. Callers commit findings only when the enclosing `use ... ;` parses.
    """
    if depth > 64:
        return False, idx, True
    j = _skip_rust_ws_and_comments(src, idx, limit)
    saw_leading_colon = False
    if allow_leading_colon and j + 1 < limit and src[j : j + 2] == "::":
        saw_leading_colon = True
        j = _skip_rust_ws_and_comments(src, j + 2, limit)
    last_seg = parent_last_seg
    while j < limit:
        j = _skip_rust_ws_and_comments(src, j, limit)
        if j >= limit:
            return False, idx, False
        if src[j] == "*":
            return True, _skip_rust_ws_and_comments(src, j + 1, limit), False
        if src[j] == "{":
            close_b = _find_matching_delim(src, j, "{", "}", limit=limit)
            if close_b is None:
                return False, idx, False
            child_allow_leading_colon = allow_leading_colon and not saw_leading_colon and last_seg is None
            for seg_s, seg_e in _split_top_level_commas(src, j + 1, close_b):
                if _skip_rust_ws_and_comments(src, seg_s, seg_e) >= seg_e:
                    continue
                ok, end_pos, too_deep = _scan_rust_use_tree(
                    src,
                    seg_s,
                    seg_e,
                    imported_macros,
                    parent_last_seg=last_seg,
                    allow_leading_colon=child_allow_leading_colon,
                    depth=depth + 1,
                )
                if too_deep:
                    return False, idx, True
                if not ok or _skip_rust_ws_and_comments(src, end_pos, seg_e) < seg_e:
                    return False, idx, False
            return True, _skip_rust_ws_and_comments(src, close_b + 1, limit), False
        seg, is_raw, after_seg = _read_rust_use_ident(src, j, limit)
        if seg is None:
            return False, idx, False
        after = _skip_rust_ws_and_comments(src, after_seg, limit)
        if after + 1 < limit and src[after : after + 2] == "::":
            last_seg = seg
            j = after + 2
            continue
        imported_name = parent_last_seg if (seg == "self" and not is_raw) else seg
        kw, kw_is_raw, after_kw = _read_rust_use_ident(src, after, limit)
        if kw == "as" and not kw_is_raw:
            alias, _, after_alias = _read_rust_use_ident(src, after_kw, limit)
            if alias is None:
                return False, idx, False
            after = _skip_rust_ws_and_comments(src, after_alias, limit)
        if imported_name in _RUST_INCLUDE_MACRO_NAMES:
            imported_macros.append(imported_name)
        return True, after, False
    return False, idx, False


_MAX_MOD_PREFIX_BRANCHES = 32
_NON_MOD_ITEM_KEYWORDS = frozenset(
    {
        "fn",
        "struct",
        "enum",
        "union",
        "trait",
        "impl",
        "type",
        "const",
        "static",
        "extern",
        "macro_rules",
        "use",
    }
)


def _join_mod_prefix(prefix: str, target: str) -> str:
    """Combine a Rust inline-module relative directory prefix with a `#[path]` literal."""
    if not prefix or _is_absolute_or_invalid_raw_path(target):
        return target
    clean_prefix = prefix.replace("\\", "/").rstrip("/")
    if not clean_prefix:
        return target
    return f"{clean_prefix}/{target}"


def _dedupe_prefixes(prefixes: list[str], directive_errors: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for p in prefixes:
        if p not in seen:
            seen.add(p)
            out.append(p)
            if len(out) > _MAX_MOD_PREFIX_BRANCHES:
                directive_errors.append("excessively branched #[cfg_attr(..., path)] module nesting")
                return tuple(out[:_MAX_MOD_PREFIX_BRANCHES])
    return tuple(out)


def _compute_inline_mod_prefixes(
    parent_prefixes: tuple[str, ...],
    mod_name: str,
    *,
    is_top_level: bool,
    is_mod_root: bool,
    file_stem: str,
    outer_paths: list[tuple[bool, str]],
    directive_errors: list[str],
) -> tuple[tuple[str, ...], list[str], bool, tuple[str, ...]]:
    """Resolve the search-directory prefixes for an inline `mod <mod_name> { ... }` per Rust Reference.

    Returns `(default_prefixes, explicit_prefixes, has_unconditional_path, active_prefixes)`.
    """
    if is_top_level and not is_mod_root and file_stem:
        default_list = [f"{file_stem}/{mod_name}"]
    else:
        default_list = [
            mod_name if not p else _join_mod_prefix(p, mod_name) for p in parent_prefixes
        ]
    default_prefixes = _dedupe_prefixes(default_list, directive_errors)

    explicit_prefixes: list[str] = []
    has_unconditional = False
    for is_cfg, raw in outer_paths:
        if not is_cfg:
            has_unconditional = True
        if not _is_absolute_or_invalid_raw_path(raw):
            explicit_prefixes.extend(_join_mod_prefix(p, raw) for p in parent_prefixes)

    if explicit_prefixes:
        explicit_prefixes = list(_dedupe_prefixes(explicit_prefixes, directive_errors))

    if has_unconditional:
        active_prefixes = _dedupe_prefixes(explicit_prefixes or list(default_prefixes), directive_errors)
    elif explicit_prefixes:
        active_prefixes = _dedupe_prefixes(list(default_prefixes) + explicit_prefixes, directive_errors)
    else:
        active_prefixes = default_prefixes

    return default_prefixes, explicit_prefixes, has_unconditional, active_prefixes


def _rust_mod_root_modes(
    path: Path,
    crate_resolved: Path,
    manifest_target_set: set[Path],
) -> tuple[bool, ...]:
    """Return the `is_mod_root` scan mode(s) for `path`.

    - Any crate root / manifest target (`src/lib.rs`, `src/main.rs`, `build.rs`, `src/bin/*.rs`,
      `tests/*.rs`, `examples/*.rs`, `benches/*.rs`, custom `Cargo.toml` target paths), `mod.rs`
      (which can also be loaded as a non-mod-rs submodule via `mod r#mod;`), or case-insensitive
      match on APFS/NTFS (`Mod.rs`, `Src/Lib.rs`) -> `(True, False)` so neither crate-root nor
      submodule loading can bypass boundary checks.
    - Ordinary non-root `.rs` module file -> `(False,)` (and enqueued with `True` dynamically if
      referenced by `#[path]` or `include!`).
    """
    manifest_lower_set = {str(p).lower() for p in manifest_target_set}
    if (
        path in manifest_target_set
        or path.name.lower() == "mod.rs"
        or str(path).lower() in manifest_lower_set
    ):
        return (True, False)
    try:
        rel_parts = path.relative_to(crate_resolved).parts
    except ValueError:
        return (True, False)
    rel_lower = tuple(part.lower() for part in rel_parts)
    if (
        rel_lower in (("src", "lib.rs"), ("src", "main.rs"), ("build.rs",))
        or (len(rel_lower) == 3 and rel_lower[0] == "src" and rel_lower[1] == "bin" and rel_lower[2].endswith(".rs"))
        or (len(rel_lower) == 4 and rel_lower[0] == "src" and rel_lower[1] == "bin" and rel_lower[3] == "main.rs")
        or (len(rel_lower) == 2 and rel_lower[0] in ("tests", "examples", "benches") and rel_lower[1].endswith(".rs"))
        or (len(rel_lower) == 3 and rel_lower[0] in ("tests", "examples", "benches") and rel_lower[2] == "main.rs")
    ):
        return (True, False)
    return (False,)


def _scan_rust_directives(
    src: str,
    *,
    is_mod_root: bool = True,
    file_stem: str = "",
) -> tuple[list[tuple[str, str]], list[str]]:
    """Lex Rust source skipping comments and string/char literals, extracting:
    - `(kind, effective_rel_path)` for `#[path = "..."]`, `#![path = "..."]`, `#[cfg_attr(..., path = "...")]`,
      `include!("...")`, `include_str!("...")`, and `include_bytes!("...")`, resolving `#[path]`
      relative to enclosing inline `mod` directories per the Rust Reference (including block expressions
      nested inside `(...)` or `[...]`) while keeping `include*!` relative to the source file's own
      parent directory;
    - fail-closed error messages for non-literal/malformed/unterminated directives, unterminated string
      literals or block comments, and `use` imports/aliases of built-in `include*!` macros.

    Note: general `macro_rules!` token-pasting indirection is an inherent limitation of static lexical
    scanning and is mitigated by `Cargo.toml` / `cargo metadata` crate boundaries."""
    # Strip optional leading UTF-8 BOM and Rust shebang (`#!` not followed by `[`) per `rustc_lexer`.
    if src.startswith("\ufeff"):
        src = src[1:]
    n = len(src)
    i = 0
    if src.startswith("#!"):
        after_bang = _skip_rust_ws_and_nondoc_comments(src, 2, n)
        if after_bang >= n or src[after_bang] != "[":
            nl = src.find("\n", 2)
            i = n if nl == -1 else nl + 1
    findings: list[tuple[str, str]] = []
    directive_errors: list[str] = []
    prev_sig_ch = ""
    delim_stack: list[dict[str, Any]] = []
    pending_outer_paths: list[tuple[bool, str]] = []

    def _current_prefixes() -> tuple[str, ...]:
        return delim_stack[-1]["active_prefixes"] if delim_stack else ("",)

    def _in_item_scope() -> bool:
        return not delim_stack or delim_stack[-1]["kind"] in ("block", "mod")

    def _in_attr_scope() -> bool:
        return any(frame["kind"] == "attr" for frame in delim_stack)

    while i < n:
        ch = src[i]
        if ch in _RUST_PATTERN_WHITE_SPACE:
            i += 1
            continue
        # Line comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Nested block comment (fail closed if unterminated).
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            k = i + 2
            while k < n and depth > 0:
                if src[k] == "/" and k + 1 < n and src[k + 1] == "*":
                    depth += 1
                    k += 2
                elif src[k] == "*" and k + 1 < n and src[k + 1] == "/":
                    depth -= 1
                    k += 2
                else:
                    k += 1
            if depth > 0:
                directive_errors.append("unterminated Rust block comment")
                break
            i = k
            continue
        # Attribute `#[...]` / `#![...]`.
        if ch == "#":
            j = _skip_rust_ws_and_comments(src, i + 1, n)
            is_inner = False
            if j < n and src[j] == "!":
                is_inner = True
                j = _skip_rust_ws_and_comments(src, j + 1, n)
            if j < n and src[j] == "[":
                close_b = _find_matching_delim(src, j, "[", "]")
                if close_b is None:
                    directive_errors.append("unclosed attribute '#[...]'")
                    break
                attr_findings: list[tuple[str, str]] = []
                _inspect_rust_meta_item(src, j + 1, close_b, attr_findings, directive_errors)
                if attr_findings:
                    at_item_level = _in_item_scope()
                    if is_inner and not delim_stack:
                        # File-level inner `#![path = "..."]` / `#![cfg_attr(..., path = "...")]`
                        # is forbidden: illegal on crate roots and shifts out-of-line module
                        # search directories in `rustc`.
                        for kind, _ in attr_findings:
                            directive_errors.append(f"forbidden file-level inner {kind} directive")
                    else:
                        if is_inner and at_item_level and delim_stack and delim_stack[-1]["kind"] == "mod":
                            emit_prefixes = delim_stack[-1]["parent_prefixes"]
                        else:
                            emit_prefixes = _current_prefixes()
                        for kind, raw_lit in attr_findings:
                            emitted_seen: set[str] = set()
                            for pfx in emit_prefixes:
                                eff = _join_mod_prefix(pfx, raw_lit)
                                if eff not in emitted_seen:
                                    emitted_seen.add(eff)
                                    findings.append((kind, eff))
                            if at_item_level:
                                is_cfg = kind == "#[cfg_attr(..., path)]"
                                if is_inner:
                                    if (
                                        delim_stack
                                        and delim_stack[-1]["kind"] == "mod"
                                        and not _is_absolute_or_invalid_raw_path(raw_lit)
                                    ):
                                        frame = delim_stack[-1]
                                        joined = [
                                            _join_mod_prefix(p, raw_lit) for p in frame["parent_prefixes"]
                                        ]
                                        frame["explicit_prefixes"] = list(
                                            _dedupe_prefixes(
                                                frame["explicit_prefixes"] + joined,
                                                directive_errors,
                                            )
                                        )
                                        if not is_cfg:
                                            frame["has_unconditional_path"] = True
                                        candidates = (
                                            frame["explicit_prefixes"]
                                            if frame["has_unconditional_path"]
                                            else list(frame["default_prefixes"]) + frame["explicit_prefixes"]
                                        )
                                        frame["active_prefixes"] = _dedupe_prefixes(
                                            candidates,
                                            directive_errors,
                                        )
                                else:
                                    pending_outer_paths.append((is_cfg, raw_lit))
                # Advance only past `[` so nested `include_str!(...)` (e.g. `#[doc = include_str!(...)]`) is still scanned.
                delim_stack.append({"kind": "attr", "active_prefixes": _current_prefixes()})
                prev_sig_ch = "["
                i = j + 1
                continue
            prev_sig_ch = "#"
            i += 1
            continue
        # Unified delimiter & scope tracking (`(...)`, `[...]`, `#[...]`, `{...}`, `mod name { ... }`).
        if ch == "(":
            delim_stack.append({"kind": "paren", "active_prefixes": _current_prefixes()})
            prev_sig_ch = "("
            i += 1
            continue
        if ch == ")":
            if delim_stack and delim_stack[-1]["kind"] == "paren":
                delim_stack.pop()
            prev_sig_ch = ")"
            i += 1
            continue
        if ch == "[":
            delim_stack.append({"kind": "bracket", "active_prefixes": _current_prefixes()})
            prev_sig_ch = "["
            i += 1
            continue
        if ch == "]":
            if delim_stack and delim_stack[-1]["kind"] in ("attr", "bracket"):
                delim_stack.pop()
            prev_sig_ch = "]"
            i += 1
            continue
        if ch == "{":
            if _in_attr_scope():
                delim_stack.append({"kind": "attr_brace", "active_prefixes": _current_prefixes()})
            else:
                pending_outer_paths.clear()
                delim_stack.append({"kind": "block", "active_prefixes": _current_prefixes()})
            prev_sig_ch = "{"
            i += 1
            continue
        if ch == "}":
            if delim_stack and delim_stack[-1]["kind"] in ("mod", "block", "attr_brace"):
                if delim_stack[-1]["kind"] != "attr_brace":
                    pending_outer_paths.clear()
                delim_stack.pop()
            prev_sig_ch = "}"
            i += 1
            continue
        if ch == ";":
            if _in_item_scope():
                pending_outer_paths.clear()
            prev_sig_ch = ";"
            i += 1
            continue
        # String literals (normal, byte, C, raw) — fail closed on unterminated strings and consume
        # trailing literal suffixes atomically so `""r#""` cannot start a phantom raw string.
        if ch == '"':
            nxt, closed = _scan_rust_normal_string_end(src, i, n)
            if not closed:
                directive_errors.append("unterminated Rust string literal")
                break
            prev_sig_ch = '"'
            i = _consume_rust_ident(src, nxt, n)
            continue
        if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
            nxt, closed = _scan_rust_normal_string_end(src, i + 1, n)
            if not closed:
                directive_errors.append("unterminated Rust string literal")
                break
            prev_sig_ch = '"'
            i = _consume_rust_ident(src, nxt, n)
            continue
        if ch in ("b", "c") and i + 2 < n and src[i + 1] == "r" and src[i + 2] in ('"', "#"):
            nxt, is_raw, closed = _scan_rust_raw_string_end(src, i + 1, n)
            if is_raw:
                if not closed:
                    directive_errors.append("unterminated raw Rust string literal")
                    break
                prev_sig_ch = '"'
                i = _consume_rust_ident(src, nxt, n)
                continue
        # Raw identifier `r#<ident>` must be checked BEFORE `r#"...` raw strings so sequences like
        # `r#r#"\""` or `r#br#""` cannot open a phantom raw string.
        is_raw_ident = ch == "r" and i + 2 < n and src[i + 1] == "#" and _is_rust_ident_start(src[i + 2])
        if not is_raw_ident and ch == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            nxt, is_raw, closed = _scan_rust_raw_string_end(src, i, n)
            if is_raw:
                if not closed:
                    directive_errors.append("unterminated raw Rust string literal")
                    break
                prev_sig_ch = '"'
                i = _consume_rust_ident(src, nxt, n)
                continue
        # Byte char literal `b'...'` (with optional literal suffix).
        if ch == "b" and i + 1 < n and src[i + 1] == "'":
            char_end = _skip_rust_char_literal(src, i + 1, n)
            if char_end is not None:
                prev_sig_ch = "'"
                i = _consume_rust_ident(src, char_end, n)
                continue
        # Char literal (with optional suffix) vs raw lifetime `'r#<ident>` vs normal lifetime `'<ident>`.
        if ch == "'":
            char_end = _skip_rust_char_literal(src, i, n)
            if char_end is not None:
                prev_sig_ch = "'"
                i = _consume_rust_ident(src, char_end, n)
            elif i + 3 < n and src[i + 1] == "r" and src[i + 2] == "#" and _is_rust_ident_start(src[i + 3]):
                prev_sig_ch = "'"
                i = _consume_rust_ident(src, i + 3, n)
            elif i + 1 < n and _is_rust_ident_start(src[i + 1]):
                prev_sig_ch = "'"
                i = _consume_rust_ident(src, i + 1, n)
            else:
                prev_sig_ch = "'"
                i += 1
            continue
        # Numeric literals (including suffixes like `0r`, `1br`, `1cr`) consumed atomically.
        if "0" <= ch <= "9":
            prev_sig_ch = "0"
            i = _consume_rust_number(src, i, n)
            continue
        # Identifiers (ordinary or raw `r#<ident>`): check `mod`, `use` imports/aliases, and `include*!`.
        if is_raw_ident or _is_rust_ident_start(ch):
            is_raw_kw = is_raw_ident
            if is_raw_ident:
                i += 2
            start = i
            i += 1
            while i < n and _is_rust_ident_continue(src[i]):
                i += 1
            ident = src[start:i]
            at_item_level = _in_item_scope()
            if ident == "mod" and at_item_level and not is_raw_kw and prev_sig_ch not in (":", "."):
                mod_name, mod_name_is_raw, after_name = _read_rust_use_ident(src, i, n)
                if mod_name is not None:
                    delim_pos = _skip_rust_ws_and_comments(src, after_name, n)
                    if delim_pos < n and src[delim_pos] == "{":
                        parent_pfxs = _current_prefixes()
                        default_pfxs, explicit_pfxs, has_uncond, active_pfxs = _compute_inline_mod_prefixes(
                            parent_pfxs,
                            mod_name,
                            is_top_level=(len(delim_stack) == 0),
                            is_mod_root=is_mod_root,
                            file_stem=file_stem,
                            outer_paths=pending_outer_paths,
                            directive_errors=directive_errors,
                        )
                        delim_stack.append(
                            {
                                "kind": "mod",
                                "parent_prefixes": parent_pfxs,
                                "default_prefixes": default_pfxs,
                                "explicit_prefixes": explicit_pfxs,
                                "has_unconditional_path": has_uncond,
                                "active_prefixes": active_pfxs,
                            }
                        )
                        pending_outer_paths.clear()
                        prev_sig_ch = "{"
                        i = delim_pos + 1
                        continue
                    if delim_pos < n and src[delim_pos] == ";":
                        has_uncond_outer = any(not is_cfg for is_cfg, _ in pending_outer_paths)
                        is_valid_mod_ident = mod_name != "_" and (
                            mod_name_is_raw or mod_name not in ("self", "super", "crate", "Self")
                        )
                        if not has_uncond_outer and is_valid_mod_ident:
                            if len(delim_stack) == 0 and not is_mod_root and file_stem:
                                mod_pfxs: tuple[str, ...] = (file_stem,)
                            else:
                                mod_pfxs = _current_prefixes()
                            emitted_mod: set[str] = set()
                            for pfx in mod_pfxs:
                                for suffix in (f"{mod_name}.rs", f"{mod_name}/mod.rs"):
                                    eff = _join_mod_prefix(pfx, suffix)
                                    if eff not in emitted_mod:
                                        emitted_mod.add(eff)
                                        findings.append(("mod", eff))
                        pending_outer_paths.clear()
                        prev_sig_ch = ";"
                        i = delim_pos + 1
                        continue
            if ident == "use" and not is_raw_kw and prev_sig_ch not in (":", "."):
                if at_item_level:
                    pending_outer_paths.clear()
                imported_macros: list[str] = []
                ok, end_pos, too_deep = _scan_rust_use_tree(src, i, n, imported_macros)
                if too_deep:
                    directive_errors.append("excessively nested use tree")
                elif ok and end_pos < n and src[end_pos] == ";":
                    for macro_name in imported_macros:
                        directive_errors.append(
                            f"forbidden use import/alias of built-in macro '{macro_name}'"
                        )
                    prev_sig_ch = ";"
                    i = end_pos + 1
                    continue
            if at_item_level and not is_raw_kw and ident in _NON_MOD_ITEM_KEYWORDS:
                pending_outer_paths.clear()
            if ident in _RUST_INCLUDE_MACRO_NAMES:
                j = _skip_rust_ws_and_comments(src, i, n)
                if j < n and src[j] == "!":
                    j = _skip_rust_ws_and_comments(src, j + 1, n)
                    if j < n and src[j] in ("(", "[", "{"):
                        open_ch = src[j]
                        close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
                        close_pos = _find_matching_delim(src, j, open_ch, close_ch)
                        if close_pos is None:
                            directive_errors.append(f"unclosed {ident}!(...) directive")
                            break
                        arg_pos = _skip_rust_ws_and_comments(src, j + 1, close_pos)
                        lit, next_j = _read_rust_string_literal(src, arg_pos, close_pos)
                        if lit is None or next_j > close_pos:
                            directive_errors.append(f"non-literal or malformed {ident}!(...) directive")
                        else:
                            tail = _skip_rust_ws_and_comments(src, next_j, close_pos)
                            if tail < close_pos and src[tail] == ",":
                                tail = _skip_rust_ws_and_comments(src, tail + 1, close_pos)
                            if tail < close_pos:
                                directive_errors.append(f"non-literal or malformed {ident}!(...) directive")
                            else:
                                findings.append((f"{ident}!", lit))
                        prev_sig_ch = close_ch
                        i = close_pos + 1
                        continue
            prev_sig_ch = ident[-1]
            continue
        prev_sig_ch = ch
        i += 1

    return findings, directive_errors


def _check_rust_source_includes(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    extra_crate_dirs: set[Path] | None = None,
    root_is_virtual: bool = True,
) -> None:
    crate_dirs_by_resolved: dict[Path, Path] = {}
    seen_collisions: set[tuple[Path, str, str]] = set()
    checked_collision_dirs: set[Path] = set()

    def _check_dir_collisions_once(directory: Path) -> None:
        try:
            dir_resolved = directory.resolve(strict=True)
        except OSError:
            dir_resolved = directory
        if dir_resolved not in checked_collision_dirs:
            checked_collision_dirs.add(dir_resolved)
            _check_dir_case_collisions(
                dir_resolved,
                root_resolved,
                root,
                errors,
                dir_entries_cache,
                seen_collisions,
            )

    # Always check repo root (even in virtual workspaces) so `Crates/` vs `crates/` or
    # `Fixtures/` vs `fixtures/` cannot merge on APFS/NTFS checkouts.
    _check_dir_collisions_once(root_resolved)

    crates_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "crates",
        errors,
        "Missing crates/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if symlink_budget[0] < 0:
        return

    if crates_dir is not None:
        _check_dir_collisions_once(crates_dir)
        crate_entries = _safe_iterdir(crates_dir, errors, "crates/")
        if crate_entries is not None:
            for entry in crate_entries:
                rel_entry = _rel_posix(entry, root_resolved, root)
                is_sym = _safe_is_symlink(entry)
                if is_sym is None:
                    errors.append(f"Unreadable crate directory: {rel_entry}")
                elif is_sym:
                    errors.append(f"Forbidden symlinked crate directory: {rel_entry}")
                elif _safe_is_dir(entry):
                    try:
                        entry_resolved = entry.resolve(strict=True)
                    except OSError:
                        continue
                    if entry_resolved.is_relative_to(root_resolved):
                        crate_dirs_by_resolved.setdefault(entry_resolved, entry_resolved)

    for extra_dir in extra_crate_dirs or ():
        if not _safe_is_dir(extra_dir):
            continue
        try:
            extra_resolved = extra_dir.resolve(strict=True)
        except OSError:
            continue
        if not extra_resolved.is_relative_to(root_resolved):
            errors.append(f"Boundary violation: discovered crate directory escapes repository root: {extra_dir}")
            continue
        if root_is_virtual and extra_resolved == root_resolved:
            continue
        if extra_resolved != root_resolved:
            rel_extra = _rel_posix(extra_resolved, root_resolved, root)
            if _has_symlink_component(root_resolved, rel_extra, root_resolved):
                errors.append(f"Forbidden symlinked crate directory: {rel_extra}")
                continue
        crate_dirs_by_resolved.setdefault(extra_resolved, extra_resolved)

    crate_resolved_set = set(crate_dirs_by_resolved.keys())
    crate_dirs = sorted(
        crate_dirs_by_resolved.values(),
        key=lambda p: _rel_posix(p, root_resolved, root),
    )

    # Check every ancestor directory of every discovered crate (covers `extra_crate_dirs` like `vendor/sub/pkg`).
    for crate_resolved in crate_dirs:
        if crate_resolved != root_resolved and crate_resolved.is_relative_to(root_resolved):
            anc = root_resolved
            for seg in crate_resolved.relative_to(root_resolved).parts[:-1]:
                _check_dir_collisions_once(anc)
                anc = anc / seg
            _check_dir_collisions_once(anc)

    for crate_resolved in crate_dirs:
        rel_crate = _rel_posix(crate_resolved, root_resolved, root)
        other_crates = crate_resolved_set - {crate_resolved}
        rs_files: list[Path] = []
        manifest_files: list[Path] = []

        root_target_dirs: set[Path] = set()
        if crate_resolved == root_resolved:
            root_cargo_path = root_resolved / "Cargo.toml"
            if _safe_is_file(root_cargo_path):
                try:
                    root_toml = tomllib.loads(root_cargo_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
                    root_toml = {}
                if isinstance(root_toml, dict):
                    raw_paths: list[str] = []
                    pkg_tbl = root_toml.get("package")
                    if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("build"), str):
                        raw_paths.append(pkg_tbl["build"])
                    lib_tbl = root_toml.get("lib")
                    if isinstance(lib_tbl, dict) and isinstance(lib_tbl.get("path"), str):
                        raw_paths.append(lib_tbl["path"])
                    for sec in ("bin", "example", "test", "bench"):
                        sec_items = root_toml.get(sec)
                        if isinstance(sec_items, list):
                            for item in sec_items:
                                if isinstance(item, dict) and isinstance(item.get("path"), str):
                                    raw_paths.append(item["path"])
                    for rp in raw_paths:
                        if not _is_absolute_or_invalid_raw_path(rp):
                            lt = _lexical_relative_target(root_resolved, rp.replace("\\", "/"))
                            if lt is not None and lt.is_relative_to(root_resolved):
                                root_target_dirs.add(lt.parent)

        def _on_crate_walk_error(exc: OSError, _rel: str = rel_crate) -> None:
            errors.append(f"Failed to scan crate directory {_rel}/: {exc}")

        for dirpath, dirnames, filenames in os.walk(
            crate_resolved,
            topdown=True,
            followlinks=False,
            onerror=_on_crate_walk_error,
        ):
            cur_dir = Path(dirpath)
            dirnames.sort()
            filenames.sort()

            # Reject case-colliding sibling entries (e.g. `Sub/` and `sub/`, `Crates/` and `crates/`,
            # `Target/` and `target/` on Linux ext4), which merge unpredictably on APFS/NTFS checkouts.
            seen_cf: dict[str, str] = {}
            for entry_name in sorted(dirnames + filenames):
                cf = entry_name.casefold()
                prev = seen_cf.get(cf)
                if prev is not None and prev != entry_name:
                    key = (cur_dir, prev, entry_name)
                    if key not in seen_collisions:
                        seen_collisions.add(key)
                        rel_dir = _rel_posix(cur_dir, root_resolved, root)
                        errors.append(
                            f"Boundary violation: case-colliding sibling entries '{prev}' and '{entry_name}' in {rel_dir}/"
                        )
                else:
                    seen_cf[cf] = entry_name
            checked_collision_dirs.add(cur_dir)

            kept_dirs: list[str] = []
            for d in dirnames:
                sub_path = cur_dir / d
                rel_sub = _rel_posix(sub_path, root_resolved, root)
                is_sym = _safe_is_symlink(sub_path)
                if is_sym is None:
                    errors.append(f"Unreadable directory: {rel_sub}")
                    continue
                if is_sym:
                    errors.append(f"Forbidden symlinked directory: {rel_sub}")
                    continue
                if cur_dir == crate_resolved and d == "target":
                    continue
                if crate_resolved == root_resolved:
                    if cur_dir == root_resolved and d in (".git", "crates", "target"):
                        continue
                    if (
                        d == "node_modules"
                        and (
                            cur_dir == root_resolved
                            or cur_dir.is_relative_to(root_resolved / "apps")
                            or cur_dir.is_relative_to(root_resolved / "packages")
                        )
                        and "package.json" in filenames
                        and not any(f.lower().endswith(".rs") for f in filenames)
                        and not any(
                            td == cur_dir or td == sub_path or td.is_relative_to(sub_path)
                            for td in root_target_dirs
                        )
                    ):
                        continue
                if sub_path in other_crates:
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in filenames:
                fpath = cur_dir / fname
                rel_file = _rel_posix(fpath, root_resolved, root)
                is_sym = _safe_is_symlink(fpath)
                if fname.lower().endswith(".rs"):
                    if is_sym is None:
                        errors.append(f"Unreadable Rust source file: {rel_file}")
                    elif is_sym:
                        errors.append(f"Forbidden symlinked Rust source file: {rel_file}")
                    else:
                        rs_files.append(fpath)
                elif fname.lower() == "cargo.toml":
                    if is_sym is None:
                        errors.append(f"Unreadable crate manifest: {rel_file}")
                    elif is_sym:
                        errors.append(f"Forbidden symlinked crate manifest: {rel_file}")
                    else:
                        manifest_files.append(fpath)

        manifest_target_files: list[Path] = []
        for manifest_path in sorted(manifest_files):
            rel_manifest = _rel_posix(manifest_path, root_resolved, root)
            m_data = _read_toml_safe(
                root_resolved,
                root,
                manifest_path,
                errors,
                label=f"crate manifest {rel_manifest}",
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if m_data is None:
                continue
            m_crate_resolved = manifest_path.parent.resolve()
            manifest_target_files.extend(
                _validate_manifest_target_paths(
                    root_resolved,
                    root,
                    m_crate_resolved,
                    m_data,
                    rel_manifest,
                    errors,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                )
            )

        manifest_target_set = set(manifest_target_files)
        pending_files: deque[tuple[Path, bool]] = deque()
        visited_files: set[tuple[Path, bool]] = set()
        seen_derrs_by_file: dict[Path, Counter[str]] = {}
        seen_findings_by_file: dict[Path, Counter[tuple[str, str]]] = {}
        seen_read_errors: set[Path] = set()

        def _enqueue_file(fpath: Path, *, is_mod_root: bool) -> None:
            key = (fpath, is_mod_root)
            if key not in visited_files:
                visited_files.add(key)
                pending_files.append(key)

        def _enqueue_code_target(fpath: Path, *, kind: str) -> None:
            if kind == "mod":
                for mode in _rust_mod_root_modes(fpath, crate_resolved, manifest_target_set):
                    _enqueue_file(fpath, is_mod_root=mode)
            else:
                _enqueue_file(fpath, is_mod_root=True)

        for seed_path in sorted(rs_files):
            for mode in _rust_mod_root_modes(seed_path, crate_resolved, manifest_target_set):
                _enqueue_file(seed_path, is_mod_root=mode)
        for seed_path in sorted(manifest_target_files):
            _enqueue_file(seed_path, is_mod_root=True)

        while pending_files:
            rs_path, is_mod_root = pending_files.popleft()
            rel_rs = _rel_posix(rs_path, root_resolved, root)
            resolved_rs = _validate_manifest_contained(
                root_resolved,
                root,
                rs_path,
                errors,
                label="Rust source file",
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if resolved_rs is None:
                continue
            try:
                src = resolved_rs.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                if resolved_rs not in seen_read_errors:
                    seen_read_errors.add(resolved_rs)
                    errors.append(f"Failed to read Rust source file {rel_rs}: {exc}")
                continue

            parent_resolved = resolved_rs.parent
            findings, directive_errors = _scan_rust_directives(
                src,
                is_mod_root=is_mod_root,
                file_stem=resolved_rs.stem,
            )
            prev_derrs = seen_derrs_by_file.setdefault(resolved_rs, Counter())
            pass_derrs: Counter[str] = Counter()
            for derr in directive_errors:
                pass_derrs[derr] += 1
                if pass_derrs[derr] > prev_derrs[derr]:
                    errors.append(f"Boundary violation: {derr} in {rel_rs}")
            for derr, cnt in pass_derrs.items():
                if cnt > prev_derrs[derr]:
                    prev_derrs[derr] = cnt

            prev_findings = seen_findings_by_file.setdefault(resolved_rs, Counter())
            pass_findings: Counter[tuple[str, str]] = Counter()
            new_findings: list[tuple[str, str]] = []
            for item in findings:
                pass_findings[item] += 1
                if pass_findings[item] > prev_findings[item]:
                    new_findings.append(item)
            for item, cnt in pass_findings.items():
                if cnt > prev_findings[item]:
                    prev_findings[item] = cnt

            for kind, raw_target in new_findings:
                if _is_absolute_or_invalid_raw_path(raw_target):
                    errors.append(
                        f"Boundary violation: absolute or invalid path in {kind} in {rel_rs}: '{raw_target}'"
                    )
                    continue
                target_posix = raw_target.replace("\\", "/")
                resolved_target, err_kind = _resolve_repo_path_strict(
                    root_resolved,
                    root,
                    parent_resolved,
                    target_posix,
                    require_dir=False,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                )
                if err_kind == "symlink_budget":
                    errors.append(f"Symlink expansion budget exceeded while checking {rel_rs}")
                    return
                if err_kind == "escape":
                    errors.append(
                        f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                    )
                    continue
                crates_resolved = root_resolved / "crates"
                fixtures_resolved = root_resolved / "fixtures"
                is_data_include = kind in ("include_str!", "include_bytes!")
                if resolved_target is None and kind == "mod":
                    # Out-of-line `mod <name>;` emits both `<name>.rs` and `<name>/mod.rs` candidates.
                    # Absent candidates are normal, so never error solely for missing files — DO fail
                    # closed if a symlink, non-canonical case match, or Windows `..`-collapsed file exists.
                    err_mark = len(errors)
                    has_sym = _has_symlink_component(parent_resolved, target_posix, root_resolved)
                    if has_sym:
                        errors.append(
                            f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                        )
                    matched = _check_noncanonical_in_crate_target(
                        root_resolved,
                        crate_resolved,
                        parent_resolved,
                        target_posix,
                        raw_target,
                        errors,
                        label=kind,
                        context=rel_rs,
                        dir_entries_cache=dir_entries_cache,
                        report_symlink=not has_sym,
                    )
                    if matched:
                        for matched_path in matched:
                            _enqueue_code_target(matched_path, kind=kind)
                    elif not has_sym and ".." in target_posix.split("/"):
                        lex_target = _lexical_relative_target(parent_resolved, target_posix)
                        if lex_target is not None and lex_target.is_relative_to(root_resolved):
                            lex_root_rel = lex_target.relative_to(root_resolved).as_posix()
                            if lex_root_rel and lex_root_rel != ".":
                                lex_errs: list[str] = []
                                lex_has_sym = _has_symlink_component(
                                    root_resolved, lex_root_rel, root_resolved
                                )
                                if lex_has_sym:
                                    lex_errs.append(
                                        f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                                    )
                                resolved_lex, lex_err_kind = _resolve_repo_path_strict(
                                    root_resolved,
                                    root,
                                    root_resolved,
                                    lex_root_rel,
                                    require_dir=False,
                                    symlink_cache=symlink_cache,
                                    symlink_budget=symlink_budget,
                                    dir_entries_cache=dir_entries_cache,
                                )
                                if lex_err_kind == "symlink_budget":
                                    lex_errs.append(
                                        f"Symlink expansion budget exceeded while checking {rel_rs}"
                                    )
                                    _extend_unique_errors(errors, err_mark, lex_errs)
                                    return
                                if lex_err_kind == "escape":
                                    lex_errs.append(
                                        f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                                    )
                                elif resolved_lex is not None:
                                    if resolved_lex.is_relative_to(crates_resolved) and (
                                        crate_resolved == root_resolved
                                        or not resolved_lex.is_relative_to(crate_resolved)
                                    ):
                                        lex_errs.append(
                                            f"Boundary violation: {kind} in {rel_rs} accesses another crate: '{raw_target}'"
                                        )
                                    elif not resolved_lex.is_relative_to(crate_resolved):
                                        lex_errs.append(
                                            f"Boundary violation: {kind} in {rel_rs} escapes owning crate directory: '{raw_target}'"
                                        )
                                    elif not lex_has_sym:
                                        collision = _find_any_case_colliding_sibling(
                                            root_resolved,
                                            parent_resolved,
                                            target_posix,
                                            resolved_lex,
                                            dir_entries_cache,
                                        )
                                        if collision is not None:
                                            col_dir, col_seg, col_other = collision
                                            rel_col = _rel_posix(col_dir, root_resolved, root)
                                            lex_errs.append(
                                                f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {kind} in {rel_rs}: '{raw_target}'"
                                            )
                                        if _safe_is_file(resolved_lex):
                                            _enqueue_code_target(resolved_lex, kind=kind)
                                else:
                                    lex_matched = _check_noncanonical_in_crate_target(
                                        root_resolved,
                                        crate_resolved,
                                        root_resolved,
                                        lex_root_rel,
                                        raw_target,
                                        lex_errs,
                                        label=kind,
                                        context=rel_rs,
                                        dir_entries_cache=dir_entries_cache,
                                        report_symlink=not lex_has_sym,
                                        report_syntax_issues=False,
                                    )
                                    for matched_path in lex_matched:
                                        _enqueue_code_target(matched_path, kind=kind)
                                _extend_unique_errors(errors, err_mark, lex_errs)
                    continue
                if resolved_target is None:
                    lex_target = _lexical_relative_target(parent_resolved, target_posix)
                    if lex_target is None or not lex_target.is_relative_to(root_resolved):
                        errors.append(
                            f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                        )
                    elif lex_target.is_relative_to(crates_resolved) and (
                        crate_resolved == root_resolved or not lex_target.is_relative_to(crate_resolved)
                    ):
                        errors.append(
                            f"Boundary violation: {kind} crosses into another crate in {rel_rs}: '{raw_target}'"
                        )
                    elif not lex_target.is_relative_to(crate_resolved):
                        if not is_data_include:
                            errors.append(
                                f"Boundary violation: {kind} escapes owning crate directory in {rel_rs}: '{raw_target}'"
                            )
                        elif not lex_target.is_relative_to(fixtures_resolved):
                            errors.append(
                                f"Boundary violation: {kind} escapes owning crate and fixtures/ in {rel_rs}: '{raw_target}'"
                            )
                        elif _looks_like_rust_source_path(lex_target.name, target_posix):
                            errors.append(
                                f"Boundary violation: {kind} accesses Rust source file outside owning crate in {rel_rs}: '{raw_target}'"
                            )
                        elif _has_ntfs_ads_segment(target_posix):
                            errors.append(
                                f"Boundary violation: {kind} contains NTFS alternate data stream / ':' in fixtures/ path in {rel_rs}: '{raw_target}'"
                            )
                        else:
                            err_mark = len(errors)
                            has_trailing_dot_space = _has_trailing_dot_or_space_segment(target_posix)
                            if has_trailing_dot_space:
                                errors.append(
                                    f"Boundary violation: {kind} contains Windows-ambiguous trailing dot/space in fixtures/ path in {rel_rs}: '{raw_target}'"
                                )
                            has_sym = _has_symlink_component(parent_resolved, target_posix, root_resolved)
                            if has_sym:
                                errors.append(
                                    f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                                )
                            if not has_trailing_dot_space:
                                _check_noncanonical_in_crate_target(
                                    root_resolved,
                                    crate_resolved,
                                    parent_resolved,
                                    target_posix,
                                    raw_target,
                                    errors,
                                    label=kind,
                                    context=rel_rs,
                                    dir_entries_cache=dir_entries_cache,
                                    report_symlink=not has_sym,
                                )
                            if not has_sym and ".." in target_posix.split("/"):
                                lex_fix_rel = lex_target.relative_to(root_resolved).as_posix()
                                if lex_fix_rel and lex_fix_rel != ".":
                                    lex_fix_errs: list[str] = []
                                    lex_fix_has_sym = _has_symlink_component(
                                        root_resolved, lex_fix_rel, root_resolved
                                    )
                                    if lex_fix_has_sym:
                                        lex_fix_errs.append(
                                            f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                                        )
                                    resolved_lex_fix, lex_fix_err = _resolve_repo_path_strict(
                                        root_resolved,
                                        root,
                                        root_resolved,
                                        lex_fix_rel,
                                        require_dir=False,
                                        symlink_cache=symlink_cache,
                                        symlink_budget=symlink_budget,
                                        dir_entries_cache=dir_entries_cache,
                                    )
                                    if lex_fix_err == "symlink_budget":
                                        lex_fix_errs.append(
                                            f"Symlink expansion budget exceeded while checking {rel_rs}"
                                        )
                                        _extend_unique_errors(errors, err_mark, lex_fix_errs)
                                        return
                                    if lex_fix_err == "escape":
                                        lex_fix_errs.append(
                                            f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                                        )
                                    elif resolved_lex_fix is not None:
                                        if not resolved_lex_fix.is_relative_to(fixtures_resolved):
                                            lex_fix_errs.append(
                                                f"Boundary violation: {kind} in {rel_rs} accesses path outside owning crate and fixtures/: '{raw_target}'"
                                            )
                                        else:
                                            collision = _find_any_case_colliding_sibling(
                                                root_resolved,
                                                parent_resolved,
                                                target_posix,
                                                resolved_lex_fix,
                                                dir_entries_cache,
                                            )
                                            if collision is not None:
                                                col_dir, col_seg, col_other = collision
                                                rel_col = _rel_posix(col_dir, root_resolved, root)
                                                lex_fix_errs.append(
                                                    f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {kind} in {rel_rs}: '{raw_target}'"
                                                )
                                    elif not has_trailing_dot_space:
                                        _check_noncanonical_in_crate_target(
                                            root_resolved,
                                            crate_resolved,
                                            root_resolved,
                                            lex_fix_rel,
                                            raw_target,
                                            lex_fix_errs,
                                            label=kind,
                                            context=rel_rs,
                                            dir_entries_cache=dir_entries_cache,
                                            report_symlink=not lex_fix_has_sym,
                                            report_syntax_issues=False,
                                        )
                                    _extend_unique_errors(errors, err_mark, lex_fix_errs)
                    else:
                        err_mark = len(errors)
                        has_sym = _has_symlink_component(parent_resolved, target_posix, root_resolved)
                        if has_sym:
                            errors.append(
                                f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                            )
                        matched = _check_noncanonical_in_crate_target(
                            root_resolved,
                            crate_resolved,
                            parent_resolved,
                            target_posix,
                            raw_target,
                            errors,
                            label=kind,
                            context=rel_rs,
                            dir_entries_cache=dir_entries_cache,
                            report_symlink=not has_sym,
                        )
                        if matched:
                            if kind in _RUST_CODE_INCLUDE_KINDS:
                                for matched_path in matched:
                                    _enqueue_code_target(matched_path, kind=kind)
                        elif not has_sym and ".." in target_posix.split("/"):
                            # On Windows, `CreateFileW` lexically collapses `nonexistent_dir/../target`
                            # without requiring `nonexistent_dir` to exist on disk. Resolve the lexically
                            # collapsed in-crate target strictly for both code and data includes.
                            lex_rel = lex_target.relative_to(crate_resolved).as_posix()
                            if lex_rel and lex_rel != ".":
                                lex_errs: list[str] = []
                                lex_has_sym = _has_symlink_component(crate_resolved, lex_rel, root_resolved)
                                if lex_has_sym:
                                    lex_errs.append(
                                        f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                                    )
                                resolved_lex, lex_err_kind = _resolve_repo_path_strict(
                                    root_resolved,
                                    root,
                                    crate_resolved,
                                    lex_rel,
                                    require_dir=False,
                                    symlink_cache=symlink_cache,
                                    symlink_budget=symlink_budget,
                                    dir_entries_cache=dir_entries_cache,
                                )
                                if lex_err_kind == "symlink_budget":
                                    lex_errs.append(
                                        f"Symlink expansion budget exceeded while checking {rel_rs}"
                                    )
                                    _extend_unique_errors(errors, err_mark, lex_errs)
                                    return
                                if lex_err_kind == "escape":
                                    lex_errs.append(
                                        f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                                    )
                                elif resolved_lex is not None:
                                    if resolved_lex.is_relative_to(crates_resolved) and (
                                        crate_resolved == root_resolved
                                        or not resolved_lex.is_relative_to(crate_resolved)
                                    ):
                                        lex_errs.append(
                                            f"Boundary violation: {kind} in {rel_rs} accesses another crate: '{raw_target}'"
                                        )
                                    elif not resolved_lex.is_relative_to(crate_resolved):
                                        lex_errs.append(
                                            f"Boundary violation: {kind} in {rel_rs} escapes owning crate directory: '{raw_target}'"
                                        )
                                    elif not lex_has_sym:
                                        collision = _find_any_case_colliding_sibling(
                                            root_resolved,
                                            parent_resolved,
                                            target_posix,
                                            resolved_lex,
                                            dir_entries_cache,
                                        )
                                        if collision is not None:
                                            col_dir, col_seg, col_other = collision
                                            rel_col = _rel_posix(col_dir, root_resolved, root)
                                            lex_errs.append(
                                                f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {kind} in {rel_rs}: '{raw_target}'"
                                            )
                                        if kind in _RUST_CODE_INCLUDE_KINDS and _safe_is_file(resolved_lex):
                                            _enqueue_code_target(resolved_lex, kind=kind)
                                else:
                                    lex_matched = _check_noncanonical_in_crate_target(
                                        root_resolved,
                                        crate_resolved,
                                        crate_resolved,
                                        lex_rel,
                                        raw_target,
                                        lex_errs,
                                        label=kind,
                                        context=rel_rs,
                                        dir_entries_cache=dir_entries_cache,
                                        report_symlink=not lex_has_sym,
                                        report_syntax_issues=False,
                                    )
                                    if lex_matched and kind in _RUST_CODE_INCLUDE_KINDS:
                                        for matched_path in lex_matched:
                                            _enqueue_code_target(matched_path, kind=kind)
                                _extend_unique_errors(errors, err_mark, lex_errs)
                    continue

                has_sym = _has_symlink_component(parent_resolved, target_posix, root_resolved)
                if has_sym:
                    errors.append(
                        f"Forbidden symlinked {kind} target in {rel_rs}: '{raw_target}'"
                    )
                if resolved_target.is_relative_to(crates_resolved) and (
                    crate_resolved == root_resolved or not resolved_target.is_relative_to(crate_resolved)
                ):
                    errors.append(
                        f"Boundary violation: {kind} in {rel_rs} accesses another crate: '{raw_target}'"
                    )
                elif not resolved_target.is_relative_to(crate_resolved):
                    if not is_data_include:
                        errors.append(
                            f"Boundary violation: {kind} in {rel_rs} escapes owning crate directory: '{raw_target}'"
                        )
                    elif not resolved_target.is_relative_to(fixtures_resolved):
                        errors.append(
                            f"Boundary violation: {kind} in {rel_rs} accesses path outside owning crate and fixtures/: '{raw_target}'"
                        )
                    elif _looks_like_rust_source_path(resolved_target.name, target_posix):
                        errors.append(
                            f"Boundary violation: {kind} in {rel_rs} accesses Rust source file in fixtures/: '{raw_target}'"
                        )
                    elif _has_ntfs_ads_segment(target_posix):
                        errors.append(
                            f"Boundary violation: {kind} in {rel_rs} contains NTFS alternate data stream / ':' in fixtures/ path: '{raw_target}'"
                        )
                    elif _has_trailing_dot_or_space_segment(target_posix):
                        errors.append(
                            f"Boundary violation: {kind} in {rel_rs} contains Windows-ambiguous trailing dot/space in fixtures/ path: '{raw_target}'"
                        )
                    else:
                        collision = _find_any_case_colliding_sibling(
                            root_resolved,
                            parent_resolved,
                            target_posix,
                            resolved_target,
                            dir_entries_cache,
                        )
                        if collision is not None:
                            col_dir, col_seg, col_other = collision
                            rel_col = _rel_posix(col_dir, root_resolved, root)
                            errors.append(
                                f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {kind} in {rel_rs}: '{raw_target}'"
                            )
                else:
                    if _has_ntfs_ads_segment(target_posix):
                        errors.append(
                            f"Boundary violation: {kind} contains NTFS alternate data stream / ':' in {rel_rs}: '{raw_target}'"
                        )
                    if _has_trailing_dot_or_space_segment(target_posix):
                        errors.append(
                            f"Boundary violation: {kind} contains Windows-ambiguous trailing dot/space in {rel_rs}: '{raw_target}'"
                        )
                    collision = _find_any_case_colliding_sibling(
                        root_resolved,
                        parent_resolved,
                        target_posix,
                        resolved_target,
                        dir_entries_cache,
                    )
                    if collision is not None:
                        col_dir, col_seg, col_other = collision
                        rel_col = _rel_posix(col_dir, root_resolved, root)
                        errors.append(
                            f"Boundary violation: case-colliding sibling entries '{col_seg}' and '{col_other}' in {rel_col}/ while resolving {kind} in {rel_rs}: '{raw_target}'"
                        )
                    if not has_sym and kind in _RUST_CODE_INCLUDE_KINDS and _safe_is_file(resolved_target):
                        _enqueue_code_target(resolved_target, kind=kind)


def check_crate_boundaries(
    root: Path,
    errors: list[str],
    cargo_bin: str | None = None,
    *,
    timeout: float = CARGO_METADATA_TIMEOUT_SECONDS,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
) -> None:
    """Verify crate isolation via `cargo metadata --no-deps`, Cargo.lock, patch/replace/source, and Rust source includes."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [DEFAULT_SYMLINK_BUDGET]
    if dir_entries_cache is None:
        dir_entries_cache = {}

    manifest = root / "Cargo.toml"
    exists_or_sym = _safe_exists_or_symlink(manifest)
    record_check(errors, bool(exists_or_sym), "Missing workspace Cargo.toml")
    if not exists_or_sym:
        return

    safe_root_manifest = _validate_manifest_contained(
        root_resolved,
        root,
        manifest,
        errors,
        label="workspace Cargo.toml",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if safe_root_manifest is None:
        return

    root_manifest_data = _read_toml_safe(
        root_resolved,
        root,
        safe_root_manifest,
        errors,
        label="workspace Cargo.toml",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    workspace_deps = _extract_workspace_deps(root_manifest_data) if root_manifest_data is not None else {}
    root_has_targets = _manifest_has_package_or_targets(root_manifest_data)
    root_is_virtual = not root_has_targets
    discovered_crate_dirs: set[Path] = set()
    if root_has_targets:
        discovered_crate_dirs.add(root_resolved)

    patch_redirect_nodes, patch_edges, patch_dep_names = _inspect_patch_and_source_configs(
        root,
        root_resolved,
        errors,
        workspace_deps=workspace_deps,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        discovered_manifest_dirs=discovered_crate_dirs,
    )
    _check_cargo_lock(
        root,
        root_resolved,
        errors,
        patch_redirect_nodes=patch_redirect_nodes,
        patch_edges=patch_edges,
        patch_dep_names=patch_dep_names,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )

    cargo = cargo_bin if cargo_bin is not None else find_cargo()
    metadata: dict | None = None
    if not cargo:
        errors.append(
            "Cannot verify crate boundaries: 'cargo' executable was not found on PATH or ~/.cargo/bin."
        )
    else:
        metadata, meta_err = _run_cargo_metadata(cargo, safe_root_manifest, timeout)
        if meta_err is not None or metadata is None:
            errors.append(meta_err or "cargo metadata failed")
            metadata = None

    if cargo is None or metadata is None:
        _check_rust_source_includes(
            root,
            root_resolved,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            extra_crate_dirs=discovered_crate_dirs,
            root_is_virtual=root_is_virtual,
        )
        return

    # Key nodes by `(name, version, manifest_path)` so two local non-workspace path crates
    # sharing the same name with different versions never overwrite each other.
    NodeKey = tuple[str, str, str]
    nodes: dict[NodeKey, dict] = {}
    nodes_by_name: dict[str, list[NodeKey]] = {}
    nodes_by_manifest: dict[Path, list[NodeKey]] = {}
    pending_paths: deque[Path] = deque()
    seen_manifests: set[Path] = {safe_root_manifest}

    def _validate_abs_manifest(raw_manifest_path: str, label: str) -> Path | None:
        raw_p = Path(raw_manifest_path)
        if not raw_p.is_absolute():
            return _resolve_relative_repo_path_strict(
                root_resolved,
                root,
                root_resolved,
                raw_manifest_path,
                errors,
                label=label,
                require_dir=False,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
                forbid_symlinks=True,
            )
        return _validate_manifest_contained(
            root_resolved,
            root,
            raw_p,
            errors,
            label=label,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )

    def _register_pkg(pkg: dict, expected_manifest: Path | None = None) -> NodeKey | None:
        if not isinstance(pkg, dict):
            return None
        name = pkg.get("name")
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else "0.0.0"
        if not isinstance(name, str):
            return None
        raw_mp = pkg.get("manifest_path")
        if isinstance(raw_mp, str) and raw_mp:
            safe_mp = _validate_abs_manifest(raw_mp, f"package manifest for '{name}'")
            if safe_mp is None:
                return None
        elif expected_manifest is not None:
            safe_mp = expected_manifest
        else:
            return None

        discovered_crate_dirs.add(safe_mp.parent)
        key: NodeKey = (name, version, str(safe_mp))
        if key not in nodes:
            nodes[key] = pkg
            nodes_by_name.setdefault(name, []).append(key)
            nodes_by_manifest.setdefault(safe_mp, []).append(key)
        return key

    for pkg in metadata.get("packages", []):
        _register_pkg(pkg)

    def _enqueue_dep_paths(pkg: dict) -> None:
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, dict):
                continue
            dep_path = dep.get("path")
            if not dep_path:
                continue
            raw_dep_manifest = str(Path(dep_path) / "Cargo.toml")
            safe_dep_manifest = _validate_abs_manifest(
                raw_dep_manifest,
                f"local path dependency manifest for '{dep.get('name', '?')}'",
            )
            if safe_dep_manifest is None or safe_dep_manifest in seen_manifests:
                continue
            seen_manifests.add(safe_dep_manifest)
            discovered_crate_dirs.add(safe_dep_manifest.parent)
            if safe_dep_manifest not in nodes_by_manifest:
                pending_paths.append(safe_dep_manifest)

    for pkg in list(nodes.values()):
        _enqueue_dep_paths(pkg)

    while pending_paths:
        dep_manifest = pending_paths.popleft()
        sub_meta, sub_err = _run_cargo_metadata(cargo, dep_manifest, timeout)
        if sub_err is not None or sub_meta is None:
            errors.append(sub_err or f"cargo metadata failed for {dep_manifest}")
            continue
        for sub_pkg in sub_meta.get("packages", []):
            key = _register_pkg(sub_pkg, expected_manifest=dep_manifest)
            if key is not None:
                _enqueue_dep_paths(nodes[key])

    _check_rust_source_includes(
        root,
        root_resolved,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        extra_crate_dirs=discovered_crate_dirs,
        root_is_virtual=root_is_virtual,
    )

    for crate in sorted(ISOLATED_FORBIDDEN):
        record_check(errors, crate in nodes_by_name, f"Missing expected workspace crate in cargo metadata: '{crate}'")

    # Build adjacency graph over NodeKey including patch/replace redirects.
    all_nodes: dict[NodeKey, None] = {k: None for k in nodes}
    adj: dict[NodeKey, set[NodeKey]] = {k: set() for k in nodes}
    for pk, targets in patch_edges.items():
        all_nodes.setdefault(pk, None)
        adj.setdefault(pk, set()).update(targets)
        for t in targets:
            all_nodes.setdefault(t, None)
    for pk, dep_names in patch_dep_names.items():
        all_nodes.setdefault(pk, None)
        adj.setdefault(pk, set())
        for dep_name in dep_names:
            known = nodes_by_name.get(dep_name, [])
            if known:
                adj[pk].update(known)
                for k in known:
                    all_nodes.setdefault(k, None)
            else:
                leaf: NodeKey = (dep_name, "*", "")
                adj[pk].add(leaf)
                all_nodes.setdefault(leaf, None)
            if dep_name in patch_redirect_nodes:
                adj[pk].update(patch_redirect_nodes[dep_name])
                for k in patch_redirect_nodes[dep_name]:
                    all_nodes.setdefault(k, None)

    direct_violations: set[tuple[str, str]] = set()
    for node_key, pkg in nodes.items():
        crate_name = node_key[0]
        forbidden = ISOLATED_FORBIDDEN.get(crate_name, set())
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, dict):
                continue
            dep_name = dep.get("name", "")
            alias = dep.get("rename")
            kind = dep.get("kind") or "normal"
            if dep_name in forbidden:
                alias_note = f" (aliased as '{alias}')" if alias else ""
                errors.append(
                    f"Boundary violation: crate '{crate_name}' depends on forbidden crate '{dep_name}'{alias_note} [{kind}]"
                )
                direct_violations.add((crate_name, dep_name))

            dep_path = dep.get("path")
            if dep_path:
                dep_p = Path(dep_path) / "Cargo.toml"
                try:
                    dep_manifest = dep_p.resolve(strict=True)
                except OSError:
                    dep_manifest = dep_p
                matched = [k for k in nodes_by_manifest.get(dep_manifest, []) if k[0] == dep_name]
                if matched:
                    adj[node_key].update(matched)
                else:
                    adj[node_key].update(nodes_by_name.get(dep_name, []))
            else:
                adj[node_key].update(nodes_by_name.get(dep_name, []))

            for lookup in (dep_name, alias):
                if isinstance(lookup, str) and lookup in patch_redirect_nodes:
                    adj[node_key].update(patch_redirect_nodes[lookup])

    for crate, forbidden in sorted(ISOLATED_FORBIDDEN.items()):
        for start_key in nodes_by_name.get(crate, []):
            queue: deque[list[NodeKey]] = deque([[start_key]])
            visited: set[NodeKey] = {start_key}
            while queue:
                path = queue.popleft()
                curr = path[-1]
                for nxt in sorted(adj.get(curr, ())):
                    nxt_name = nxt[0]
                    if nxt_name in forbidden and (crate, nxt_name) not in direct_violations and len(path) >= 2:
                        chain = " -> ".join(f"{k[0]}@{k[1]}" for k in path + [nxt])
                        errors.append(
                            f"Boundary violation: crate '{crate}' transitively depends on forbidden crate '{nxt_name}' via {chain}"
                        )
                        direct_violations.add((crate, nxt_name))
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(path + [nxt])
