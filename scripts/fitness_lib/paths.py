"""Safe repository path containment, symlink accounting, exact-case checks, and file I/O."""
from __future__ import annotations

from collections import deque
import os
from pathlib import Path
from typing import Callable

DEFAULT_SYMLINK_BUDGET = 20_000
_MAX_SYMLINKS = 40

SymlinkCache = dict[Path, tuple[Path | None, str | None, int]]
DirEntriesCache = dict[Path, set[str] | None]
ResolveFn = Callable[..., tuple[Path | None, str | None]]


def record_check(errors: list[str], cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def _strip_windows_extended_drive_prefix(raw_target: str) -> str:
    """Strip Win32 extended-length prefix (`\\\\?\\X:\\...`) from NTFS readlink targets.

    In Win32's `\\\\?\\` namespace `/` is not normalized to a separator, so targets containing `/`
    are left unstripped to fail closed.
    """
    if (
        len(raw_target) >= 7
        and raw_target.startswith("\\\\?\\")
        and raw_target[4].isascii()
        and raw_target[4].isalpha()
        and raw_target[5] == ":"
        and raw_target[6] == "\\"
        and "/" not in raw_target[4:]
    ):
        return raw_target[4:]
    return raw_target


def _has_trailing_dir_syntax(raw_path: str) -> bool:
    """Return True if a raw POSIX/Windows path string requires its target to be a directory."""
    normalized = raw_path.replace("\\", "/")
    return (
        normalized.endswith("/")
        or normalized in (".", "..")
        or normalized.endswith("/.")
        or normalized.endswith("/..")
    )


def _safe_is_symlink(path: Path) -> bool | None:
    try:
        return path.is_symlink()
    except OSError:
        return None


def _safe_exists(path: Path) -> bool | None:
    try:
        return path.exists()
    except OSError:
        return None


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _safe_exists_or_symlink(path: Path) -> bool | None:
    is_sym = _safe_is_symlink(path)
    if is_sym is None:
        return None
    if is_sym:
        return True
    return _safe_exists(path)


def _safe_iterdir(directory: Path, errors: list[str], label: str) -> list[Path] | None:
    try:
        return sorted(directory.iterdir())
    except OSError as exc:
        errors.append(f"Failed to list directory {label}: {exc}")
        return None


def _safe_glob(directory: Path, pattern: str, errors: list[str], label: str) -> list[Path] | None:
    try:
        return sorted(directory.glob(pattern))
    except OSError as exc:
        errors.append(f"Failed to scan directory {label}: {exc}")
        return None


def _safe_rglob(directory: Path, pattern: str, errors: list[str], label: str) -> list[Path] | None:
    try:
        return sorted(directory.rglob(pattern))
    except OSError as exc:
        errors.append(f"Failed to recursively scan directory {label}: {exc}")
        return None


def _list_dir_entries_cached(directory: Path, dir_entries_cache: DirEntriesCache) -> set[str] | None:
    cached = dir_entries_cache.get(directory)
    if directory in dir_entries_cache:
        return cached
    try:
        entries = set(os.listdir(directory))
    except OSError:
        dir_entries_cache[directory] = None
        return None
    dir_entries_cache[directory] = entries
    return entries


def _resolve_repo_path_strict_counted(
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool,
    symlink_cache: SymlinkCache,
    active_symlinks: set[Path],
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    inside_symlink: bool = False,
) -> tuple[Path | None, str | None, int, Path | None, bool]:
    """Walk `rel_posix` component-by-component from `start_dir`, validating:
    - every intermediate step and symlink target stays strictly within `root_resolved`;
    - exact filename casing against `os.listdir` (prevents macOS/Windows case-mismatch masking);
    - directory syntax (`/` or `/.`) on both links and raw symlink targets;
    - memoized symlink expansions with exact hop accounting and optional cumulative budget.
    """
    cur = start_dir
    queue: deque[str] = deque(seg for seg in rel_posix.split("/") if seg != "")
    symlinks_followed = 0
    if dir_entries_cache is None:
        dir_entries_cache = {}

    while queue:
        if inside_symlink and symlink_budget is not None:
            symlink_budget[0] -= 1
            if symlink_budget[0] < 0:
                return None, "symlink_budget", _MAX_SYMLINKS + 1, None, True

        seg = queue.popleft()
        if seg == ".":
            if not _safe_is_dir(cur):
                return None, "not_a_dir", symlinks_followed, None, False
            continue
        if seg == "..":
            if not _safe_is_dir(cur):
                return None, "broken", symlinks_followed, None, False
            if cur == root_resolved:
                return None, "escape", symlinks_followed, None, False
            cur = cur.parent
            if not cur.is_relative_to(root_resolved):
                return None, "escape", symlinks_followed, None, False
            continue

        if not _safe_is_dir(cur):
            return None, "broken", symlinks_followed, None, False

        # Exact-case directory entry check catches APFS/NTFS case-insensitive link drift.
        entries = _list_dir_entries_cached(cur, dir_entries_cache)
        if entries is None or seg not in entries:
            return None, "broken", symlinks_followed, None, False

        candidate = cur / seg
        is_sym = _safe_is_symlink(candidate)
        if is_sym is None:
            return None, "broken", symlinks_followed, None, False

        if is_sym:
            cached = symlink_cache.get(candidate)
            if cached is not None:
                sym_resolved, sym_err, sym_hops = cached
                if sym_err is not None:
                    return None, sym_err, symlinks_followed + sym_hops, None, False
                symlinks_followed += sym_hops
                if symlinks_followed > _MAX_SYMLINKS:
                    return None, "broken", symlinks_followed, None, False
                assert sym_resolved is not None
                cur = sym_resolved
                continue

            if candidate in active_symlinks:
                return None, "broken", _MAX_SYMLINKS + 1, candidate, False
            if len(active_symlinks) >= _MAX_SYMLINKS:
                return None, "broken", _MAX_SYMLINKS + 1, None, True

            if symlink_budget is not None:
                symlink_budget[0] -= 1
                if symlink_budget[0] < 0:
                    return None, "symlink_budget", _MAX_SYMLINKS + 1, None, True

            try:
                link_target = os.readlink(candidate)
            except OSError:
                return None, "broken", symlinks_followed + 1, None, False
            if not link_target:
                return None, "broken", symlinks_followed + 1, None, False

            if os.name == "nt":
                link_target = _strip_windows_extended_drive_prefix(link_target)
            target_requires_dir = _has_trailing_dir_syntax(link_target)
            link_path = Path(link_target)
            if link_path.is_absolute():
                if link_path.is_relative_to(root_resolved):
                    next_start = root_resolved
                    rel_parts = [p for p in link_path.relative_to(root_resolved).parts if p not in ("", "/")]
                elif link_path.is_relative_to(root):
                    next_start = root_resolved
                    rel_parts = [p for p in link_path.relative_to(root).parts if p not in ("", "/")]
                else:
                    symlink_cache[candidate] = (None, "escape", 1)
                    return None, "escape", symlinks_followed + 1, None, False
            else:
                next_start = cur
                rel_parts = [p for p in link_path.parts if p != ""]
            sub_rel = "/".join(rel_parts)

            active_symlinks.add(candidate)
            try:
                sub_res, sub_err, sub_hops, cycle_root, aborted = _resolve_repo_path_strict_counted(
                    root_resolved,
                    root,
                    next_start,
                    sub_rel,
                    require_dir=target_requires_dir,
                    symlink_cache=symlink_cache,
                    active_symlinks=active_symlinks,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                    inside_symlink=True,
                )
            finally:
                active_symlinks.remove(candidate)

            if sub_err == "symlink_budget":
                return None, "symlink_budget", _MAX_SYMLINKS + 1, None, True

            total_sym_hops = 1 + sub_hops
            if total_sym_hops > _MAX_SYMLINKS and sub_err is None:
                sub_res, sub_err = None, "broken"

            if aborted:
                if len(active_symlinks) == 0:
                    symlink_cache[candidate] = (None, "broken", total_sym_hops)
            elif cycle_root is None or cycle_root == candidate:
                symlink_cache[candidate] = (sub_res, sub_err, total_sym_hops)
                cycle_root = None

            if sub_err is not None:
                return None, sub_err, symlinks_followed + total_sym_hops, cycle_root, aborted
            symlinks_followed += total_sym_hops
            if symlinks_followed > _MAX_SYMLINKS:
                return None, "broken", symlinks_followed, None, False
            assert sub_res is not None
            cur = sub_res
            continue

        exists = _safe_exists(candidate)
        if not exists:
            return None, "broken", symlinks_followed, None, False
        cur = candidate

    if not cur.is_relative_to(root_resolved):
        return None, "escape", symlinks_followed, None, False
    if require_dir and not _safe_is_dir(cur):
        return None, "not_a_dir", symlinks_followed, None, False
    try:
        resolved = cur.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError, OSError):
        return None, "broken", symlinks_followed, None, False
    if not resolved.is_relative_to(root_resolved):
        return None, "escape", symlinks_followed, None, False
    if require_dir and not _safe_is_dir(resolved):
        return None, "not_a_dir", symlinks_followed, None, False
    return resolved, None, symlinks_followed, None, False


def _resolve_repo_path_strict(
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool = False,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
) -> tuple[Path | None, str | None]:
    """Public strict containment resolver wrapper."""
    cache = symlink_cache if symlink_cache is not None else {}
    resolved, err_kind, _, _, _ = _resolve_repo_path_strict_counted(
        root_resolved,
        root,
        start_dir,
        rel_posix,
        require_dir=require_dir,
        symlink_cache=cache,
        active_symlinks=set(),
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        inside_symlink=False,
    )
    return resolved, err_kind


def _call_resolver(
    resolve_fn: ResolveFn,
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool,
    symlink_cache: SymlinkCache | None,
    symlink_budget: list[int] | None,
    dir_entries_cache: DirEntriesCache | None,
) -> tuple[Path | None, str | None]:
    if resolve_fn is _resolve_repo_path_strict:
        return resolve_fn(
            root_resolved,
            root,
            start_dir,
            rel_posix,
            require_dir=require_dir,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
    return resolve_fn(
        root_resolved,
        root,
        start_dir,
        rel_posix,
        require_dir=require_dir,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )


def _read_safe_repo_text(
    root_resolved: Path,
    root: Path,
    file_path: Path,
    errors: list[str],
    *,
    kind_label: str,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
) -> str | None:
    """Resolve `file_path` strictly inside `root_resolved`, verify regular non-symlink file, and read UTF-8."""
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    rel_path = file_path.relative_to(root).as_posix()
    resolved, err_kind = _call_resolver(
        resolver,
        root_resolved,
        root,
        root_resolved,
        rel_path,
        require_dir=False,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if err_kind == "symlink_budget":
        errors.append(f"Symlink expansion budget exceeded while reading {kind_label.lower()}: {rel_path}")
        return None
    if err_kind == "escape":
        errors.append(f"{kind_label} escapes repository root: {rel_path}")
        return None
    if resolved is None:
        errors.append(f"Unreadable or broken {kind_label.lower()} {rel_path}")
        return None
    if not _safe_is_file(resolved):
        errors.append(f"{kind_label} is not a regular file: {rel_path}")
        return None
    cur = root
    for part in file_path.relative_to(root).parts:
        cur = cur / part
        is_sym = _safe_is_symlink(cur)
        if is_sym is None:
            errors.append(f"Unreadable {kind_label.lower()}: {rel_path}")
            return None
        if is_sym:
            errors.append(f"Forbidden symlinked {kind_label.lower()}: {rel_path}")
            return None
    try:
        return resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"Failed to read {kind_label.lower()} {rel_path}: {exc}")
        return None


def _read_safe_repo_markdown(
    root_resolved: Path,
    root: Path,
    md_path: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
) -> str | None:
    return _read_safe_repo_text(
        root_resolved,
        root,
        md_path,
        errors,
        kind_label="Markdown source",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
    )


def _resolve_safe_repo_dir(
    root_resolved: Path,
    root: Path,
    rel_dir: str,
    errors: list[str],
    missing_msg: str,
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
) -> Path | None:
    """Validate that `rel_dir` exists and resolves strictly inside `root_resolved` as a directory
    BEFORE any filesystem enumeration (`iterdir`/`glob`/`rglob`) is attempted."""
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    candidate = root / rel_dir
    exists_or_sym = _safe_exists_or_symlink(candidate)
    if exists_or_sym is None:
        errors.append(f"Unreadable directory: {rel_dir}")
        return None
    if not exists_or_sym:
        errors.append(missing_msg)
        return None
    resolved, err_kind = _call_resolver(
        resolver,
        root_resolved,
        root,
        root_resolved,
        rel_dir,
        require_dir=True,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if err_kind == "symlink_budget":
        errors.append(f"Symlink expansion budget exceeded while resolving directory: {rel_dir}")
        return None
    if err_kind == "escape":
        errors.append(f"Directory escapes repository root: {rel_dir}")
        return None
    if resolved is None:
        errors.append(missing_msg)
        return None
    return candidate
