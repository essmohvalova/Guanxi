#!/usr/bin/env python3
"""Mechanical architecture fitness checks for Guanxi v3.1."""
from __future__ import annotations

from bisect import bisect_left
from collections import deque
import html
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]

# Core crates must depend only on guanxi-contract, never cross-import each other's internals,
# and guanxi-contract must never depend on any subsystem crate.
ISOLATED_FORBIDDEN: dict[str, set[str]] = {
    "guanxi-contract": {"guanxid", "guanxi-dendrem", "guanxi-orchestrator"},
    "guanxid": {"guanxi-dendrem", "guanxi-orchestrator"},
    "guanxi-dendrem": {"guanxid", "guanxi-orchestrator"},
    "guanxi-orchestrator": {"guanxid", "guanxi-dendrem"},
}


def record_check(errors: list[str], cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def find_cargo() -> str | None:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    if candidate.is_file():
        return str(candidate)
    return None


def _has_trailing_dir_syntax(raw_path: str) -> bool:
    """Return True if a raw POSIX/Windows path string requires its target to be a directory."""
    normalized = raw_path.replace("\\", "/")
    return (
        normalized.endswith("/")
        or normalized in (".", "..")
        or normalized.endswith("/.")
        or normalized.endswith("/..")
    )


_DEFAULT_SYMLINK_BUDGET = 20_000


def _resolve_repo_path_strict_counted(
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]],
    active_symlinks: set[Path],
    symlink_budget: list[int] | None = None,
    inside_symlink: bool = False,
) -> tuple[Path | None, str | None, int, Path | None, bool]:
    """Walk `rel_posix` component-by-component from `start_dir`, validating that every intermediate
    step and symlink target stays strictly within `root_resolved` (preventing escape-and-reentry),
    enforcing directory syntax (`/` or `/.`) on both links and raw symlink targets, memoizing
    symlink expansions in `symlink_cache` with exact hop accounting, and enforcing an optional
    cumulative expansion budget."""
    cur = start_dir
    queue: deque[str] = deque(seg for seg in rel_posix.split("/") if seg != "")
    symlinks_followed = 0
    max_symlinks = 40

    while queue:
        if inside_symlink and symlink_budget is not None:
            symlink_budget[0] -= 1
            if symlink_budget[0] < 0:
                return None, "symlink_budget", max_symlinks + 1, None, True

        seg = queue.popleft()
        if seg == ".":
            if not cur.is_dir():
                return None, "not_a_dir", symlinks_followed, None, False
            continue
        if seg == "..":
            if not cur.is_dir():
                return None, "broken", symlinks_followed, None, False
            if cur == root_resolved:
                return None, "escape", symlinks_followed, None, False
            cur = cur.parent
            if not cur.is_relative_to(root_resolved):
                return None, "escape", symlinks_followed, None, False
            continue

        if not cur.is_dir():
            return None, "broken", symlinks_followed, None, False
        candidate = cur / seg
        try:
            is_sym = candidate.is_symlink()
        except OSError:
            return None, "broken", symlinks_followed, None, False

        if is_sym:
            cached = symlink_cache.get(candidate)
            if cached is not None:
                sym_resolved, sym_err, sym_hops = cached
                if sym_err is not None:
                    return None, sym_err, symlinks_followed + sym_hops, None, False
                symlinks_followed += sym_hops
                if symlinks_followed > max_symlinks:
                    return None, "broken", symlinks_followed, None, False
                assert sym_resolved is not None
                cur = sym_resolved
                continue

            if candidate in active_symlinks:
                return None, "broken", max_symlinks + 1, candidate, False
            if len(active_symlinks) >= max_symlinks:
                return None, "broken", max_symlinks + 1, None, True

            if symlink_budget is not None:
                symlink_budget[0] -= 1
                if symlink_budget[0] < 0:
                    return None, "symlink_budget", max_symlinks + 1, None, True

            try:
                link_target = os.readlink(candidate)
            except OSError:
                return None, "broken", symlinks_followed + 1, None, False
            if not link_target:
                return None, "broken", symlinks_followed + 1, None, False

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
                    inside_symlink=True,
                )
            finally:
                active_symlinks.remove(candidate)

            if sub_err == "symlink_budget":
                return None, "symlink_budget", max_symlinks + 1, None, True

            total_sym_hops = 1 + sub_hops
            if total_sym_hops > max_symlinks and sub_err is None:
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
            if symlinks_followed > max_symlinks:
                return None, "broken", symlinks_followed, None, False
            assert sub_res is not None
            cur = sub_res
            continue
        else:
            try:
                exists = candidate.exists()
            except OSError:
                return None, "broken", symlinks_followed, None, False
            if not exists:
                return None, "broken", symlinks_followed, None, False
            cur = candidate

    if not cur.is_relative_to(root_resolved):
        return None, "escape", symlinks_followed, None, False
    if require_dir and not cur.is_dir():
        return None, "not_a_dir", symlinks_followed, None, False
    try:
        resolved = cur.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError, OSError):
        return None, "broken", symlinks_followed, None, False
    if not resolved.is_relative_to(root_resolved):
        return None, "escape", symlinks_followed, None, False
    if require_dir and not resolved.is_dir():
        return None, "not_a_dir", symlinks_followed, None, False
    return resolved, None, symlinks_followed, None, False


def _resolve_repo_path_strict(
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool = False,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> tuple[Path | None, str | None]:
    """Walk `rel_posix` component-by-component from `start_dir`, validating that every intermediate
    step and symlink target stays strictly within `root_resolved` (preventing escape-and-reentry)
    and enforcing directory syntax (`/` or `/.`) on both links and raw symlink targets."""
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
        inside_symlink=False,
    )
    return resolved, err_kind


def _read_safe_repo_text(
    root_resolved: Path,
    root: Path,
    file_path: Path,
    errors: list[str],
    *,
    kind_label: str,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> str | None:
    """Resolve `file_path` strictly inside `root_resolved` (component-by-component), verify regular
    non-symlink file, and read UTF-8."""
    rel_path = file_path.relative_to(root).as_posix()
    resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        root_resolved,
        rel_path,
        require_dir=False,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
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
    if not resolved.is_file():
        errors.append(f"{kind_label} is not a regular file: {rel_path}")
        return None
    cur = root
    for part in file_path.relative_to(root).parts:
        cur = cur / part
        if cur.is_symlink():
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
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> str | None:
    """Resolve `md_path` strictly inside `root_resolved` (component-by-component), verify regular
    non-symlink file, and read UTF-8."""
    return _read_safe_repo_text(
        root_resolved,
        root,
        md_path,
        errors,
        kind_label="Markdown source",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )


def _resolve_safe_repo_dir(
    root_resolved: Path,
    root: Path,
    rel_dir: str,
    errors: list[str],
    missing_msg: str,
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> Path | None:
    """Validate that `rel_dir` exists and resolves strictly inside `root_resolved` as a directory
    BEFORE any filesystem enumeration (`iterdir`/`glob`/`rglob`) is attempted."""
    candidate = root / rel_dir
    if not (candidate.exists() or candidate.is_symlink()):
        errors.append(missing_msg)
        return None
    resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        root_resolved,
        rel_dir,
        require_dir=True,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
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


def check_root_maps(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    limits = {"AGENTS.md": 110, "CLAUDE.md": 40, "GEMINI.md": 40}
    for rel, max_lines in limits.items():
        p = root / rel
        if not (p.exists() or p.is_symlink()):
            record_check(errors, False, f"Missing root navigation map: {rel}")
            continue
        txt = _read_safe_repo_markdown(
            root_resolved,
            root,
            p,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        lines = txt.splitlines()
        record_check(errors, len(lines) <= max_lines, f"{rel} has {len(lines)} lines (limit <= {max_lines})")
        if rel != "AGENTS.md":
            record_check(errors, "AGENTS.md" in "\n".join(lines), f"{rel} must point to AGENTS.md")


def check_skills(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    expected = {
        "guanxi-research-rfc",
        "guanxi-adr",
        "guanxi-implement-ralph",
        "guanxi-external-docs-ci",
        "guanxi-contract-sync",
        "guanxi-verify-ship",
    }
    skills_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        ".agents/skills",
        errors,
        "Missing .agents/skills/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if skills_dir is None or symlink_budget[0] < 0:
        return
    valid_skill_dirs: list[Path] = []
    for d in sorted(skills_dir.iterdir()):
        rel_d = d.relative_to(root).as_posix()
        resolved_d, err_kind = _resolve_repo_path_strict(
            root_resolved,
            root,
            root_resolved,
            rel_d,
            require_dir=True,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if err_kind == "symlink_budget":
            errors.append(f"Symlink expansion budget exceeded while resolving directory: {rel_d}")
            return
        if err_kind == "escape":
            errors.append(f"Directory escapes repository root: {rel_d}")
            continue
        if resolved_d is None:
            continue
        valid_skill_dirs.append(d)

    found = {d.name for d in valid_skill_dirs}
    for name in sorted(expected):
        record_check(errors, name in found, f"Missing required shared skill: .agents/skills/{name}/SKILL.md")
    for d in valid_skill_dirs:
        sm = d / "SKILL.md"
        if not (sm.exists() or sm.is_symlink()):
            record_check(errors, False, f"Skill directory {d.name} missing SKILL.md")
            continue
        rel = sm.relative_to(root).as_posix()
        txt = _read_safe_repo_markdown(
            root_resolved,
            root,
            sm,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        record_check(errors, txt.startswith("---\n"), f"{rel} missing YAML frontmatter")
        record_check(errors, f"name: {d.name}" in txt, f"{rel} frontmatter name mismatch")
        record_check(errors, "description:" in txt, f"{rel} missing description in frontmatter")


def check_adrs_and_rfcs(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    adr_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs/adrs",
        errors,
        "Missing docs/adrs/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if symlink_budget[0] < 0:
        return
    if adr_dir is not None:
        adr_readme_p = adr_dir / "README.md"
        adr_readme = (
            (
                _read_safe_repo_markdown(
                    root_resolved,
                    root,
                    adr_readme_p,
                    errors,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                )
                or ""
            )
            if adr_readme_p.exists() or adr_readme_p.is_symlink()
            else ""
        )
        if symlink_budget[0] < 0:
            return
        record_check(errors, bool(adr_readme), "Missing docs/adrs/README.md")
        adr_files = sorted(p for p in adr_dir.glob("ADR-*.md"))
        record_check(errors, len(adr_files) >= 3, f"Expected >= 3 ADRs, found {len(adr_files)}")
        required_adr_sections = [
            "## Context",
            "## Decision",
            "## Rejected Alternatives",
            "## Risks and Rollback",
            "## Acceptance Criteria",
            "## Independent Subagent Review",
        ]
        for p in adr_files:
            record_check(errors, re.match(r"^ADR-\d{4}-[a-z0-9.-]+\.md$", p.name) is not None, f"Bad ADR filename: {p.name}")
            record_check(errors, p.name in adr_readme, f"{p.name} is not indexed in docs/adrs/README.md")
            txt = _read_safe_repo_markdown(
                root_resolved,
                root,
                p,
                errors,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
            )
            if symlink_budget[0] < 0:
                return
            if txt is None:
                continue
            for sec in required_adr_sections:
                record_check(errors, sec in txt, f"{p.name} missing required section '{sec}'")

    rfc_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs/rfcs",
        errors,
        "Missing docs/rfcs/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if symlink_budget[0] < 0:
        return
    if rfc_dir is not None:
        rfc_readme_p = rfc_dir / "README.md"
        rfc_readme = (
            (
                _read_safe_repo_markdown(
                    root_resolved,
                    root,
                    rfc_readme_p,
                    errors,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                )
                or ""
            )
            if rfc_readme_p.exists() or rfc_readme_p.is_symlink()
            else ""
        )
        if symlink_budget[0] < 0:
            return
        record_check(errors, bool(rfc_readme), "Missing docs/rfcs/README.md")
        rfc_files = sorted(p for p in rfc_dir.glob("RFC-*.md"))
        record_check(errors, len(rfc_files) >= 1, "Expected >= 1 RFC in docs/rfcs/")
        for p in rfc_files:
            record_check(errors, re.match(r"^RFC-\d{4}-[a-z0-9.-]+\.md$", p.name) is not None, f"Bad RFC filename: {p.name}")
            record_check(errors, p.name in rfc_readme, f"{p.name} is not indexed in docs/rfcs/README.md")
            _read_safe_repo_markdown(
                root_resolved,
                root,
                p,
                errors,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
            )
            if symlink_budget[0] < 0:
                return


def check_external_docs_index(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    ext_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs/external",
        errors,
        "Missing docs/external/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if ext_dir is None or symlink_budget[0] < 0:
        return
    readme_p = ext_dir / "README.md"
    if not (readme_p.exists() or readme_p.is_symlink()):
        record_check(errors, False, "Missing docs/external/README.md")
        return
    readme = _read_safe_repo_markdown(
        root_resolved,
        root,
        readme_p,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if readme is None or symlink_budget[0] < 0:
        return
    cards = sorted(p for p in ext_dir.glob("*.md") if p.name != "README.md")
    record_check(errors, len(cards) >= 1, "docs/external/ must contain external tool cards")
    for card in cards:
        record_check(errors, card.name in readme, f"External doc card docs/external/{card.name} is not listed in docs/external/README.md")
        _read_safe_repo_markdown(
            root_resolved,
            root,
            card,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return


def check_crate_boundaries(root: Path, errors: list[str], cargo_bin: str | None = None) -> None:
    """Inspect real package dependencies via `cargo metadata --format-version 1 --no-deps`."""
    manifest = root / "Cargo.toml"
    record_check(errors, manifest.is_file(), "Missing workspace Cargo.toml")
    if not manifest.is_file():
        return

    cargo = cargo_bin if cargo_bin is not None else find_cargo()
    if not cargo:
        errors.append(
            "Cannot verify crate boundaries: 'cargo' executable was not found on PATH or ~/.cargo/bin."
        )
        return

    proc = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--no-deps", "--manifest-path", str(manifest)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        errors.append(f"cargo metadata failed while checking crate boundaries: {detail}")
        return

    try:
        metadata = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"Failed to parse cargo metadata JSON: {exc}")
        return

    packages = {pkg["name"]: pkg for pkg in metadata.get("packages", []) if isinstance(pkg, dict) and "name" in pkg}

    # Also resolve any local non-workspace `path` dependencies recursively so a local shim crate
    # omitted from `[workspace].members` cannot smuggle transitive dependencies between isolated crates.
    pending_paths: deque[Path] = deque()
    seen_manifests: set[Path] = {manifest.resolve()}
    for pkg in packages.values():
        for dep in pkg.get("dependencies", []):
            dep_path = dep.get("path")
            if dep_path and dep.get("name") not in packages:
                dep_manifest = (Path(dep_path) / "Cargo.toml").resolve()
                if dep_manifest not in seen_manifests:
                    seen_manifests.add(dep_manifest)
                    pending_paths.append(dep_manifest)

    while pending_paths:
        dep_manifest = pending_paths.popleft()
        sub = subprocess.run(
            [cargo, "metadata", "--format-version", "1", "--no-deps", "--manifest-path", str(dep_manifest)],
            capture_output=True,
            text=True,
        )
        if sub.returncode != 0:
            detail = sub.stderr.strip() or sub.stdout.strip() or f"exit {sub.returncode}"
            errors.append(f"cargo metadata failed for local path dependency {dep_manifest}: {detail}")
            continue
        try:
            sub_meta = json.loads(sub.stdout)
        except json.JSONDecodeError as exc:
            errors.append(f"Failed to parse cargo metadata JSON for {dep_manifest}: {exc}")
            continue
        for sub_pkg in sub_meta.get("packages", []):
            if not isinstance(sub_pkg, dict) or "name" not in sub_pkg:
                continue
            sub_name = sub_pkg["name"]
            if sub_name not in packages:
                packages[sub_name] = sub_pkg
                for dep in sub_pkg.get("dependencies", []):
                    dep_path = dep.get("path")
                    if dep_path and dep.get("name") not in packages:
                        next_manifest = (Path(dep_path) / "Cargo.toml").resolve()
                        if next_manifest not in seen_manifests:
                            seen_manifests.add(next_manifest)
                            pending_paths.append(next_manifest)

    for crate in sorted(ISOLATED_FORBIDDEN):
        record_check(errors, crate in packages, f"Missing expected workspace crate in cargo metadata: '{crate}'")

    direct_violations: set[tuple[str, str]] = set()
    for crate, forbidden in sorted(ISOLATED_FORBIDDEN.items()):
        pkg = packages.get(crate)
        if pkg is None:
            continue
        for dep in pkg.get("dependencies", []):
            dep_name = dep.get("name", "")
            if dep_name in forbidden:
                alias = dep.get("rename")
                kind = dep.get("kind") or "normal"
                alias_note = f" (aliased as '{alias}')" if alias else ""
                errors.append(
                    f"Boundary violation: crate '{crate}' depends on forbidden crate '{dep_name}'{alias_note} [{kind}]"
                )
                direct_violations.add((crate, dep_name))

    workspace_adj: dict[str, list[str]] = {
        name: sorted({d.get("name", "") for d in pkg.get("dependencies", []) if d.get("name") in packages})
        for name, pkg in packages.items()
    }
    for crate, forbidden in sorted(ISOLATED_FORBIDDEN.items()):
        if crate not in packages:
            continue
        queue: deque[list[str]] = deque([[crate]])
        visited: set[str] = {crate}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            for nxt in workspace_adj.get(curr, []):
                if nxt in forbidden and (crate, nxt) not in direct_violations and len(path) >= 2:
                    chain = " -> ".join(path + [nxt])
                    errors.append(
                        f"Boundary violation: crate '{crate}' transitively depends on forbidden crate '{nxt}' via {chain}"
                    )
                    direct_violations.add((crate, nxt))
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])


def check_golden_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    gdir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "fixtures/golden",
        errors,
        "Missing fixtures/golden/",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if gdir is None or symlink_budget[0] < 0:
        return
    files = sorted(gdir.glob("*.json"))
    record_check(errors, len(files) >= 1, "Expected >= 1 golden JSON fixture in fixtures/golden/")
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        txt = _read_safe_repo_text(
            root_resolved,
            root,
            fp,
            errors,
            kind_label="JSON fixture",
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        try:
            json.loads(txt)
        except Exception as exc:
            record_check(errors, False, f"Invalid JSON in {rel}: {exc}")


def check_schema_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    sdir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "fixtures/schema",
        errors,
        "Missing fixtures/schema/",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if sdir is None or symlink_budget[0] < 0:
        return
    files = sorted(sdir.glob("*.json"))
    record_check(errors, len(files) >= 1, "Expected >= 1 JSON Schema file in fixtures/schema/")
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        txt = _read_safe_repo_text(
            root_resolved,
            root,
            fp,
            errors,
            kind_label="JSON fixture",
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        try:
            data = json.loads(txt)
        except Exception as exc:
            record_check(errors, False, f"Invalid JSON in {rel}: {exc}")
            continue
        record_check(
            errors,
            isinstance(data, dict),
            f"Expected JSON object in schema file {rel}",
        )


_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_BLOCK_SEP = "\x1f"


def _consume_indent_cols_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
    req_cols: int,
) -> tuple[int, int, int] | None:
    """Consume `req_cols` leading indentation columns (4-space tab stops) without slicing `line`.
    Returns `(new_pos, new_col, new_pending_spaces)` or `None` if fewer than `req_cols` exist."""
    needed = req_cols
    if pending_spaces > 0:
        if pending_spaces >= needed:
            return pos, col + needed, pending_spaces - needed
        needed -= pending_spaces
        col += pending_spaces
        pending_spaces = 0

    target = col + needed
    while pos < end and col < target:
        ch = line[pos]
        if ch == " ":
            col += 1
            pos += 1
        elif ch == "\t":
            tab_w = 4 - (col % 4)
            if col + tab_w > target:
                return pos + 1, target, (col + tab_w) - target
            col += tab_w
            pos += 1
        else:
            return None
    if col < target:
        return None
    return pos, col, 0


def _consume_blockquote_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
) -> tuple[int, int, int] | None:
    """Consume 0..3 leading spaces + `>` + optional single space (or 1 col of a tab) in O(1)."""
    spaces = pending_spaces
    if spaces > 3:
        return None
    cur_pos = pos
    cur_col = col + pending_spaces
    while cur_pos < end and spaces < 3 and line[cur_pos] == " ":
        cur_pos += 1
        spaces += 1
        cur_col += 1
    if cur_pos >= end or line[cur_pos] != ">":
        return None
    cur_pos += 1
    cur_col += 1
    new_pending = 0
    if cur_pos < end:
        if line[cur_pos] == " ":
            cur_pos += 1
            cur_col += 1
        elif line[cur_pos] == "\t":
            tab_w = 4 - (cur_col % 4)
            cur_pos += 1
            cur_col += 1
            new_pending = tab_w - 1
    return cur_pos, cur_col, new_pending


def _leading_indent_cols_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
) -> tuple[int, int]:
    """Return `(indent_cols, first_non_ws_pos)` without slicing `line`."""
    cur_col = col + pending_spaces
    cur_pos = pos
    while cur_pos < end and line[cur_pos] in (" ", "\t"):
        if line[cur_pos] == " ":
            cur_col += 1
        else:
            cur_col += 4 - (cur_col % 4)
        cur_pos += 1
    return cur_col - col, cur_pos


def _match_list_marker_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
    *,
    interrupting_paragraph: bool = False,
) -> tuple[int, int, int, int] | None:
    """Match a CommonMark bullet or ordered list marker at `(pos, col, pending_spaces)` in O(1).
    Enforces CommonMark §5.2 paragraph-interruption rules when `interrupting_paragraph` is True
    (empty items cannot interrupt; ordered lists can interrupt only when starting at `1`).
    Returns `(content_indent, new_pos, new_col, new_pending_spaces)` or `None`."""
    lead = pending_spaces
    if lead > 3:
        return None
    cur_pos = pos
    while cur_pos < end and lead < 3 and line[cur_pos] == " ":
        cur_pos += 1
        lead += 1
    if cur_pos >= end:
        return None

    ch = line[cur_pos]
    marker_len = 0
    if ch in ("-", "+", "*"):
        marker_len = 1
        after_marker = cur_pos + 1
    elif "0" <= ch <= "9":
        d_end = cur_pos
        while d_end < end and (d_end - cur_pos) < 9 and "0" <= line[d_end] <= "9":
            d_end += 1
        if d_end >= end or line[d_end] not in (".", ")"):
            return None
        if interrupting_paragraph and int(line[cur_pos:d_end]) != 1:
            return None
        marker_len = (d_end - cur_pos) + 1
        after_marker = d_end + 1
    else:
        return None

    marker_width = lead + marker_len
    after_marker_col = col + marker_width

    if after_marker >= end:
        if interrupting_paragraph:
            return None
        return marker_width + 1, end, after_marker_col + 1, 0
    if line[after_marker] not in (" ", "\t"):
        return None

    ws_pos = after_marker
    ws_cols = 0
    c = after_marker_col
    while ws_pos < end and line[ws_pos] in (" ", "\t"):
        if line[ws_pos] == " ":
            ws_cols += 1
            c += 1
        else:
            tw = 4 - (c % 4)
            ws_cols += tw
            c += tw
        ws_pos += 1

    if ws_pos >= end:
        if interrupting_paragraph:
            return None
        return marker_width + 1, end, after_marker_col + 1, 0
    if ws_cols <= 4:
        return marker_width + ws_cols, ws_pos, c, 0
    return marker_width + 1, ws_pos, after_marker_col + 1, ws_cols - 1


def _is_setext_underline_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
) -> bool:
    """Return True if `line[pos:end]` (with `pending_spaces`) is a CommonMark §4.3 Setext heading
    underline (`0..3` spaces + 1+ `=` or 1+ `-`)."""
    indent_cols, non_ws = _leading_indent_cols_at(line, pos, col, pending_spaces, end)
    if indent_cols > 3 or non_ws >= end:
        return False
    ch = line[non_ws]
    if ch not in ("=", "-"):
        return False
    k = non_ws + 1
    while k < end and line[k] == ch:
        k += 1
    return k == end


def _all_lines_are_ref_defs(para_lines: list[str]) -> bool:
    """Return True if the accumulated `para_lines` consist exclusively of valid CommonMark §4.7
    link reference definitions (single-line or multiline) with no trailing paragraph text."""
    if not para_lines:
        return False
    first = para_lines[0]
    stripped = first.lstrip(" ")
    if len(first) - len(stripped) > 3 or not stripped.startswith("["):
        return False
    joined = "\n".join(para_lines)
    _, spans, _ = _parse_ref_defs(joined)
    if not spans:
        return False
    cursor = 0
    for s, e in spans:
        if joined[cursor:s].strip():
            return False
        cursor = e
    return not joined[cursor:].strip()


def _mask_markdown_code_and_blocks(text: str) -> str:
    """Mask CommonMark block containers, fenced/indented code blocks, ATX/Setext headings, and
    thematic breaks in strict O(n) time, preserving exact newlines and `_BLOCK_SEP` boundaries.
    Inline code spans are handled in exact CommonMark precedence by
    `_extract_markdown_link_targets_with_lines`."""
    sanitized = text.replace(_BLOCK_SEP, " ")
    lines = sanitized.splitlines()
    masked_lines: list[str] = []
    containers: list[tuple[str, int]] = []
    bq_indices: list[int] = []
    fence_char: str | None = None
    fence_len = 0
    fence_owner_depth = 0
    can_start_indented_code = True
    in_paragraph = False
    para_lines: list[str] = []

    def _truncate_containers(new_len: int) -> None:
        del containers[new_len:]
        while bq_indices and bq_indices[-1] >= new_len:
            bq_indices.pop()

    for raw_line in lines:
        rstripped_end = len(raw_line.rstrip(" \t"))
        pos = 0
        col = 0
        pending_spaces = 0
        matched = 0

        # O(1) blank-line continuation: a truly blank line stays inside any leading list containers
        # and terminates at the first blockquote (`bq_indices[0]`), without walking the list stack.
        if rstripped_end == 0:
            matched = bq_indices[0] if bq_indices else len(containers)
            if fence_char is not None:
                if matched < fence_owner_depth:
                    fence_char = None
                    fence_len = 0
                    fence_owner_depth = 0
                    _truncate_containers(matched)
                    masked_lines.append("")
                    can_start_indented_code = True
                else:
                    masked_lines.append(_BLOCK_SEP)
                in_paragraph = False
                para_lines.clear()
                continue
            if matched < len(containers):
                _truncate_containers(matched)
            masked_lines.append("")
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        while matched < len(containers):
            kind, req = containers[matched]
            if kind == "bq":
                bq_res = _consume_blockquote_at(raw_line, pos, col, pending_spaces, rstripped_end)
                if bq_res is None:
                    break
                pos, col, pending_spaces = bq_res
                matched += 1
            else:
                if pos >= rstripped_end:
                    # Skip all consecutive list containers in O(log n) once the remainder is blank.
                    next_bq_pos = bisect_left(bq_indices, matched)
                    if next_bq_pos < len(bq_indices):
                        matched = bq_indices[next_bq_pos]
                        break
                    matched = len(containers)
                    break
                ind_res = _consume_indent_cols_at(
                    raw_line, pos, col, pending_spaces, rstripped_end, req
                )
                if ind_res is None:
                    break
                pos, col, pending_spaces = ind_res
                matched += 1

        # Active fenced code block check BEFORE peeling any new container prefixes so lines like
        # ``> ``` `` inside a top-level fence cannot close it prematurely.
        if fence_char is not None:
            if matched < fence_owner_depth:
                fence_char = None
                fence_len = 0
                fence_owner_depth = 0
                _truncate_containers(matched)
                in_paragraph = False
                para_lines.clear()
            else:
                if pos < rstripped_end:
                    indent_cols, non_ws = _leading_indent_cols_at(
                        raw_line, pos, col, pending_spaces, rstripped_end
                    )
                    if indent_cols <= 3 and non_ws < rstripped_end and raw_line[non_ws] == fence_char:
                        k = non_ws
                        while k < rstripped_end and raw_line[k] == fence_char:
                            k += 1
                        if (k - non_ws) >= fence_len and k == rstripped_end:
                            fence_char = None
                            fence_len = 0
                            fence_owner_depth = 0
                            can_start_indented_code = True
                masked_lines.append(_BLOCK_SEP)
                in_paragraph = False
                para_lines.clear()
                continue

        if matched < len(containers):
            _truncate_containers(matched)
            in_paragraph = False
            para_lines.clear()

        if pos >= rstripped_end:
            masked_lines.append("")
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        # CommonMark §4.3: Setext heading underline ends the active paragraph and emits a block
        # boundary, UNLESS the preceding lines consisted purely of link reference definitions.
        if in_paragraph and _is_setext_underline_at(raw_line, pos, col, pending_spaces, rstripped_end):
            if not _all_lines_are_ref_defs(para_lines):
                masked_lines.append(_BLOCK_SEP)
                can_start_indented_code = True
                in_paragraph = False
                para_lines.clear()
                continue
            rem_setext = ((" " * pending_spaces) + raw_line[pos:]) if pending_spaces > 0 else raw_line[pos:]
            masked_lines.append(rem_setext)
            can_start_indented_code = False
            in_paragraph = True
            para_lines = [rem_setext]
            continue

        # Precompute O(1) thematic-break suffix info ONCE for this line so nested list prefixes
        # like `"- " * 8000 + "x"` never rescan the line suffix.
        tb_char: str | None = None
        tb_start_idx = rstripped_end
        tb_suffix_counts: list[int] = []
        last_ch = raw_line[rstripped_end - 1]
        if last_ch in ("*", "-", "_"):
            tb_char = last_ch
            k = rstripped_end - 1
            while k >= pos and raw_line[k] in (tb_char, " ", "\t"):
                k -= 1
            tb_start_idx = k + 1
            span_len = rstripped_end - tb_start_idx
            tb_suffix_counts = [0] * (span_len + 1)
            running = 0
            for idx in range(rstripped_end - 1, tb_start_idx - 1, -1):
                if raw_line[idx] == tb_char:
                    running += 1
                tb_suffix_counts[idx - tb_start_idx] = running

        def _is_thematic_break_at(p: int, c: int, psp: int) -> bool:
            if tb_char is None or p < tb_start_idx or p >= rstripped_end:
                return False
            ind_c, _ = _leading_indent_cols_at(raw_line, p, c, psp, rstripped_end)
            return ind_c <= 3 and tb_suffix_counts[p - tb_start_idx] >= 3

        # Peel new container prefixes (`>` and list markers) in O(n) with zero suffix slicing.
        new_container_opened = False
        while pos < rstripped_end:
            if _is_thematic_break_at(pos, col, pending_spaces):
                break
            bq_res = _consume_blockquote_at(raw_line, pos, col, pending_spaces, rstripped_end)
            if bq_res is not None:
                pos, col, pending_spaces = bq_res
                bq_indices.append(len(containers))
                containers.append(("bq", 0))
                new_container_opened = True
                can_start_indented_code = True
                in_paragraph = False
                para_lines.clear()
                continue
            list_res = _match_list_marker_at(
                raw_line,
                pos,
                col,
                pending_spaces,
                rstripped_end,
                interrupting_paragraph=(in_paragraph and not new_container_opened),
            )
            if list_res is not None:
                content_indent, pos, col, pending_spaces = list_res
                containers.append(("list", content_indent))
                new_container_opened = True
                can_start_indented_code = True
                in_paragraph = False
                para_lines.clear()
                continue
            break

        if pos >= rstripped_end:
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        if _is_thematic_break_at(pos, col, pending_spaces):
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        indent_cols, non_ws = _leading_indent_cols_at(raw_line, pos, col, pending_spaces, rstripped_end)

        # CommonMark §4.5: fenced code block (including right after a list marker like `- ~~~`).
        if indent_cols <= 3 and non_ws < rstripped_end and raw_line[non_ws] in ("`", "~"):
            fch = raw_line[non_ws]
            run_end = non_ws
            while run_end < rstripped_end and raw_line[run_end] == fch:
                run_end += 1
            run = run_end - non_ws
            if run >= 3 and (fch != "`" or raw_line.find("`", run_end, rstripped_end) == -1):
                fence_char = fch
                fence_len = run
                fence_owner_depth = len(containers)
                masked_lines.append(_BLOCK_SEP)
                can_start_indented_code = False
                in_paragraph = False
                para_lines.clear()
                continue

        # CommonMark §4.4: indented code block (4+ columns relative to active container;
        # cannot interrupt a paragraph).
        if can_start_indented_code and indent_cols >= 4:
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        rem = ((" " * pending_spaces) + raw_line[pos:]) if pending_spaces > 0 else raw_line[pos:]
        is_heading = _ATX_HEADING_RE.match(rem) is not None
        if is_heading:
            masked_lines.append(_BLOCK_SEP + rem + _BLOCK_SEP)
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
        elif new_container_opened:
            masked_lines.append(_BLOCK_SEP + rem)
            can_start_indented_code = False
            in_paragraph = True
            para_lines = [rem]
        else:
            masked_lines.append(rem)
            can_start_indented_code = False
            in_paragraph = True
            para_lines.append(rem)

    return "\n".join(masked_lines)


_MAX_LINK_PAREN_DEPTH = 32
_ASCII_PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")


def _parse_link_destination(
    text: str,
    pos: int,
    end: int,
    no_angle_until: int,
) -> tuple[str | None, int, int]:
    """Parse a CommonMark link destination at `pos` within `text[:end]`.
    Returns `(dest_or_none, next_pos, updated_no_angle_until)`."""
    if pos >= end or text[pos] == _BLOCK_SEP:
        return None, pos, no_angle_until

    if text[pos] == "<":
        if pos < no_angle_until:
            return None, pos, no_angle_until
        cur = pos + 1
        while cur < end:
            ch = text[cur]
            if ch == "<":
                # Encountering a nested `<` invalidates only this candidate, never later `<...>` links.
                return None, pos, no_angle_until
            if ch in ("\n", _BLOCK_SEP):
                return None, pos, max(no_angle_until, cur)
            if ch == "\\" and cur + 1 < end and text[cur + 1] in _ASCII_PUNCT:
                cur += 2
                continue
            if ch == ">":
                return text[pos + 1 : cur].strip(), cur + 1, no_angle_until
            cur += 1
        return None, pos, end

    start = pos
    depth = 0
    while pos < end:
        ch = text[pos]
        if ch == "\\" and pos + 1 < end and text[pos + 1] in _ASCII_PUNCT:
            pos += 2
            continue
        if ch in (" ", "\t", "\n", _BLOCK_SEP):
            break
        if ch == "(":
            depth += 1
            if depth > _MAX_LINK_PAREN_DEPTH:
                return None, pos, no_angle_until
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        pos += 1
    if depth != 0 or pos == start:
        return None, pos, no_angle_until
    return text[start:pos].strip(), pos, no_angle_until


def _is_blank_line_ahead(text: str, nl_pos: int, end: int) -> bool:
    """Return True if the line immediately following `nl_pos` (where `text[nl_pos] == '\\n'`) is blank."""
    p = nl_pos + 1
    while p < end and text[p] in (" ", "\t"):
        p += 1
    return p >= end or text[p] in ("\n", _BLOCK_SEP)


def _normalize_ref_label(label: str) -> str:
    """Normalize a CommonMark §4.7 link reference label (collapse whitespace, case-fold)."""
    return " ".join(label.strip().split()).casefold()


def _parse_ref_defs(masked: str) -> tuple[list[tuple[int, str]], list[tuple[int, int]], set[str]]:
    """Linear-time CommonMark §4.7 link reference definition parser.
    Parses definitions strictly at eligible block starts (never interrupting a paragraph),
    supports container-prefixed (`_BLOCK_SEP`) definitions, forbids blank lines inside labels and
    titles, and never swallows unrelated links into invalid multiline titles."""
    results: list[tuple[int, str]] = []
    ref_spans: list[tuple[int, int]] = []
    defined_labels: set[str] = set()
    n = len(masked)
    pos = 0
    lineno = 1
    can_start_ref_def = True

    while pos < n:
        line_start = pos
        line_no = lineno
        next_nl = masked.find("\n", pos)
        line_end = next_nl if next_nl != -1 else n

        p = pos
        starts_with_sep = p < line_end and masked[p] == _BLOCK_SEP
        if starts_with_sep:
            can_start_ref_def = True
            while p < line_end and masked[p] == _BLOCK_SEP:
                p += 1

        spaces = 0
        while p < line_end and spaces < 3 and masked[p] == " ":
            p += 1
            spaces += 1

        # Blank or separator-only line resets paragraph state.
        if p >= line_end or masked[p] == _BLOCK_SEP:
            can_start_ref_def = True
            if next_nl == -1:
                break
            lineno += 1
            pos = next_nl + 1
            continue

        if can_start_ref_def and masked[p] == "[":
            # Parse link label `[...]` (max 999 chars, no unescaped `[`/`]`, no blank line or `_BLOCK_SEP`).
            lbl_start = p + 1
            q = lbl_start
            has_non_ws = False
            label_ok = False
            while q < n and (q - lbl_start) <= 999:
                ch = masked[q]
                if ch == _BLOCK_SEP or ch == "[":
                    break
                if ch == "\n":
                    if _is_blank_line_ahead(masked, q, n):
                        break
                    q += 1
                    continue
                if ch == "\\" and q + 1 < n and masked[q + 1] not in ("\n", _BLOCK_SEP):
                    has_non_ws = True
                    q += 2
                    continue
                if ch == "]":
                    label_ok = has_non_ws and q + 1 < n and masked[q + 1] == ":"
                    break
                if ch not in (" ", "\t"):
                    has_non_ws = True
                q += 1

            if label_ok:
                cur = q + 2  # past `]:`
                nl_seen = 0
                ws_ok = True
                while cur < n and masked[cur] in (" ", "\t", "\n"):
                    if masked[cur] == "\n":
                        nl_seen += 1
                        if nl_seen > 1 or _is_blank_line_ahead(masked, cur, n):
                            ws_ok = False
                            break
                    cur += 1

                if ws_ok and cur < n and masked[cur] != _BLOCK_SEP:
                    dest_start = cur
                    dest, after_dest, _ = _parse_link_destination(masked, cur, n, -1)
                    if dest is not None:
                        # Check whether the destination alone ends its line cleanly.
                        eol = after_dest
                        while eol < n and masked[eol] in (" ", "\t"):
                            eol += 1
                        valid_without_title_end: int | None = None
                        if eol >= n or masked[eol] in ("\n", _BLOCK_SEP):
                            valid_without_title_end = eol

                        # Attempt optional title (requires whitespace after destination, at most 1 newline).
                        tcur = after_dest
                        t_nl = 0
                        t_ws_ok = True
                        while tcur < n and masked[tcur] in (" ", "\t", "\n"):
                            if masked[tcur] == "\n":
                                t_nl += 1
                                if t_nl > 1 or _is_blank_line_ahead(masked, tcur, n):
                                    t_ws_ok = False
                                    break
                            tcur += 1

                        title_end: int | None = None
                        if t_ws_ok and tcur > after_dest and tcur < n and masked[tcur] in ('"', "'", "("):
                            open_d = masked[tcur]
                            close_d = ")" if open_d == "(" else open_d
                            tp = tcur + 1
                            while tp < n:
                                tch = masked[tp]
                                if tch == _BLOCK_SEP:
                                    break
                                if tch == "\n":
                                    if _is_blank_line_ahead(masked, tp, n):
                                        break
                                    tp += 1
                                    continue
                                if tch == "\\" and tp + 1 < n and masked[tp + 1] not in ("\n", _BLOCK_SEP):
                                    tp += 2
                                    continue
                                if open_d == "(" and tch == "(":
                                    break
                                if tch == close_d:
                                    after_t = tp + 1
                                    while after_t < n and masked[after_t] in (" ", "\t"):
                                        after_t += 1
                                    if after_t >= n or masked[after_t] in ("\n", _BLOCK_SEP):
                                        title_end = after_t
                                    break
                                tp += 1

                        span_end = title_end if title_end is not None else valid_without_title_end
                        if span_end is not None:
                            defined_labels.add(_normalize_ref_label(masked[lbl_start:q]))
                            if dest:
                                dest_lineno = line_no + masked.count("\n", line_start, dest_start)
                                results.append((dest_lineno, dest))
                            ref_spans.append((line_start, span_end))
                            after_span_nl = masked.find("\n", span_end)
                            next_pos = (after_span_nl + 1) if after_span_nl != -1 else n
                            lineno += masked.count("\n", pos, next_pos)
                            pos = next_pos
                            can_start_ref_def = True
                            continue

        # Not a reference definition: an ATX heading ends with `_BLOCK_SEP` (so the next line is a
        # fresh block start); any ordinary text line enters/continues a paragraph.
        can_start_ref_def = line_end > line_start and masked[line_end - 1] == _BLOCK_SEP
        if next_nl == -1:
            break
        lineno += 1
        pos = next_nl + 1

    return results, ref_spans, defined_labels


def _index_backtick_runs(
    text: str,
    start: int,
    end: int,
) -> tuple[dict[int, tuple[int, bool]], dict[int, deque[tuple[int, int]]]]:
    """Pre-index all backtick runs in `text[start:end]` in a single O(block_len) pass so
    inline code span matching runs in strict O(n) even for many distinct unmatched backtick lengths."""
    runs_by_start: dict[int, tuple[int, bool]] = {}
    runs_by_len: dict[int, deque[tuple[int, int]]] = {}
    k = start
    consecutive_bs = 0
    while k < end:
        ch = text[k]
        if ch == "\\":
            consecutive_bs += 1
            k += 1
            continue
        if ch == "`":
            run_end = k + 1
            while run_end < end and text[run_end] == "`":
                run_end += 1
            tick_len = run_end - k
            escaped_opener = (consecutive_bs % 2) == 1
            runs_by_start[k] = (run_end, escaped_opener)
            if escaped_opener and run_end > k + 1:
                # Escaping the first backtick of a multi-backtick run leaves an unescaped
                # remainder run starting at `k + 1` with length `run_end - (k + 1)`.
                runs_by_start[k + 1] = (run_end, False)
            q = runs_by_len.get(tick_len)
            if q is None:
                q = deque()
                runs_by_len[tick_len] = q
            q.append((k, run_end))
            consecutive_bs = 0
            k = run_end
            continue
        consecutive_bs = 0
        k += 1
    return runs_by_start, runs_by_len


_AUTOLINK_URI_RE = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>")
_AUTOLINK_EMAIL_RE = re.compile(
    r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*>"
)


def _is_ascii_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _is_ascii_alnum(ch: str) -> bool:
    return _is_ascii_alpha(ch) or ("0" <= ch <= "9")


def _match_autolink_or_html_tag(
    text: str,
    pos: int,
    end: int,
    no_gt_until: int,
    no_comment_until: int,
) -> tuple[int | None, int, int]:
    """Deterministic linear-time CommonMark §6.5 autolink and §6.6 inline HTML tag/comment scanner
    supporting quoted attributes containing `>` and caching absent `>` / `-->` terminators."""
    if pos >= end or text[pos] != "<":
        return None, no_gt_until, no_comment_until

    # HTML comment: `<!-- ... -->` (cached when `-->` is absent in the block).
    if text.startswith("<!--", pos):
        if pos < no_comment_until:
            return None, no_gt_until, no_comment_until
        comment_end = text.find("-->", pos + 4, end)
        if comment_end != -1:
            return comment_end + 3, no_gt_until, no_comment_until
        return None, no_gt_until, end

    if pos < no_gt_until:
        return None, no_gt_until, no_comment_until
    if pos + 2 >= end:
        return None, no_gt_until, no_comment_until

    # Fast check for CommonMark §6.5 URI/email autolink (cannot contain whitespace or `<`).
    scan_end = pos + 1
    while scan_end < end and text[scan_end] not in (" ", "\t", "\n", "<", ">"):
        scan_end += 1
    if scan_end < end and text[scan_end] == ">":
        cand_end = scan_end + 1
        if _AUTOLINK_URI_RE.match(text, pos, cand_end) or _AUTOLINK_EMAIL_RE.match(text, pos, cand_end):
            return cand_end, no_gt_until, no_comment_until

    # CommonMark §6.6 Closing HTML tag: `</tagname ws*>`
    cur = pos + 1
    if text[cur] == "/":
        cur += 1
        if cur >= end or not _is_ascii_alpha(text[cur]):
            return None, no_gt_until, no_comment_until
        cur += 1
        while cur < end and (_is_ascii_alnum(text[cur]) or text[cur] == "-"):
            cur += 1
        while cur < end and text[cur] in (" ", "\t", "\n"):
            cur += 1
        if cur < end and text[cur] == ">":
            return cur + 1, no_gt_until, no_comment_until
        if cur >= end:
            return None, end, no_comment_until
        return None, no_gt_until, no_comment_until

    # CommonMark §6.6 Opening HTML tag: `<tagname (ws+ attr)* ws* /?>`
    if not _is_ascii_alpha(text[cur]):
        return None, no_gt_until, no_comment_until
    cur += 1
    while cur < end and (_is_ascii_alnum(text[cur]) or text[cur] == "-"):
        cur += 1

    while cur < end:
        ws_start = cur
        while cur < end and text[cur] in (" ", "\t", "\n"):
            cur += 1
        if cur >= end:
            return None, end, no_comment_until
        ch = text[cur]
        if ch == ">":
            return cur + 1, no_gt_until, no_comment_until
        if ch == "/":
            if cur + 1 < end and text[cur + 1] == ">":
                return cur + 2, no_gt_until, no_comment_until
            return None, no_gt_until, no_comment_until
        # Attributes MUST be preceded by whitespace and start with `[A-Za-z_:]`.
        if cur == ws_start or not (_is_ascii_alpha(ch) or ch in ("_", ":")):
            return None, no_gt_until, no_comment_until
        cur += 1
        while cur < end and (_is_ascii_alnum(text[cur]) or text[cur] in ("_", ".", ":", "-")):
            cur += 1
        # Optional attribute value specification: `ws* = ws* value`
        after_name = cur
        while cur < end and text[cur] in (" ", "\t", "\n"):
            cur += 1
        if cur < end and text[cur] == "=":
            cur += 1
            while cur < end and text[cur] in (" ", "\t", "\n"):
                cur += 1
            if cur >= end:
                return None, end, no_comment_until
            vch = text[cur]
            if vch in ('"', "'"):
                q_end = text.find(vch, cur + 1, end)
                if q_end == -1:
                    return None, no_gt_until, no_comment_until
                cur = q_end + 1
            else:
                v_start = cur
                while cur < end and text[cur] not in (" ", "\t", "\n", '"', "'", "=", "<", ">", "`"):
                    cur += 1
                if cur == v_start:
                    return None, no_gt_until, no_comment_until
        else:
            cur = after_name

    return None, end, no_comment_until


_COMMONMARK_DEST_UNESCAPE_RE = re.compile(
    r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])"
    r"|(&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});)"
)


def _unescape_commonmark_destination(raw: str) -> str:
    """Decode CommonMark §2.4 ASCII punctuation backslash escapes and HTML character references
    in a single non-overlapping pass (so `\\&period;` stays literal `&period;`, while
    `README\\.md` and `README&period;md` decode to `README.md`)."""
    def _repl(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return m.group(1)
        return html.unescape(m.group(2))

    return _COMMONMARK_DEST_UNESCAPE_RE.sub(_repl, raw)


def _extract_markdown_link_targets_with_lines(masked: str) -> list[tuple[int, str]]:
    """Extract `(lineno, target)` pairs from CommonMark reference definitions and inline links
    in strict O(n) time, applying inline code spans, autolinks/HTML, and inline links in
    CommonMark §6 precedence."""
    results, ref_spans, defined_ref_labels = _parse_ref_defs(masked)
    n = len(masked)

    # Partition `masked` into non-ref-def inline blocks bounded by `ref_spans`, `_BLOCK_SEP`,
    # and blank lines (`\n[ \t]*\n`) in a single O(n) pass.
    blocks: list[tuple[int, int, int]] = []  # (blk_start, blk_end, start_lineno)
    ref_idx = 0
    num_refs = len(ref_spans)
    pos = 0
    lineno = 1
    blk_start: int | None = None
    blk_lineno = 1

    while pos < n:
        while ref_idx < num_refs and ref_spans[ref_idx][1] <= pos:
            ref_idx += 1
        if ref_idx < num_refs and ref_spans[ref_idx][0] <= pos < ref_spans[ref_idx][1]:
            if blk_start is not None:
                blocks.append((blk_start, pos, blk_lineno))
                blk_start = None
            ref_end = ref_spans[ref_idx][1]
            lineno += masked.count("\n", pos, ref_end)
            pos = ref_end
            ref_idx += 1
            continue

        ch = masked[pos]
        if ch == _BLOCK_SEP:
            if blk_start is not None:
                blocks.append((blk_start, pos, blk_lineno))
                blk_start = None
            pos += 1
            continue
        if ch == "\n":
            if _is_blank_line_ahead(masked, pos, n):
                if blk_start is not None:
                    blocks.append((blk_start, pos, blk_lineno))
                    blk_start = None
            lineno += 1
            pos += 1
            continue

        if blk_start is None:
            blk_start = pos
            blk_lineno = lineno
        pos += 1

    if blk_start is not None:
        blocks.append((blk_start, n, blk_lineno))

    # Process each inline block with a single left-to-right CommonMark-precedence pass.
    for blk_start, blk_end, start_lineno in blocks:
        runs_by_start, runs_by_len = _index_backtick_runs(masked, blk_start, blk_end)
        i = blk_start
        cur_line = start_lineno
        open_brackets: list[tuple[int, bool, bool]] = []  # (pos, is_image, active)
        active_link_openers: list[int] = []  # indices into `open_brackets` for active non-image `[`
        no_angle_until = -1
        no_gt_until = -1
        no_comment_until = -1
        unmatched_title_end: dict[str, int] = {}

        def _deactivate_enclosing_links() -> None:
            while active_link_openers:
                b_idx = active_link_openers.pop()
                if b_idx < len(open_brackets):
                    b_pos, b_img, _ = open_brackets[b_idx]
                    open_brackets[b_idx] = (b_pos, b_img, False)

        def _skip_opt_ws_and_one_nl(cursor: int) -> int | None:
            nl = 0
            while cursor < blk_end and masked[cursor] in (" ", "\t", "\n"):
                if masked[cursor] == "\n":
                    nl += 1
                    if nl > 1 or _is_blank_line_ahead(masked, cursor, blk_end):
                        return None
                cursor += 1
            return cursor

        while i < blk_end:
            ch = masked[i]
            if ch == "\n":
                cur_line += 1
                i += 1
                continue
            if ch == "\\" and i + 1 < blk_end and masked[i + 1] != "\n":
                i += 2
                continue
            if ch == "<":
                tag_end, no_gt_until, no_comment_until = _match_autolink_or_html_tag(
                    masked, i, blk_end, no_gt_until, no_comment_until
                )
                if tag_end is not None:
                    cur_line += masked.count("\n", i, tag_end)
                    i = tag_end
                    continue
                i += 1
                continue
            if ch == "`":
                entry = runs_by_start.get(i)
                if entry is not None:
                    run_end, escaped_opener = entry
                else:
                    run_end = i + 1
                    while run_end < blk_end and masked[run_end] == "`":
                        run_end += 1
                    escaped_opener = False
                if not escaped_opener:
                    q = runs_by_len.get(run_end - i)
                    if q is not None:
                        while q and q[0][0] <= i:
                            q.popleft()
                        if q:
                            _, close_end = q[0]
                            cur_line += masked.count("\n", i, close_end)
                            i = close_end
                            continue
                i = run_end
                continue
            if ch == "!" and i + 1 < blk_end and masked[i + 1] == "[":
                open_brackets.append((i + 1, True, True))
                i += 2
                continue
            if ch == "[":
                active_link_openers.append(len(open_brackets))
                open_brackets.append((i, False, True))
                i += 1
                continue
            if ch == "]":
                if not open_brackets:
                    i += 1
                    continue
                open_pos, is_image, active = open_brackets.pop()
                if active_link_openers and active_link_openers[-1] == len(open_brackets):
                    active_link_openers.pop()
                if not active:
                    i += 1
                    continue

                if i + 1 < blk_end and masked[i + 1] == "(":
                    dest_start = _skip_opt_ws_and_one_nl(i + 2)
                    if dest_start is None or dest_start >= blk_end:
                        i += 2
                        continue

                    if masked[dest_start] == ")":
                        dest: str | None = ""
                        close_pos = dest_start
                    else:
                        dest, after_dest, no_angle_until = _parse_link_destination(
                            masked, dest_start, blk_end, no_angle_until
                        )
                        if dest is None:
                            i += 2
                            continue

                        after_ws = _skip_opt_ws_and_one_nl(after_dest)
                        if after_ws is None or after_ws >= blk_end:
                            i += 2
                            continue

                        close_pos = -1
                        if masked[after_ws] == ")":
                            close_pos = after_ws
                        elif after_ws > after_dest and masked[after_ws] in ('"', "'", "("):
                            open_delim = masked[after_ws]
                            close_delim = ")" if open_delim == "(" else open_delim
                            if unmatched_title_end.get(close_delim, -1) < blk_end:
                                tpos = after_ws + 1
                                title_ok = False
                                while tpos < blk_end:
                                    tch = masked[tpos]
                                    if tch == "\n" and _is_blank_line_ahead(masked, tpos, blk_end):
                                        break
                                    if tch == "\\" and tpos + 1 < blk_end and masked[tpos + 1] != "\n":
                                        tpos += 2
                                        continue
                                    if open_delim == "(" and tch == "(":
                                        break
                                    if tch == close_delim:
                                        tpos += 1
                                        title_ok = True
                                        break
                                    tpos += 1
                                if title_ok:
                                    after_title = _skip_opt_ws_and_one_nl(tpos)
                                    if (
                                        after_title is not None
                                        and after_title < blk_end
                                        and masked[after_title] == ")"
                                    ):
                                        close_pos = after_title
                                elif tpos >= blk_end:
                                    unmatched_title_end[close_delim] = blk_end

                        if close_pos == -1:
                            i += 2
                            continue

                    # CommonMark §6.3: ordinary links (including empty `[inner]()`) invalidate
                    # all enclosing non-image link openers in O(1) amortized via `active_link_openers`.
                    if not is_image:
                        _deactivate_enclosing_links()

                    if dest:
                        dest_lineno = cur_line + masked.count("\n", i, dest_start)
                        results.append((dest_lineno, dest))
                    next_i = close_pos + 1
                    cur_line += masked.count("\n", i, next_i)
                    i = next_i
                    continue

                # Reference-style links (`[text][label]`, `[label][]`, shortcut `[label]`):
                # invalidate enclosing non-image link openers when referencing a defined label.
                if defined_ref_labels:
                    if i + 1 < blk_end and masked[i + 1] == "[":
                        rl_start = i + 2
                        rq = rl_start
                        ref_close = -1
                        while rq < blk_end and (rq - rl_start) <= 999:
                            rch = masked[rq]
                            if rch == "[":
                                break
                            if rch == "\\" and rq + 1 < blk_end and masked[rq + 1] != "\n":
                                rq += 2
                                continue
                            if rch == "]":
                                ref_close = rq
                                break
                            rq += 1
                        if ref_close != -1:
                            if ref_close == rl_start:
                                raw_lbl = (
                                    masked[open_pos + 1 : i]
                                    if (i - open_pos - 1) <= 999
                                    else None
                                )
                            else:
                                raw_lbl = masked[rl_start:ref_close]
                            if (
                                raw_lbl is not None
                                and _normalize_ref_label(raw_lbl) in defined_ref_labels
                            ):
                                if not is_image:
                                    _deactivate_enclosing_links()
                                next_i = ref_close + 1
                                cur_line += masked.count("\n", i, next_i)
                                i = next_i
                                continue
                    elif (i - open_pos - 1) <= 999:
                        if _normalize_ref_label(masked[open_pos + 1 : i]) in defined_ref_labels:
                            if not is_image:
                                _deactivate_enclosing_links()

                i += 1
                continue

            i += 1

    return results


def _lexically_escapes_repo_root(rel_parent: Path, rel_target: str) -> bool:
    """Return True if walking `rel_target` from `rel_parent` ever traverses above repo root depth 0."""
    depth = len([p for p in rel_parent.parts if p not in ("", ".")])
    for seg in rel_target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def check_docs_relative_links(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] | None = None,
    symlink_budget: list[int] | None = None,
) -> None:
    """Verify all relative markdown links in docs/**/*.md resolve inside the repository root."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    if symlink_budget[0] < 0:
        return
    docs_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs",
        errors,
        "Missing docs/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
    )
    if docs_dir is None or symlink_budget[0] < 0:
        return

    md_files = sorted(docs_dir.rglob("*.md"))
    record_check(errors, len(md_files) >= 1, "Expected >= 1 markdown file under docs/")

    link_resolution_cache: dict[tuple[Path, str, bool], tuple[Path | None, str | None]] = {}

    for md_path in md_files:
        rel_md = md_path.relative_to(root).as_posix()
        content = _read_safe_repo_markdown(
            root_resolved,
            root,
            md_path,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
        )
        if symlink_budget[0] < 0:
            return
        if content is None:
            continue

        rel_parent = md_path.relative_to(root).parent
        if rel_parent == Path("."):
            start_dir = root_resolved
        else:
            start_dir, parent_err = _resolve_repo_path_strict(
                root_resolved,
                root,
                root_resolved,
                rel_parent.as_posix(),
                require_dir=True,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
            )
            if parent_err == "symlink_budget":
                errors.append(
                    "Symlink expansion budget exceeded while validating docs relative links"
                )
                return
            if start_dir is None:
                errors.append(
                    f"Markdown source parent invalid ({parent_err}) for {rel_md}"
                )
                continue

        masked = _mask_markdown_code_and_blocks(content)
        for lineno, raw_target in _extract_markdown_link_targets_with_lines(masked):
            unescaped_target = _unescape_commonmark_destination(raw_target)
            lower = unescaped_target.lower()
            if (
                lower.startswith(("http://", "https://", "mailto:"))
                or unescaped_target.startswith("#")
            ):
                continue

            path_part = unescaped_target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue

            decoded = unquote(path_part)
            if (
                "\x00" in decoded
                or decoded.startswith("/")
                or "\\" in decoded
                or re.match(r"^[a-zA-Z]:", decoded) is not None
                or Path(decoded).is_absolute()
                or lower.startswith("file:")
            ):
                errors.append(
                    f"Forbidden non-relative link in {rel_md}:{lineno}: '{raw_target}' (use a POSIX repo-relative path)"
                )
                continue

            if _lexically_escapes_repo_root(rel_parent, decoded):
                errors.append(
                    f"Relative link escapes repository root in {rel_md}:{lineno}: '{raw_target}'"
                )
                continue

            require_dir = (
                decoded.endswith("/")
                or decoded in (".", "..")
                or decoded.endswith("/.")
                or decoded.endswith("/..")
            )
            cache_key = (start_dir, decoded, require_dir)
            cached_link = link_resolution_cache.get(cache_key)
            if cached_link is not None:
                resolved, err_kind = cached_link
            else:
                resolved, err_kind = _resolve_repo_path_strict(
                    root_resolved,
                    root,
                    start_dir,
                    decoded,
                    require_dir=require_dir,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                )
                if err_kind != "symlink_budget":
                    link_resolution_cache[cache_key] = (resolved, err_kind)
            if err_kind == "symlink_budget":
                errors.append(
                    "Symlink expansion budget exceeded while validating docs relative links"
                )
                return
            if err_kind == "escape":
                errors.append(
                    f"Relative link escapes repository root in {rel_md}:{lineno}: '{raw_target}'"
                )
                continue
            if err_kind == "not_a_dir":
                errors.append(
                    f"Broken relative link in {rel_md}:{lineno}: '{raw_target}' -> target is not a directory"
                )
                continue
            if resolved is None:
                errors.append(
                    f"Broken relative link in {rel_md}:{lineno}: '{raw_target}' -> target not found"
                )
                continue


def run_all_checks(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    symlink_cache: dict[Path, tuple[Path | None, str | None, int]] = {}
    symlink_budget = [_DEFAULT_SYMLINK_BUDGET]
    check_root_maps(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_skills(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_adrs_and_rfcs(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_external_docs_index(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_crate_boundaries(root, errors)
    check_golden_fixtures(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_schema_fixtures(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    check_docs_relative_links(root, errors, symlink_cache=symlink_cache, symlink_budget=symlink_budget)
    return errors


def main() -> int:
    errors = run_all_checks(ROOT)
    if errors:
        print("ARCH FITNESS FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(
        "ARCH FITNESS PASSED (maps, 6 skills, RFC/ADR templates, external docs index, cargo metadata crate boundaries, golden JSON syntax, schema JSON syntax, docs relative links)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
