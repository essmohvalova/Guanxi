#!/usr/bin/env python3
"""Mechanical architecture fitness checks for Guanxi v3.1."""
from __future__ import annotations

from collections import deque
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


def _resolve_repo_path_strict(
    root_resolved: Path,
    root: Path,
    start_dir: Path,
    rel_posix: str,
    *,
    require_dir: bool = False,
) -> tuple[Path | None, str | None]:
    """Walk `rel_posix` component-by-component from `start_dir`, validating that every intermediate
    step and symlink target stays strictly within `root_resolved` (preventing escape-and-reentry)
    and enforcing `require_dir` for trailing directory syntax (`/` or `/.`)."""
    cur = start_dir
    queue: deque[str] = deque(seg for seg in rel_posix.split("/") if seg != "")
    symlinks_followed = 0
    max_symlinks = 40

    while queue:
        seg = queue.popleft()
        if seg == ".":
            if not cur.is_dir():
                return None, "broken"
            continue
        if seg == "..":
            if not cur.is_dir():
                return None, "broken"
            if cur == root_resolved:
                return None, "escape"
            cur = cur.parent
            if not cur.is_relative_to(root_resolved):
                return None, "escape"
            continue

        if not cur.is_dir():
            return None, "broken"
        candidate = cur / seg
        try:
            is_sym = candidate.is_symlink()
        except OSError:
            return None, "broken"

        if is_sym:
            symlinks_followed += 1
            if symlinks_followed > max_symlinks:
                return None, "broken"
            try:
                link_target = os.readlink(candidate)
            except OSError:
                return None, "broken"
            link_path = Path(link_target)
            if link_path.is_absolute():
                if link_path.is_relative_to(root_resolved):
                    rel_parts = [p for p in link_path.relative_to(root_resolved).parts if p not in ("", "/")]
                    cur = root_resolved
                    for part in reversed(rel_parts):
                        queue.appendleft(part)
                elif link_path.is_relative_to(root):
                    rel_parts = [p for p in link_path.relative_to(root).parts if p not in ("", "/")]
                    cur = root_resolved
                    for part in reversed(rel_parts):
                        queue.appendleft(part)
                else:
                    return None, "escape"
            else:
                rel_parts = [p for p in link_path.parts if p != ""]
                for part in reversed(rel_parts):
                    queue.appendleft(part)
        else:
            try:
                exists = candidate.exists()
            except OSError:
                return None, "broken"
            if not exists:
                return None, "broken"
            cur = candidate

    if not cur.is_relative_to(root_resolved):
        return None, "escape"
    if require_dir and not cur.is_dir():
        return None, "not_a_dir"
    try:
        resolved = cur.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError, OSError):
        return None, "broken"
    if not resolved.is_relative_to(root_resolved):
        return None, "escape"
    if require_dir and not resolved.is_dir():
        return None, "not_a_dir"
    return resolved, None


def _read_safe_repo_markdown(
    root_resolved: Path,
    root: Path,
    md_path: Path,
    errors: list[str],
) -> str | None:
    """Resolve `md_path` strictly inside `root_resolved` (component-by-component), verify regular
    file, and read UTF-8."""
    rel_md = md_path.relative_to(root).as_posix()
    md_resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        root_resolved,
        rel_md,
        require_dir=False,
    )
    if err_kind == "escape":
        errors.append(f"Markdown source escapes repository root: {rel_md}")
        return None
    if md_resolved is None:
        errors.append(f"Unreadable or broken markdown source {rel_md}")
        return None
    if not md_resolved.is_file():
        errors.append(f"Markdown source is not a regular file: {rel_md}")
        return None
    try:
        return md_resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"Failed to read markdown source {rel_md}: {exc}")
        return None


def check_root_maps(root: Path, errors: list[str]) -> None:
    root_resolved = root.resolve()
    limits = {"AGENTS.md": 110, "CLAUDE.md": 40, "GEMINI.md": 40}
    for rel, max_lines in limits.items():
        p = root / rel
        if not (p.exists() or p.is_symlink()):
            record_check(errors, False, f"Missing root navigation map: {rel}")
            continue
        txt = _read_safe_repo_markdown(root_resolved, root, p, errors)
        if txt is None:
            continue
        lines = txt.splitlines()
        record_check(errors, len(lines) <= max_lines, f"{rel} has {len(lines)} lines (limit <= {max_lines})")
        if rel != "AGENTS.md":
            record_check(errors, "AGENTS.md" in "\n".join(lines), f"{rel} must point to AGENTS.md")


def check_skills(root: Path, errors: list[str]) -> None:
    root_resolved = root.resolve()
    expected = {
        "guanxi-research-rfc",
        "guanxi-adr",
        "guanxi-implement-ralph",
        "guanxi-external-docs-ci",
        "guanxi-contract-sync",
        "guanxi-verify-ship",
    }
    skills_dir = root / ".agents" / "skills"
    record_check(errors, skills_dir.is_dir(), "Missing .agents/skills/ directory")
    if not skills_dir.is_dir():
        return
    found = {d.name for d in skills_dir.iterdir() if d.is_dir()}
    for name in sorted(expected):
        record_check(errors, name in found, f"Missing required shared skill: .agents/skills/{name}/SKILL.md")
    for d in sorted(skills_dir.iterdir()):
        if not d.is_dir():
            continue
        sm = d / "SKILL.md"
        if not (sm.exists() or sm.is_symlink()):
            record_check(errors, False, f"Skill directory {d.name} missing SKILL.md")
            continue
        rel = sm.relative_to(root).as_posix()
        txt = _read_safe_repo_markdown(root_resolved, root, sm, errors)
        if txt is None:
            continue
        record_check(errors, txt.startswith("---\n"), f"{rel} missing YAML frontmatter")
        record_check(errors, f"name: {d.name}" in txt, f"{rel} frontmatter name mismatch")
        record_check(errors, "description:" in txt, f"{rel} missing description in frontmatter")


def check_adrs_and_rfcs(root: Path, errors: list[str]) -> None:
    root_resolved = root.resolve()
    adr_dir = root / "docs" / "adrs"
    adr_readme_p = adr_dir / "README.md"
    adr_readme = (
        (_read_safe_repo_markdown(root_resolved, root, adr_readme_p, errors) or "")
        if adr_readme_p.exists() or adr_readme_p.is_symlink()
        else ""
    )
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
        txt = _read_safe_repo_markdown(root_resolved, root, p, errors)
        if txt is None:
            continue
        for sec in required_adr_sections:
            record_check(errors, sec in txt, f"{p.name} missing required section '{sec}'")

    rfc_dir = root / "docs" / "rfcs"
    rfc_readme_p = rfc_dir / "README.md"
    rfc_readme = (
        (_read_safe_repo_markdown(root_resolved, root, rfc_readme_p, errors) or "")
        if rfc_readme_p.exists() or rfc_readme_p.is_symlink()
        else ""
    )
    record_check(errors, bool(rfc_readme), "Missing docs/rfcs/README.md")
    rfc_files = sorted(p for p in rfc_dir.glob("RFC-*.md"))
    record_check(errors, len(rfc_files) >= 1, "Expected >= 1 RFC in docs/rfcs/")
    for p in rfc_files:
        record_check(errors, re.match(r"^RFC-\d{4}-[a-z0-9.-]+\.md$", p.name) is not None, f"Bad RFC filename: {p.name}")
        record_check(errors, p.name in rfc_readme, f"{p.name} is not indexed in docs/rfcs/README.md")
        _read_safe_repo_markdown(root_resolved, root, p, errors)


def check_external_docs_index(root: Path, errors: list[str]) -> None:
    root_resolved = root.resolve()
    ext_dir = root / "docs" / "external"
    readme_p = ext_dir / "README.md"
    if not (readme_p.exists() or readme_p.is_symlink()):
        record_check(errors, False, "Missing docs/external/README.md")
        return
    readme = _read_safe_repo_markdown(root_resolved, root, readme_p, errors)
    if readme is None:
        return
    cards = sorted(p for p in ext_dir.glob("*.md") if p.name != "README.md")
    record_check(errors, len(cards) >= 1, "docs/external/ must contain external tool cards")
    for card in cards:
        record_check(errors, card.name in readme, f"External doc card docs/external/{card.name} is not listed in docs/external/README.md")
        _read_safe_repo_markdown(root_resolved, root, card, errors)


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


def check_golden_fixtures(root: Path, errors: list[str]) -> None:
    gdir = root / "fixtures" / "golden"
    record_check(errors, gdir.is_dir(), "Missing fixtures/golden/")
    if not gdir.is_dir():
        return
    files = list(gdir.glob("*.json"))
    record_check(errors, len(files) >= 1, "Expected >= 1 golden JSON fixture in fixtures/golden/")
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        try:
            json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            record_check(errors, False, f"Invalid JSON in {rel}: {exc}")


def check_schema_fixtures(root: Path, errors: list[str]) -> None:
    sdir = root / "fixtures" / "schema"
    record_check(errors, sdir.is_dir(), "Missing fixtures/schema/")
    if not sdir.is_dir():
        return
    files = sorted(sdir.glob("*.json"))
    record_check(errors, len(files) >= 1, "Expected >= 1 JSON Schema file in fixtures/schema/")
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            record_check(errors, False, f"Invalid JSON in {rel}: {exc}")
            continue
        record_check(
            errors,
            isinstance(data, dict),
            f"Expected JSON object in schema file {rel}",
        )


_LIST_MARKER_RE = re.compile(r"^([ ]{0,3})([-+*]|\d{1,9}[.)])(?:([ \t]+)|$)")
_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_THEMATIC_BREAK_RE = re.compile(r"^[ ]{0,3}(?:(\*[ \t]*){3,}|(-[ \t]*){3,}|(_[ \t]*){3,})$")
_BLOCK_SEP = "\x1f"


def _consume_indent_cols(rem: str, req_cols: int, start_col: int = 0) -> tuple[str, int] | None:
    """Consume `req_cols` leading indentation columns (4-space tab stops) from `rem`.
    Returns `(remaining_text, new_col)` or `None` if fewer than `req_cols` columns are available."""
    pos = 0
    col = start_col
    target = start_col + req_cols
    n = len(rem)
    while pos < n and col < target:
        ch = rem[pos]
        if ch == " ":
            col += 1
            pos += 1
        elif ch == "\t":
            tab_w = 4 - (col % 4)
            if col + tab_w > target:
                leftover = (col + tab_w) - target
                return (" " * leftover) + rem[pos + 1 :], target
            col += tab_w
            pos += 1
        else:
            return None
    if col < target:
        return None
    return rem[pos:], col


def _consume_blockquote_marker(rem: str, col: int = 0) -> tuple[str, int] | None:
    """Consume 0..3 leading spaces + `>` + optional single space (or 1 col of a tab)."""
    pos = 0
    spaces = 0
    n = len(rem)
    while pos < n and spaces < 3 and rem[pos] == " ":
        pos += 1
        spaces += 1
        col += 1
    if pos >= n or rem[pos] != ">":
        return None
    pos += 1
    col += 1
    if pos < n:
        if rem[pos] == " ":
            pos += 1
            col += 1
        elif rem[pos] == "\t":
            tab_w = 4 - (col % 4)
            leftover = tab_w - 1
            return (" " * leftover) + rem[pos + 1 :], col + 1
    return rem[pos:], col


def _leading_indent_cols(rem: str, start_col: int = 0) -> tuple[int, str]:
    """Return `(indent_cols, lstripped_text)` counting 4-space tab stops."""
    pos = 0
    col = start_col
    n = len(rem)
    while pos < n and rem[pos] in (" ", "\t"):
        if rem[pos] == " ":
            col += 1
        else:
            col += 4 - (col % 4)
        pos += 1
    return col - start_col, rem[pos:]


def _mask_markdown_code_and_blocks(text: str) -> str:
    """Replace fenced/indented code blocks and (single/multiline) inline code spans with spaces
    while preserving exact newlines and `_BLOCK_SEP` block boundaries for O(n) link extraction."""
    sanitized = text.replace(_BLOCK_SEP, " ")
    lines = sanitized.splitlines()
    masked_lines: list[str] = []
    containers: list[tuple[str, int]] = []
    fence_char: str | None = None
    fence_len = 0
    fence_owner_depth = 0
    can_start_indented_code = True

    for raw_line in lines:
        rem = raw_line
        col = 0
        matched = 0

        while matched < len(containers):
            kind, req = containers[matched]
            if kind == "bq":
                bq_res = _consume_blockquote_marker(rem, col)
                if bq_res is None:
                    break
                rem, col = bq_res
                matched += 1
            else:
                if not rem.strip():
                    matched += 1
                    continue
                ind_res = _consume_indent_cols(rem, req, col)
                if ind_res is None:
                    break
                rem, col = ind_res
                matched += 1

        # Active fenced code block check BEFORE peeling any new container prefixes so lines like
        # ``> ``` `` inside a top-level fence cannot close it prematurely.
        if fence_char is not None:
            if matched < fence_owner_depth:
                fence_char = None
                fence_len = 0
                fence_owner_depth = 0
                containers = containers[:matched]
            else:
                if rem.strip():
                    indent_cols, stripped = _leading_indent_cols(rem, col)
                    if indent_cols <= 3 and stripped.startswith(fence_char * fence_len):
                        if not stripped.lstrip(fence_char).strip():
                            fence_char = None
                            fence_len = 0
                            fence_owner_depth = 0
                            can_start_indented_code = True
                masked_lines.append(_BLOCK_SEP)
                continue

        if matched < len(containers):
            containers = containers[:matched]

        if not rem.strip():
            masked_lines.append("")
            can_start_indented_code = True
            continue

        # Peel new container prefixes (`>` and list markers) on the current line.
        new_container_opened = False
        while rem.strip():
            if _THEMATIC_BREAK_RE.match(rem):
                break
            bq_res = _consume_blockquote_marker(rem, col)
            if bq_res is not None:
                rem, col = bq_res
                containers.append(("bq", 0))
                new_container_opened = True
                can_start_indented_code = True
                continue
            list_match = _LIST_MARKER_RE.match(rem)
            if list_match is not None:
                lead = list_match.group(1)
                marker = list_match.group(2)
                ws = list_match.group(3) or ""
                marker_width = len(lead) + len(marker)
                after_marker_col = col + marker_width
                after_ws = rem[list_match.end() :]
                if not after_ws.strip():
                    content_indent = marker_width + 1
                    rem = ""
                    col = after_marker_col + 1
                else:
                    ws_cols = 0
                    c = after_marker_col
                    for wch in ws:
                        if wch == " ":
                            ws_cols += 1
                            c += 1
                        else:
                            tw = 4 - (c % 4)
                            ws_cols += tw
                            c += tw
                    if ws_cols <= 4:
                        content_indent = marker_width + ws_cols
                        rem = after_ws
                        col = c
                    else:
                        content_indent = marker_width + 1
                        extra = ws_cols - 1
                        rem = (" " * extra) + after_ws
                        col = after_marker_col + 1
                containers.append(("list", content_indent))
                new_container_opened = True
                can_start_indented_code = True
                continue
            break

        if not rem.strip():
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            continue

        if _THEMATIC_BREAK_RE.match(rem):
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            continue

        indent_cols, stripped = _leading_indent_cols(rem, col)

        # CommonMark §4.5: fenced code block (including right after a list marker like `- ~~~`).
        if indent_cols <= 3 and (stripped.startswith("```") or stripped.startswith("~~~")):
            ch = stripped[0]
            run = 0
            while run < len(stripped) and stripped[run] == ch:
                run += 1
            if run >= 3 and (ch != "`" or "`" not in stripped[run:]):
                fence_char = ch
                fence_len = run
                fence_owner_depth = len(containers)
                masked_lines.append(_BLOCK_SEP)
                can_start_indented_code = False
                continue

        # CommonMark §4.4: indented code block (4+ columns relative to active container;
        # cannot interrupt a paragraph).
        if can_start_indented_code and indent_cols >= 4:
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            continue

        is_heading = _ATX_HEADING_RE.match(rem) is not None
        if is_heading:
            masked_lines.append(_BLOCK_SEP + rem + _BLOCK_SEP)
        elif new_container_opened:
            masked_lines.append(_BLOCK_SEP + rem)
        else:
            masked_lines.append(rem)
        can_start_indented_code = is_heading

    # O(n) single-line and multiline inline code span masking (CommonMark §6.1) strictly within
    # paragraph/block boundaries (`\n\n` or `_BLOCK_SEP`), preserving `\n` and `_BLOCK_SEP`.
    joined = "\n".join(masked_lines)
    out: list[str] = []
    i = 0
    n = len(joined)
    cur_para_limit = -1
    unmatched_tick_end: dict[int, int] = {}

    while i < n:
        ch = joined[i]
        if ch == _BLOCK_SEP:
            out.append(_BLOCK_SEP)
            i += 1
            continue
        if ch == "\\" and i + 1 < n and joined[i + 1] in ("\\", "`"):
            out.append(joined[i : i + 2])
            i += 2
            continue
        if ch != "`":
            out.append(ch)
            i += 1
            continue

        run_end = i
        while run_end < n and joined[run_end] == "`":
            run_end += 1
        tick_len = run_end - i

        if run_end >= cur_para_limit:
            para_end = joined.find("\n\n", run_end)
            sep_end = joined.find(_BLOCK_SEP, run_end)
            candidates = [c for c in (para_end, sep_end) if c != -1]
            cur_para_limit = min(candidates) if candidates else n
        limit = cur_para_limit

        closed_end = -1
        if unmatched_tick_end.get(tick_len, -1) < limit:
            j = run_end
            while j < limit:
                if joined[j] == "`":
                    close_end = j
                    while close_end < limit and joined[close_end] == "`":
                        close_end += 1
                    if close_end - j == tick_len:
                        closed_end = close_end
                        break
                    j = close_end
                else:
                    j += 1
            if closed_end == -1:
                unmatched_tick_end[tick_len] = limit

        if closed_end != -1:
            for c in joined[i:closed_end]:
                out.append("\n" if c == "\n" else " ")
            i = closed_end
        else:
            out.append(joined[i:run_end])
            i = run_end

    return "".join(out)


_MAX_LINK_PAREN_DEPTH = 32


def _parse_link_destination(
    text: str,
    pos: int,
    n: int,
    no_angle_until: int,
) -> tuple[str | None, int, int]:
    """Parse a CommonMark link destination at `pos`.
    Returns `(dest_or_none, next_pos, updated_no_angle_until)`."""
    if pos >= n or text[pos] == _BLOCK_SEP:
        return None, pos, no_angle_until

    if text[pos] == "<":
        if pos < no_angle_until:
            return None, pos, no_angle_until
        cur = pos + 1
        while cur < n:
            ch = text[cur]
            if ch in ("\n", _BLOCK_SEP, "<"):
                line_end = text.find("\n", pos + 1)
                sep_end = text.find(_BLOCK_SEP, pos + 1)
                cands = [c for c in (line_end, sep_end) if c != -1]
                return None, pos, max(no_angle_until, min(cands) if cands else n)
            if ch == "\\" and cur + 1 < n and text[cur + 1] not in ("\n", _BLOCK_SEP):
                cur += 2
                continue
            if ch == ">":
                return text[pos + 1 : cur].strip(), cur + 1, no_angle_until
            cur += 1
        return None, pos, n

    start = pos
    depth = 0
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n and text[pos + 1] not in ("\n", _BLOCK_SEP):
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


def _is_blank_line_ahead(text: str, nl_pos: int, n: int) -> bool:
    """Return True if the line immediately following `nl_pos` (where `text[nl_pos] == '\\n'`) is blank."""
    p = nl_pos + 1
    while p < n and text[p] in (" ", "\t"):
        p += 1
    return p >= n or text[p] in ("\n", _BLOCK_SEP)


def _parse_ref_defs(masked: str) -> tuple[list[tuple[int, str]], list[tuple[int, int]]]:
    """Linear-time CommonMark link reference definition parser.
    Supports container-prefixed (`_BLOCK_SEP`) definitions, forbids blank lines inside labels and
    titles, and never swallows unrelated links into invalid multiline titles."""
    results: list[tuple[int, str]] = []
    ref_spans: list[tuple[int, int]] = []
    n = len(masked)
    pos = 0
    lineno = 1

    while pos < n:
        line_start = pos
        line_no = lineno
        p = pos
        while p < n and masked[p] == _BLOCK_SEP:
            p += 1
        spaces = 0
        while p < n and spaces < 3 and masked[p] == " ":
            p += 1
            spaces += 1

        if p < n and masked[p] == "[":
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
                    if dest:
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
                            dest_lineno = line_no + masked.count("\n", line_start, dest_start)
                            results.append((dest_lineno, dest))
                            ref_spans.append((line_start, span_end))
                            next_nl = masked.find("\n", span_end)
                            next_pos = (next_nl + 1) if next_nl != -1 else n
                            lineno += masked.count("\n", pos, next_pos)
                            pos = next_pos
                            continue

        next_nl = masked.find("\n", pos)
        if next_nl == -1:
            break
        lineno += 1
        pos = next_nl + 1

    return results, ref_spans


def _extract_markdown_link_targets_with_lines(masked: str) -> list[tuple[int, str]]:
    """Extract `(lineno, target)` pairs from CommonMark reference definitions and inline links
    in strict O(n) time, supporting multiline destinations and container-scoped definitions."""
    results, ref_spans = _parse_ref_defs(masked)
    n = len(masked)
    i = 0
    lineno = 1
    ref_idx = 0
    num_refs = len(ref_spans)
    open_brackets: list[int] = []
    no_angle_until = -1
    cur_para_limit = -1
    unmatched_title_end: dict[str, int] = {}

    def _skip_opt_ws_and_one_nl(cursor: int) -> int | None:
        nl = 0
        while cursor < n and masked[cursor] in (" ", "\t", "\n"):
            if masked[cursor] == "\n":
                nl += 1
                if nl > 1 or _is_blank_line_ahead(masked, cursor, n):
                    return None
            cursor += 1
        if cursor < n and masked[cursor] == _BLOCK_SEP:
            return None
        return cursor

    while i < n:
        while ref_idx < num_refs and ref_spans[ref_idx][1] <= i:
            ref_idx += 1
        if ref_idx < num_refs and ref_spans[ref_idx][0] <= i < ref_spans[ref_idx][1]:
            ref_end = ref_spans[ref_idx][1]
            lineno += masked.count("\n", i, ref_end)
            i = ref_end
            open_brackets.clear()
            ref_idx += 1
            continue

        ch = masked[i]
        if ch == _BLOCK_SEP:
            open_brackets.clear()
            i += 1
            continue
        if ch == "\n":
            lineno += 1
            if _is_blank_line_ahead(masked, i, n):
                open_brackets.clear()
            i += 1
            continue
        if ch == "\\" and i + 1 < n and masked[i + 1] not in ("\n", _BLOCK_SEP):
            i += 2
            continue
        if ch == "[":
            open_brackets.append(i)
            i += 1
            continue
        if ch == "]":
            if not open_brackets:
                i += 1
                continue
            open_brackets.pop()
            if i + 1 >= n or masked[i + 1] != "(":
                i += 1
                continue

            dest_start = _skip_opt_ws_and_one_nl(i + 2)
            if dest_start is None or dest_start >= n:
                i += 2
                continue

            dest, after_dest, no_angle_until = _parse_link_destination(
                masked, dest_start, n, no_angle_until
            )
            if dest is None:
                i += 2
                continue

            after_ws = _skip_opt_ws_and_one_nl(after_dest)
            if after_ws is None or after_ws >= n:
                i += 2
                continue

            close_pos = -1
            if masked[after_ws] == ")":
                close_pos = after_ws
            elif after_ws > after_dest and masked[after_ws] in ('"', "'", "("):
                open_delim = masked[after_ws]
                close_delim = ")" if open_delim == "(" else open_delim
                if after_ws >= cur_para_limit:
                    p_end = masked.find("\n\n", after_ws)
                    s_end = masked.find(_BLOCK_SEP, after_ws)
                    cands = [c for c in (p_end, s_end) if c != -1]
                    cur_para_limit = min(cands) if cands else n
                para_limit = cur_para_limit
                if unmatched_title_end.get(close_delim, -1) < para_limit:
                    tpos = after_ws + 1
                    title_ok = False
                    while tpos < para_limit:
                        tch = masked[tpos]
                        if tch == _BLOCK_SEP:
                            break
                        if tch == "\n" and _is_blank_line_ahead(masked, tpos, n):
                            break
                        if tch == "\\" and tpos + 1 < para_limit and masked[tpos + 1] not in ("\n", _BLOCK_SEP):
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
                        if after_title is not None and after_title < n and masked[after_title] == ")":
                            close_pos = after_title
                    elif tpos >= para_limit:
                        unmatched_title_end[close_delim] = para_limit

            if close_pos == -1:
                i += 2
                continue

            if dest:
                dest_lineno = lineno + masked.count("\n", i, dest_start)
                results.append((dest_lineno, dest))
            next_i = close_pos + 1
            lineno += masked.count("\n", i, next_i)
            i = next_i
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


def check_docs_relative_links(root: Path, errors: list[str]) -> None:
    """Verify all relative markdown links in docs/**/*.md resolve inside the repository root."""
    docs_dir = root / "docs"
    record_check(errors, docs_dir.is_dir(), "Missing docs/ directory")
    if not docs_dir.is_dir():
        return

    root_resolved = root.resolve()
    md_files = sorted(docs_dir.rglob("*.md"))
    record_check(errors, len(md_files) >= 1, "Expected >= 1 markdown file under docs/")

    for md_path in md_files:
        rel_md = md_path.relative_to(root).as_posix()
        content = _read_safe_repo_markdown(root_resolved, root, md_path, errors)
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
            )
            if start_dir is None:
                errors.append(
                    f"Markdown source parent invalid ({parent_err}) for {rel_md}"
                )
                continue

        masked = _mask_markdown_code_and_blocks(content)
        for lineno, raw_target in _extract_markdown_link_targets_with_lines(masked):
            lower = raw_target.lower()
            if (
                lower.startswith(("http://", "https://", "mailto:"))
                or raw_target.startswith("#")
            ):
                continue

            path_part = raw_target.split("#", 1)[0].split("?", 1)[0]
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
            resolved, err_kind = _resolve_repo_path_strict(
                root_resolved,
                root,
                start_dir,
                decoded,
                require_dir=require_dir,
            )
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
    check_root_maps(root, errors)
    check_skills(root, errors)
    check_adrs_and_rfcs(root, errors)
    check_external_docs_index(root, errors)
    check_crate_boundaries(root, errors)
    check_golden_fixtures(root, errors)
    check_schema_fixtures(root, errors)
    check_docs_relative_links(root, errors)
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
