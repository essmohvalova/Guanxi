#!/usr/bin/env python3
"""Mechanical architecture fitness checks for Guanxi v3.1."""
from __future__ import annotations

from collections import deque
import json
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


def _read_safe_repo_markdown(
    root_resolved: Path,
    root: Path,
    md_path: Path,
    errors: list[str],
) -> str | None:
    """Resolve `md_path` strictly inside `root_resolved`, verify regular file, and read UTF-8."""
    rel_md = md_path.relative_to(root).as_posix()
    try:
        md_resolved = md_path.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, OSError) as exc:
        errors.append(f"Unreadable or broken markdown source {rel_md}: {exc}")
        return None
    if not md_resolved.is_relative_to(root_resolved):
        errors.append(f"Markdown source escapes repository root: {rel_md}")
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


def _strip_blockquote_prefix(line: str) -> tuple[int, str]:
    """Strip leading CommonMark blockquote markers (`>`), returning `(bq_depth, inner_line)`."""
    pos = 0
    depth = 0
    n = len(line)
    while True:
        spaces = 0
        while pos + spaces < n and spaces < 3 and line[pos + spaces] == " ":
            spaces += 1
        if pos + spaces < n and line[pos + spaces] == ">":
            depth += 1
            pos += spaces + 1
            if pos < n and line[pos] == " ":
                pos += 1
        else:
            break
    return depth, line[pos:]


_LIST_MARKER_RE = re.compile(r"^([ ]{0,3})([-+*]|\d{1,9}[.)])([ \t]+|$)")
_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")


_BLOCK_SEP = "\x1f"


def _mask_markdown_code_and_blocks(text: str) -> str:
    """Replace fenced/indented code blocks and (single/multiline) inline code spans with spaces,
    preserving exact newlines so 1-based line numbers remain intact for link extraction."""
    lines = text.splitlines()
    masked_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    fence_bq_depth = 0
    fence_min_indent = 0
    can_start_indented_code = True
    list_content_indent: int | None = None

    for raw_line in lines:
        bq_depth, inner = _strip_blockquote_prefix(raw_line)

        # CommonMark §5.1: leaving a blockquote implicitly closes any fenced code block opened inside it.
        if fence_char is not None and bq_depth < fence_bq_depth:
            fence_char = None
            fence_len = 0
            fence_bq_depth = 0
            fence_min_indent = 0

        if not inner.strip():
            masked_lines.append("")
            if fence_char is None:
                can_start_indented_code = True
            continue

        stripped = inner.lstrip(" ")
        indent = len(inner) - len(stripped)

        # Leaving a list container implicitly closes any fenced code block opened inside it.
        if fence_char is not None and fence_min_indent > 0 and indent < fence_min_indent:
            fence_char = None
            fence_len = 0
            fence_bq_depth = 0
            fence_min_indent = 0
            list_content_indent = None

        if fence_char is not None:
            rel_indent = indent - fence_min_indent
            if rel_indent <= 3 and stripped.startswith(fence_char * fence_len):
                rest = stripped.lstrip(fence_char)
                if not rest.strip():
                    fence_char = None
                    fence_len = 0
                    fence_bq_depth = 0
                    fence_min_indent = 0
                    can_start_indented_code = True
            masked_lines.append("")
            continue

        # Update list container tracking: indented continuation stays inside the list item;
        # a non-indented non-list line exits the list container.
        if list_content_indent is not None and indent < list_content_indent:
            list_content_indent = None

        list_match = _LIST_MARKER_RE.match(inner)
        if list_match:
            marker_end = list_match.end()
            list_content_indent = (
                marker_end
                if marker_end > len(list_match.group(1)) + len(list_match.group(2))
                else len(list_match.group(1)) + len(list_match.group(2)) + 1
            )
            masked_lines.append(_BLOCK_SEP + inner)
            can_start_indented_code = False
            continue

        fence_base = list_content_indent if list_content_indent is not None else 0
        if (indent - fence_base) <= 3 and (stripped.startswith("```") or stripped.startswith("~~~")):
            ch = stripped[0]
            run = 0
            while run < len(stripped) and stripped[run] == ch:
                run += 1
            # CommonMark §4.5: backtick code fence info strings cannot contain backticks.
            if run >= 3 and (ch != "`" or "`" not in stripped[run:]):
                fence_char = ch
                fence_len = run
                fence_bq_depth = bq_depth
                fence_min_indent = fence_base
                masked_lines.append("")
                can_start_indented_code = False
                continue

        # CommonMark §4.4: indented code block (4+ spaces relative to active container; cannot interrupt a paragraph).
        code_indent_threshold = (list_content_indent + 4) if list_content_indent is not None else 4
        if can_start_indented_code and (
            indent >= code_indent_threshold or (list_content_indent is None and inner.startswith("\t"))
        ):
            masked_lines.append("")
            can_start_indented_code = True
            continue

        is_heading = _ATX_HEADING_RE.match(inner) is not None
        if is_heading:
            masked_lines.append(_BLOCK_SEP + inner + _BLOCK_SEP)
        else:
            masked_lines.append(inner)
        # ATX headings do not form paragraphs, so an indented code block may immediately follow one.
        can_start_indented_code = is_heading

    # Mask single-line and multiline inline code spans (CommonMark §6.1) strictly within paragraph
    # boundaries (bounded by blank lines `\n\n` or block-boundary sentinels `_BLOCK_SEP`),
    # preserving '\n' characters.
    joined = "\n".join(masked_lines)
    out: list[str] = []
    i = 0
    n = len(joined)
    while i < n:
        if joined[i] == _BLOCK_SEP:
            i += 1
            continue
        if joined[i] == "\\" and i + 1 < n and joined[i + 1] in ("\\", "`"):
            out.append(joined[i : i + 2])
            i += 2
            continue
        if joined[i] != "`":
            out.append(joined[i])
            i += 1
            continue
        run_end = i
        while run_end < n and joined[run_end] == "`":
            run_end += 1
        tick_len = run_end - i

        para_end = joined.find("\n\n", run_end)
        sep_end = joined.find(_BLOCK_SEP, run_end)
        candidates = [c for c in (para_end, sep_end) if c != -1]
        limit = min(candidates) if candidates else n
        j = run_end
        closed_end = -1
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

        if closed_end != -1:
            for ch in joined[i:closed_end]:
                out.append("\n" if ch == "\n" else " ")
            i = closed_end
        else:
            out.append(joined[i:run_end])
            i = run_end

    return "".join(out)


def _has_matching_unescaped_open_bracket(text: str, close_idx: int) -> bool:
    """Return True if `]` at `close_idx` is unescaped and has a matching unescaped `[` before it."""
    bs = 0
    k = close_idx - 1
    while k >= 0 and text[k] == "\\":
        bs += 1
        k -= 1
    if bs % 2 == 1:
        return False

    depth = 0
    pos = close_idx - 1
    while pos >= 0:
        if text[pos] == "\n" and pos > 0 and text[pos - 1] == "\n":
            return False
        ch = text[pos]
        if ch in ("[", "]"):
            esc = 0
            p = pos - 1
            while p >= 0 and text[p] == "\\":
                esc += 1
                p -= 1
            if esc % 2 == 0:
                if ch == "]":
                    depth += 1
                elif depth == 0:
                    return True
                else:
                    depth -= 1
        pos -= 1
    return False


_REF_DEF_MULTILINE_RE = re.compile(
    r'(?m)^[ ]{0,3}\[[^\]]+\]:[ \t]*(?:\n[ \t]*)?(<[^>\n]+>|[^\s<>]+)'
    r'(?:[ \t]*(?:\n[ \t]*)?(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\((?:\\.|[^()\\])*\)))?[ \t]*$'
)


def _extract_markdown_link_targets_with_lines(masked: str) -> list[tuple[int, str]]:
    """Extract `(lineno, target)` pairs from CommonMark reference definitions and inline links,
    supporting multiline destinations and reference definitions."""
    results: list[tuple[int, str]] = []
    ref_spans: list[tuple[int, int]] = []

    for m in _REF_DEF_MULTILINE_RE.finditer(masked):
        ref_spans.append((m.start(), m.end()))
        raw = m.group(1).strip()
        if raw.startswith("<") and raw.endswith(">"):
            raw = raw[1:-1].strip()
        if raw:
            lineno = masked.count("\n", 0, m.start(1)) + 1
            results.append((lineno, raw))

    def _in_ref_span(offset: int) -> bool:
        return any(s <= offset < e for s, e in ref_spans)

    i = 0
    n = len(masked)
    while i < n:
        idx = masked.find("](", i)
        if idx == -1:
            break
        if _in_ref_span(idx) or not _has_matching_unescaped_open_bracket(masked, idx):
            i = idx + 2
            continue

        pos = idx + 2
        newlines_seen = 0
        while pos < n and masked[pos] in (" ", "\t", "\n"):
            if masked[pos] == "\n":
                newlines_seen += 1
                if newlines_seen > 1:
                    break
            pos += 1
        if pos >= n or newlines_seen > 1:
            i = idx + 2
            continue

        dest_start = pos
        if masked[pos] == "<":
            end_angle = masked.find(">", pos + 1)
            if end_angle == -1 or "\n" in masked[pos + 1 : end_angle]:
                i = pos + 1
                continue
            dest = masked[pos + 1 : end_angle].strip()
            close_pos = end_angle + 1
        else:
            depth = 0
            while pos < n:
                ch = masked[pos]
                if ch == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if ch in (" ", "\t", "\n"):
                    break
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth == 0:
                        break
                    depth -= 1
                pos += 1
            if depth != 0:
                i = idx + 2
                continue
            dest = masked[dest_start:pos].strip()
            close_pos = pos

        # Strictly validate optional CommonMark link title + whitespace before closing `)`.
        # Never swallow arbitrary malformed text across lines into a fake title.
        def _skip_opt_ws_and_one_nl(cursor: int) -> int | None:
            nl = 0
            while cursor < n and masked[cursor] in (" ", "\t", "\n"):
                if masked[cursor] == "\n":
                    nl += 1
                    if nl > 1:
                        return None
                cursor += 1
            return cursor

        after_dest = _skip_opt_ws_and_one_nl(close_pos)
        if after_dest is None or after_dest >= n:
            i = idx + 2
            continue

        if masked[after_dest] == ")":
            close_pos = after_dest
        elif after_dest > close_pos and masked[after_dest] in ('"', "'", "("):
            open_delim = masked[after_dest]
            close_delim = ")" if open_delim == "(" else open_delim
            tpos = after_dest + 1
            title_ok = False
            while tpos < n:
                if masked[tpos] == "\n" and tpos + 1 < n and masked[tpos + 1] == "\n":
                    break
                if masked[tpos] == "\\" and tpos + 1 < n:
                    tpos += 2
                    continue
                if masked[tpos] == close_delim:
                    tpos += 1
                    title_ok = True
                    break
                tpos += 1
            if not title_ok:
                i = idx + 2
                continue
            after_title = _skip_opt_ws_and_one_nl(tpos)
            if after_title is None or after_title >= n or masked[after_title] != ")":
                i = idx + 2
                continue
            close_pos = after_title
        else:
            i = idx + 2
            continue

        if dest:
            lineno = masked.count("\n", 0, dest_start) + 1
            results.append((lineno, dest))
        i = close_pos + 1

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

            # Validate intermediate directories before `..` explicitly so Windows path
            # normalization cannot silently collapse nonexistent segments like `no-dir/../../README.md`.
            cur = md_path.parent
            missing_intermediate = False
            for seg in decoded.split("/"):
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if not cur.is_dir():
                        missing_intermediate = True
                        break
                    cur = cur.parent
                else:
                    cur = cur / seg
            if missing_intermediate:
                errors.append(
                    f"Broken relative link in {rel_md}:{lineno}: '{raw_target}' -> target not found"
                )
                continue

            try:
                resolved = (md_path.parent / decoded).resolve(strict=True)
            except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError, OSError):
                errors.append(
                    f"Broken relative link in {rel_md}:{lineno}: '{raw_target}' -> target not found"
                )
                continue

            if not resolved.is_relative_to(root_resolved):
                errors.append(
                    f"Relative link escapes repository root in {rel_md}:{lineno}: '{raw_target}'"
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
