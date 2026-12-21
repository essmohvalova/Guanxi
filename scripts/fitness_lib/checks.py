"""High-level structural fitness checks for Guanxi (maps, skills, ADR/RFC, external docs, fixtures, contract-ts)."""
from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import re
import string
from typing import Callable
from urllib.parse import unquote

from .crate_boundaries import check_crate_boundaries
from .markdown_links import (
    _extract_markdown_link_targets_with_lines,
    _mask_markdown_code_and_blocks,
    _split_commonmark_lines,
    _unescape_commonmark_destination,
    check_docs_relative_links,
    check_non_docs_relative_links,
)
from .paths import (
    DEFAULT_SYMLINK_BUDGET,
    DirEntriesCache,
    ResolveFn,
    SymlinkCache,
    _call_resolver,
    _read_safe_repo_markdown,
    _read_safe_repo_text,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    _safe_exists_or_symlink,
    _safe_glob,
    _safe_is_file,
    _safe_is_symlink,
    _safe_iterdir,
    record_check,
)

REQUIRED_SKILLS: frozenset[str] = frozenset(
    {
        "guanxi-research-rfc",
        "guanxi-adr",
        "guanxi-implement-ralph",
        "guanxi-external-docs-ci",
        "guanxi-contract-sync",
        "guanxi-verify-ship",
    }
)

REQUIRED_ADR_SECTIONS: tuple[str, ...] = (
    "## Context",
    "## Decision",
    "## Rejected Alternatives",
    "## Risks and Rollback",
    "## Acceptance Criteria",
    "## Independent Subagent Review",
)

REQUIRED_RFC_SECTIONS: tuple[str, ...] = (
    "## Context",
    "## Sources and Analogs",
    "## Proposed Design & Contract Impact",
    "## Calculations, Constraints & Risks",
    "## Success Criteria",
    "## Independent Critic Review",
)


_COMMONMARK_ASCII_PUNCT: frozenset[str] = frozenset(string.punctuation)


def _parse_yaml_scalar_value(raw: str) -> tuple[str, bool] | None:
    """Strip inline `# ...` comments outside quotes and reject unclosed quotes or trailing garbage.
    Returns `(value, was_quoted)` or `None` on malformed scalar syntax."""
    v = raw.lstrip(" \t")
    if not v or v.startswith("#"):
        return "", False
    if v[0] == "'":
        i = 1
        out: list[str] = []
        n = len(v)
        while i < n:
            if v[i] == "'":
                if i + 1 < n and v[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                tail = v[i + 1 :]
                if not tail.strip(" \t") or (tail[0] in (" ", "\t") and tail.lstrip(" \t").startswith("#")):
                    return "".join(out).strip(), True
                return None
            out.append(v[i])
            i += 1
        return None
    if v[0] == '"':
        i = 1
        out = []
        n = len(v)
        while i < n:
            ch = v[i]
            if ch == "\\":
                if i + 1 >= n:
                    return None
                out.append(v[i + 1])
                i += 2
                continue
            if ch == '"':
                tail = v[i + 1 :]
                if not tail.strip(" \t") or (tail[0] in (" ", "\t") and tail.lstrip(" \t").startswith("#")):
                    return "".join(out).strip(), True
                return None
            out.append(ch)
            i += 1
        return None
    # Unquoted scalar: strip `# ...` only when preceded by whitespace (YAML §6.1).
    for idx, ch in enumerate(v):
        if ch == "#" and idx > 0 and v[idx - 1] in (" ", "\t"):
            return v[:idx].strip(), False
    return v.strip(), False


def _parse_skill_frontmatter(text: str) -> dict[str, str] | None:
    """Parse YAML frontmatter strictly between line 1 `---` and closing `---` (LF or CRLF).
    Fails closed (returns None) on missing delimiters, malformed lines, duplicate keys, or unclosed quotes."""
    lines = _split_commonmark_lines(text)
    if not lines or lines[0] != "---":
        return None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx] == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None

    fields: dict[str, str] = {}
    idx = 1
    while idx < end_idx:
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        m = re.match(r"^([A-Za-z0-9_-]+):(.*)$", line)
        if m is None:
            return None
        key = m.group(1)
        if key in fields:
            return None
        parsed = _parse_yaml_scalar_value(m.group(2))
        if parsed is None:
            return None
        raw_val, was_quoted = parsed
        if not was_quoted and raw_val in ("|", ">", "|-", ">-", "|+", ">+"):
            block_parts: list[str] = []
            j = idx + 1
            while j < end_idx and (lines[j].startswith((" ", "\t")) or not lines[j].strip()):
                if lines[j].strip():
                    block_parts.append(lines[j].strip())
                j += 1
            fields[key] = " ".join(block_parts)
            idx = j
            continue
        fields[key] = raw_val
        idx += 1
    return fields


def _index_backtick_runs(line: str, start: int = 0) -> dict[int, deque[int]]:
    """Index contiguous backtick runs in `line[start:]` by run length -> sorted start offsets."""
    runs: dict[int, deque[int]] = {}
    n = len(line)
    i = start
    while i < n:
        pos = line.find("`", i)
        if pos == -1:
            break
        end = pos + 1
        while end < n and line[end] == "`":
            end += 1
        runs.setdefault(end - pos, deque()).append(pos)
        i = end
    return runs


def _strip_html_comments_for_headings(line: str, in_comment: bool) -> tuple[str, bool]:
    """Mask HTML comments (`<!-- ... -->`, including multiline and abrupt `<!-->`/`<!--->`) on a line.
    Skips backtick code spans in O(1) amortized time using pre-indexed runs so inline code `` `<!--` `` does not leak."""
    out: list[str] = []
    i = 0
    n = len(line)
    backtick_runs: dict[int, deque[int]] | None = None
    while i < n:
        if in_comment:
            close_idx = line.find("-->", i)
            if close_idx == -1:
                return "".join(out), True
            out.append(" ")
            i = close_idx + 3
            in_comment = False
            continue
        if line[i] == "\\" and i + 1 < n and line[i + 1] in _COMMONMARK_ASCII_PUNCT:
            out.append(line[i : i + 2])
            i += 2
            continue
        if line[i] == "`":
            tick_end = i
            while tick_end < n and line[tick_end] == "`":
                tick_end += 1
            if backtick_runs is None:
                backtick_runs = _index_backtick_runs(line, i)
            tick_len = tick_end - i
            bucket = backtick_runs.get(tick_len)
            close_start = -1
            if bucket is not None:
                while bucket and bucket[0] < tick_end:
                    bucket.popleft()
                if bucket:
                    close_start = bucket.popleft()
            if close_start != -1:
                after = close_start + tick_len
                out.append(line[i:after])
                i = after
                continue
            out.append(line[i:tick_end])
            i = tick_end
            continue
        if line.startswith("<!--", i):
            if line.startswith("<!--->", i):
                out.append(" ")
                i += 6
                continue
            if line.startswith("<!-->", i):
                out.append(" ")
                i += 5
                continue
            close_idx = line.find("-->", i + 4)
            if close_idx == -1:
                return "".join(out), True
            out.append(" ")
            i = close_idx + 3
            continue
        out.append(line[i])
        i += 1
    return "".join(out), False


def _extract_h2_headings_outside_fences(text: str) -> set[str]:
    """Return exact `## ...` heading lines occurring strictly outside fenced code blocks and HTML comments."""
    headings: set[str] = set()
    fence_char: str | None = None
    fence_len = 0
    in_html_comment = False
    for line in _split_commonmark_lines(text):
        stripped = line.lstrip(" ")
        leading_spaces = len(line) - len(stripped)
        if fence_char is not None:
            if leading_spaces <= 3 and stripped.startswith(fence_char):
                k = 0
                while k < len(stripped) and stripped[k] == fence_char:
                    k += 1
                if k >= fence_len and stripped[k:].strip(" \t") == "":
                    fence_char = None
                    fence_len = 0
            continue
        if not in_html_comment and leading_spaces <= 3 and stripped and stripped[0] in ("`", "~"):
            fch = stripped[0]
            k = 0
            while k < len(stripped) and stripped[k] == fch:
                k += 1
            if k >= 3 and (fch != "`" or "`" not in stripped[k:]):
                fence_char = fch
                fence_len = k
                continue
        cleaned, in_html_comment = _strip_html_comments_for_headings(line, in_html_comment)
        if cleaned.startswith("## ") and cleaned.rstrip(" \t") == cleaned:
            headings.add(cleaned)
    return headings


def _extract_same_dir_md_links(readme_text: str) -> set[str]:
    """Extract normalized filenames from markdown links targeting `*.md` files directly in the same directory."""
    masked = _mask_markdown_code_and_blocks(readme_text)
    targets: set[str] = set()
    for _lineno, raw_target in _extract_markdown_link_targets_with_lines(masked):
        unescaped = _unescape_commonmark_destination(raw_target)
        lower = unescaped.lower()
        if lower.startswith(("http://", "https://", "mailto:", "file:")) or unescaped.startswith("#"):
            continue
        path_part = unescaped.split("#", 1)[0].split("?", 1)[0]
        if not path_part:
            continue
        decoded = unquote(path_part)
        if decoded.startswith("./"):
            decoded = decoded[2:]
        if "/" in decoded or "\\" in decoded or decoded in ("", ".", ".."):
            continue
        if decoded.lower().endswith(".md") and decoded != "README.md":
            targets.add(decoded)
    return targets


def _read_index_readme(
    root_resolved: Path,
    root: Path,
    directory: Path,
    errors: list[str],
    *,
    rel_label: str,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    resolve_fn: ResolveFn,
) -> str | None:
    readme_p = directory / "README.md"
    exists_or_sym = _safe_exists_or_symlink(readme_p)
    if exists_or_sym is None:
        errors.append(f"Unreadable {rel_label}")
        return None
    if not exists_or_sym:
        record_check(errors, False, f"Missing {rel_label}")
        return None
    content = _read_safe_repo_markdown(
        root_resolved,
        root,
        readme_p,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
    )
    if symlink_budget[0] < 0 or content is None:
        return None
    if not content:
        record_check(errors, False, f"Empty {rel_label}")
        return None
    return content


def _check_json_fixture_dir(
    root: Path,
    rel_dir: str,
    errors: list[str],
    *,
    empty_msg: str,
    missing_msg: str,
    require_object: bool = False,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    fdir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        rel_dir,
        errors,
        missing_msg,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if fdir is None or symlink_budget[0] < 0:
        return
    json_files: list[Path] = []
    pending_dirs: list[Path] = [fdir]
    is_root_dir = True
    while pending_dirs:
        cur_dir = pending_dirs.pop(0)
        rel_cur = cur_dir.relative_to(root).as_posix()
        cur_entries = _safe_glob(cur_dir, "*", errors, f"{rel_cur}/")
        if cur_entries is None:
            if is_root_dir:
                return
            continue
        is_root_dir = False
        for entry in cur_entries:
            rel_entry = entry.relative_to(root).as_posix()
            is_sym = _safe_is_symlink(entry)
            if is_sym is None:
                errors.append(f"Unreadable entry in {rel_dir}/: {rel_entry}")
                continue
            if is_sym:
                # Route symlinked *.json entries through _read_safe_repo_text so escape detection,
                # symlink_cache memoization, and cumulative symlink_budget apply uniformly.
                if entry.name.lower().endswith(".json"):
                    json_files.append(entry)
                else:
                    errors.append(f"Forbidden symlinked entry in {rel_dir}/: {rel_entry}")
                continue
            if not _safe_is_file(entry):
                try:
                    is_dir = entry.is_dir()
                except OSError:
                    is_dir = False
                if is_dir:
                    errors.append(f"Unexpected subdirectory in {rel_dir}/: {rel_entry}")
                    pending_dirs.append(entry)
                else:
                    errors.append(f"Unexpected non-regular entry in {rel_dir}/: {rel_entry}")
                continue
            if entry.name.lower().endswith(".json"):
                json_files.append(entry)

    record_check(errors, len(json_files) >= 1, empty_msg)
    for fp in sorted(json_files):
        rel = fp.relative_to(root).as_posix()
        txt = _read_safe_repo_text(
            root_resolved,
            root,
            fp,
            errors,
            kind_label="JSON fixture",
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolver,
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
        if require_object:
            record_check(errors, isinstance(data, dict), f"Expected JSON object in schema file {rel}")


def check_root_maps(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    limits = {"AGENTS.md": 110, "CLAUDE.md": 40, "GEMINI.md": 40}
    for rel, max_lines in limits.items():
        p = root / rel
        exists_or_sym = _safe_exists_or_symlink(p)
        if exists_or_sym is None:
            record_check(errors, False, f"Unreadable root navigation map: {rel}")
            continue
        if not exists_or_sym:
            record_check(errors, False, f"Missing root navigation map: {rel}")
            continue
        txt = _read_safe_repo_markdown(
            root_resolved,
            root,
            p,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolver,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        lines = _split_commonmark_lines(txt)
        record_check(errors, len(lines) <= max_lines, f"{rel} has {len(lines)} lines (limit <= {max_lines})")
        if rel != "AGENTS.md":
            record_check(errors, "AGENTS.md" in "\n".join(lines), f"{rel} must point to AGENTS.md")


def check_skills(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    skills_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        ".agents/skills",
        errors,
        "Missing .agents/skills/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if skills_dir is None or symlink_budget[0] < 0:
        return
    entries = _safe_iterdir(skills_dir, errors, ".agents/skills/")
    if entries is None:
        return
    valid_skill_dirs: list[Path] = []
    for d in entries:
        rel_d = d.relative_to(root).as_posix()
        resolved_d, err_kind = _call_resolver(
            resolver,
            root_resolved,
            root,
            root_resolved,
            rel_d,
            require_dir=True,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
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
    for name in sorted(REQUIRED_SKILLS):
        record_check(errors, name in found, f"Missing required shared skill: .agents/skills/{name}/SKILL.md")
    for d in valid_skill_dirs:
        sm = d / "SKILL.md"
        sm_exists = _safe_exists_or_symlink(sm)
        if sm_exists is None:
            record_check(errors, False, f"Unreadable SKILL.md in skill directory {d.name}")
            continue
        if not sm_exists:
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
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolver,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        fm = _parse_skill_frontmatter(txt)
        if fm is None:
            record_check(errors, False, f"{rel} missing valid YAML frontmatter delimited by ---")
            continue
        record_check(errors, fm.get("name") == d.name, f"{rel} frontmatter name mismatch (expected '{d.name}', got {fm.get('name')!r})")
        record_check(errors, bool(fm.get("description", "").strip()), f"{rel} missing non-empty description in frontmatter")


def _check_doc_collection(
    root: Path,
    root_resolved: Path,
    rel_dir: str,
    prefix: str,
    min_count: int,
    required_sections: tuple[str, ...],
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    resolve_fn: ResolveFn,
) -> None:
    col_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        rel_dir,
        errors,
        f"Missing {rel_dir}/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
    )
    if col_dir is None or symlink_budget[0] < 0:
        return

    readme = _read_index_readme(
        root_resolved,
        root,
        col_dir,
        errors,
        rel_label=f"{rel_dir}/README.md",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
    )
    if symlink_budget[0] < 0:
        return
    linked_names = _extract_same_dir_md_links(readme) if readme is not None else set()

    entries = _safe_iterdir(col_dir, errors, f"{rel_dir}/")
    if entries is None:
        return

    doc_files: list[Path] = []
    name_re = re.compile(rf"^{prefix}-(\d{{4}})-(?!.*\.\.)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.md$")
    seen_ids: dict[str, str] = {}

    for entry in entries:
        if entry.name == "README.md":
            continue
        if not entry.name.lower().endswith(".md"):
            continue
        doc_files.append(entry)
        m = name_re.match(entry.name)
        record_check(errors, m is not None, f"Bad {prefix} filename: {entry.name}")
        if m is not None:
            doc_id = f"{prefix}-{m.group(1)}"
            prev = seen_ids.get(doc_id)
            if prev is not None:
                errors.append(f"Duplicate {prefix} numeric ID {doc_id}: '{prev}' and '{entry.name}'")
            else:
                seen_ids[doc_id] = entry.name

    record_check(errors, len(doc_files) >= min_count, f"Expected >= {min_count} {prefix}s in {rel_dir}/, found {len(doc_files)}")

    for p in doc_files:
        record_check(
            errors,
            p.name in linked_names,
            f"{p.name} is not linked via markdown link in {rel_dir}/README.md",
        )
        txt = _read_safe_repo_markdown(
            root_resolved,
            root,
            p,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolve_fn,
        )
        if symlink_budget[0] < 0:
            return
        if txt is None:
            continue
        headings = _extract_h2_headings_outside_fences(txt)
        for sec in required_sections:
            record_check(errors, sec in headings, f"{p.name} missing required H2 heading '{sec}'")


def check_adrs_and_rfcs(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    _check_doc_collection(
        root,
        root_resolved,
        "docs/adrs",
        "ADR",
        3,
        REQUIRED_ADR_SECTIONS,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if symlink_budget[0] < 0:
        return
    _check_doc_collection(
        root,
        root_resolved,
        "docs/rfcs",
        "RFC",
        1,
        REQUIRED_RFC_SECTIONS,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )


def check_external_docs_index(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    ext_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs/external",
        errors,
        "Missing docs/external/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if ext_dir is None or symlink_budget[0] < 0:
        return
    readme = _read_index_readme(
        root_resolved,
        root,
        ext_dir,
        errors,
        rel_label="docs/external/README.md",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if readme is None or symlink_budget[0] < 0:
        return

    entries = _safe_iterdir(ext_dir, errors, "docs/external/")
    if entries is None:
        return
    cards = [p for p in entries if p.name.lower().endswith(".md") and p.name != "README.md"]
    record_check(errors, len(cards) >= 1, "docs/external/ must contain external tool cards")

    card_names = {p.name for p in cards}
    linked_names = _extract_same_dir_md_links(readme)

    for card in cards:
        record_check(
            errors,
            card.name in linked_names,
            f"External doc card docs/external/{card.name} is not linked in docs/external/README.md",
        )
        _read_safe_repo_markdown(
            root_resolved,
            root,
            card,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolver,
        )
        if symlink_budget[0] < 0:
            return

    for phantom in sorted(linked_names - card_names):
        errors.append(
            f"docs/external/README.md links to missing external doc card: docs/external/{phantom}"
        )


def check_golden_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    _check_json_fixture_dir(
        root,
        "fixtures/golden",
        errors,
        empty_msg="Expected >= 1 golden JSON fixture in fixtures/golden/",
        missing_msg="Missing fixtures/golden/",
        require_object=False,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
        default_symlink_budget=default_symlink_budget,
    )


def check_schema_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    _check_json_fixture_dir(
        root,
        "fixtures/schema",
        errors,
        empty_msg="Expected >= 1 JSON Schema file in fixtures/schema/",
        missing_msg="Missing fixtures/schema/",
        require_object=True,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolve_fn,
        default_symlink_budget=default_symlink_budget,
    )


def check_contract_ts_artifacts(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
) -> None:
    """Verify packages/contract-ts/src/ is a real non-symlink dir holding strictly regular index.ts."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [default_symlink_budget]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    src_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "packages/contract-ts/src",
        errors,
        "Missing packages/contract-ts/src/",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if src_dir is None or symlink_budget[0] < 0:
        return

    cur = root
    for part in Path("packages/contract-ts/src").parts:
        cur = cur / part
        is_sym = _safe_is_symlink(cur)
        if is_sym is None:
            errors.append("Unreadable path component in packages/contract-ts/src")
            return
        if is_sym:
            errors.append(f"Forbidden symlinked directory in packages/contract-ts/src: {cur.relative_to(root).as_posix()}")
            return

    entries = _safe_iterdir(src_dir, errors, "packages/contract-ts/src/")
    if entries is None:
        return
    names = [e.name for e in entries]
    if names != ["index.ts"]:
        unexpected = [n for n in names if n != "index.ts"]
        if "index.ts" not in names:
            errors.append("Missing packages/contract-ts/src/index.ts")
        if unexpected:
            errors.append(
                f"Unexpected files or directories in packages/contract-ts/src/: {', '.join(unexpected)}"
            )
    index_path = src_dir / "index.ts"
    exists_or_sym = _safe_exists_or_symlink(index_path)
    if exists_or_sym:
        is_sym = _safe_is_symlink(index_path)
        if is_sym:
            errors.append("Forbidden symlinked contract-ts artifact: packages/contract-ts/src/index.ts")
        elif not _safe_is_file(index_path):
            errors.append("packages/contract-ts/src/index.ts must be a regular file")
        else:
            resolved, err_kind = _call_resolver(
                resolver,
                root_resolved,
                root,
                root_resolved,
                "packages/contract-ts/src/index.ts",
                require_dir=False,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if err_kind is not None or resolved is None:
                errors.append(
                    f"Invalid packages/contract-ts/src/index.ts ({err_kind or 'unresolvable'})"
                )


def run_all_checks(
    root: Path,
    *,
    default_symlink_budget: int = DEFAULT_SYMLINK_BUDGET,
    resolve_fn: ResolveFn | None = None,
    crate_boundary_fn: Callable[[Path, list[str]], None] | None = None,
) -> list[str]:
    errors: list[str] = []
    symlink_cache: SymlinkCache = {}
    symlink_budget = [default_symlink_budget]
    dir_entries_cache: DirEntriesCache = {}
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    check_root_maps(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_skills(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_adrs_and_rfcs(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_external_docs_index(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    if crate_boundary_fn is not None:
        crate_boundary_fn(root, errors)
    else:
        check_crate_boundaries(
            root,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
    check_golden_fixtures(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_schema_fixtures(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_contract_ts_artifacts(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        default_symlink_budget=default_symlink_budget,
    )
    check_docs_relative_links(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    check_non_docs_relative_links(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    return errors
