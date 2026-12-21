"""CommonMark-aware linear-time markdown link extraction and repo-wide relative link checks."""
from __future__ import annotations

from bisect import bisect_left
from collections import deque
import html
from pathlib import Path
import re
from urllib.parse import unquote

from .paths import (
    DEFAULT_SYMLINK_BUDGET,
    DirEntriesCache,
    ResolveFn,
    SymlinkCache,
    _call_resolver,
    _has_trailing_dir_syntax,
    _read_safe_repo_markdown,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    _safe_exists_or_symlink,
    _safe_iterdir,
    _safe_rglob,
    record_check,
)

_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_HTML_BLOCK1_OPEN_RE = re.compile(r"^<(pre|script|style|textarea)(?:[ \t>]|$)", re.IGNORECASE)
_HTML_BLOCK1_CLOSE_RES: dict[str, re.Pattern[str]] = {
    tag: re.compile(rf"</{tag}>", re.IGNORECASE)
    for tag in ("pre", "script", "style", "textarea")
}
_BLOCK_SEP = "\x1f"
_MAX_LINK_PAREN_DEPTH = 32
_ASCII_PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_AUTOLINK_URI_RE = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>")
_AUTOLINK_EMAIL_RE = re.compile(
    r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*>"
)
_COMMONMARK_DEST_UNESCAPE_RE = re.compile(
    r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])"
    r"|(&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});)"
)

NON_DOC_MARKDOWN_FILES: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "README.md",
    "PROJECT_CONTEXT.md",
    ".github/pull_request_template.md",
    "apps/guanxi-ui/README.md",
    "bench/README.md",
)


def _split_commonmark_lines(text: str) -> list[str]:
    """Split strictly on CommonMark §2.2 line endings (`\\r\\n`, `\\r`, `\\n`).
    Unlike `str.splitlines()`, Unicode characters such as `\\x0c` or `\\u2028` never shift line numbers."""
    if not text:
        return []
    lines: list[str] = []
    start = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\r":
            lines.append(text[start:i])
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            start = i
        elif ch == "\n":
            lines.append(text[start:i])
            i += 1
            start = i
        else:
            i += 1
    if start < n:
        lines.append(text[start:n])
    return lines


def _consume_indent_cols_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
    req_cols: int,
) -> tuple[int, int, int] | None:
    """Consume `req_cols` leading indentation columns (4-space tab stops) without slicing `line`."""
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
    """Match a CommonMark bullet or ordered list marker at `(pos, col, pending_spaces)` in O(1)."""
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


def _setext_underline_info_at(
    line: str,
    pos: int,
    col: int,
    pending_spaces: int,
    end: int,
) -> tuple[str, int] | None:
    """Return `(char, run_len)` if `line[pos:end]` is a CommonMark §4.3 Setext heading underline."""
    indent_cols, non_ws = _leading_indent_cols_at(line, pos, col, pending_spaces, end)
    if indent_cols > 3 or non_ws >= end:
        return None
    ch = line[non_ws]
    if ch not in ("=", "-"):
        return None
    k = non_ws + 1
    while k < end and line[k] == ch:
        k += 1
    if k != end:
        return None
    return ch, k - non_ws


def _all_lines_are_ref_defs(para_lines: list[str]) -> bool:
    """Return True if `para_lines` consist exclusively of valid CommonMark §4.7 reference defs."""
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


def _precompute_html_last_close_lines(lines: list[str]) -> dict[str, int]:
    """Single O(N) pass recording the last line index holding a closing marker for each HTML block kind."""
    last_close: dict[str, int] = {
        "comment": -1,
        "pre": -1,
        "script": -1,
        "style": -1,
        "textarea": -1,
    }
    for idx, line in enumerate(lines):
        if "-->" in line:
            last_close["comment"] = idx
        if "</" in line:
            for tag, close_re in _HTML_BLOCK1_CLOSE_RES.items():
                if close_re.search(line) is not None:
                    last_close[tag] = idx
    return last_close


def _mask_single_line_html_block1(rem: str, tag: str) -> str:
    """Mask single-line `<tag>...</tag>` spans with `_BLOCK_SEP` while leaving trailing text visible."""
    close_re = _HTML_BLOCK1_CLOSE_RES[tag]
    match = close_re.search(rem)
    if match is None:
        return rem
    tail = rem[match.end() :]
    if tail:
        return _BLOCK_SEP + tail
    return _BLOCK_SEP


def _mask_markdown_code_and_blocks(text: str) -> str:
    """Mask CommonMark block containers, fenced/indented code blocks, closed HTML blocks (§4.6),
    ATX/Setext headings, and thematic breaks in strict O(n) time, preserving exact line numbers."""
    sanitized = text.replace(_BLOCK_SEP, " ")
    lines = _split_commonmark_lines(sanitized)
    last_html_close = _precompute_html_last_close_lines(lines)

    masked_lines: list[str] = []
    containers: list[tuple[str, int]] = []
    bq_indices: list[int] = []
    fence_char: str | None = None
    fence_len = 0
    fence_owner_depth = 0
    html_block_kind: str | None = None
    html_block_owner_depth = 0
    can_start_indented_code = True
    in_paragraph = False
    para_lines: list[str] = []

    def _truncate_containers(new_len: int) -> None:
        del containers[new_len:]
        while bq_indices and bq_indices[-1] >= new_len:
            bq_indices.pop()

    for line_idx, raw_line in enumerate(lines):
        rstripped_end = len(raw_line.rstrip(" \t"))
        pos = 0
        col = 0
        pending_spaces = 0
        matched = 0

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
            if html_block_kind is not None:
                if matched < html_block_owner_depth:
                    html_block_kind = None
                    html_block_owner_depth = 0
                    _truncate_containers(matched)
                    masked_lines.append("")
                    can_start_indented_code = True
                else:
                    # CommonMark §4.6 types 1 & 2 stay open across blank lines.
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

        if html_block_kind is not None:
            if matched < html_block_owner_depth:
                html_block_kind = None
                html_block_owner_depth = 0
                _truncate_containers(matched)
                in_paragraph = False
                para_lines.clear()
            else:
                segment = raw_line[pos:]
                if html_block_kind == "comment":
                    close_at = segment.find("-->")
                    if close_at != -1:
                        tail = segment[close_at + 3 :]
                        html_block_kind = None
                        html_block_owner_depth = 0
                        can_start_indented_code = True
                        masked_lines.append((_BLOCK_SEP + tail) if tail.strip() else _BLOCK_SEP)
                        in_paragraph = False
                        para_lines.clear()
                        continue
                else:
                    match = _HTML_BLOCK1_CLOSE_RES[html_block_kind].search(segment)
                    if match is not None:
                        tail = segment[match.end() :]
                        html_block_kind = None
                        html_block_owner_depth = 0
                        can_start_indented_code = True
                        masked_lines.append((_BLOCK_SEP + tail) if tail.strip() else _BLOCK_SEP)
                        in_paragraph = False
                        para_lines.clear()
                        continue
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
        # For `refdef + ---` (3+ hyphens), fall through to thematic break so following ref-defs
        # are not swallowed as paragraph continuation; preserve `===` and 1-2 hyphen `--`.
        if in_paragraph:
            setext_info = _setext_underline_info_at(raw_line, pos, col, pending_spaces, rstripped_end)
            if setext_info is not None:
                setext_ch, setext_len = setext_info
                if not _all_lines_are_ref_defs(para_lines):
                    masked_lines.append(_BLOCK_SEP)
                    can_start_indented_code = True
                    in_paragraph = False
                    para_lines.clear()
                    continue
                if setext_ch == "-" and setext_len >= 3:
                    pass  # Fall through to thematic break handling.
                else:
                    rem_setext = ((" " * pending_spaces) + raw_line[pos:]) if pending_spaces > 0 else raw_line[pos:]
                    masked_lines.append(rem_setext)
                    can_start_indented_code = False
                    in_paragraph = True
                    para_lines = [rem_setext]
                    continue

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

        # CommonMark §4.5: fenced code block.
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

        # CommonMark §4.4: indented code block.
        if can_start_indented_code and indent_cols >= 4:
            masked_lines.append(_BLOCK_SEP)
            can_start_indented_code = True
            in_paragraph = False
            para_lines.clear()
            continue

        # CommonMark §4.6 HTML blocks (types 1: pre/script/style/textarea; 2: multiline comments).
        # Unclosed blocks (no closing marker anywhere later) intentionally fall through so they
        # cannot hide subsequent links from validation; abrupt `<!-->`/`<!--->` stay inline.
        if indent_cols <= 3 and non_ws < rstripped_end and raw_line[non_ws] == "<":
            html_rem = raw_line[non_ws:]
            if html_rem.startswith("<!--") and not html_rem.startswith(("<!-->", "<!--->")):
                if "-->" not in html_rem and last_html_close["comment"] > line_idx:
                    html_block_kind = "comment"
                    html_block_owner_depth = len(containers)
                    masked_lines.append(_BLOCK_SEP)
                    can_start_indented_code = False
                    in_paragraph = False
                    para_lines.clear()
                    continue
            else:
                m1 = _HTML_BLOCK1_OPEN_RE.match(html_rem)
                if m1 is not None:
                    tag = m1.group(1).lower()
                    if _HTML_BLOCK1_CLOSE_RES[tag].search(html_rem, m1.end()) is not None:
                        masked_lines.append(_BLOCK_SEP + _mask_single_line_html_block1(html_rem, tag))
                        can_start_indented_code = True
                        in_paragraph = False
                        para_lines.clear()
                        continue
                    if last_html_close[tag] > line_idx:
                        html_block_kind = tag
                        html_block_owner_depth = len(containers)
                        masked_lines.append(_BLOCK_SEP)
                        can_start_indented_code = False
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


def _parse_link_destination(
    text: str,
    pos: int,
    end: int,
    no_angle_until: int,
) -> tuple[str | None, int, int]:
    """Parse a CommonMark link destination at `pos` within `text[:end]`."""
    if pos >= end or text[pos] == _BLOCK_SEP:
        return None, pos, no_angle_until

    if text[pos] == "<":
        if pos < no_angle_until:
            return None, pos, no_angle_until
        cur = pos + 1
        while cur < end:
            ch = text[cur]
            if ch == "<":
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
    p = nl_pos + 1
    while p < end and text[p] in (" ", "\t"):
        p += 1
    return p >= end or text[p] in ("\n", _BLOCK_SEP)


def _normalize_ref_label(label: str) -> str:
    return " ".join(label.strip().split()).casefold()


def _parse_ref_defs(masked: str) -> tuple[list[tuple[int, str]], list[tuple[int, int]], set[str]]:
    """Linear-time CommonMark §4.7 link reference definition parser."""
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

        if p >= line_end or masked[p] == _BLOCK_SEP:
            can_start_ref_def = True
            if next_nl == -1:
                break
            lineno += 1
            pos = next_nl + 1
            continue

        if can_start_ref_def and masked[p] == "[":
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
                cur = q + 2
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
                        eol = after_dest
                        while eol < n and masked[eol] in (" ", "\t"):
                            eol += 1
                        valid_without_title_end: int | None = None
                        if eol >= n or masked[eol] in ("\n", _BLOCK_SEP):
                            valid_without_title_end = eol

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
    """Deterministic linear-time CommonMark §6.5 autolink and §6.6 inline HTML tag/comment scanner,
    including abrupt HTML comments `<!-->` (`pos + 5`) and `<!--->` (`pos + 6`)."""
    if pos >= end or text[pos] != "<":
        return None, no_gt_until, no_comment_until

    if text.startswith("<!-->", pos):
        return pos + 5, no_gt_until, no_comment_until
    if text.startswith("<!--->", pos):
        return pos + 6, no_gt_until, no_comment_until
    if text.startswith("<!--", pos):
        if pos < no_comment_until:
            return None, no_gt_until, no_comment_until
        comment_end = text.find("-->", pos + 4, end)
        if comment_end != -1:
            return comment_end + 3, no_gt_until, no_comment_until
        return None, no_gt_until, end

    if pos < no_gt_until or pos + 2 >= end:
        return None, no_gt_until, no_comment_until

    scan_end = pos + 1
    while scan_end < end and text[scan_end] not in (" ", "\t", "\n", "<", ">"):
        scan_end += 1
    if scan_end < end and text[scan_end] == ">":
        cand_end = scan_end + 1
        if _AUTOLINK_URI_RE.match(text, pos, cand_end) or _AUTOLINK_EMAIL_RE.match(text, pos, cand_end):
            return cand_end, no_gt_until, no_comment_until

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
        if cur == ws_start or not (_is_ascii_alpha(ch) or ch in ("_", ":")):
            return None, no_gt_until, no_comment_until
        cur += 1
        while cur < end and (_is_ascii_alnum(text[cur]) or text[cur] in ("_", ".", ":", "-")):
            cur += 1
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


def _unescape_commonmark_destination(raw: str) -> str:
    """Decode CommonMark §2.4 ASCII punctuation backslash escapes and HTML character references."""

    def _repl(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return m.group(1)
        return html.unescape(m.group(2))

    return _COMMONMARK_DEST_UNESCAPE_RE.sub(_repl, raw)


def _extract_markdown_link_targets_with_lines(masked: str) -> list[tuple[int, str]]:
    """Extract `(lineno, target)` pairs from CommonMark ref-defs and inline links in strict O(n) time."""
    results, ref_spans, defined_ref_labels = _parse_ref_defs(masked)
    n = len(masked)

    blocks: list[tuple[int, int, int]] = []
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

    for blk_start, blk_end, start_lineno in blocks:
        runs_by_start, runs_by_len = _index_backtick_runs(masked, blk_start, blk_end)
        i = blk_start
        cur_line = start_lineno
        open_brackets: list[tuple[int, bool, bool]] = []
        active_link_openers: list[int] = []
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

                    if not is_image:
                        _deactivate_enclosing_links()

                    if dest:
                        dest_lineno = cur_line + masked.count("\n", i, dest_start)
                        results.append((dest_lineno, dest))
                    next_i = close_pos + 1
                    cur_line += masked.count("\n", i, next_i)
                    i = next_i
                    continue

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


def _validate_markdown_files_links(
    root: Path,
    root_resolved: Path,
    md_files: list[Path],
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
    resolve_fn: ResolveFn,
    label: str,
) -> None:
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
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolve_fn,
        )
        if symlink_budget[0] < 0:
            return
        if content is None:
            continue

        rel_parent = md_path.relative_to(root).parent
        if rel_parent == Path("."):
            start_dir = root_resolved
        else:
            start_dir, parent_err = _call_resolver(
                resolve_fn,
                root_resolved,
                root,
                root_resolved,
                rel_parent.as_posix(),
                require_dir=True,
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if parent_err == "symlink_budget":
                errors.append(f"Symlink expansion budget exceeded while validating {label}")
                return
            if start_dir is None:
                errors.append(f"Markdown source parent invalid ({parent_err}) for {rel_md}")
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

            require_dir = _has_trailing_dir_syntax(decoded)
            cache_key = (start_dir, decoded, require_dir)
            cached_link = link_resolution_cache.get(cache_key)
            if cached_link is not None:
                resolved, err_kind = cached_link
            else:
                resolved, err_kind = _call_resolver(
                    resolve_fn,
                    root_resolved,
                    root,
                    start_dir,
                    decoded,
                    require_dir=require_dir,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                )
                if err_kind != "symlink_budget":
                    link_resolution_cache[cache_key] = (resolved, err_kind)
            if err_kind == "symlink_budget":
                errors.append(f"Symlink expansion budget exceeded while validating {label}")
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


def check_docs_relative_links(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
) -> None:
    """Verify all relative markdown links in docs/**/*.md resolve inside the repository root."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [DEFAULT_SYMLINK_BUDGET]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict
    docs_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "docs",
        errors,
        "Missing docs/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
    )
    if docs_dir is None or symlink_budget[0] < 0:
        return

    md_files = _safe_rglob(docs_dir, "*.md", errors, "docs/")
    if md_files is None:
        return
    record_check(errors, len(md_files) >= 1, "Expected >= 1 markdown file under docs/")
    _validate_markdown_files_links(
        root,
        root_resolved,
        md_files,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=resolver,
        label="docs relative links",
    )


def check_non_docs_relative_links(
    root: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
    resolve_fn: ResolveFn | None = None,
) -> None:
    """Verify relative markdown links in root maps, module READMEs, and .agents/skills/*/SKILL.md."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [DEFAULT_SYMLINK_BUDGET]
    if dir_entries_cache is None:
        dir_entries_cache = {}
    if symlink_budget[0] < 0:
        return
    resolver = resolve_fn if resolve_fn is not None else _resolve_repo_path_strict

    md_files: list[Path] = []
    for rel in NON_DOC_MARKDOWN_FILES:
        candidate = root / rel
        exists_or_sym = _safe_exists_or_symlink(candidate)
        if exists_or_sym is None:
            errors.append(f"Unreadable markdown file path: {rel}")
            continue
        if exists_or_sym:
            md_files.append(candidate)

    skills_root = root / ".agents" / "skills"
    skills_exists = _safe_exists_or_symlink(skills_root)
    if skills_exists is None:
        errors.append("Unreadable directory: .agents/skills")
    elif skills_exists:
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
        if skills_dir is not None and symlink_budget[0] >= 0:
            entries = _safe_iterdir(skills_dir, errors, ".agents/skills/")
            if entries is not None:
                for entry in entries:
                    rel_d = entry.relative_to(root).as_posix()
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
                        errors.append("Symlink expansion budget exceeded while validating skill links")
                        return
                    if err_kind == "escape" or resolved_d is None:
                        continue
                    skill_md = entry / "SKILL.md"
                    sm_exists = _safe_exists_or_symlink(skill_md)
                    if sm_exists:
                        md_files.append(skill_md)

    if md_files and symlink_budget[0] >= 0:
        _validate_markdown_files_links(
            root,
            root_resolved,
            md_files,
            errors,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
            resolve_fn=resolver,
            label="repository markdown links",
        )
