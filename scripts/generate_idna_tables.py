#!/usr/bin/env python3
"""Deterministic generator and 0-drift checker for Unicode 16.0.0 IDNA/NFC lookup tables.

Generates `crates/guanxi-contract/src/vault_ipc/idna_tables_data.rs` (pure static lookup data,
separated from the hand-written UAX #15 normalization algorithms in `idna_tables.rs`).

Requires a Python runtime whose stdlib `unicodedata.unidata_version` is `"16.0.0"` (Python 3.14+).

Usage:
    python3 scripts/generate_idna_tables.py --check
    python3 scripts/generate_idna_tables.py --write
"""
from __future__ import annotations

import argparse
import difflib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unicodedata

EXPECTED_UNICODE_VERSION = "16.0.0"
DEFAULT_OUTPUT_REL = Path("crates/guanxi-contract/src/vault_ipc/idna_tables_data.rs")
HANGUL_SBASE = 0xAC00
HANGUL_SCOUNT = 11_172


def verify_unicode_version(actual: str | None = None) -> str:
    """Fail closed unless `unicodedata.unidata_version` matches `EXPECTED_UNICODE_VERSION`."""
    version = unicodedata.unidata_version if actual is None else actual
    if version != EXPECTED_UNICODE_VERSION:
        raise RuntimeError(
            f"Unicode version mismatch: expected unicodedata {EXPECTED_UNICODE_VERSION} "
            f"(bundled with Python 3.14+), found {version} on Python {sys.version.split()[0]}. "
            "Run with Python 3.14+ (e.g. `python3.14 scripts/generate_idna_tables.py --check`)."
        )
    return version


def _merge_ranges(code_points: list[int]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for cp in code_points:
        if out and cp == out[-1][1] + 1:
            out[-1] = (out[-1][0], cp)
        else:
            out.append((cp, cp))
    return out


def compute_tables() -> dict[str, list]:
    """Compute all 5 Unicode 16.0.0 IDNA/NFC lookup tables deterministically from `unicodedata`."""
    verify_unicode_version()

    m_cps: list[int] = []
    excl_cps: list[int] = []
    ccc_runs: list[tuple[int, int, int]] = []
    primary_decomps: list[tuple[int, int, int]] = []

    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if unicodedata.category(ch) in ("Mn", "Mc", "Me"):
            m_cps.append(cp)
        nfc = unicodedata.normalize("NFC", ch)
        if nfc != ch:
            excl_cps.append(cp)
        ccc = unicodedata.combining(ch)
        if ccc > 0:
            if not (1 <= ccc <= 255):
                raise RuntimeError(f"Unexpected canonical combining class {ccc} for U+{cp:04X}")
            if ccc_runs and cp == ccc_runs[-1][1] + 1 and ccc == ccc_runs[-1][2]:
                ccc_runs[-1] = (ccc_runs[-1][0], cp, ccc)
            else:
                ccc_runs.append((cp, cp, ccc))
        if not (HANGUL_SBASE <= cp < HANGUL_SBASE + HANGUL_SCOUNT) and nfc == ch:
            decomp = unicodedata.decomposition(ch)
            if decomp and not decomp.startswith("<"):
                parts = [int(tok, 16) for tok in decomp.split()]
                if len(parts) != 2:
                    raise RuntimeError(
                        f"Expected 2-scalar canonical decomposition for U+{cp:04X}, got {decomp!r}"
                    )
                a, b = parts
                if unicodedata.normalize("NFC", chr(a) + chr(b)) != ch:
                    raise RuntimeError(
                        f"Canonical composition round-trip failed for U+{cp:04X} <- (U+{a:04X}, U+{b:04X})"
                    )
                primary_decomps.append((cp, a, b))

    m_ranges = _merge_ranges(m_cps)
    excl_ranges = _merge_ranges(excl_cps)
    primary_comps = sorted(((a, b, cp) for cp, a, b in primary_decomps), key=lambda t: (t[0], t[1]))

    # Self-verify strict bijection & unique sorted keys before rendering.
    if len(primary_decomps) != len(primary_comps):
        raise RuntimeError("PRIMARY_DECOMPS and PRIMARY_COMPS length mismatch")
    for idx in range(1, len(primary_comps)):
        if primary_comps[idx - 1][:2] >= primary_comps[idx][:2]:
            raise RuntimeError("PRIMARY_COMPS keys are not strictly increasing")

    return {
        "m_ranges": m_ranges,
        "excl_ranges": excl_ranges,
        "ccc_runs": ccc_runs,
        "primary_decomps": primary_decomps,
        "primary_comps": primary_comps,
    }


def _fmt_hex(cp: int) -> str:
    return f"0x{cp:04X}"


def _format_entries(entries: list[str], per_line: int) -> str:
    lines: list[str] = []
    for idx in range(0, len(entries), per_line):
        chunk = entries[idx : idx + per_line]
        lines.append("    " + ", ".join(chunk) + ",")
    return "\n".join(lines)


def render_rust_tables(tables: dict[str, list]) -> str:
    """Render deterministic, `rustfmt`-clean Rust source for `idna_tables_data.rs`."""
    m_entries = [f"({_fmt_hex(a)}, {_fmt_hex(b)})" for a, b in tables["m_ranges"]]
    excl_entries = [f"({_fmt_hex(a)}, {_fmt_hex(b)})" for a, b in tables["excl_ranges"]]
    ccc_entries = [f"({_fmt_hex(a)}, {_fmt_hex(b)}, {c})" for a, b, c in tables["ccc_runs"]]
    decomp_entries = [
        f"({_fmt_hex(cp)}, {_fmt_hex(a)}, {_fmt_hex(b)})" for cp, a, b in tables["primary_decomps"]
    ]
    comp_entries = [
        f"({_fmt_hex(a)}, {_fmt_hex(b)}, {_fmt_hex(cp)})" for a, b, cp in tables["primary_comps"]
    ]

    return (
        "// @generated by `scripts/generate_idna_tables.py --write` — DO NOT EDIT BY HAND.\n"
        f"// Source: Unicode {EXPECTED_UNICODE_VERSION} (Python 3.14+ stdlib `unicodedata`).\n"
        "// Verify 0 drift: `python3 scripts/generate_idna_tables.py --check`\n"
        "// Regenerate:     `python3 scripts/generate_idna_tables.py --write`\n"
        "//\n"
        "// Hand-written UAX #15 normalization and combining-mark logic lives in `idna_tables.rs`.\n"
        "\n"
        f"/// Sorted inclusive code point ranges for Unicode {EXPECTED_UNICODE_VERSION} General Category `M` (`Mn`, `Mc`, `Me`).\n"
        "#[rustfmt::skip]\n"
        "pub(super) const GENERAL_CATEGORY_M_RANGES: &[(u32, u32)] = &[\n"
        f"{_format_entries(m_entries, 4)}\n"
        "];\n"
        "\n"
        f"/// Sorted inclusive code point ranges for Unicode {EXPECTED_UNICODE_VERSION} NFC exclusions (`NFC(c) != c`).\n"
        "#[rustfmt::skip]\n"
        "pub(super) const NFC_EXCLUSION_RANGES: &[(u32, u32)] = &[\n"
        f"{_format_entries(excl_entries, 4)}\n"
        "];\n"
        "\n"
        f"/// Sorted inclusive `(start, end, ccc)` runs for Unicode {EXPECTED_UNICODE_VERSION} non-zero Canonical Combining Classes.\n"
        "#[rustfmt::skip]\n"
        "pub(super) const CCC_RANGES: &[(u32, u32, u8)] = &[\n"
        f"{_format_entries(ccc_entries, 3)}\n"
        "];\n"
        "\n"
        f"/// Sorted `(composed, first, second)` non-Hangul primary canonical decompositions (Unicode {EXPECTED_UNICODE_VERSION}).\n"
        "#[rustfmt::skip]\n"
        "pub(super) const PRIMARY_DECOMPS: &[(u32, u32, u32)] = &[\n"
        f"{_format_entries(decomp_entries, 3)}\n"
        "];\n"
        "\n"
        f"/// Sorted `(first, second, composed)` non-Hangul primary canonical compositions (Unicode {EXPECTED_UNICODE_VERSION}).\n"
        "#[rustfmt::skip]\n"
        "pub(super) const PRIMARY_COMPS: &[(u32, u32, u32)] = &[\n"
        f"{_format_entries(comp_entries, 3)}\n"
        "];\n"
    )


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            return bool(isjunction(path))
        except OSError:
            return False
    return False


def _ensure_no_symlink_components_below(base: Path, target: Path) -> None:
    rel = target.relative_to(base)
    cur = base
    for part in rel.parts:
        cur = cur / part
        if _is_symlink_or_junction(cur):
            raise RuntimeError(f"Refusing symlink path component: {cur}")


def _ensure_regular_if_exists(path: Path) -> None:
    if _is_symlink_or_junction(path):
        raise RuntimeError(f"Refusing symlink/junction target: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Refusing symlink target: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Refusing non-regular file target: {path}")


def _read_regular_utf8_safe(path: Path) -> str:
    _ensure_regular_if_exists(path)
    if os.name == "posix":
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        fh = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Refusing non-regular file target: {path}")
            fh = os.fdopen(fd, "rb")
            fd = -1
        finally:
            if fd >= 0:
                os.close(fd)
        with fh:
            raw = fh.read()
        return raw.decode("utf-8", errors="strict")
    with open(path, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing non-regular file target: {path}")
        raw = fh.read()
    return raw.decode("utf-8", errors="strict")


def _write_atomic_utf8_safe(path: Path, content: str) -> None:
    _ensure_regular_if_exists(path)
    parent = path.parent
    if _is_symlink_or_junction(parent) or not parent.is_dir():
        raise RuntimeError(f"Output parent directory must be a non-symlink directory: {parent}")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=parent,
            prefix=".idna_tables_data.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(content)
            tmp.flush()
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
        _ensure_regular_if_exists(path)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _resolve_target_path(root_arg: Path, output_arg: Path | None) -> Path:
    if _is_symlink_or_junction(root_arg):
        raise RuntimeError(f"Refusing symlink --root: {root_arg}")
    if not root_arg.is_dir():
        raise RuntimeError(f"--root must be an existing directory: {root_arg}")
    root_resolved = root_arg.resolve(strict=True)

    if output_arg is None:
        target = root_resolved / DEFAULT_OUTPUT_REL
        _ensure_no_symlink_components_below(root_resolved, target)
        return target

    if ".." in output_arg.parts:
        raise RuntimeError(f"Refusing parent-traversal '..' in --output: {output_arg}")

    if output_arg.is_absolute():
        if (
            root_arg.is_absolute()
            and ".." not in root_arg.parts
            and output_arg.is_relative_to(root_arg)
        ):
            rel = output_arg.relative_to(root_arg)
            target = root_resolved / rel
            if target == root_resolved:
                raise RuntimeError(f"Refusing --root directory itself as --output: {output_arg}")
            _ensure_no_symlink_components_below(root_resolved, target)
            return target
        if output_arg.is_relative_to(root_resolved):
            if output_arg == root_resolved:
                raise RuntimeError(f"Refusing --root directory itself as --output: {output_arg}")
            _ensure_no_symlink_components_below(root_resolved, output_arg)
            return output_arg
        anchor = Path(output_arg.anchor)
        if output_arg == anchor:
            raise RuntimeError(f"Refusing filesystem root as --output: {output_arg}")
        _ensure_no_symlink_components_below(anchor, output_arg)
        return output_arg

    if output_arg.drive or output_arg.root:
        raise RuntimeError(f"Refusing drive-relative or rooted-relative --output: {output_arg}")
    target = root_resolved / output_arg
    if target == root_resolved:
        raise RuntimeError(f"Refusing --root directory itself as --output: {output_arg}")
    _ensure_no_symlink_components_below(root_resolved, target)
    return target


def _format_drift_preview(target: Path, actual: str, expected: str) -> str:
    notes: list[str] = []
    if "\r\n" in actual and "\r\n" not in expected:
        notes.append(
            "Line-ending drift: actual file contains CRLF (\\r\\n); expected LF (\\n). "
            "Check `.gitattributes` (`eol=lf`) or regenerate with `--write`."
        )
    elif "\r" in actual and "\r" not in expected:
        notes.append("Line-ending drift: actual file contains CR (\\r); expected LF (\\n).")
    if actual.endswith("\n") != expected.endswith("\n"):
        notes.append(
            f"Trailing-newline drift: actual ends_with_lf={actual.endswith(chr(10))}, "
            f"expected ends_with_lf={expected.endswith(chr(10))}."
        )
    diff_lines = list(
        difflib.unified_diff(
            actual.splitlines(),
            expected.splitlines(),
            fromfile=f"{target} (actual)",
            tofile=f"{target} (expected)",
            lineterm="",
            n=2,
        )
    )
    if diff_lines:
        notes.extend(diff_lines[:30])
    elif not notes:
        notes.append(
            "Byte-level drift with identical splitlines() "
            f"(actual={len(actual.encode('utf-8'))} B, expected={len(expected.encode('utf-8'))} B)."
        )
    return "\n".join(notes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            f"Generate or drift-check Unicode {EXPECTED_UNICODE_VERSION} IDNA/NFC Rust lookup tables "
            "(requires Python 3.14+ with unicodedata 16.0.0)."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify 0 drift against generated Rust tables")
    mode.add_argument("--write", action="store_true", help="Atomically regenerate Rust lookup tables")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory (default: repo root)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Target Rust data file (default: <root>/{DEFAULT_OUTPUT_REL.as_posix()})",
    )
    args = parser.parse_args(argv)

    try:
        tables = compute_tables()
        expected = render_rust_tables(tables)
        target = _resolve_target_path(args.root, args.output)
        if args.write:
            _write_atomic_utf8_safe(target, expected)
            print(
                f"WROTE {target} (Unicode {EXPECTED_UNICODE_VERSION}: "
                f"M={len(tables['m_ranges'])}, EXCL={len(tables['excl_ranges'])}, "
                f"CCC={len(tables['ccc_runs'])}, DECOMPS={len(tables['primary_decomps'])}, "
                f"COMPS={len(tables['primary_comps'])})"
            )
            return 0

        if not target.exists() and not _is_symlink_or_junction(target):
            print(
                f"DRIFT: {target} does not exist. Run `python3 scripts/generate_idna_tables.py --write`.",
                file=sys.stderr,
            )
            return 1
        actual = _read_regular_utf8_safe(target)
        if actual != expected:
            preview = _format_drift_preview(target, actual, expected)
            print(
                f"DRIFT detected in {target} (Unicode {EXPECTED_UNICODE_VERSION}). "
                "Run `python3 scripts/generate_idna_tables.py --write`.\n"
                f"{preview}",
                file=sys.stderr,
            )
            return 1

        print(
            f"OK: 0 drift (Unicode {EXPECTED_UNICODE_VERSION}, verified {target}; "
            f"M={len(tables['m_ranges'])}, EXCL={len(tables['excl_ranges'])}, "
            f"CCC={len(tables['ccc_runs'])}, DECOMPS={len(tables['primary_decomps'])}, "
            f"COMPS={len(tables['primary_comps'])})"
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
