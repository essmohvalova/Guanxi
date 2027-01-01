#!/usr/bin/env python3
"""Mechanical architecture fitness checks for Guanxi v3.1 (CLI + re-export shim over fitness_lib)."""
from __future__ import annotations

import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from fitness_lib import (  # noqa: E402
    DEFAULT_SYMLINK_BUDGET as _DEFAULT_SYMLINK_BUDGET,
    ISOLATED_FORBIDDEN,
    _extract_markdown_link_targets_with_lines,
    _has_trailing_dir_syntax,
    _mask_markdown_code_and_blocks,
    _read_safe_repo_markdown,
    _read_safe_repo_text,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    _unescape_commonmark_destination,
    checks as _checks,
    crate_boundaries as _crate_boundaries,
    find_cargo,
    markdown_links as _markdown_links,
    record_check,
)


def _active_resolver():
    return _resolve_repo_path_strict


def check_root_maps(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_root_maps(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_skills(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_skills(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_adrs_and_rfcs(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_adrs_and_rfcs(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_external_docs_index(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_external_docs_index(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_crate_boundaries(
    root: Path,
    errors: list[str],
    cargo_bin: str | None = None,
    *,
    timeout: float = _crate_boundaries.CARGO_METADATA_TIMEOUT_SECONDS,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _crate_boundaries.check_crate_boundaries(
        root,
        errors,
        cargo_bin=cargo_bin,
        timeout=timeout,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )


def check_golden_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_golden_fixtures(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_schema_fixtures(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_schema_fixtures(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_contract_ts_artifacts(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    _checks.check_contract_ts_artifacts(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
    )


def check_docs_relative_links(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    budget = symlink_budget if symlink_budget is not None else [_DEFAULT_SYMLINK_BUDGET]
    _markdown_links.check_docs_relative_links(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
    )


def check_non_docs_relative_links(
    root: Path,
    errors: list[str],
    *,
    symlink_cache=None,
    symlink_budget=None,
    dir_entries_cache=None,
) -> None:
    budget = symlink_budget if symlink_budget is not None else [_DEFAULT_SYMLINK_BUDGET]
    _markdown_links.check_non_docs_relative_links(
        root,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=budget,
        dir_entries_cache=dir_entries_cache,
        resolve_fn=_active_resolver(),
    )


def run_all_checks(root: Path = ROOT) -> list[str]:
    return _checks.run_all_checks(
        root,
        default_symlink_budget=_DEFAULT_SYMLINK_BUDGET,
        resolve_fn=_active_resolver(),
        crate_boundary_fn=check_crate_boundaries,
    )


def main() -> int:
    errors = run_all_checks(ROOT)
    if errors:
        print("ARCH FITNESS FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(
        "ARCH FITNESS PASSED (maps, 6 skills, RFC/ADR templates, external docs index, "
        "cargo metadata + lock/patch/source crate boundaries, golden JSON syntax, "
        "schema JSON syntax, contract-ts artifact layout, repo markdown relative links)"
    )
    return 0


__all__ = [
    "ISOLATED_FORBIDDEN",
    "ROOT",
    "_DEFAULT_SYMLINK_BUDGET",
    "_extract_markdown_link_targets_with_lines",
    "_has_trailing_dir_syntax",
    "_mask_markdown_code_and_blocks",
    "_read_safe_repo_markdown",
    "_read_safe_repo_text",
    "_resolve_repo_path_strict",
    "_resolve_safe_repo_dir",
    "_unescape_commonmark_destination",
    "check_adrs_and_rfcs",
    "check_contract_ts_artifacts",
    "check_crate_boundaries",
    "check_docs_relative_links",
    "check_external_docs_index",
    "check_golden_fixtures",
    "check_non_docs_relative_links",
    "check_root_maps",
    "check_schema_fixtures",
    "check_skills",
    "find_cargo",
    "main",
    "os",
    "record_check",
    "run_all_checks",
]

if __name__ == "__main__":
    sys.exit(main())
