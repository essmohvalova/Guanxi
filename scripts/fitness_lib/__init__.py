"""Zero-dependency stdlib implementation modules for scripts/arch_fitness.py."""
from __future__ import annotations

from .checks import (
    check_adrs_and_rfcs,
    check_contract_ts_artifacts,
    check_external_docs_index,
    check_golden_fixtures,
    check_root_maps,
    check_schema_fixtures,
    check_skills,
    run_all_checks,
)
from .crate_boundaries import (
    ISOLATED_FORBIDDEN,
    check_crate_boundaries,
    find_cargo,
)
from .markdown_links import (
    _extract_markdown_link_targets_with_lines,
    _mask_markdown_code_and_blocks,
    _unescape_commonmark_destination,
    check_docs_relative_links,
    check_non_docs_relative_links,
)
from .paths import (
    DEFAULT_SYMLINK_BUDGET,
    _has_trailing_dir_syntax,
    _read_safe_repo_markdown,
    _read_safe_repo_text,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    record_check,
)

__all__ = [
    "DEFAULT_SYMLINK_BUDGET",
    "ISOLATED_FORBIDDEN",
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
    "record_check",
    "run_all_checks",
]
