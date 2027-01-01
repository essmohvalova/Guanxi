"""Shared helpers for scripts/new_adr.py and scripts/new_rfc.py."""
from __future__ import annotations

from pathlib import Path
import re

VALID_AREAS: tuple[str, ...] = (
    "area:orchestration",
    "area:runtime",
    "area:contract",
    "area:repo",
)


def normalize_slug(raw: str) -> str:
    """Normalize a scaffold slug and reject empty, dot-only, leading/trailing-dot, or `..` slugs."""
    slug = re.sub(r"[^a-z0-9.-]+", "-", raw.lower()).strip("-")
    if not slug:
        raise ValueError("Slug must contain at least one ASCII letter or digit")
    if set(slug) <= {"."}:
        raise ValueError(f"Invalid dot-only slug: {raw!r}")
    if ".." in slug:
        raise ValueError(f"Invalid slug containing consecutive dots ('..'): {raw!r}")
    if slug.startswith(".") or slug.endswith("."):
        raise ValueError(f"Invalid slug starting or ending with '.': {raw!r}")
    if not re.match(r"^[a-z0-9.-]+$", slug):
        raise ValueError(f"Invalid normalized slug: {slug!r}")
    return slug


def next_number(target_dir: Path, prefix: str) -> int:
    """Return the next 1-based auto-incremented ID number for `<prefix>-NNNN-*.md` files."""
    pattern = re.compile(rf"^{re.escape(prefix)}-(\d{{4}})-")
    nums: list[int] = []
    for p in target_dir.glob(f"{prefix}-*.md"):
        m = pattern.match(p.name)
        if m:
            nums.append(int(m.group(1)))
    return max(nums, default=0) + 1


def write_exclusive(out_path: Path, content: str) -> None:
    """Write a scaffold file exclusively (`x` mode) so concurrent runs never overwrite an existing file."""
    with open(out_path, "x", encoding="utf-8") as fh:
        fh.write(content)
