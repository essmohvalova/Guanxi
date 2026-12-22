#!/usr/bin/env python3
"""Scaffold a new auto-numbered RFC in docs/rfcs/."""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
RFC_DIR = ROOT / "docs" / "rfcs"
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from scaffold_common import (  # noqa: E402
    next_number as _next_number,
    normalize_slug,
    write_exclusive,
)


def next_number() -> int:
    return _next_number(RFC_DIR, "RFC")


def main() -> int:
    ap = argparse.ArgumentParser(description="Create a new auto-numbered Guanxi RFC")
    ap.add_argument("slug", help="lowercase kebab-case slug")
    ap.add_argument("title", help="Short RFC title")
    ap.add_argument("--author", default="@MattoYuzuru", help="Author GitHub handle")
    ap.add_argument("--dry-run", action="store_true", help="Print target path without writing")
    args = ap.parse_args()

    try:
        slug = normalize_slug(args.slug)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    num = next_number()
    rfc_id = f"RFC-{num:04d}"
    today = dt.date.today().isoformat()
    out_path = RFC_DIR / f"{rfc_id}-{slug}.md"

    content = f"""# {rfc_id}: {args.title}

- **ID:** `{rfc_id}`
- **Date:** `{today}`
- **Status:** `Draft`
- **Author:** `{args.author}`
- **Related ADR:** `TBD`

## Context

<Проблема, мотивация и связь с PROJECT_CONTEXT.md.>

## Sources and Analogs

- <Первоисточники: arXiv, официальная документация, open-source аналоги>

## Proposed Design & Contract Impact

<Предлагаемая архитектура и влияние на crates/guanxi-contract.>

## Calculations, Constraints & Risks

<Расчёты стоимости, латентности, памяти и границы MVP vs v1.1/v2+.>

## Success Criteria

- [ ] <Проверяемый критерий 1>

## Independent Critic Review

- **Status:** `Pending`
"""
    if args.dry_run:
        print(f"DRY-RUN: would create {out_path.relative_to(ROOT)}")
        return 0
    try:
        write_exclusive(out_path, content)
    except FileExistsError:
        print(f"ERROR: target file already exists: {out_path.relative_to(ROOT)}", file=sys.stderr)
        return 1
    print(f"Created {out_path.relative_to(ROOT)} (remember to add it to docs/rfcs/README.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
