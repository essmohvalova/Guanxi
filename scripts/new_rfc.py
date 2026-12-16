#!/usr/bin/env python3
"""Scaffold a new auto-numbered RFC in docs/rfcs/."""
from __future__ import annotations

import argparse
import datetime as dt
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RFC_DIR = ROOT / "docs" / "rfcs"


def next_number() -> int:
    nums = []
    for p in RFC_DIR.glob("RFC-*.md"):
        m = re.match(r"^RFC-(\d{4})-", p.name)
        if m:
            nums.append(int(m.group(1)))
    return max(nums, default=0) + 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Create a new auto-numbered Guanxi RFC")
    ap.add_argument("slug", help="lowercase kebab-case slug")
    ap.add_argument("title", help="Short RFC title")
    ap.add_argument("--author", default="@MattoYuzuru", help="Author GitHub handle")
    ap.add_argument("--dry-run", action="store_true", help="Print target path without writing")
    args = ap.parse_args()

    slug = re.sub(r"[^a-z0-9.-]+", "-", args.slug.lower()).strip("-")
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
    out_path.write_text(content, encoding="utf-8")
    print(f"Created {out_path.relative_to(ROOT)} (remember to add it to docs/rfcs/README.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
