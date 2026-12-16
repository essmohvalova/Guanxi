#!/usr/bin/env python3
"""Scaffold a new auto-numbered ADR in docs/adrs/."""
from __future__ import annotations

import argparse
import datetime as dt
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adrs"


def next_number() -> int:
    nums = []
    for p in ADR_DIR.glob("ADR-*.md"):
        m = re.match(r"^ADR-(\d{4})-", p.name)
        if m:
            nums.append(int(m.group(1)))
    return max(nums, default=0) + 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Create a new auto-numbered Guanxi ADR")
    ap.add_argument("slug", help="lowercase kebab-case slug, e.g. vault-mode-c")
    ap.add_argument("title", help="Short Russian or English decision title")
    ap.add_argument("--author", default="@MattoYuzuru", help="Author GitHub handle")
    ap.add_argument("--area", default="area:repo", help="Primary area:* label")
    ap.add_argument("--status", default="Proposed", choices=["Proposed", "Accepted", "Superseded", "Rejected"])
    ap.add_argument("--dry-run", action="store_true", help="Print target path without writing")
    args = ap.parse_args()

    slug = re.sub(r"[^a-z0-9.-]+", "-", args.slug.lower()).strip("-")
    num = next_number()
    adr_id = f"ADR-{num:04d}"
    today = dt.date.today().isoformat()
    out_path = ADR_DIR / f"{adr_id}-{slug}.md"

    content = f"""# {adr_id}: {args.title}

- **ID:** `{adr_id}`
- **Date:** `{today}`
- **Status:** `{args.status}`
- **Author:** `{args.author}`
- **Area:** `{args.area}`
- **Related RFC / Issue:** `TBD`

## Context

<Опишите проблему, ограничения и контекст решения.>

## Decision

<Опишите конкретное принятое решение и затронутые модули.>

## Rejected Alternatives

- **Альтернатива A:** <почему отклонена с фактами/цифрами>.

## Risks and Rollback

- **Риск:** <риск>. **Откат:** <как безопасно откатиться>.

## Acceptance Criteria

- [ ] <Конкретный проверяемый артефакт или тест>
- [ ] `bash .github/scripts/unit.sh` проходит без ошибок

## Independent Subagent Review

- **Date:** `TBD`
- **Reviewer Role:** `Independent Critic`
- **Verdict:** `Pending`
- **Findings Addressed:** <перечислите закрытые замечания>
"""
    if args.dry_run:
        print(f"DRY-RUN: would create {out_path.relative_to(ROOT)}")
        return 0
    out_path.write_text(content, encoding="utf-8")
    print(f"Created {out_path.relative_to(ROOT)} (remember to add it to docs/adrs/README.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
