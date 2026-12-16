#!/usr/bin/env python3
"""Mechanical architecture fitness checks for Guanxi v3.1."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ERRORS: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        ERRORS.append(msg)


def check_root_maps() -> None:
    limits = {"AGENTS.md": 110, "CLAUDE.md": 40, "GEMINI.md": 40}
    for rel, max_lines in limits.items():
        p = ROOT / rel
        check(p.is_file(), f"Missing root navigation map: {rel}")
        if p.is_file():
            lines = p.read_text(encoding="utf-8").splitlines()
            check(len(lines) <= max_lines, f"{rel} has {len(lines)} lines (limit <= {max_lines})")
            if rel != "AGENTS.md":
                check("AGENTS.md" in "\n".join(lines), f"{rel} must point to AGENTS.md")


def check_skills() -> None:
    expected = {
        "guanxi-research-rfc",
        "guanxi-adr",
        "guanxi-implement-ralph",
        "guanxi-external-docs-ci",
        "guanxi-contract-sync",
        "guanxi-verify-ship",
    }
    skills_dir = ROOT / ".agents" / "skills"
    check(skills_dir.is_dir(), "Missing .agents/skills/ directory")
    if not skills_dir.is_dir():
        return
    found = {d.name for d in skills_dir.iterdir() if d.is_dir()}
    for name in sorted(expected):
        check(name in found, f"Missing required shared skill: .agents/skills/{name}/SKILL.md")
    for d in sorted(skills_dir.iterdir()):
        if not d.is_dir():
            continue
        sm = d / "SKILL.md"
        check(sm.is_file(), f"Skill directory {d.name} missing SKILL.md")
        if sm.is_file():
            txt = sm.read_text(encoding="utf-8")
            check(txt.startswith("---\n"), f"{sm.relative_to(ROOT)} missing YAML frontmatter")
            check(f"name: {d.name}" in txt, f"{sm.relative_to(ROOT)} frontmatter name mismatch")
            check("description:" in txt, f"{sm.relative_to(ROOT)} missing description in frontmatter")


def check_adrs_and_rfcs() -> None:
    adr_dir = ROOT / "docs" / "adrs"
    adr_readme = (adr_dir / "README.md").read_text(encoding="utf-8") if (adr_dir / "README.md").is_file() else ""
    check(bool(adr_readme), "Missing docs/adrs/README.md")
    adr_files = sorted(p for p in adr_dir.glob("ADR-*.md"))
    check(len(adr_files) >= 3, f"Expected >= 3 ADRs, found {len(adr_files)}")
    required_adr_sections = [
        "## Context",
        "## Decision",
        "## Rejected Alternatives",
        "## Risks and Rollback",
        "## Acceptance Criteria",
        "## Independent Subagent Review",
    ]
    for p in adr_files:
        check(re.match(r"^ADR-\d{4}-[a-z0-9.-]+\.md$", p.name) is not None, f"Bad ADR filename: {p.name}")
        check(p.name in adr_readme, f"{p.name} is not indexed in docs/adrs/README.md")
        txt = p.read_text(encoding="utf-8")
        for sec in required_adr_sections:
            check(sec in txt, f"{p.name} missing required section '{sec}'")

    rfc_dir = ROOT / "docs" / "rfcs"
    rfc_readme = (rfc_dir / "README.md").read_text(encoding="utf-8") if (rfc_dir / "README.md").is_file() else ""
    check(bool(rfc_readme), "Missing docs/rfcs/README.md")
    rfc_files = sorted(p for p in rfc_dir.glob("RFC-*.md"))
    check(len(rfc_files) >= 1, "Expected >= 1 RFC in docs/rfcs/")
    for p in rfc_files:
        check(re.match(r"^RFC-\d{4}-[a-z0-9.-]+\.md$", p.name) is not None, f"Bad RFC filename: {p.name}")
        check(p.name in rfc_readme, f"{p.name} is not indexed in docs/rfcs/README.md")


def check_external_docs_index() -> None:
    ext_dir = ROOT / "docs" / "external"
    readme_p = ext_dir / "README.md"
    check(readme_p.is_file(), "Missing docs/external/README.md")
    if not readme_p.is_file():
        return
    readme = readme_p.read_text(encoding="utf-8")
    cards = sorted(p.name for p in ext_dir.glob("*.md") if p.name != "README.md")
    check(len(cards) >= 1, "docs/external/ must contain external tool cards")
    for card in cards:
        check(card in readme, f"External doc card docs/external/{card} is not listed in docs/external/README.md")


def check_crate_boundaries() -> None:
    # Core crates must depend only on guanxi-contract, never cross-import each other's internals.
    isolated = {
        "guanxid": ["guanxi-orchestrator", "guanxi_orchestrator", "guanxi-dendrem", "guanxi_dendrem"],
        "guanxi-dendrem": ["guanxid", "guanxi-orchestrator", "guanxi_orchestrator"],
        "guanxi-orchestrator": ["guanxid", "guanxi-dendrem", "guanxi_dendrem"],
    }
    for crate, forbidden in isolated.items():
        crate_dir = ROOT / "crates" / crate
        cargo = crate_dir / "Cargo.toml"
        check(cargo.is_file(), f"Missing crate manifest: crates/{crate}/Cargo.toml")
        if cargo.is_file():
            cargo_txt = cargo.read_text(encoding="utf-8")
            for bad in forbidden:
                check(bad not in cargo_txt, f"Boundary violation: crates/{crate}/Cargo.toml references forbidden crate '{bad}'")
        for rs in crate_dir.rglob("*.rs"):
            txt = rs.read_text(encoding="utf-8")
            for bad in forbidden:
                if f"use {bad}" in txt or f"extern crate {bad}" in txt:
                    check(False, f"Boundary violation: {rs.relative_to(ROOT)} imports forbidden crate '{bad}'")


def check_golden_fixtures() -> None:
    gdir = ROOT / "fixtures" / "golden"
    check(gdir.is_dir(), "Missing fixtures/golden/")
    if not gdir.is_dir():
        return
    files = list(gdir.glob("*.json"))
    check(len(files) >= 1, "Expected >= 1 golden JSON fixture in fixtures/golden/")
    for fp in files:
        try:
            json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            check(False, f"Invalid JSON in {fp.relative_to(ROOT)}: {exc}")


def main() -> int:
    check_root_maps()
    check_skills()
    check_adrs_and_rfcs()
    check_external_docs_index()
    check_crate_boundaries()
    check_golden_fixtures()
    if ERRORS:
        print("ARCH FITNESS FAILED:")
        for err in ERRORS:
            print(f"  - {err}")
        return 1
    print("ARCH FITNESS PASSED (maps, 6 skills, RFC/ADR templates, external docs index, crate boundaries, golden fixtures)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
