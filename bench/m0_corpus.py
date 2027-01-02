"""Offline corpus and D5 preflight. This module never executes a task."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

CATALOG = Path(__file__).with_name("corpus") / "m0.json"
PRIMARY = (
    "terminal-bench/sound-change-cascade",
    "terminal-bench/session-window-debug",
    "terminal-bench/react-lead-form",
)
RESERVE = ("terminal-bench/risk-scorer-replay", "terminal-bench/fin-saccr-rwa")
INFRA_REASONS = {
    "image_unavailable",
    "environment_resource_limit",
    "required_dependency_unavailable",
    "verifier_incompatible",
}
PLAN_FIELDS = ("task_id", "suite", "revision", "task_digest")


def parse_json(raw):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def identifier(value):
    return isinstance(value, str) and bool(value) and value == value.strip()


def require_rows(rows, fields):
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not all(identifier(row.get(field)) for field in fields)
        for row in rows
    ):
        raise ValueError(f"Expected rows with fields {', '.join(fields)}")


def resolve_corpus(catalog):
    if catalog["schema_version"] != "guanxi.bench.corpus/1.0":
        raise ValueError("Unsupported corpus schema")
    tasks = catalog["tasks"]
    require_rows(tasks, (*PLAN_FIELDS, "family", "purpose"))
    if tuple(row["task_id"] for row in tasks) != PRIMARY + RESERVE:
        raise ValueError("Frozen M0 order changed")
    if [row["purpose"] for row in tasks] != ["development"] * 3 + ["reserve"] * 2:
        raise ValueError("Activate a reserve through the replacement log")

    catalog_tasks = {row["task_id"]: row for row in tasks}
    active = list(PRIMARY)
    excluded = set(PRIMARY)
    replacements = catalog["replacement_log"]
    require_rows(replacements, ("outgoing", "incoming", "outcome", "reason", "evidence_digest"))
    for index, row in enumerate(replacements):
        outgoing, incoming = row["outgoing"], row["incoming"]
        if outgoing not in active or index >= len(RESERVE) or incoming != RESERVE[index]:
            raise ValueError("Replacement must retire an active M0 task and use the next reserve")
        if (
            row["outcome"] != "infra_error"
            or row["reason"] not in INFRA_REASONS
            or not digest(row["evidence_digest"])
        ):
            raise ValueError("Replacement requires reproduced infrastructure failure and evidence")
        active[active.index(outgoing)] = incoming
        excluded.add(incoming)

    extra = catalog["additional_development"]
    require_rows(extra, (*PLAN_FIELDS, "family", "source"))
    if any(row["task_id"] in catalog_tasks.keys() - excluded for row in extra):
        raise ValueError("Activate a reserve before registering another revision")
    development = [row for row in tasks if row["task_id"] in excluded] + extra
    by_id = {}
    seen = set()
    for row in development:
        task_id, revision = row["task_id"], row["revision"]
        family = row["family"]
        if (
            (task_id, revision) in seen
            or by_id.get(task_id, (family, row["suite"])) != (family, row["suite"])
            or row["suite"] not in {"TB", "LIVE"}
            or not digest(row["task_digest"])
        ):
            raise ValueError(f"Invalid or inconsistent development identity: {task_id}")
        seen.add((task_id, revision))
        by_id[task_id] = (family, row["suite"])

    disclosures = catalog["disclosures"]
    require_rows(disclosures, ("task_id", "revision", "disclosed_at", "purpose"))
    for row in disclosures:
        if (row["task_id"], row["revision"]) not in seen:
            raise ValueError("Disclosure requires prior registration as development")
        disclosed_at = datetime.fromisoformat(row["disclosed_at"])
        if disclosed_at.tzinfo is None:
            raise ValueError("Disclosure requires a timestamp with timezone")
    return active, development


def check_history(previous, current):
    resolve_corpus(previous)
    for field in ("dataset", "tasks"):
        if previous[field] != current[field]:
            raise ValueError(f"Frozen corpus changed: {field}")
    for field in ("replacement_log", "additional_development", "disclosures"):
        earlier = previous[field]
        if current[field][:len(earlier)] != earlier:
            raise ValueError(f"Corpus history must be append-only: {field}")
    return current["replacement_log"][len(previous["replacement_log"]):]


def check_evidence(replacements, directory):
    for row in replacements:
        expected = row["evidence_digest"]
        if directory is None:
            raise ValueError("New replacements require infrastructure evidence files")
        report = directory / expected
        with report.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != expected:
            raise ValueError(f"Infrastructure evidence digest mismatch: {row['outgoing']}")


def check_disjoint(development, confirmation):
    require_rows(confirmation, ("task_id", "family"))
    if not confirmation:
        raise ValueError("D5 requires a nonempty confirmation snapshot")
    if len({row["task_id"] for row in confirmation}) != len(confirmation):
        raise ValueError("D5 confirmation task IDs must be unique")
    ids = {row["task_id"] for row in development}
    families = {row["family"] for row in development}
    overlaps = {
        row["task_id"] for row in confirmation
        if row["task_id"] in ids or row["family"] in families
    }
    if overlaps:
        raise ValueError("D5 development overlap: " + ", ".join(sorted(overlaps)))


def plan_task(development, task_id, revision):
    for row in development:
        if row["task_id"] == task_id and row["revision"] == revision:
            return {**{field: row[field] for field in PLAN_FIELDS}, "purpose": "development"}
    raise ValueError("Register this exact task revision as development before participant use")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirmation", type=Path, required=True,
                        help="Current confirmation ID and family list as JSON")
    parser.add_argument("--confirmation-digest", required=True,
                        help="Expected SHA-256 from the accepted corpus snapshot")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--task", nargs=2, metavar=("ID", "REVISION"),
                        help="Check a selected development revision and emit its #68 fields")
    output.add_argument("--m0-order", action="store_true", help="Emit the current M0 order")
    parser.add_argument("--previous", type=Path, required=True,
                        help="Last accepted Git snapshot for append-only review")
    parser.add_argument("--evidence-dir", type=Path,
                        help="Directory with reports named by digest for new replacement records")
    args = parser.parse_args()
    try:
        raw_catalog = CATALOG.read_bytes()
        catalog = parse_json(raw_catalog)
        active, development = resolve_corpus(catalog)
        replacements = check_history(parse_json(args.previous.read_bytes()), catalog)
        check_evidence(replacements, args.evidence_dir)
        raw_confirmation = args.confirmation.read_bytes()
        confirmation_digest = hashlib.sha256(raw_confirmation).hexdigest()
        if confirmation_digest != args.confirmation_digest:
            raise ValueError("D5 confirmation snapshot digest mismatch")
        confirmation = parse_json(raw_confirmation)
        check_disjoint(development, confirmation)
        if args.task:
            print(json.dumps(plan_task(development, *args.task)))
        if args.m0_order:
            print(json.dumps(active))
        print(f"D5 passed: confirmation={confirmation_digest} tasks={len(confirmation)} "
              f"development_registry={hashlib.sha256(raw_catalog).hexdigest()}", file=sys.stderr)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
