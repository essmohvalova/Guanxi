"""Исполняемые примеры #68. Проверяют формат обмена, без импорта движка."""

import hashlib
import json
import re
import unittest
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "m0"
SPEC = Path(__file__).resolve().parents[2] / "docs/experiments/m0-data-spec.md"


def digest(plan):
    data = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def require(condition):
    if not condition:
        raise ValueError("Нарушена целостность проекции #68")


def unique(rows, key):
    index = {}
    for row in rows:
        value = row[key]
        require(isinstance(value, str) and value and value not in index)
        index[value] = row
    return index


def money(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12})?", value))
    return Decimal(value)


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)


def exchange(manifest, rows):
    """Проверка связей синтетического снимка #36 и левого соединения для #40."""
    require(manifest["schema_version"] == "guanxi.bench.run/2.0")
    require(manifest["attempt_schema_version"] == "guanxi.bench.attempt/2.0")
    plan = manifest["plan"]
    require(manifest["plan_digest"] == digest(plan))
    require(plan["profiles"] and all(is_digest(v) for v in plan["profiles"].values()))
    require(is_digest(plan["evaluator_digest"]))
    require(type(plan["retry_limit"]) is int and plan["retry_limit"] >= 0)
    tasks = unique(plan["tasks"], "task_id")
    slots = unique(plan["slots"], "slot_id")
    require(sum(Fraction(t["weight"]) for t in tasks.values()) == 1)
    expected = set()
    for t in tasks.values():
        require(Fraction(t["weight"]) > 0 and type(t["k"]) is int and t["k"] > 0)
        require(is_digest(t["task_digest"]) and t["revision"] and t["purpose"])
        require(t["suite"] in ("TB", "LIVE"))
        require(t["suite"] != "LIVE" or t["k"] == 1)
        for profile in plan["profiles"]:
            for epoch in range(1, t["k"] + 1):
                expected.add((profile, t["task_id"], epoch))
    seen = set()
    for slot in slots.values():
        p, t, e = slot["profile"], slot["task_id"], slot["epoch"]
        require(p in plan["profiles"] and t in tasks and type(e) is int and e > 0)
        key = (p, t, e)
        require(key not in seen)
        seen.add(key)
        require(slot["role"] == ("main" if key in expected else "extra"))
    require(expected <= seen)

    eligible = sum(tasks[s["task_id"]]["suite"] != "LIVE" or s["role"] != "main"
                   for s in slots.values())
    require(plan["retry_limit"] <= eligible)
    attempts = {}
    by_slot = {s: {} for s in slots}
    for r in rows:
        require({"source_digest", "reason", "trial_id", "atif_version"} <= r.keys())
        require(r["source_digest"] is None or is_digest(r["source_digest"]))
        require(r["schema_version"] == manifest["attempt_schema_version"])
        require(r["plan_id"] == plan["plan_id"] and r["plan_digest"] == manifest["plan_digest"])
        a, s, n = r["attempt_id"], r["slot_id"], r["attempt_no"]
        require(isinstance(a, str) and a and s in slots and type(n) is int and n in (1, 2))
        if a in attempts:
            require(json.dumps(attempts[a], sort_keys=True) == json.dumps(r, sort_keys=True))
            continue
        require(n not in by_slot[s])
        attempts[a] = by_slot[s][n] = r
        known = money(r["known_cost_usd"])
        require(r["cost_usd"] is None or known == money(r["cost_usd"]))
        out = r["outcome"]
        require(out in {"solved", "wrong", "agent_error", "agent_limit", "infra_error", "unknown", "aborted"})
        if out not in ("solved", "wrong"):
            require(isinstance(r["reason"], str) and r["reason"])
        for call in r["calls"]:
            require({"request_id", "session_id", "step_id"} <= call.keys())
            require(call["step_id"] is None or type(call["step_id"]) is int)
        scores = sorted(r["evaluations"], key=lambda x: x["ordinal"])
        require(bool(scores) == (out in ("solved", "wrong")))
        for i, score in enumerate(scores, 1):
            require(type(score["ordinal"]) is int and is_digest(score["artifact_digest"]))
            require(score["ordinal"] == i and score["evaluator"] == plan["evaluator"])
            require(score["artifact_digest"] == scores[0]["artifact_digest"])
            require(type(score["reward"]) is int and score["reward"] in (0, 1))
        if scores:
            require(scores[0]["reward"] == int(out == "solved"))
    unique([r for r in attempts.values() if r["trial_id"] is not None], "trial_id")
    for field, key in (("calls", "call_id"), ("evaluations", "evaluation_id")):
        unique([item for r in attempts.values() for item in r[field]], key)

    retries = 0
    values = {}
    for s, group in by_slot.items():
        if 2 in group:
            retries += 1
            require(1 in group and group[1]["outcome"] == "infra_error")
            require(group[1]["reason"] in plan["retry_reasons"])
            slot = slots[s]
            require(slot["role"] != "main" or tasks[slot["task_id"]]["suite"] != "LIVE")
        outcome = group[len(group)]["outcome"] if group else None
        values[s] = {"solved": 1, "wrong": 0, "agent_error": 0, "agent_limit": 0}.get(outcome)
    require(retries <= plan["retry_limit"])
    return attempts, values


def summary(manifest, rows, profile):
    attempts, values = exchange(manifest, rows)
    plan = manifest["plan"]
    tasks = unique(plan["tasks"], "task_id")
    require(profile in plan["profiles"])
    weights = {s["slot_id"]: Fraction(tasks[s["task_id"]]["weight"]) / tasks[s["task_id"]]["k"]
               for s in plan["slots"] if s["profile"] == profile and s["role"] == "main"}
    lower = sum(w for s, w in weights.items() if values[s] == 1)
    missing = sum(w for s, w in weights.items() if values[s] is None)
    costs = [r for r in attempts.values() if r["slot_id"] in weights]
    known = sum((money(r["known_cost_usd"]) for r in costs), Decimal(0))
    solved = sum(values[s] == 1 for s in weights)
    ratio = known / solved if solved and all(r["cost_usd"] is not None for r in costs) else None
    return (None if missing else lower, lower, lower + missing, known, ratio)


class TestSchema(unittest.TestCase):
    def setUp(self):
        self.m = json.loads((FIXTURES / "run_manifest.json").read_text())
        self.rows = [json.loads(line) for line in (FIXTURES / "results.jsonl").read_text().splitlines()]

    def test_primary_and_extra(self):
        attempts, values = exchange(self.m, self.rows)
        self.assertEqual((len(values), len(attempts)), (8, 7))
        self.assertIsNone(values["M1-live1"])
        self.assertEqual(values["M0-tb2"], 0)  # Повторная оценка дала 1.
        self.assertEqual(sum(money(r["known_cost_usd"]) for r in attempts.values()), Decimal(".08"))
        self.assertEqual(summary(self.m, self.rows, "M0"),
                         (Fraction(3, 4), Fraction(3, 4), Fraction(3, 4), Decimal(".06"), Decimal(".03")))
        self.assertEqual(summary(self.m, self.rows, "M1"), (None, 0, Fraction(1, 2), Decimal(".01"), None))

    def test_reimport_and_order(self):
        self.assertEqual(exchange(self.m, self.rows), exchange(self.m, self.rows[::-1] + self.rows))

    def test_zero_and_unknown(self):
        self.assertIsNone(summary(self.m, [self.rows[2]], "M0")[-1])
        self.rows[1]["cost_usd"] = None
        self.assertIsNone(summary(self.m, self.rows, "M0")[-1])
        self.rows[3].update(cost_usd="0", known_cost_usd="0")
        self.assertEqual(summary(self.m, [self.rows[3]], "M0")[-1], 0)

    def test_conflicts(self):
        for change in ({"outcome": "wrong"}, {"attempt_id": "other"}, {"cost_usd": "0.02"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                exchange(self.m, self.rows + [dict(self.rows[1], **change)])

    def test_invalid_records(self):
        for change in ({"plan_digest": "bad"}, {"slot_id": "absent"}, {"cost_usd": "-1"},
                       {"schema_version": "future"}, {"reason": "other"}, {"attempt_no": True},
                       {"trial_id": self.rows[1]["trial_id"]}, {"calls": self.rows[1]["calls"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                exchange(self.m, [dict(self.rows[0], **change)] + self.rows[1:])
        with self.assertRaises(ValueError):
            exchange(self.m, self.rows[1:])

    def test_live_retry_and_plan_drift(self):
        rows = [dict(r, slot_id="M0-live1") for r in self.rows[:2]]
        with self.assertRaises(ValueError):
            exchange(self.m, rows)
        self.m["plan"]["slots"].pop(0)
        with self.assertRaises(ValueError):
            exchange(self.m, [])
        self.m["plan_digest"] = digest(self.m["plan"])
        with self.assertRaises(ValueError):
            exchange(self.m, [])

    def test_missing_fields_and_types(self):
        with self.assertRaises(ValueError):
            summary(self.m, self.rows, "M9")
        with self.assertRaises(ValueError):
            exchange(self.m, [dict(self.rows[-1], reason=None)])
        with self.assertRaises(ValueError):
            exchange(self.m, [{k: v for k, v in self.rows[-1].items() if k != "source_digest"}])
        self.rows[2]["evaluations"][0]["ordinal"] = True
        with self.assertRaises(ValueError):
            exchange(self.m, self.rows)

    def test_previous_version(self):
        text = SPEC.read_text(encoding="utf-8")
        manifest = json.loads(text.split("```json\n")[1].split("```")[0])
        rows = [json.loads(x) for x in text.split("```jsonl\n")[1].split("```")[0].splitlines()]
        self.assertEqual(manifest["schema_version"], "guanxi.bench.run/1.0")
        self.assertEqual({r["run_id"] for r in rows}, {manifest["run_id"]})
        self.assertEqual({r["schema_version"] for r in rows}, {manifest["attempt_schema_version"]})
        self.assertEqual(sum(money(r["cost_usd"]) for r in rows), money(manifest["spent_usd"]))
        self.assertEqual(set(manifest["dataset"]["task_ids"]), {r["task_id"] for r in rows})
        with self.assertRaises(ValueError):
            exchange(manifest, rows)
