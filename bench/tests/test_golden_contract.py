import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "fixtures" / "schema" / "guanxi-contract-v0.9.schema.json"
GOLDEN_DIR = ROOT / "fixtures" / "golden"

EXPECTED_V09_FILES = [
    "v0_9_agui.json",
    "v0_9_capability.json",
    "v0_9_governor.json",
    "v0_9_intake.json",
    "v0_9_memory_otel.json",
    "v0_9_mesh_ops.json",
    "v0_9_n_minus_1_compat.json",
    "v0_9_policy.json",
    "v0_9_rpc.json",
    "v0_9_task_handoff.json",
    "v0_9_vault_ipc.json",
]


def is_non_bool_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class TestGoldenContractV09(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.defs = cls.schema["$defs"]

    def test_schema_has_draft_2020_12_and_defs(self) -> None:
        self.assertEqual(
            self.schema.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.assertIsInstance(self.defs, dict)
        self.assertGreaterEqual(len(self.defs), 90)

    def test_all_v0_9_envelopes_and_defs_exist_in_schema(self) -> None:
        actual_files = sorted(p.name for p in GOLDEN_DIR.glob("v0_9_*.json"))
        self.assertEqual(actual_files, EXPECTED_V09_FILES)

        total_cases = 0
        for fname in actual_files:
            data = json.loads((GOLDEN_DIR / fname).read_text(encoding="utf-8"))
            self.assertEqual(data.get("contract_version"), "0.9.0", fname)
            cases = data.get("cases")
            self.assertIsInstance(cases, list, fname)
            self.assertGreater(len(cases), 0, fname)

            seen_names: set[str] = set()
            for case in cases:
                name = case.get("name")
                def_name = case.get("def")
                self.assertIsInstance(name, str, fname)
                self.assertNotIn(name, seen_names, f"duplicate case {name} in {fname}")
                seen_names.add(name)
                self.assertIn(def_name, self.defs, f"{fname}/{name}: missing $defs/{def_name}")
                self.assertIn("payload", case, f"{fname}/{name}: missing payload")
                total_cases += 1

        self.assertGreaterEqual(total_cases, len(self.defs))

    def test_deep_benchmark_fields_otel_task_handoff_and_verdict(self) -> None:
        memory_cases = json.loads((GOLDEN_DIR / "v0_9_memory_otel.json").read_text(encoding="utf-8"))["cases"]
        otel_cases = [c["payload"] for c in memory_cases if c["def"] == "OtelRecordV1"]
        self.assertGreaterEqual(len(otel_cases), 1)
        for rec in otel_cases:
            self.assertEqual(rec["schema_namespace"], "guanxi.v1")
            self.assertTrue(rec["event_name"].startswith("guanxi.v1."))
            self.assertGreater(len(rec["event_name"]), len("guanxi.v1."))
            self.assertFalse(rec["event_name"].startswith("gen_ai."))
            for counter in (
                "input_tokens",
                "output_tokens",
                "cached_tokens",
                "latency_ms",
                "cost_usd_micros",
                "timestamp_ms",
            ):
                self.assertTrue(is_non_bool_int(rec[counter]), f"OtelRecordV1.{counter} must be int")
                self.assertGreaterEqual(rec[counter], 0)
            attrs = rec.get("attributes", {})
            self.assertIsInstance(attrs, dict)
            for attr_key in attrs:
                self.assertFalse(attr_key.startswith("gen_ai."), f"forbidden gen_ai attr {attr_key}")

        th_cases = json.loads((GOLDEN_DIR / "v0_9_task_handoff.json").read_text(encoding="utf-8"))["cases"]

        task_specs = [c["payload"] for c in th_cases if c["def"] == "TaskSpec"]
        self.assertGreaterEqual(len(task_specs), 1)
        for spec in task_specs:
            self.assertIsInstance(spec["task_id"], str)
            self.assertTrue(spec["task_id"].strip() == spec["task_id"] and spec["task_id"])
            self.assertTrue(bool(spec["goal"]))
            budget = spec["budget"]
            for field in ("max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"):
                self.assertTrue(is_non_bool_int(budget[field]), f"budget.{field}")
                self.assertGreater(budget[field], 0)
            self.assertIn(spec["locality"], {"migratable", "local_bound"})
            self.assertIn(spec["lease_scope"], {"LocalSingleNode", "FleetLinearizable"})

        handoffs = [c["payload"] for c in th_cases if c["def"] == "HandoffEnvelope"]
        self.assertGreaterEqual(len(handoffs), 1)
        for env in handoffs:
            self.assertLess(env["from_cycle"], env["to_cycle"])
            comp = env["compaction"]
            self.assertLessEqual(comp["compacted_tokens"], comp["original_tokens"])
            self.assertTrue(is_non_bool_int(env["fencing_epoch"]) and env["fencing_epoch"] >= 0)
            for list_field in ("confirmed_progress", "open_requirements", "artifact_refs"):
                self.assertIsInstance(env[list_field], list)

        verdicts = [c["payload"] for c in th_cases if c["def"] == "VerifierVerdict"]
        self.assertGreaterEqual(len(verdicts), 1)
        for verdict in verdicts:
            self.assertIn(verdict["outcome"], {"pass", "retry", "escalate"})
            self.assertTrue(bool(verdict["reason"]))
            for list_field in ("checks_passed", "checks_failed", "evidence_refs"):
                self.assertIsInstance(verdict[list_field], list)

    def test_historical_v0_1_smoke_fixture_preserved(self) -> None:
        smoke = json.loads((GOLDEN_DIR / "contract_v0_1_smoke.json").read_text(encoding="utf-8"))
        self.assertEqual(smoke["contract_version"], "0.1.0-alpha")
        self.assertEqual(smoke["schema_namespace"], "guanxi.v1")
        self.assertEqual(len(smoke["ports"]), 9)


if __name__ == "__main__":
    unittest.main()
