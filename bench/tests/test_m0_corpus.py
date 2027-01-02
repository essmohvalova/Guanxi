import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
try:
    from m0_corpus import (
        CATALOG, PRIMARY, RESERVE, check_disjoint, check_evidence, check_history, plan_task, resolve_corpus,
    )
    from verify_m0_harbor import dataset_index
finally:
    sys.path.remove(str(BENCH))


class CorpusTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CATALOG.read_text(encoding="utf-8"))

    def replacement(self, outgoing=PRIMARY[0], incoming=RESERVE[0], **fields):
        self.catalog["replacement_log"].append({
            "outgoing": outgoing,
            "incoming": incoming,
            "outcome": "infra_error",
            "reason": "image_unavailable",
            "evidence_digest": "1" * 64,
            **fields,
        })

    def test_pins_and_plan_projection(self):
        active, development = resolve_corpus(self.catalog)
        self.assertEqual(active, list(PRIMARY))
        self.assertEqual([row["task_id"] for row in development], list(PRIMARY))
        planned = plan_task(development, PRIMARY[0], "5")
        self.assertEqual(planned, {
            "task_id": PRIMARY[0], "suite": "TB", "revision": "5", "purpose": "development",
            "task_digest": "65d43e3fe13768e8983f31bf7b9d265d1a15c4d6a721e5cff469c39cbebf2367",
        })
        with self.assertRaisesRegex(ValueError, "exact task revision"):
            plan_task(development, PRIMARY[0], "3.0.0")
        with self.assertRaisesRegex(ValueError, "before participant use"):
            plan_task(development, RESERVE[0], "5")

    def test_frozen_order_and_baseline_purpose(self):
        self.catalog["tasks"].reverse()
        with self.assertRaisesRegex(ValueError, "order"):
            resolve_corpus(self.catalog)
        self.catalog["tasks"].reverse()
        self.catalog["tasks"][3]["purpose"] = "development"
        with self.assertRaisesRegex(ValueError, "replacement log"):
            resolve_corpus(self.catalog)

    def test_replacement_retains_excluded_ids_and_preserves_slots(self):
        self.replacement(outgoing=PRIMARY[1])
        self.replacement(outgoing=RESERVE[0], incoming=RESERVE[1])
        active, development = resolve_corpus(self.catalog)
        self.assertEqual(active, [PRIMARY[0], RESERVE[1], PRIMARY[2]])
        self.assertEqual({row["task_id"] for row in development}, set(PRIMARY + RESERVE))
        self.assertEqual(plan_task(development, RESERVE[1], "5")["purpose"], "development")

    def test_replacement_rejects_bad_outcome_reason_evidence_or_order(self):
        cases = [
            {"outcome": "wrong"}, {"outcome": "agent_error"}, {"outcome": "unknown"},
            {"reason": "low_reward"}, {"evidence_digest": "not a digest"},
            {"incoming": RESERVE[1]}, {"outgoing": RESERVE[0]},
        ]
        for case in cases:
            with self.subTest(case=case):
                self.catalog["replacement_log"].clear()
                self.replacement(**case)
                with self.assertRaises(ValueError):
                    resolve_corpus(self.catalog)

    def test_d5_blocks_revised_id_and_related_family_across_suites(self):
        self.replacement()
        _, development = resolve_corpus(self.catalog)
        for confirmation in (
            [{"task_id": PRIMARY[0], "family": "another-family", "revision": "99"}],
            [{"task_id": "other/repository", "family": development[0]["family"], "suite": "LIVE"}],
        ):
            with self.assertRaisesRegex(ValueError, "D5 development overlap"):
                check_disjoint(development, confirmation)
        check_disjoint(development, [{"task_id": "other/repository", "family": "unrelated"}])
        with self.assertRaises(ValueError):
            check_disjoint(development, [{"task_id": "other/repository"}])

    def test_common_registry_and_disclosure(self):
        live = {
            "task_id": "live/project", "family": "other-family", "suite": "LIVE",
            "revision": "a", "task_digest": "2" * 64, "source": "synthetic",
        }
        self.catalog["additional_development"].append(live)
        record = {"task_id": live["task_id"], "revision": live["revision"],
                  "purpose": "live-probe", "disclosed_at": "2027-01-02T00:00:00+00:00"}
        self.catalog["disclosures"].append(record)
        _, development = resolve_corpus(self.catalog)
        self.assertEqual(plan_task(development, live["task_id"], live["revision"])["suite"], "LIVE")
        with self.assertRaisesRegex(ValueError, "D5 development overlap"):
            check_disjoint(development, [live])
        record["task_id"] = RESERVE[1]
        record["revision"] = "5"
        with self.assertRaisesRegex(ValueError, "prior registration"):
            resolve_corpus(self.catalog)

    def test_later_revision_retains_family_and_requires_prior_activation(self):
        row = dict(self.catalog["tasks"][0], revision="6", task_digest="3" * 64, source="synthetic")
        self.catalog["additional_development"].append(row)
        _, development = resolve_corpus(self.catalog)
        self.assertEqual(plan_task(development, PRIMARY[0], "6")["task_digest"], "3" * 64)
        row["family"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            resolve_corpus(self.catalog)
        self.catalog["additional_development"] = [
            dict(self.catalog["tasks"][3], revision="6", task_digest="3" * 64, source="synthetic")
        ]
        with self.assertRaisesRegex(ValueError, "Activate a reserve"):
            resolve_corpus(self.catalog)

    def test_history_cannot_remove_a_previous_replacement(self):
        earlier = copy.deepcopy(self.catalog)
        self.replacement()
        check_history(earlier, self.catalog)
        with self.assertRaisesRegex(ValueError, "append-only"):
            check_history(self.catalog, earlier)
        revised = copy.deepcopy(self.catalog)
        revised["tasks"][0]["family"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "Frozen corpus"):
            check_history(self.catalog, revised)

    def test_new_replacement_requires_evidence_bound_to_digest(self):
        earlier = copy.deepcopy(self.catalog)
        raw = b"synthetic infrastructure failure report"
        checksum = hashlib.sha256(raw).hexdigest()
        self.replacement(evidence_digest=checksum)
        new = check_history(earlier, self.catalog)
        with self.assertRaisesRegex(ValueError, "evidence files"):
            check_evidence(new, None)
        with tempfile.TemporaryDirectory() as directory:
            location = Path(directory)
            report = location / checksum
            report.write_bytes(b"wrong report")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                check_evidence(new, location)
            report.write_bytes(raw)
            check_evidence(new, location)
        check_evidence(check_history(self.catalog, self.catalog), None)

    def test_d5_cli_requires_pinned_nonempty_disjoint_snapshot(self):
        cases = [
            ([], None, "nonempty"),
            ([{"task_id": PRIMARY[0], "family": "other"}], None, "D5 development overlap"),
            ([{"task_id": "other/task", "family": "other"}], "f" * 64, "digest mismatch"),
            ([{"task_id": "other/task", "family": "other"}] * 2, None, "unique"),
            ([{"task_id": "other/task", "family": "other"}], None, ""),
        ]
        with tempfile.TemporaryDirectory() as directory:
            selection = Path(directory) / "confirmation.json"
            previous = Path(directory) / "previous.json"
            previous.write_bytes(CATALOG.read_bytes())
            for tasks, expected, error in cases:
                with self.subTest(tasks=tasks, error=error):
                    raw = json.dumps(tasks).encode("utf-8")
                    selection.write_bytes(raw)
                    snapshot = expected or hashlib.sha256(raw).hexdigest()
                    result = subprocess.run(
                        [sys.executable, str(BENCH / "m0_corpus.py"),
                         "--previous", str(previous), "--confirmation", str(selection),
                         "--confirmation-digest", snapshot, "--m0-order"], capture_output=True, text=True, check=False,
                    )
                    if error:
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(result.stdout, "")
                        self.assertIn(error, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(json.loads(result.stdout), list(PRIMARY))
                        self.assertIn(f"confirmation={snapshot} tasks=1", result.stderr)

            self.replacement()
            previous.write_text(json.dumps(self.catalog), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(BENCH / "m0_corpus.py"),
                 "--previous", str(previous), "--confirmation", str(selection),
                 "--confirmation-digest", snapshot, "--m0-order"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("append-only", result.stderr)


class NativeDatasetTest(unittest.TestCase):
    def test_dataset_rejects_drift_missing_or_duplicate_identity(self):
        dataset = {"name": "org/bench", "release": "4.1.0", "hub_revision": 5,
                   "dataset_digest": "a" * 64, "task_count": 2}
        task = SimpleNamespace(available=True, organization_name="org", task_name="one",
                               content_hash="b" * 64, version="1", revision=2, yanked_at=None)
        snapshot = SimpleNamespace(
            organization_name="org", dataset_name="bench", revision=5, version="4.1.0",
            content_hash="a" * 64, yanked_at=None,
            tasks=[task, SimpleNamespace(**{**vars(task), "task_name": "two"})],
        )
        self.assertEqual(dataset_index(snapshot, dataset)["org/one"], ("2", "1", "b" * 64))
        for field, value in (("content_hash", "c" * 64), ("revision", 6), ("tasks", [task])):
            with self.subTest(field=field):
                drift = copy.copy(snapshot)
                setattr(drift, field, value)
                with self.assertRaises(ValueError):
                    dataset_index(drift, dataset)
        snapshot.tasks[1].task_name = "one"
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            dataset_index(snapshot, dataset)
        snapshot.tasks[1].available = False
        with self.assertRaisesRegex(ValueError, "unavailable"):
            dataset_index(snapshot, dataset)


if __name__ == "__main__":
    unittest.main()
