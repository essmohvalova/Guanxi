"""Unit tests for the independent Guanxi #93 Cedar benchmark verifier (`bench/cedar_verify.py`)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cedar_verify as cv  # noqa: E402


def _make_valid_bundle(tmpdir: Path) -> None:
    sha = "a" * 64
    manifest = {
        "schema_version": cv.EXPECTED_SCHEMA_VERSION,
        "mode": "core44",
        "git_sha": "deadbeef",
        "cedar_policy_version": cv.EXPECTED_CEDAR_VERSION,
        "build_profile": "release",
        "os": "macos",
        "arch": "aarch64",
        "os_version": "macOS 27.2.1",
        "cpu_count": 15,
        "ram_bytes": 24 * 1024**3,
        "rss_metric": "ru_maxrss_peak_bytes",
        "workers": 4,
        "seed": 20261223,
        "warmup_iters": 100,
        "repeats": 3,
        "no_paid_models": True,
        "no_network": True,
        "no_mock_engine": True,
        "synthetic_only": True,
        "adr0002_reference": {
            "median_us_low": 4,
            "median_us_high": 11,
            "source": "ADR-0002",
            "caveat": "Upstream benchmark conditions differ.",
        },
        "policy_hashes": {"standard_16": sha},
        "required_series": ["pure_standard_16", "burst_std16_100", "paired_core_tax_core", "paired_core_tax_control"],
        "series_order": [["pure_standard_16", "burst_std16_100"]] * 3,
        "open_profiles": ["soak_24h_113"],
        "command": "cargo run --release -p guanxid --example cedar_bench -- --mode core44",
        "started_at_unix_ms": 1000,
        "finished_at_unix_ms": 2000,
    }
    series: list[dict] = []
    samples: list[dict] = []

    for rep in range(3):
        # pure_standard_16: 100 samples, 50_000 ns (passes < 100us / < 250us)
        series.append(
            {
                "series_id": "pure_standard_16",
                "profile": "p1_pure_cedar",
                "repeat_idx": rep,
                "submitted": 100,
                "accepted": 100,
                "evaluated": 100,
                "rejected": 0,
                "expired_pre_eval": 0,
                "fault": 0,
                "timely": 100,
                "late": 0,
                "incomplete": 0,
                "late_after_cutoff": 0,
                "executor_calls": 50,
                "late_allow_executor_calls": 0,
                "stale_gen_allow_executor_calls": 0,
                "decision_mismatches": 0,
                "row_count": 100,
                "deadline_ns": 0,
                "cutoff_ns": 0,
                "cutoff_after_last_deadline_ns": 0,
                "skipped_forbids_after_swap": 0,
            }
        )
        for i in range(100):
            is_allow = i < 50
            samples.append(
                {
                    "series_id": "pure_standard_16",
                    "repeat_idx": rep,
                    "seq": i,
                    "class": "file.read" if is_allow else "deny",
                    "outcome": "timely",
                    "policy_code": "Allow" if is_allow else "ExplicitForbid",
                    "expected_code": "Allow" if is_allow else "ExplicitForbid",
                    "executor_called": is_allow,
                    "late_after_cutoff": False,
                    "queue_wait_ns": 0,
                    "prep_ns": 100,
                    "cedar_ns": 50_000 if i < 99 else 120_000,
                    "post_fence_ns": 50,
                    "e2e_ns": 50_150,
                    "file_io_ns": 0,
                    "window": f"q{(i // 25) + 1}",
                }
            )

        # burst_std16_100: 1000 submitted, 1 rejected (0.1% exact boundary passes <= 0.1%)
        series.append(
            {
                "series_id": "burst_std16_100",
                "profile": "p3_burst",
                "repeat_idx": rep,
                "submitted": 1000,
                "accepted": 999,
                "evaluated": 999,
                "rejected": 1,
                "expired_pre_eval": 0,
                "fault": 0,
                "timely": 999,
                "late": 0,
                "incomplete": 0,
                "late_after_cutoff": 0,
                "executor_calls": 999,
                "late_allow_executor_calls": 0,
                "stale_gen_allow_executor_calls": 0,
                "decision_mismatches": 0,
                "row_count": 1000,
                "deadline_ns": 5_000_000,
                "cutoff_ns": 30_000_000,
                "cutoff_after_last_deadline_ns": 25_000_000,
                "skipped_forbids_after_swap": 0,
            }
        )
        for i in range(1000):
            is_rej = i == 0
            samples.append(
                {
                    "series_id": "burst_std16_100",
                    "repeat_idx": rep,
                    "seq": i,
                    "class": "file.read",
                    "outcome": "rejected" if is_rej else "timely",
                    "policy_code": "None" if is_rej else "Allow",
                    "expected_code": "Allow",
                    "executor_called": not is_rej,
                    "late_after_cutoff": False,
                    "queue_wait_ns": 0 if is_rej else 500_000,
                    "prep_ns": 0,
                    "cedar_ns": 0 if is_rej else 20_000,
                    "post_fence_ns": 0,
                    "e2e_ns": 0 if is_rej else 1_200_000,
                    "file_io_ns": 0,
                    "window": "spike",
                }
            )

        # paired_core_tax: equal effects (10 == 10), overhead = 3.0% (passes <= 5.0%)
        for side, elapsed in (("core", 103_000_000), ("control", 100_000_000)):
            sid = f"paired_core_tax_{side}"
            series.append(
                {
                    "series_id": sid,
                    "profile": "p5_paired_overhead",
                    "repeat_idx": rep,
                    "submitted": 10,
                    "accepted": 10,
                    "evaluated": 10,
                    "rejected": 0,
                    "expired_pre_eval": 0,
                    "fault": 0,
                    "timely": 10,
                    "late": 0,
                    "incomplete": 0,
                    "late_after_cutoff": 0,
                    "executor_calls": 10,
                    "late_allow_executor_calls": 0,
                    "stale_gen_allow_executor_calls": 0,
                    "decision_mismatches": 0,
                    "row_count": 10,
                    "deadline_ns": 0,
                    "cutoff_ns": 0,
                    "cutoff_after_last_deadline_ns": 0,
                    "skipped_forbids_after_swap": 0,
                    "pair_id": rep,
                    "pair_side": side,
                    "effects_completed": 10,
                    "pair_elapsed_ns": elapsed,
                }
            )
            for i in range(10):
                samples.append(
                    {
                        "series_id": sid,
                        "repeat_idx": rep,
                        "seq": i,
                        "class": side,
                        "outcome": "timely",
                        "policy_code": "Allow",
                        "expected_code": "Allow",
                        "executor_called": True,
                        "late_after_cutoff": False,
                        "queue_wait_ns": 0,
                        "prep_ns": 0,
                        "cedar_ns": 10_000,
                        "post_fence_ns": 0,
                        "e2e_ns": elapsed // 10,
                        "file_io_ns": 0,
                    }
                )

    (tmpdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (tmpdir / "series.ndjson").write_text("\n".join(json.dumps(r) for r in series) + "\n", encoding="utf-8")
    (tmpdir / "samples.ndjson").write_text("\n".join(json.dumps(r) for r in samples) + "\n", encoding="utf-8")


class CedarVerifyTests(unittest.TestCase):
    def test_nearest_rank_exact_integer_ceil(self) -> None:
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 50), 50)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 95), 95)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 99), 99)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 102)), 95), 96)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 202)), 99), 199)
        with self.assertRaises(ValueError):
            cv.nearest_rank_int([], 95)

    def test_strict_lt_counts_equality_as_violation(self) -> None:
        st = cv.summarize_timings([99_999, 100_000, 100_001], strict_lt_ns=100_000)
        self.assertEqual(st["violation_count"], 2)
        self.assertAlmostEqual(st["violation_ratio"], 2 / 3)

    def test_valid_bundle_passes_and_renders_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_valid_bundle(root)
            rep = cv.verify_run_dir(root, enforce_slo=True)
            self.assertTrue(rep["ok"], msg=f"errors={rep['errors']} slo={rep['slo_failures']}")
            md = cv.render_markdown(rep)
            self.assertIn("pure_standard_16", md)
            self.assertIn("4–11 us", md)

    def test_deleting_required_series_from_copy_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            copy = Path(td) / "copy"
            src.mkdir()
            _make_valid_bundle(src)
            shutil.copytree(src, copy)
            lines = (copy / "series.ndjson").read_text(encoding="utf-8").splitlines()
            filtered = [ln for ln in lines if not (json.loads(ln)["series_id"] == "pure_standard_16" and json.loads(ln)["repeat_idx"] == 2)]
            (copy / "series.ndjson").write_text("\n".join(filtered) + "\n", encoding="utf-8")
            rep = cv.verify_run_dir(copy, enforce_slo=True)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("pure_standard_16" in e for e in rep["errors"]))

    def test_late_allow_executor_call_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_valid_bundle(root)
            lines = (root / "samples.ndjson").read_text(encoding="utf-8").splitlines()
            mutated = []
            changed = False
            for ln in lines:
                obj = json.loads(ln)
                if not changed and obj["series_id"] == "burst_std16_100" and obj["outcome"] == "timely":
                    obj["outcome"] = "late"
                    obj["executor_called"] = True
                    changed = True
                mutated.append(json.dumps(obj))
            (root / "samples.ndjson").write_text("\n".join(mutated) + "\n", encoding="utf-8")
            rep = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("safety violation" in e for e in rep["errors"]))

    def test_paired_overhead_rejects_mismatched_effects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_valid_bundle(root)
            lines = (root / "series.ndjson").read_text(encoding="utf-8").splitlines()
            mutated = []
            for ln in lines:
                obj = json.loads(ln)
                if obj["series_id"] == "paired_core_tax_core" and obj["repeat_idx"] == 0:
                    obj["effects_completed"] = 9
                mutated.append(json.dumps(obj))
            (root / "series.ndjson").write_text("\n".join(mutated) + "\n", encoding="utf-8")
            rep = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("paired_overhead" in e for e in rep["errors"]))

    def test_equality_on_p95_threshold_fails_slo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_valid_bundle(root)
            lines = (root / "samples.ndjson").read_text(encoding="utf-8").splitlines()
            mutated = []
            for ln in lines:
                obj = json.loads(ln)
                if obj["series_id"] == "pure_standard_16" and obj["repeat_idx"] == 0 and obj["seq"] >= 94:
                    obj["cedar_ns"] = 100_000
                mutated.append(json.dumps(obj))
            (root / "samples.ndjson").write_text("\n".join(mutated) + "\n", encoding="utf-8")
            rep = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("p95=100000ns >= 100000ns" in f for f in rep["slo_failures"]))

    def test_deleting_single_raw_sample_row_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_valid_bundle(root)
            lines = (root / "samples.ndjson").read_text(encoding="utf-8").splitlines()
            (root / "samples.ndjson").write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
            rep = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("row_count mismatch" in e or "!= submitted" in e for e in rep["errors"]))


if __name__ == "__main__":
    unittest.main()
