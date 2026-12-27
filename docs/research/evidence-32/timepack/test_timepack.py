import hashlib
import json
import lzma
from pathlib import Path
import tempfile
import unittest

import timepack


class TimingTests(unittest.TestCase):
    def test_strict_limits_and_repeated_values(self):
        bins = [[1, 94], [100_000, 4], [250_000, 2]]
        stats = timepack.statistics(bins)
        self.assertEqual(stats, {"n": 100, "p50_ns": 1, "p95_ns": 100_000,
                                 "p99_ns": 250_000, "max_ns": 250_000})
        entry = {"series_id": "pure_standard_16", "cedar_stats": stats,
                 "loss_count": 1, "submitted": 1000}
        timepack.thresholds(entry, {"cedar_ns": bins})
        self.assertFalse(entry["slo_passed"])
        self.assertEqual(entry["p95_violation_count"], 6)
        self.assertEqual(entry["p99_violation_ratio"], 0.02)
        self.assertTrue(entry["slo_violations"]["loss"]["passed"])
        entry["submitted"] = 999
        timepack.thresholds(entry, {"cedar_ns": bins})
        self.assertFalse(entry["slo_violations"]["loss"]["passed"])

    def test_invalid_bins(self):
        for bins in ([], [[0, 0]], [[0, True]], [[-1, 1]], [[2, 1], [1, 1]], [[1, 1], [1, 1]]):
            with self.subTest(bins=bins), self.assertRaises(ValueError):
                timepack.statistics(bins)


    def test_paired_5_percent_is_inclusive(self):
        record = {"repeat_idx": 0, "pair_id": 0, "effects_completed": 1, "executor_calls": 1,
                  "outcomes": {"timely": 1}, "retries": 0, "timeouts": 0}
        core = dict(record, pair_side="core", wall_ns=105, pair_elapsed_ns=105)
        control = dict(record, pair_side="control", wall_ns=100, pair_elapsed_ns=100)
        self.assertTrue(timepack.paired(core, control)["within_5pct_exact_integer"])
        core.update(wall_ns=106, pair_elapsed_ns=106)
        self.assertFalse(timepack.paired(core, control)["within_5pct_exact_integer"])
        core["timeouts"] = 1
        with self.assertRaises(ValueError):
            timepack.paired(core, control)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.raw = Path(temp.name)
        self.output = self.raw / "test.json.xz"

    def fixture(self, late=True):
        sid = timepack.SOAK
        manifest = {
            "schema_version": "guanxi.cedar-bench.v1", "mode": "soak", "git_sha": "a" * 40,
            "cedar_policy_version": "4.16.0", "build_profile": "release", "os": "macos",
            "os_version": "macOS 27", "arch": "aarch64", "cpu_count": 1, "ram_bytes": 1,
            "rss_metric": "peak", "workers": 4, "seed": 1, "warmup_iters": 100, "repeats": 1,
            "soak_seconds": 1, "soak_rps": 4, "soak_window_secs": 1, "policy_hashes": {"p": "b" * 64},
            "input_sample_hashes": {"soak": "c" * 64}, "required_series": [sid], "series_order": [[sid]],
            "command": "/private/name", "sample_inputs": [{"name": "private"}],
        }
        base = {"series_id": sid, "repeat_idx": 0, "executor_called": False, "late_after_cutoff": False,
                "policy_code": "Allow", "expected_code": "Allow", "outcome": "timely", "allow_execution": True,
                "queue_wait_ns": 0, "e2e_ns": 1, "prep_ns": None, "cedar_ns": None, "post_fence_ns": None,
                "file_io_ns": None}
        rows = [dict(base, seq=seq, executor_called=True) for seq in (1, 0)]
        timeout = dict(base, outcome="fault", policy_code="EvaluationFault", allow_execution=False,
                       error_class="timeout_or_late_result", warning_queued_us=7, queue_wait_ns=100,
                       e2e_ns=5_000_000)
        rows.append(dict(timeout, seq=2))
        if late:
            rows.append(dict(base, seq=3, outcome="late", queue_wait_ns=100, e2e_ns=5_000_001))
        else:
            rows.append(dict(timeout, seq=3, raw_allow_execution=True, e2e_ns=5_000_001))
        outcomes = {"timely": 2, "late": int(late), "fault": 2 - int(late), "rejected": 0,
                    "expired_pre_eval": 0, "incomplete": 0}
        record = {
            "series_id": sid, "repeat_idx": 0, "profile": sid, "policy_name": "standard_16",
            "timing_scope": "e2e_only", "shape": "wall_clock_soak", "rule_count": 16,
            "warmup_iters": 100, "threads": 1, "workers": 1, "queue_capacity": 0, "batch_size": 0,
            "period_ms": 0, "deadline_ns": 5_000_000, "cutoff_ns": 0, "cutoff_after_last_deadline_ns": 0,
            "peak_queue_depth": 1, "peak_queue_age_ns": 100, "rss_before_bytes": 1, "rss_after_bytes": 1,
            "rss_peak_bytes": 1, "cpu_user_us": 1, "cpu_sys_us": 1, "wall_ns": 1_000_000_000, "load_ns": 0,
            "submit_rate_rps": 4, "complete_rate_rps": 2, "is_accelerated_volume": False,
            "submitted": 4, "accepted": 4, "evaluated": 4, "row_count": 4, "executor_calls": 2,
            "late_after_cutoff": 0, "late_allow_executor_calls": int(late), "stale_gen_allow_executor_calls": 0,
            "skipped_forbids_after_swap": 0, "expected_decision_checks": 4, "decision_mismatches": 0, **outcomes,
        }
        result = dict(record, outcomes=outcomes, loss_count=2, loss_ratio_of_submitted=0.5,
                      loss_ratio=0.5, decision_summary={"computed_checks": 4, "mismatches": 0, "uncomputed": 0,
                                                        "legitimate_denies": 0, "diagnostic_errors": 2 - int(late)},
                      e2e_missing_accepted=0, slo_violations={}, cedar_stats=None,
                      queue_wait_stats={"n": 4, "p50_ns": 0, "p95_ns": 100, "p99_ns": 100, "max_ns": 100},
                      e2e_accepted_stats={"n": 4, "p50_ns": 1, "p95_ns": 5_000_001,
                                          "p99_ns": 5_000_001, "max_ns": 5_000_001})
        del result["warmup_iters"]
        summary = {"manifest": manifest, "ok": not late, "error_count": 5 if late else 0,
                   "series": [result], "paired_overhead": []}
        for filename, obj in (("manifest.json", manifest), ("series.ndjson", record), ("summary.json", summary)):
            (self.raw / filename).write_text(json.dumps(obj))
        self.samples(rows)
        return rows

    def samples(self, rows):
        (self.raw / "samples.ndjson").write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_negative_round_trip(self):
        self.fixture()
        report = timepack.build(self.raw, self.output)
        self.assertEqual(report["sha256"], {
            name: hashlib.sha256((self.raw / name).read_bytes()).hexdigest() for name in timepack.FILES
        })
        self.assertEqual(report["status"], "negative_experiment")
        self.assertEqual(report["late_executor_calls"], 0)
        self.assertEqual(report["late_allow_executor_calls"], 1)
        self.assertEqual(report["series"][0]["timeout_or_late_result"], 1)
        deadline = report["series"][0]["deadline_violations"]
        self.assertEqual(deadline["e2e"]["violation_count"], 2)
        self.assertEqual(deadline["e2e"]["violation_ratio"], 0.5)
        self.assertEqual(deadline["queue_wait"]["violation_count"], 0)
        self.assertEqual(report["series"][0]["slo_violations"], {})
        self.assertEqual(report, timepack.verify(self.output))
        duplicate = self.raw / "same.xz"
        timepack.build(self.raw, duplicate)
        self.assertEqual(self.output.read_bytes(), duplicate.read_bytes())
        raw = lzma.decompress(self.output.read_bytes())
        self.assertNotIn(b"private", raw)
        histogram = json.loads(raw)["series"][0]["histograms"]
        self.assertEqual(histogram["e2e_ns"], [[1, 2], [5_000_000, 1], [5_000_001, 1]])
        self.assertEqual(histogram["warning_queued_us"], [[7, 1]])
        with self.assertRaises(FileExistsError):
            timepack.build(self.raw, self.raw / "summary.json")

    def test_filtered_permission(self):
        self.fixture(late=False)
        report = timepack.build(self.raw, self.output)
        self.assertEqual(report["status"], "descriptive")
        self.assertEqual(report["late_allow_executor_calls"], 0)
        self.assertEqual(report["raw_late_allow_execution"], 1)
        self.assertEqual(report["series"][0]["timeout_or_late_result"], 2)

    def test_burst_denominators(self):
        rows = self.fixture()
        record = json.loads((self.raw / "series.ndjson").read_bytes())
        record.update(series_id="burst_std16_100", profile="p3_burst", timing_scope="full_stages",
                      workers=4, queue_capacity=256, batch_size=100, period_ms=100,
                      timely=1, rejected=1, expired_pre_eval=1, late=1, fault=0, accepted=3, evaluated=2,
                      executor_calls=1, late_allow_executor_calls=0, expected_decision_checks=2)
        for row in rows:
            row["series_id"] = record["series_id"]
            del row["allow_execution"]
        rows[0].update(outcome="rejected", policy_code="None", executor_called=False, e2e_ns=None, queue_wait_ns=None)
        rows[2].update(outcome="expired_pre_eval", policy_code="None", queue_wait_ns=5_000_000)
        del rows[2]["error_class"]
        del rows[2]["warning_queued_us"]
        rows[1].update(cedar_ns=1, post_fence_ns=1)
        rows[3].update(cedar_ns=2, post_fence_ns=1)
        result = timepack.summarize(timepack.collect(record, rows))
        self.assertEqual(result["e2e_accepted_stats"]["n"], 3)
        self.assertEqual(result["queue_wait_stats"]["n"], 3)
        self.assertEqual(result["cedar_stats"]["n"], 2)
        self.assertEqual(result["p99_violation_count"], 2)
        self.assertEqual(result["loss_ratio_of_submitted"], 0.75)
        self.assertEqual(result["deadline_violations"]["queue_wait"]["violation_ratio"], 1 / 3)
        self.assertFalse(result["slo_passed"])

    def test_missing_and_duplicate_rows(self):
        rows = self.fixture()
        for bad in ([], rows[:-1], rows[:3] + [dict(rows[3], seq=2)],
                    rows[:3] + [dict(rows[3], outcome="timely")], rows[:3] + [dict(rows[3], e2e_ns=None)]):
            self.samples(bad)
            with self.assertRaises(ValueError):
                timepack.build(self.raw, self.output)
        self.assertFalse(self.output.exists())

    def test_summary_disagreement(self):
        self.fixture()
        path = self.raw / "summary.json"
        summary = json.loads(path.read_bytes())
        summary["series"][0]["queue_wait_stats"]["p99_ns"] = 99
        path.write_text(json.dumps(summary))
        with self.assertRaises(ValueError):
            timepack.build(self.raw, self.output)

    def test_series_coverage(self):
        self.fixture()
        path = self.raw / "series.ndjson"
        line = path.read_text()
        for rows in ("", line + "\n" + line, line.replace('"repeat_idx": 0', '"repeat_idx": 1')):
            path.write_text(rows)
            with self.assertRaises(ValueError):
                timepack.build(self.raw, self.output)

    def test_omitted_manifest_profile(self):
        self.fixture()
        manifest = json.loads((self.raw / "manifest.json").read_bytes())
        manifest.update(mode="full", repeats=3)
        manifest["required_series"] = sorted(set(timepack.plan("full")) - {"pure_dense_1024"})
        with self.assertRaisesRegex(ValueError, "required series"):
            timepack.metadata(manifest)

    def test_release_plan(self):
        self.fixture()
        manifest = json.loads((self.raw / "manifest.json").read_bytes())
        manifest.update(mode="core44", repeats=3, required_series=list(timepack.plan("core44")))
        logical = set(manifest["required_series"]) - set(timepack.PAIR) | {"paired_core_tax"}
        manifest["series_order"] = [sorted(logical)] * 3
        for bad in (dict(repeats=2), dict(warmup_iters=99)):
            with self.assertRaises(ValueError):
                timepack.metadata(manifest | bad)
        row = dict(series_id="pure_dense_512", repeat_idx=0, submitted=199, warmup_iters=100)
        with self.assertRaisesRegex(ValueError, "volume"):
            timepack.index([row], manifest)

    def test_archive_tampering(self):
        self.fixture()
        timepack.build(self.raw, self.output)
        archive = json.loads(lzma.decompress(self.output.read_bytes()))
        archive["series"][0]["histograms"]["e2e_ns"][0][1] = 1
        self.output.write_bytes(lzma.compress(timepack.encode(archive)))
        with self.assertRaisesRegex(ValueError, "digest"):
            timepack.verify(self.output)
        del archive["payload_sha256"]
        archive["payload_sha256"] = timepack.digest(archive)
        self.output.write_bytes(lzma.compress(timepack.encode(archive)))
        with self.assertRaisesRegex(ValueError, "coverage|missing"):
            timepack.verify(self.output)

    def test_deadline_and_status_without_source_flags(self):
        self.fixture()
        timepack.build(self.raw, self.output)
        pack = json.loads(lzma.decompress(self.output.read_bytes()))
        pack.update(source_ok=True, source_error_count=0)
        pack["series"][0]["late_allow_executor_calls"] = 0
        self.assertEqual(timepack.report(pack)["status"], "negative_experiment")
        hist = pack["series"][0]["histograms"]
        hist["e2e_ns"][1][0] -= 1
        with self.assertRaisesRegex(ValueError, "deadline"):
            timepack.report(pack)
        hist["e2e_ns"][1][0] += 1
        hist["queue_wait_ns"] = [[5_000_000, 4]]
        with self.assertRaisesRegex(ValueError, "deadline"):
            timepack.report(pack)

    def test_index(self):
        with self.assertRaisesRegex(ValueError, "no archives"):
            timepack.index_archives(self.raw)
        self.fixture()
        result = timepack.build(self.raw, self.output)
        other = self.raw / "a.json.xz"
        data = self.output.read_bytes()
        other.write_bytes(data)
        lines = timepack.index_archives(self.raw).splitlines()
        self.assertEqual(lines[0], "archive\tbytes\tseries\trequests\tstatus\tgit_sha\tarchive_sha256"
                         "\tjson_sha256\tsamples_sha256")
        self.assertEqual(lines[1].split("\t"), ["a.json.xz", str(len(data)), "1", "4", "negative_experiment",
                         "a" * 40, hashlib.sha256(data).hexdigest(),
                         hashlib.sha256(lzma.decompress(data)).hexdigest(), result["sha256"]["samples.ndjson"]])
        self.assertEqual(lines[2].split("\t")[0], self.output.name)
        other.write_bytes(data + b"x")
        with self.assertRaisesRegex(ValueError, "trailing"):
            timepack.index_archives(self.raw)


if __name__ == "__main__":
    unittest.main()
