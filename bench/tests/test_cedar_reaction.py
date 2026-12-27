"""Mutation tests for the standalone #93 reaction verifier."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cedar_reaction as profile  # noqa: E402


class ReactionVerifier(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.manifest = {
            **profile.EXPECTED,
            "git_sha": "a" * 40, "dirty": False,
            "os": "macos", "arch": "aarch64", "os_version": "test",
            "rustc": "rustc test", "cpu_model": "test", "cpu_count": 1, "ram_bytes": 1,
            "series": [],
        }
        self.rows = []
        for series in profile.plan():
            self.manifest["series"].append({
                **series, "wall_ns": 10_000_000, "rss_peak_bytes": 1, "cpu_user_us": 1, "cpu_sys_us": 0,
            })
            overflow = series["case"] == "integer_overflow"
            for seq in range(profile.SAMPLES):
                detected = seq * 10_000
                self.rows.append({
                    **series, "seq": seq, "policy_code": "EvaluationFault", "effect": "Deny",
                    "allow_execution": False, "error_class": series["case"],
                    "cedar_raw_decision": "Allow" if overflow else None, "error_count": int(overflow),
                    "event_id": 1, "repeat_count": 1 if series["warning"] == "insert" else 2,
                    "detected_at_ns": detected, "warning_at_ns": detected + seq + 1,
                    "response_at_ns": detected + seq + 5, "warning_ns": seq + 1, "response_ns": seq + 5,
                })
        self.write()

    def write(self):
        raw = "".join(json.dumps(row) + "\n" for row in self.rows).encode()
        (self.path / "samples.ndjson").write_bytes(raw)
        self.manifest["samples_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.path / "manifest.json").write_text(json.dumps(self.manifest))

    def test_exact_ranks_and_separate_intervals(self):
        result = profile.verify(self.path)
        self.assertEqual(len(result["series"]), 12)
        for series in result["series"]:
            self.assertEqual(series["fault"], 1000)
            self.assertEqual(series["submit_rate_rps"], 100_000)
            self.assertEqual(series["warning_ns"], {
                "n": 1000, "p50_ns": 500, "p95_ns": 950, "p99_ns": 990, "max_ns": 1000,
            })
            self.assertEqual(series["response_ns"], {
                "n": 1000, "p50_ns": 504, "p95_ns": 954, "p99_ns": 994, "max_ns": 1004,
            })

    def test_missing_result_even_with_updated_digest(self):
        del self.rows[51]
        self.write()
        with self.assertRaisesRegex(ValueError, "incomplete samples"):
            profile.verify(self.path)

    def test_missing_series_even_when_removed_from_manifest(self):
        self.manifest["series"].pop()
        del self.rows[-profile.SAMPLES:]
        self.write()
        with self.assertRaisesRegex(ValueError, "incomplete series"):
            profile.verify(self.path)

    def test_invalid_facts_and_timings_even_with_updated_digest(self):
        first = self.rows[0]
        for field, value in {
            "seq": 1, "allow_execution": True, "effect": "Allow", "error_class": "integer_overflow",
            "cedar_raw_decision": "Allow", "repeat_count": 1, "event_id": 0,
            "detected_at_ns": True, "warning_at_ns": None, "warning_ns": 0, "response_ns": 77,
        }.items():
            with self.subTest(field=field):
                self.rows[0] = {**first, field: value}
                self.write()
                with self.assertRaises(ValueError):
                    profile.verify(self.path)

    def test_duplicate_key_in_nested_manifest_object(self):
        manifest = self.path / "manifest.json"
        data = manifest.read_bytes().replace(b'"wall_ns":', b'"wall_ns": 0, "wall_ns":', 1)
        manifest.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "duplicate JSON key 'wall_ns'"):
            profile.verify(self.path)

    def test_duplicate_key_in_sample_even_with_updated_digest(self):
        samples = self.path / "samples.ndjson"
        raw = samples.read_bytes().replace(
            b'"allow_execution": false', b'"allow_execution": true, "allow_execution": false', 1
        )
        samples.write_bytes(raw)
        self.manifest["samples_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.path / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "duplicate JSON key 'allow_execution'"):
            profile.verify(self.path)

    def test_digest_mismatch_and_dirty_guard(self):
        self.manifest["dirty"] = True
        self.write()
        with self.assertRaisesRegex(ValueError, "dirty"):
            profile.verify(self.path)
        self.assertTrue(profile.verify(self.path, allow_dirty=True)["dirty"])
        samples = self.path / "samples.ndjson"
        samples.write_bytes(samples.read_bytes().replace(b'"event_id": 1', b'"event_id": 2', 1))
        with self.assertRaisesRegex(ValueError, "samples_sha256"):
            profile.verify(self.path, allow_dirty=True)
