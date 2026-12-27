"""Integrity checks using a disposable copy of actual output. Never writes to raw."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from measure import PROFILES, schedule, digest
from verify import verify, stats

RAW = Path(sys.argv.pop(1))


class CheckEvidence(unittest.TestCase):
    def test_schedule(self):
        plan = list(schedule())
        self.assertEqual(len(plan), 36)
        for profile in PROFILES:
            self.assertEqual([o for _, p, o in plan if p == profile], ["AB", "BA"] * 6)
            for order in ["AB", "BA"]:
                self.assertEqual([sum(o == order and p == profile for _, p, o in plan[i::3])
                                  for i in range(3)], [2, 2, 2])

    def test_nearest_rank_strict(self):
        for slow, expected in [(25, True), (26, False)]:
            times = [1_000_000] * slow + [999_999] * (500 - slow)
            s = stats(times, (1_000_000, 2_000_000))
            self.assertEqual(s["ge95"], slow)
            self.assertEqual(s["meets_limits"], expected)
        for slow, expected in [(5, True), (6, False)]:
            times = [2_000_000] * slow + [999_999] * (500 - slow)
            s = stats(times, (1_000_000, 2_000_000))
            self.assertEqual(s["meets_limits"], expected)
        self.assertRaises(ValueError, stats, [], (1, 2))

    def test_recompute(self):
        data = verify(RAW)
        self.assertEqual(len(data["pairs"]), 36)
        self.assertEqual(sum(pair[k]["n"] for pair in data["pairs"] for k in "AB"), 48000)

    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "raw"
            shutil.copytree(RAW, copy)
            (copy / "01-dense_1024-AB.json").unlink()
            self.assertRaises(ValueError, verify, copy)

    def test_fault_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "raw"
            shutil.copytree(RAW, copy)
            f = copy / "01-dense_1024-AB.json"
            original = f.read_bytes()
            manifest_file = copy / "manifest.json"
            manifest = json.loads(manifest_file.read_text())
            record = next(r for r in manifest["files"] if r["name"] == f.name)
            f.write_bytes(original + b" ")
            self.assertRaises(ValueError, verify, copy)
            # Even fresh checksums must not hide a missing sample or invalid decision.
            for mutate in [
                lambda d: d["B"]["ns"].pop(),
                lambda d: d["A"]["ns"].__setitem__(0, -1),
                lambda d: d["probes"][2].update(reasons=[]),
                lambda d: d["diagnostics"][0].update(allow_execution=True),
                lambda d: d.update(policy_sha256="0" * 64),
                lambda d: d.update(order="BA"),
            ]:
                candidate = json.loads(original)
                mutate(candidate)
                f.write_text(json.dumps(candidate))
                record["sha256"] = digest(f)
                manifest_file.write_text(json.dumps(manifest))
                self.assertRaises(ValueError, verify, copy)


if __name__ == "__main__":
    unittest.main()
