import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestGoldenContractSmoke(unittest.TestCase):
    def test_golden_contract_fixture(self):
        fixture_path = ROOT / "fixtures" / "golden" / "contract_v0_1_smoke.json"
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertEqual(data["contract_version"], "0.1.0-alpha")
        self.assertEqual(data["schema_namespace"], "guanxi.v1")
        self.assertEqual(len(data["ports"]), 9)
        self.assertIn("T2_PROPOSED", data["memory_tiers"])
        self.assertIn("LocalSingleNode", data["lease_scopes"])


if __name__ == "__main__":
    unittest.main()
