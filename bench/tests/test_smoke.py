import json
import pathlib
import sys
import unittest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from schema_validator import validate_against_def

ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestGoldenContractSmoke(unittest.TestCase):
    def test_golden_contract_fixture(self):
        fixture_path = ROOT / "fixtures" / "golden" / "contract_v0_1_smoke.json"
        schema_path = ROOT / "fixtures" / "schema" / "guanxi-contract-v0.9.schema.json"
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        schema = json.loads(schema_path.read_text(encoding="utf-8"))

        self.assertEqual(data["contract_version"], "0.1.0-alpha")
        self.assertEqual(data["schema_namespace"], "guanxi.v1")
        self.assertEqual(len(data["ports"]), 9)
        self.assertIn("T2_PROPOSED", data["memory_tiers"])
        self.assertIn("LocalSingleNode", data["lease_scopes"])

        for level in data["trust_levels"]:
            self.assertEqual(validate_against_def(schema, "TrustLevel", level), [])
        for scope in data["lease_scopes"]:
            self.assertEqual(validate_against_def(schema, "LeaseScope", scope), [])
        for tier in data["memory_tiers"]:
            self.assertEqual(validate_against_def(schema, "MemoryTier", tier), [])


if __name__ == "__main__":
    unittest.main()
