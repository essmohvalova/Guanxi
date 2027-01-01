"""Проверки #66 без установки движка, Docker и сетевых вызовов."""

from pathlib import Path
import re
import tomllib
import unittest

BENCH = Path(__file__).resolve().parents[1]
ENV = BENCH / "env/harbor"


def read(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


class HarborEnvironment(unittest.TestCase):
    def test_isolated_pins(self):
        base = read(BENCH / "pyproject.toml")["project"]
        self.assertEqual(base["requires-python"], ">=3.11")
        self.assertFalse(base.get("dependencies"))
        project = read(ENV / "pyproject.toml")
        self.assertEqual(project["project"]["dependencies"], ["harbor==0.32.0"])
        self.assertEqual(project["project"]["requires-python"], "==3.12.16")
        self.assertEqual((ENV / ".python-version").read_text().strip(), "3.12.16")
        self.assertEqual(project["tool"]["uv"]["required-version"], "==0.14.0")
        self.assertRegex((ENV / "uv-bootstrap.txt").read_text(),
                         r"^uv==0\.14\.0 --hash=sha256:[0-9a-f]{64}\n?$")

    def test_lock(self):
        lock = read(ENV / "uv.lock")
        self.assertEqual(lock["requires-python"], "==3.12.16")
        packages = {p["name"]: p for p in lock["package"]}
        self.assertEqual(packages["harbor"]["version"], "0.32.0")
        self.assertTrue({"inspect-ai", "inspect-harbor"}.isdisjoint(packages))
        self.assertEqual(packages["guanxi-bench-harbor"]["dependencies"], [{"name": "harbor"}])
        for package in lock["package"]:
            with self.subTest(name=package["name"]):
                for dep in package.get("dependencies", []):
                    self.assertIn(dep["name"], packages)
                if package["name"] == "guanxi-bench-harbor":
                    continue
                self.assertEqual(package["source"], {"registry": "https://pypi.org/simple"})
                self.assertTrue(package["wheels"])
                for artifact in package["wheels"] + ([package["sdist"]] if "sdist" in package else []):
                    self.assertTrue(artifact["url"].startswith("https://files.pythonhosted.org/"))
                    self.assertIsNotNone(re.fullmatch("sha256:[0-9a-f]{64}", artifact["hash"]))
