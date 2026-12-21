import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = str(ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import scaffold_common  # noqa: E402


class TestScaffoldCommon(unittest.TestCase):
    def test_normalize_slug_accepts_valid_and_rejects_bad_slugs(self) -> None:
        self.assertEqual(scaffold_common.normalize_slug("Smoke Check"), "smoke-check")
        self.assertEqual(scaffold_common.normalize_slug("vault-v1.1"), "vault-v1.1")
        for bad in ("", "   ", "---", ".", "..", "...", "a..b", ".hidden", "trail."):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    scaffold_common.normalize_slug(bad)

    def test_next_number_uses_max_plus_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            self.assertEqual(scaffold_common.next_number(d, "ADR"), 1)
            (d / "ADR-0001-a.md").write_text("", encoding="utf-8")
            (d / "ADR-0005-b.md").write_text("", encoding="utf-8")
            (d / "ADR-bad.md").write_text("", encoding="utf-8")
            self.assertEqual(scaffold_common.next_number(d, "ADR"), 6)

    def test_write_exclusive_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "ADR-0001-test.md"
            scaffold_common.write_exclusive(p, "first")
            self.assertEqual(p.read_text(encoding="utf-8"), "first")
            with self.assertRaises(FileExistsError):
                scaffold_common.write_exclusive(p, "second")

    def test_cli_dry_run_and_validation(self) -> None:
        ok_adr = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "new_adr.py"), "smoke-check", "Smoke Check", "--dry-run"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
        self.assertEqual(ok_adr.returncode, 0, ok_adr.stderr)
        self.assertIn("DRY-RUN:", ok_adr.stdout)

        bad_area = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "new_adr.py"),
                "smoke-check",
                "Smoke Check",
                "--area",
                "area:invalid",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
        self.assertNotEqual(bad_area.returncode, 0)

        bad_slug_rfc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "new_rfc.py"), "..", "Bad", "--dry-run"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
        self.assertNotEqual(bad_slug_rfc.returncode, 0)

        ok_rfc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "new_rfc.py"), "smoke-check", "Smoke Check", "--dry-run"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
        self.assertEqual(ok_rfc.returncode, 0, ok_rfc.stderr)
        self.assertIn("DRY-RUN:", ok_rfc.stdout)


if __name__ == "__main__":
    unittest.main()
