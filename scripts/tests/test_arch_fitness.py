import importlib.util
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "arch_fitness.py"
SPEC = importlib.util.spec_from_file_location("arch_fitness", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
arch_fitness = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = arch_fitness
SPEC.loader.exec_module(arch_fitness)


def copy_minimal_workspace(dst: pathlib.Path) -> pathlib.Path:
    shutil.copy2(ROOT / "Cargo.toml", dst / "Cargo.toml")
    shutil.copytree(ROOT / "crates", dst / "crates")
    shutil.copytree(ROOT / "fixtures", dst / "fixtures")
    return dst


class TestArchFitnessCrateBoundaries(unittest.TestCase):
    def test_valid_workspace_with_guanxi_contract_dependency_passes(self) -> None:
        errors: list[str] = []
        arch_fitness.check_crate_boundaries(ROOT, errors)
        self.assertEqual(errors, [])

    def test_direct_forbidden_dependency_fails_with_crate_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            manifest = ws / "crates" / "guanxid" / "Cargo.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + '\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation for direct dependency")
            joined = "\n".join(errors)
            self.assertIn("guanxid", joined)
            self.assertIn("guanxi-dendrem", joined)

    def test_renamed_workspace_dependency_fails_with_crate_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[workspace.dependencies]\npeer = { package = "guanxi-dendrem", path = "crates/guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            guanxid_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            guanxid_cargo.write_text(
                guanxid_cargo.read_text(encoding="utf-8") + "\npeer.workspace = true\n",
                encoding="utf-8",
            )
            guanxid_lib = ws / "crates" / "guanxid" / "src" / "lib.rs"
            guanxid_lib.write_text(
                guanxid_lib.read_text(encoding="utf-8") + "\npub use peer::is_prompt_eligible;\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation for renamed workspace dependency")
            joined = "\n".join(errors)
            self.assertIn("guanxid", joined)
            self.assertIn("guanxi-dendrem", joined)
            self.assertIn("peer", joined)

    def test_direct_renamed_dependency_fails_with_crate_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            orch_cargo = ws / "crates" / "guanxi-orchestrator" / "Cargo.toml"
            orch_cargo.write_text(
                orch_cargo.read_text(encoding="utf-8")
                + '\ndaemon = { package = "guanxid", path = "../guanxid" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation for direct renamed dependency")
            joined = "\n".join(errors)
            self.assertIn("guanxi-orchestrator", joined)
            self.assertIn("guanxid", joined)

    def test_contract_depending_on_subsystem_crate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            # Remove guanxi-dendrem -> guanxi-contract edge so Cargo graph stays acyclic.
            dendrem_cargo = ws / "crates" / "guanxi-dendrem" / "Cargo.toml"
            dendrem_cargo.write_text(
                '[package]\nname = "guanxi-dendrem"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n',
                encoding="utf-8",
            )
            contract_cargo = ws / "crates" / "guanxi-contract" / "Cargo.toml"
            contract_cargo.write_text(
                contract_cargo.read_text(encoding="utf-8")
                + '\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation when guanxi-contract depends on guanxi-dendrem")
            joined = "\n".join(errors)
            self.assertIn("guanxi-contract", joined)
            self.assertIn("guanxi-dendrem", joined)

    def test_transitive_workspace_dependency_fails_with_crate_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            helper_dir = ws / "crates" / "guanxi-helper" / "src"
            helper_dir.mkdir(parents=True)
            (ws / "crates" / "guanxi-helper" / "Cargo.toml").write_text(
                '[package]\nname = "guanxi-helper"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (helper_dir / "lib.rs").write_text("", encoding="utf-8")
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8").replace(
                    '"crates/guanxi-orchestrator",',
                    '"crates/guanxi-orchestrator",\n    "crates/guanxi-helper",',
                ),
                encoding="utf-8",
            )
            guanxid_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            guanxid_cargo.write_text(
                guanxid_cargo.read_text(encoding="utf-8")
                + '\nguanxi-helper = { path = "../guanxi-helper" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation for transitive workspace dependency")
            joined = "\n".join(errors)
            self.assertIn("guanxid", joined)
            self.assertIn("guanxi-dendrem", joined)
            self.assertIn("guanxi-helper", joined)

    def test_invalid_manifest_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "Cargo.toml").write_text("[workspace\nbroken toml", encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected cargo metadata failure to report an error")
            self.assertIn("cargo metadata failed", "\n".join(errors))

    def test_missing_cargo_fails_closed(self) -> None:
        errors: list[str] = []
        arch_fitness.check_crate_boundaries(ROOT, errors, cargo_bin="")
        self.assertTrue(errors, "Expected missing cargo to fail closed")
        self.assertIn("cargo", "\n".join(errors))

    def test_non_workspace_local_path_shim_dependency_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim_dir = ws / "crates" / "external-shim" / "src"
            shim_dir.mkdir(parents=True)
            (ws / "crates" / "external-shim" / "Cargo.toml").write_text(
                '[package]\nname = "external-shim"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (shim_dir / "lib.rs").write_text("", encoding="utf-8")
            guanxid_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            guanxid_cargo.write_text(
                guanxid_cargo.read_text(encoding="utf-8")
                + '\nexternal-shim = { path = "../external-shim" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(errors, "Expected boundary violation for non-workspace local path shim")
            joined = "\n".join(errors)
            self.assertIn("guanxid", joined)
            self.assertIn("guanxi-dendrem", joined)
            self.assertIn("external-shim", joined)


class TestArchFitnessSchemaFixtures(unittest.TestCase):
    def test_repo_schema_fixtures_pass(self) -> None:
        errors: list[str] = []
        arch_fitness.check_schema_fixtures(ROOT, errors)
        self.assertEqual(errors, [])

    def test_valid_isolated_schema_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            sdir = ws / "fixtures" / "schema"
            sdir.mkdir(parents=True)
            (sdir / "contract.schema.json").write_text('{"$defs": {}}\n', encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_schema_fixtures(ws, errors)
            self.assertEqual(errors, [])

    def test_malformed_schema_json_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            sdir = ws / "fixtures" / "schema"
            sdir.mkdir(parents=True)
            (sdir / "broken.json").write_text("{not valid json", encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_schema_fixtures(ws, errors)
            self.assertTrue(errors, "Expected invalid JSON error")
            self.assertIn("fixtures/schema/broken.json", "\n".join(errors))

    def test_non_object_schema_json_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            sdir = ws / "fixtures" / "schema"
            sdir.mkdir(parents=True)
            (sdir / "array.json").write_text("[]\n", encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_schema_fixtures(ws, errors)
            self.assertTrue(errors, "Expected non-object schema JSON error")
            self.assertIn("fixtures/schema/array.json", "\n".join(errors))

    def test_missing_or_empty_schema_dir_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            errors_missing: list[str] = []
            arch_fitness.check_schema_fixtures(ws, errors_missing)
            self.assertTrue(errors_missing)
            self.assertIn("Missing fixtures/schema/", "\n".join(errors_missing))

            (ws / "fixtures" / "schema").mkdir(parents=True)
            errors_empty: list[str] = []
            arch_fitness.check_schema_fixtures(ws, errors_empty)
            self.assertTrue(errors_empty)
            self.assertIn("Expected >= 1 JSON Schema file", "\n".join(errors_empty))


if __name__ == "__main__":
    unittest.main()
