import importlib.util
import inspect
import os
import pathlib
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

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

    def _create_symlink_or_skip(self, link_path: pathlib.Path, target_path: pathlib.Path) -> None:
        try:
            link_path.symlink_to(target_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable in this environment: {exc}")

    def test_fixture_discovery_and_json_reads_reject_symlinks_and_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = pathlib.Path(outer)
            outside_dir = outer_path / "outside_fixtures"
            outside_dir.mkdir()
            (outside_dir / "secret_outside.json").write_text('{"secret": true}\n', encoding="utf-8")

            # 1. Escaping fixtures/golden and fixtures/schema directories rejected before glob().
            ws_dir_escape = outer_path / "repo_dir_escape"
            (ws_dir_escape / "fixtures").mkdir(parents=True)
            self._create_symlink_or_skip(ws_dir_escape / "fixtures" / "golden", outside_dir)
            self._create_symlink_or_skip(ws_dir_escape / "fixtures" / "schema", outside_dir)

            golden_dir_errors: list[str] = []
            arch_fitness.check_golden_fixtures(ws_dir_escape, golden_dir_errors)
            golden_dir_joined = "\n".join(golden_dir_errors)
            self.assertIn("Directory escapes repository root: fixtures/golden", golden_dir_joined)
            self.assertNotIn("secret_outside.json", golden_dir_joined)

            schema_dir_errors: list[str] = []
            arch_fitness.check_schema_fixtures(ws_dir_escape, schema_dir_errors)
            schema_dir_joined = "\n".join(schema_dir_errors)
            self.assertIn("Directory escapes repository root: fixtures/schema", schema_dir_joined)
            self.assertNotIn("secret_outside.json", schema_dir_joined)

            # 2. Individual escaping and internal symlinked JSON fixtures rejected.
            ws_file_sym = outer_path / "repo_file_sym"
            (ws_file_sym / "fixtures" / "golden").mkdir(parents=True)
            (ws_file_sym / "fixtures" / "schema").mkdir(parents=True)
            (ws_file_sym / "fixtures" / "golden" / "real.json").write_text('{"ok": true}\n', encoding="utf-8")
            (ws_file_sym / "fixtures" / "schema" / "real.json").write_text('{"$defs": {}}\n', encoding="utf-8")
            self._create_symlink_or_skip(
                ws_file_sym / "fixtures" / "golden" / "esc.json",
                outside_dir / "secret_outside.json",
            )
            self._create_symlink_or_skip(
                ws_file_sym / "fixtures" / "golden" / "alias.json",
                pathlib.Path("real.json"),
            )
            self._create_symlink_or_skip(
                ws_file_sym / "fixtures" / "schema" / "esc.json",
                outside_dir / "secret_outside.json",
            )
            self._create_symlink_or_skip(
                ws_file_sym / "fixtures" / "schema" / "alias.json",
                pathlib.Path("real.json"),
            )

            golden_file_errors: list[str] = []
            arch_fitness.check_golden_fixtures(ws_file_sym, golden_file_errors)
            golden_file_joined = "\n".join(golden_file_errors)
            self.assertIn("JSON fixture escapes repository root: fixtures/golden/esc.json", golden_file_joined)
            self.assertIn("Forbidden symlinked json fixture: fixtures/golden/alias.json", golden_file_joined)

            schema_file_errors: list[str] = []
            arch_fitness.check_schema_fixtures(ws_file_sym, schema_file_errors)
            schema_file_joined = "\n".join(schema_file_errors)
            self.assertIn("JSON fixture escapes repository root: fixtures/schema/esc.json", schema_file_joined)
            self.assertIn("Forbidden symlinked json fixture: fixtures/schema/alias.json", schema_file_joined)


class TestArchFitnessDocsLinks(unittest.TestCase):
    def test_repo_docs_relative_links_pass(self) -> None:
        errors: list[str] = []
        arch_fitness.check_docs_relative_links(ROOT, errors)
        self.assertEqual(errors, [])

    def test_valid_links_external_anchors_and_code_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "README.md").write_text("# Root\n", encoding="utf-8")
            sub = ws / "docs" / "sub"
            sub.mkdir(parents=True)
            (sub / "target.md").write_text("# Target\n", encoding="utf-8")
            (ws / "docs" / "guide.md").write_text(
                "\n".join(
                    [
                        "# Guide",
                        "[root](../README.md)",
                        "[sub](./sub/target.md#section-1)",
                        '[titled](sub/target.md "Title")',
                        "[angled](<sub/target.md#frag>)",
                        "[ext-https](https://example.com/nonexistent)",
                        "[ext-http](http://example.com/nonexistent)",
                        "[mail](mailto:test@example.com)",
                        "[anchor](#local-heading)",
                        "Inline code `[broken](missing.md)` and ``[broken2](missing2.md)`` ignored.",
                        "```markdown",
                        "[broken-fence](missing-fence.md)",
                        "```",
                        "~~~text",
                        "[broken-tilde](missing-tilde.md)",
                        "~~~",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            self.assertEqual(errors, [])

    def test_broken_relative_link_fails_with_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "docs").mkdir(parents=True)
            (ws / "docs" / "broken.md").write_text(
                "# Broken\nSee [missing](no-such-file.md#top).\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("docs/broken.md:2", errors[0])
            self.assertIn("no-such-file.md#top", errors[0])

    def _create_symlink_or_skip(self, link_path: pathlib.Path, target_path: pathlib.Path) -> None:
        try:
            link_path.symlink_to(target_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable in this environment: {exc}")

    def test_link_escaping_repo_root_fails_even_if_target_exists(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = pathlib.Path(outer)
            outside_file = outer_path / "secret.txt"
            outside_file.write_text("Outside\n", encoding="utf-8")
            ws = outer_path / "repo"
            (ws / "docs").mkdir(parents=True)
            (ws / "README.md").write_text("# Root\n", encoding="utf-8")
            (ws / "docs" / "escape.md").write_text(
                "\n".join(
                    [
                        "[escape](../../secret.txt)",
                        "[reenter](../../repo/README.md)",
                        "[phantom](does-not-exist/../../README.md)",
                        "[abs](/etc/hosts)",
                        "[win-drive](C:/repo/README.md)",
                        r"[win-slash](sub\target.md)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 6, f"Unexpected errors: {errors}")
            self.assertIn("../../secret.txt", joined)
            self.assertIn("../../repo/README.md", joined)
            self.assertIn("does-not-exist/../../README.md", joined)
            self.assertIn("/etc/hosts", joined)
            self.assertIn("C:/repo/README.md", joined)
            self.assertIn(r"sub\target.md", joined)

    def test_symlink_target_and_source_escaping_or_dangling_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = pathlib.Path(outer)
            outside_file = outer_path / "outside.txt"
            outside_file.write_text("Outside\n", encoding="utf-8")
            outside_md = outer_path / "outside.md"
            outside_md.write_text("# Outside\n", encoding="utf-8")
            ws = outer_path / "repo"
            (ws / "docs" / "adrs").mkdir(parents=True)
            (ws / "docs" / "adrs" / "README.md").write_text(
                "# ADRs\n[ADR-0001](ADR-0001-escape.md)\n",
                encoding="utf-8",
            )
            self._create_symlink_or_skip(ws / "docs" / "sym.txt", outside_file)
            self._create_symlink_or_skip(ws / "docs" / "escape_src.md", outside_md)
            self._create_symlink_or_skip(ws / "docs" / "dangling_src.md", ws / "docs" / "does-not-exist.md")
            self._create_symlink_or_skip(ws / "docs" / "adrs" / "ADR-0001-escape.md", outside_md)
            (ws / "docs" / "link_to_sym.md").write_text("[sym](sym.txt)\n", encoding="utf-8")

            link_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, link_errors)
            link_joined = "\n".join(link_errors)
            self.assertIn("sym.txt", link_joined)
            self.assertIn("escape_src.md", link_joined)
            self.assertIn("dangling_src.md", link_joined)

            adr_errors: list[str] = []
            arch_fitness.check_adrs_and_rfcs(ws, adr_errors)
            self.assertIn("Markdown source escapes repository root: docs/adrs/ADR-0001-escape.md", "\n".join(adr_errors))

            self._create_symlink_or_skip(ws / "AGENTS.md", outside_md)
            map_errors: list[str] = []
            arch_fitness.check_root_maps(ws, map_errors)
            self.assertIn("Markdown source escapes repository root: AGENTS.md", "\n".join(map_errors))

            # Symlink escape-and-reentry (repo/docs/out -> ../.. then out/repo/README.md) must fail.
            (ws / "README.md").write_text("# Root\n", encoding="utf-8")
            self._create_symlink_or_skip(ws / "docs" / "out", pathlib.Path("../.."))
            (ws / "docs" / "reentry.md").write_text("[root](out/repo/README.md)\n", encoding="utf-8")
            reentry_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, reentry_errors)
            self.assertIn("out/repo/README.md", "\n".join(reentry_errors))

            # Escaping discovery directories (docs -> outside_dir, .agents/skills -> outside_dir,
            # docs/external -> outside_dir) MUST be rejected before enumeration so external filenames
            # are never scanned or leaked in diagnostics.
            outside_dir = outer_path / "external_secret_tree"
            outside_dir.mkdir()
            (outside_dir / "secret_outside.md").write_text("# Secret\n", encoding="utf-8")
            ws2 = outer_path / "repo_dir_escape"
            (ws2 / ".agents").mkdir(parents=True)
            self._create_symlink_or_skip(ws2 / "docs", outside_dir)
            self._create_symlink_or_skip(ws2 / ".agents" / "skills", outside_dir)

            dir_link_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws2, dir_link_errors)
            dir_link_joined = "\n".join(dir_link_errors)
            self.assertIn("Directory escapes repository root: docs", dir_link_joined)
            self.assertNotIn("secret_outside.md", dir_link_joined)

            dir_skill_errors: list[str] = []
            arch_fitness.check_skills(ws2, dir_skill_errors)
            dir_skill_joined = "\n".join(dir_skill_errors)
            self.assertIn("Directory escapes repository root: .agents/skills", dir_skill_joined)
            self.assertNotIn("secret_outside.md", dir_skill_joined)

            ws3 = outer_path / "repo_ext_escape"
            (ws3 / "docs").mkdir(parents=True)
            self._create_symlink_or_skip(ws3 / "docs" / "external", outside_dir)
            dir_ext_errors: list[str] = []
            arch_fitness.check_external_docs_index(ws3, dir_ext_errors)
            dir_ext_joined = "\n".join(dir_ext_errors)
            self.assertIn("Directory escapes repository root: docs/external", dir_ext_joined)
            self.assertNotIn("secret_outside.md", dir_ext_joined)

    def test_directory_syntax_rejects_regular_files_and_accepts_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "docs" / "sub").mkdir(parents=True)
            (ws / "docs" / "README.md").write_text("# Docs\n", encoding="utf-8")
            (ws / "docs" / "dircheck.md").write_text(
                "\n".join(
                    [
                        "[bad-slash](README.md/)",
                        "[bad-dot](README.md/.)",
                        "[ok-dir-slash](sub/)",
                        "[ok-dir-dot](sub/.)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 2, f"Expected exactly 2 errors, got: {errors}")
            self.assertIn("README.md/", joined)
            self.assertIn("README.md/.", joined)

            # Symlinks whose raw targets end with `/` or `/.` pointing at a regular file must fail
            # both as link targets and as markdown sources.
            try:
                os.symlink("README.md/", ws / "docs" / "sym_dir_slash")
                os.symlink("README.md/.", ws / "docs" / "sym_dir_dot")
                os.symlink(f"{(ws / 'docs' / 'README.md').resolve()}/", ws / "docs" / "sym_abs_slash.md")
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink creation unavailable in this environment: {exc}")

            (ws / "docs" / "symcheck.md").write_text(
                "[s1](sym_dir_slash)\n[s2](sym_dir_dot)\n",
                encoding="utf-8",
            )
            sym_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, sym_errors)
            sym_joined = "\n".join(sym_errors)
            self.assertIn("sym_dir_slash", sym_joined)
            self.assertIn("sym_dir_dot", sym_joined)
            self.assertIn("sym_abs_slash.md", sym_joined)

    def test_multiline_links_and_block_code_containers_handled_accurately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "docs").mkdir(parents=True)
            (ws / "docs" / "multi.md").write_text(
                "\n".join(
                    [
                        "# Heading",
                        "    [indented-after-heading-ignored](missing-heading-code.md)",
                        "",
                        "    [indented-code-ignored](missing-indented.md)",
                        "",
                        "- list item",
                        "",
                        "    [list-continuation-escape](../../outside-list.md)",
                        "",
                        "- list with unclosed fence",
                        "  ~~~md",
                        "  code inside list",
                        "",
                        "[after-list-fence-escape](../../outside-after-list-fence.md)",
                        "",
                        "# Heading with stray ` backtick",
                        "[between-backticks-escape](../../outside-heading-backtick.md)",
                        "- list with stray ` backtick",
                        "",
                        "> ```markdown",
                        "> [blockquoted-fence-ignored](missing-bq.md)",
                        "> ```",
                        "",
                        "> ~~~",
                        "> unclosed fence inside blockquote",
                        "",
                        "[after-bq-escape](../../outside-after-bq.md)",
                        "",
                        "Start `multiline code span",
                        "[span-ignored](missing-span.md)` end.",
                        "",
                        "[unfinished](https://example.com",
                        "[valid-after-unfinished](../../outside-after-unfinished.md)",
                        "",
                        "[unfinished-paren](foo(bar",
                        "[valid-after-paren](../../outside-after-paren.md)",
                        "",
                        "[multiline-inline](",
                        "../../outside-inline.md",
                        ")",
                        "",
                        r'[ref-quoted]: ../../outside-ref-quoted.md "a \"quoted\" title"',
                        "",
                        "[ref-multi]:",
                        "  ../../outside-ref.md",
                        "",
                        "- ~~~",
                        "  example",
                        "  ~~~",
                        "",
                        "  [after-list-inline-fence](../../outside-list-inline-fence.md)",
                        "",
                        "text `",
                        "> [bq-backtick-escape](../../outside-bq-backtick.md) `",
                        "",
                        "```",
                        "> ```",
                        "[still-in-fence](missing-still-in-fence.md)",
                        "```",
                        "[after-real-close](../../outside-after-real-close.md)",
                        "",
                        '[ref-blank-title]: ../../outside-ref-blank-target.md "',
                        "",
                        "[after-blank-title](../../outside-ref-blank-title.md)",
                        "",
                        '"',
                        "",
                        "- [ref-in-list]: ../../outside-ref-in-list.md",
                        "",
                        "[bad](<unfinished [go](<../../outside-after-bad-angle.md>)",
                        "",
                        '[ok](multi.md "`") [go](../../outside-after-backtick-title.md) `',
                        "",
                        "intro `",
                        "===",
                        "[go](../../outside-after-setext.md) `",
                        "",
                        "intro",
                        '[foo]: multi.md "[go](../../outside-ref-interrupt-para.md)"',
                        "",
                        "plain",
                        "2. ~~~",
                        "   [ord-interrupt](../../outside-ord-interrupt.md)",
                        "",
                        '[a [b](multi.md)](https://e.test/ "[x](../../outside-nested-link.md)")',
                        "",
                        "word <https://example.com/`> [go](../../outside-autolink-tick.md) `",
                        "",
                        '[r]: <> "`"',
                        "[bad](../../outside-empty-ref-dest.md) `",
                        "",
                        "[r2]: multi.md",
                        "===",
                        '[t]: multi.md "[go](../../outside-ref-setext.md)"',
                        "",
                        "Text <span [x](../../outside-bad-html.md)>",
                        'Text <span title="> [x](ignored-quoted-html.md)">',
                        "",
                        '[outer [inner]()](https://e.test/ "[x](../../outside-empty-nested.md)")',
                        "",
                        "[rref]: multi.md",
                        "",
                        '[outer [inner][rref]](https://e.test/ "[x](../../outside-ref-nested.md)")',
                        "",
                        r"[a](https://a\ [go](../../outside-bs-space.md))",
                        "",
                        "intro",
                        "². text [u](../../outside-unicode-super.md)",
                        "",
                        "intro",
                        "١. ~~~",
                        "   [go](../../outside-arabic-digit.md)",
                        "",
                        "[mid]:",
                        "  multi.md",
                        "===",
                        '[t2]: multi.md "[go](../../outside-multiline-ref-setext.md)"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 30, f"Expected exactly 30 errors, got: {errors}")
            self.assertIn("outside-list.md", joined)
            self.assertIn("outside-after-list-fence.md", joined)
            self.assertIn("outside-heading-backtick.md", joined)
            self.assertIn("outside-after-bq.md", joined)
            self.assertIn("outside-after-unfinished.md", joined)
            self.assertIn("outside-after-paren.md", joined)
            self.assertIn("outside-inline.md", joined)
            self.assertIn("outside-ref-quoted.md", joined)
            self.assertIn("outside-ref.md", joined)
            self.assertIn("outside-list-inline-fence.md", joined)
            self.assertIn("outside-bq-backtick.md", joined)
            self.assertIn("outside-after-real-close.md", joined)
            self.assertIn("outside-ref-blank-title.md", joined)
            self.assertIn("outside-ref-in-list.md", joined)
            self.assertIn("outside-after-bad-angle.md", joined)
            self.assertIn("outside-after-backtick-title.md", joined)
            self.assertIn("outside-after-setext.md", joined)
            self.assertIn("outside-ref-interrupt-para.md", joined)
            self.assertIn("outside-ord-interrupt.md", joined)
            self.assertIn("outside-nested-link.md", joined)
            self.assertIn("outside-autolink-tick.md", joined)
            self.assertIn("outside-empty-ref-dest.md", joined)
            self.assertIn("outside-ref-setext.md", joined)
            self.assertIn("outside-bad-html.md", joined)
            self.assertIn("outside-empty-nested.md", joined)
            self.assertIn("outside-ref-nested.md", joined)
            self.assertIn("outside-bs-space.md", joined)
            self.assertIn("outside-unicode-super.md", joined)
            self.assertIn("outside-arabic-digit.md", joined)
            self.assertIn("outside-multiline-ref-setext.md", joined)
            self.assertNotIn("missing-heading-code.md", joined)
            self.assertNotIn("missing-indented.md", joined)
            self.assertNotIn("missing-bq.md", joined)
            self.assertNotIn("missing-span.md", joined)
            self.assertNotIn("missing-still-in-fence.md", joined)
            self.assertNotIn("ignored-quoted-html.md", joined)

    def test_markdown_link_extraction_runs_in_linear_time(self) -> None:
        adversarial_inputs = [
            "foo](" * 5000,
            "[foo]((" * 5000,
            "` `` ``` ```` " * 2000,
            " ".join("`" * k for k in range(1, 200)),
            '[foo](x "' * 5000,
            "[foo](<bar " * 5000,
            "- " * 8000 + "x",
            "> " * 8000 + "x",
            "- > " * 4000 + "x",
            "- " * 4000 + "x\n" + "\n" * 4000,
            "> " + "- " * 4000 + "x\n" + ">\n" * 4000,
            "![" * 4000 + "[x](a)" * 4000,
            "x <a" + " " * 8000 + "<>",
            "<!--x" * 4000 + ">",
            "[r]: README.md\n\n" + "[" * 4000 + "x" + "][]" * 4000,
            "<" * 8000,
        ]
        start = time.monotonic()
        for sample in adversarial_inputs:
            masked = arch_fitness._mask_markdown_code_and_blocks(sample)
            arch_fitness._extract_markdown_link_targets_with_lines(masked)
        elapsed = time.monotonic() - start
        self.assertLess(
            elapsed,
            1.0,
            f"Adversarial markdown extraction took too long ({elapsed:.3f}s; expected O(n) < 1.0s)",
        )

    def test_inline_triple_backticks_escaped_backticks_and_non_links_handled_accurately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "docs").mkdir(parents=True)
            (ws / "docs" / "real.md").write_text("# Real\n", encoding="utf-8")
            (ws / "docs" / "edge.md").write_text(
                "\n".join(
                    [
                        "```inline``` [broken-after-triple](missing1.md)",
                        r"Use \` ticks [broken-after-escaped](missing2.md) \` end",
                        r"Double slash \\`code` [broken-after-bs-code](missing3.md) `code2`",
                        r"Double slash code span \\`[not-a-link](ignored-in-code.md)` tail",
                        r"\`` [escaped-multi-tick](ignored-in-escaped-multi-tick.md)`",
                        r"[ok-escaped-dot](real\.md)",
                        "[ok-entity-dot](real&period;md)",
                        r"[bad-escaped-bs](sub\\target.md)",
                        "[bad-entity-bs](sub&#92;target.md)",
                        "[bad-entity-escape](..&#47;..&#47;secret.txt)",
                        "",
                        '[ref]: real.md "title with [x](ignored-in-title.md)"',
                        "[nul-byte](bad%00path.md)",
                        "[P0]: critical blocker note with multiple words",
                        "unmatched foo](not-a-link.md) and [unclosed](still-not-closed",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 7, f"Expected exactly 7 errors, got: {errors}")
            self.assertIn("missing1.md", joined)
            self.assertIn("missing2.md", joined)
            self.assertIn("missing3.md", joined)
            self.assertIn("bad%00path.md", joined)
            self.assertIn(r"sub\\target.md", joined)
            self.assertIn("sub&#92;target.md", joined)
            self.assertIn("..&#47;..&#47;secret.txt", joined)
            self.assertNotIn("ignored-in-code.md", joined)
            self.assertNotIn("ignored-in-escaped-multi-tick.md", joined)
            self.assertNotIn("ignored-in-title.md", joined)
            self.assertNotIn(r"real\.md", joined)
            self.assertNotIn("real&period;md", joined)

    def test_internal_markdown_symlink_aliases_are_rejected_without_amplification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            links = []
            for idx in range(32):
                target_name = f"t{idx}.md"
                (docs / target_name).write_text(f"# T{idx}\n", encoding="utf-8")
                links.append(f"[t{idx}]({target_name})")
            (docs / "README.md").write_text("# Index\n" + "\n".join(links) + "\n", encoding="utf-8")

            # 32 same-directory aliases + 32 cross-directory aliases pointing to docs/README.md.
            for idx in range(32):
                self._create_symlink_or_skip(docs / f"alias-{idx}.md", pathlib.Path("README.md"))
                sub = docs / f"sub-{idx}"
                sub.mkdir(parents=True)
                self._create_symlink_or_skip(sub / "alias.md", pathlib.Path("../README.md"))

            real_resolve = arch_fitness._resolve_repo_path_strict
            total_calls = 0
            target_link_calls = 0

            def counting_resolve(*args, **kwargs):
                nonlocal total_calls, target_link_calls
                total_calls += 1
                rel_target = args[3] if len(args) > 3 else kwargs.get("rel_target", "")
                if isinstance(rel_target, str) and rel_target.startswith("t") and rel_target.endswith(".md"):
                    target_link_calls += 1
                return real_resolve(*args, **kwargs)

            errors: list[str] = []
            with mock.patch.object(arch_fitness, "_resolve_repo_path_strict", side_effect=counting_resolve):
                arch_fitness.check_docs_relative_links(ws, errors)

            self.assertEqual(len(errors), 64, f"Expected 64 symlink-source errors, got: {errors[:5]}")
            for err in errors:
                self.assertTrue(
                    err.startswith("Forbidden symlinked markdown source: "),
                    f"Unexpected diagnostic: {err}",
                )
            self.assertEqual(
                target_link_calls,
                32,
                f"Expected exactly 32 link target resolutions (no alias amplification), got {target_link_calls}",
            )
            self.assertLessEqual(
                total_calls,
                200,
                f"Expected linear total path resolutions, got {total_calls}",
            )

            # A broken link in docs/README.md must still emit only 1 broken-link error (not 65).
            (docs / "README.md").write_text(
                (docs / "README.md").read_text(encoding="utf-8") + "[missing](nope.md)\n",
                encoding="utf-8",
            )
            broken_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, broken_errors)
            broken_link_diags = [e for e in broken_errors if "nope.md" in e]
            self.assertEqual(len(broken_link_diags), 1, f"Expected 1 broken-link diagnostic, got: {broken_link_diags}")

    def test_shared_symlink_chain_cached_with_exact_hop_accounting_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            (docs / "sub").mkdir(parents=True)
            targets = docs / "targets"
            targets.mkdir(parents=True)

            # Build a 16-hop symlink chain s0 -> s1 -> ... -> s15 -> targets/ with repeated "sub/../" segments.
            for idx in range(16):
                nxt = "targets/" if idx == 15 else f"s{idx + 1}"
                target_str = "sub/../" * 20 + nxt
                self._create_symlink_or_skip(docs / f"s{idx}", pathlib.Path(target_str))

            links = []
            for idx in range(64):
                fname = f"f{idx}.md"
                (targets / fname).write_text(f"# F{idx}\n", encoding="utf-8")
                links.append(f"[f{idx}](s0/{fname})")
            (docs / "README.md").write_text("# Chain\n" + "\n".join(links) + "\n", encoding="utf-8")

            real_readlink = arch_fitness.os.readlink
            ws_resolved_str = str(ws.resolve())
            readlink_calls = 0

            def counting_readlink(path):
                nonlocal readlink_calls
                if str(path).startswith(ws_resolved_str):
                    readlink_calls += 1
                return real_readlink(path)

            errors: list[str] = []
            with mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_readlink):
                arch_fitness.check_docs_relative_links(ws, errors)

            self.assertEqual(errors, [], f"Expected all 64 chained links valid, got: {errors[:5]}")
            self.assertEqual(
                readlink_calls,
                16,
                f"Expected each of the 16 unique symlinks read once, got {readlink_calls} readlink calls",
            )

            # Exact hop accounting across cache hits: 21-hop chain h0 -> ... -> h20 -> .
            # h0/README.md uses 21 hops (<= 40, passes), h0/h0/README.md uses 42 hops (> 40, fails).
            for idx in range(21):
                nxt = "." if idx == 20 else f"h{idx + 1}"
                self._create_symlink_or_skip(docs / f"h{idx}", pathlib.Path(nxt))
            (docs / "README.md").write_text(
                "# Hops\n[ok](h0/README.md)\n[too-many](h0/h0/README.md)\n",
                encoding="utf-8",
            )
            hop_errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, hop_errors)
            self.assertEqual(len(hop_errors), 1, f"Expected exactly 1 >40-hop error, got: {hop_errors}")
            self.assertIn("h0/h0/README.md", hop_errors[0])

            # Symlink cycle must fail cleanly with no RecursionError and bounded readlink calls.
            self._create_symlink_or_skip(docs / "loop_a", pathlib.Path("loop_b"))
            self._create_symlink_or_skip(docs / "loop_b", pathlib.Path("loop_a"))
            (docs / "README.md").write_text("# Loop\n[l1](loop_a)\n[l2](loop_b)\n", encoding="utf-8")
            loop_errors: list[str] = []
            loop_readlinks = 0

            def counting_loop_readlink(path):
                nonlocal loop_readlinks
                loop_readlinks += 1
                return real_readlink(path)

            with mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_loop_readlink):
                arch_fitness.check_docs_relative_links(ws, loop_errors)
            self.assertEqual(len(loop_errors), 2, f"Expected 2 cycle errors, got: {loop_errors}")
            self.assertLessEqual(loop_readlinks, 4, f"Expected bounded readlinks on cycle, got {loop_readlinks}")

            # Cumulative symlink expansion budget must fail closed cleanly.
            root_resolved = ws.resolve()
            resolved, err_kind = arch_fitness._resolve_repo_path_strict(
                root_resolved,
                ws,
                root_resolved / "docs",
                "s0/f0.md",
                require_dir=False,
                symlink_cache={},
                symlink_budget=[10],
            )
            self.assertIsNone(resolved)
            self.assertEqual(err_kind, "symlink_budget")

    def test_symlinked_source_aliases_share_cache_and_budget_across_docs_and_fixtures(self) -> None:
        real_readlink = arch_fitness.os.readlink

        # 1. Shared 10-hop chain referenced by 32 source aliases across docs/, fixtures/golden/, fixtures/schema/.
        cases = [
            ("docs", "md", "README.md", "# Real\n", arch_fitness.check_docs_relative_links),
            ("fixtures/golden", "json", "real.json", '{"ok": true}\n', arch_fitness.check_golden_fixtures),
            ("fixtures/schema", "json", "real.json", '{"$defs": {}}\n', arch_fitness.check_schema_fixtures),
        ]
        for rel_dir, ext, target_name, target_body, checker_fn in cases:
            with tempfile.TemporaryDirectory() as tmp:
                ws = pathlib.Path(tmp)
                base = ws / rel_dir
                chain_dir = ws / "chain"
                (chain_dir / "sub").mkdir(parents=True)
                base.mkdir(parents=True, exist_ok=True)
                (base / target_name).write_text(target_body, encoding="utf-8")

                rel_back = pathlib.PurePosixPath(*([".."] * len(pathlib.PurePosixPath(rel_dir).parts)))
                for idx in range(10):
                    nxt = f"../{rel_dir}/{target_name}" if idx == 9 else f"z{idx + 1}"
                    self._create_symlink_or_skip(chain_dir / f"z{idx}", pathlib.Path("sub/../" * 20 + nxt))
                for idx in range(32):
                    self._create_symlink_or_skip(base / f"alias{idx}.{ext}", pathlib.Path(f"{rel_back}/chain/z0"))

                ws_resolved_str = str(ws.resolve())
                chain_readlinks = 0
                total_readlinks = 0

                def counting_readlink(path):
                    nonlocal chain_readlinks, total_readlinks
                    p_str = str(path)
                    if p_str.startswith(ws_resolved_str):
                        total_readlinks += 1
                        if pathlib.Path(p_str).name.startswith("z"):
                            chain_readlinks += 1
                    return real_readlink(path)

                errors: list[str] = []
                with mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_readlink):
                    checker_fn(ws, errors)

                self.assertEqual(len(errors), 32, f"{rel_dir}: expected 32 symlink-source errors, got {errors[:5]}")
                for err in errors:
                    self.assertTrue(
                        err.startswith("Forbidden symlinked "),
                        f"{rel_dir}: unexpected diagnostic: {err}",
                    )
                self.assertEqual(
                    chain_readlinks,
                    10,
                    f"{rel_dir}: expected shared 10-hop chain read once (10), got {chain_readlinks}",
                )
                self.assertLessEqual(
                    total_readlinks,
                    42,
                    f"{rel_dir}: expected <= 42 total in-repo readlinks, got {total_readlinks}",
                )

        # 2. Disjoint bloated source aliases must hit the cumulative symlink budget and stop early.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            (docs / "sub").mkdir(parents=True)
            (docs / "README.md").write_text("# Real\n", encoding="utf-8")
            for idx in range(10):
                self._create_symlink_or_skip(
                    docs / f"d{idx}.md",
                    pathlib.Path("sub/../" * 10 + "README.md"),
                )

            budget_errors: list[str] = []
            with mock.patch.object(arch_fitness, "_DEFAULT_SYMLINK_BUDGET", 50):
                arch_fitness.check_docs_relative_links(ws, budget_errors)

            joined = "\n".join(budget_errors)
            self.assertIn("Symlink expansion budget exceeded", joined)
            self.assertLess(
                len(budget_errors),
                10,
                f"Expected early abort on symlink budget exhaustion, got {len(budget_errors)} errors: {budget_errors}",
            )

        # 3. Symlinks targeting "." (empty segment queue) must still charge symlink_budget per uncached readlink.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            for idx in range(3):
                self._create_symlink_or_skip(docs / f"dot{idx}", pathlib.Path("."))
            (docs / "README.md").write_text(
                "# Dots\n[a](dot0/README.md)\n[b](dot1/README.md)\n[c](dot2/README.md)\n",
                encoding="utf-8",
            )

            ws_resolved_str = str(ws.resolve())
            dot_readlinks = 0

            def counting_dot_readlink(path):
                nonlocal dot_readlinks
                if str(path).startswith(ws_resolved_str):
                    dot_readlinks += 1
                return real_readlink(path)

            dot_errors: list[str] = []
            with (
                mock.patch.object(arch_fitness, "_DEFAULT_SYMLINK_BUDGET", 2),
                mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_dot_readlink),
            ):
                arch_fitness.check_docs_relative_links(ws, dot_errors)

            self.assertIn("Symlink expansion budget exceeded", "\n".join(dot_errors))
            self.assertLessEqual(dot_readlinks, 2, f"Expected <= 2 readlinks under budget=2, got {dot_readlinks}")

    def test_run_all_checks_shares_symlink_cache_and_budget_across_checkers(self) -> None:
        real_readlink = arch_fitness.os.readlink

        def build_minimal_repo(ws: pathlib.Path) -> None:
            (ws / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (ws / "CLAUDE.md").write_text("See AGENTS.md\n", encoding="utf-8")
            (ws / "GEMINI.md").write_text("See AGENTS.md\n", encoding="utf-8")
            for skill in (
                "guanxi-research-rfc",
                "guanxi-adr",
                "guanxi-implement-ralph",
                "guanxi-external-docs-ci",
                "guanxi-contract-sync",
                "guanxi-verify-ship",
            ):
                sdir = ws / ".agents" / "skills" / skill
                sdir.mkdir(parents=True)
                (sdir / "SKILL.md").write_text(
                    f"---\nname: {skill}\ndescription: test\n---\n",
                    encoding="utf-8",
                )
            adr_dir = ws / "docs" / "adrs"
            adr_dir.mkdir(parents=True)
            adr_body = (
                "## Context\n## Decision\n## Rejected Alternatives\n"
                "## Risks and Rollback\n## Acceptance Criteria\n## Independent Subagent Review\n"
            )
            for idx in (1, 2, 3):
                (adr_dir / f"ADR-000{idx}-item.md").write_text(adr_body, encoding="utf-8")
            (adr_dir / "README.md").write_text(
                "[ADR-0001](ADR-0001-item.md) [ADR-0002](ADR-0002-item.md) [ADR-0003](ADR-0003-item.md)\n",
                encoding="utf-8",
            )
            rfc_dir = ws / "docs" / "rfcs"
            rfc_dir.mkdir(parents=True)
            rfc_body = (
                "## Context\n## Sources and Analogs\n## Proposed Design & Contract Impact\n"
                "## Calculations, Constraints & Risks\n## Success Criteria\n## Independent Critic Review\n"
            )
            (rfc_dir / "RFC-0001-core.md").write_text(rfc_body, encoding="utf-8")
            (rfc_dir / "README.md").write_text("[RFC-0001](RFC-0001-core.md)\n", encoding="utf-8")
            ext_dir = ws / "docs" / "external"
            ext_dir.mkdir(parents=True)
            (ext_dir / "tool.md").write_text("# Tool\n", encoding="utf-8")
            (ext_dir / "README.md").write_text("[tool](tool.md)\n", encoding="utf-8")
            (ws / "fixtures" / "golden").mkdir(parents=True)
            (ws / "fixtures" / "golden" / "g.json").write_text('{"ok": true}\n', encoding="utf-8")
            (ws / "fixtures" / "schema").mkdir(parents=True)
            (ws / "fixtures" / "schema" / "s.json").write_text('{"$defs": {}}\n', encoding="utf-8")
            (ws / "packages" / "contract-ts" / "src").mkdir(parents=True)
            (ws / "packages" / "contract-ts" / "src" / "index.ts").write_text("export type Ok = true;\n", encoding="utf-8")

        # Subcase A: Shared ADR alias is read via os.readlink only ONCE across check_adrs_and_rfcs + check_docs_relative_links.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            build_minimal_repo(ws)
            self._create_symlink_or_skip(
                ws / "docs" / "adrs" / "ADR-0999-alias.md",
                pathlib.Path("ADR-0001-item.md"),
            )
            ws_resolved_str = str(ws.resolve())
            adr_alias_readlinks = 0

            def counting_adr_readlink(path):
                nonlocal adr_alias_readlinks
                p_str = str(path)
                if p_str.startswith(ws_resolved_str) and pathlib.Path(p_str).name == "ADR-0999-alias.md":
                    adr_alias_readlinks += 1
                return real_readlink(path)

            with (
                mock.patch.object(arch_fitness, "check_crate_boundaries", return_value=None),
                mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_adr_readlink),
            ):
                errors = arch_fitness.run_all_checks(ws)

            self.assertEqual(
                adr_alias_readlinks,
                1,
                f"Expected ADR-0999-alias.md readlink once across run_all_checks, got {adr_alias_readlinks}",
            )
            self.assertIn("Forbidden symlinked markdown source: docs/adrs/ADR-0999-alias.md", "\n".join(errors))

        # Subcase B: Cumulative budget exhaustion across golden -> schema -> docs checkers in run_all_checks.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            build_minimal_repo(ws)
            (ws / "fixtures" / "golden" / "sub").mkdir()
            (ws / "fixtures" / "schema" / "sub").mkdir()
            self._create_symlink_or_skip(
                ws / "fixtures" / "golden" / "alias.json",
                pathlib.Path("sub/../g.json"),
            )
            self._create_symlink_or_skip(
                ws / "fixtures" / "schema" / "alias.json",
                pathlib.Path("sub/../s.json"),
            )
            self._create_symlink_or_skip(
                ws / "docs" / "post_budget.md",
                pathlib.Path("adrs/README.md"),
            )

            ws_resolved_str = str(ws.resolve())
            docs_post_budget_readlinks = 0

            def counting_budget_readlink(path):
                nonlocal docs_post_budget_readlinks
                p_str = str(path)
                if p_str.startswith(ws_resolved_str) and pathlib.Path(p_str).name == "post_budget.md":
                    docs_post_budget_readlinks += 1
                return real_readlink(path)

            with (
                mock.patch.object(arch_fitness, "check_crate_boundaries", return_value=None),
                mock.patch.object(arch_fitness, "_DEFAULT_SYMLINK_BUDGET", 4),
                mock.patch.object(arch_fitness.os, "readlink", side_effect=counting_budget_readlink),
            ):
                errors = arch_fitness.run_all_checks(ws)

            self.assertIn("Symlink expansion budget exceeded", "\n".join(errors))
            self.assertEqual(
                docs_post_budget_readlinks,
                0,
                f"Expected check_docs_relative_links to skip symlink expansion after budget exhaustion, got {docs_post_budget_readlinks}",
            )


class TestArchFitnessHardening(unittest.TestCase):
    def _create_symlink_or_skip(self, link_path: pathlib.Path, target_path: pathlib.Path) -> None:
        try:
            link_path.symlink_to(target_path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable in this environment: {exc}")

    def test_patch_replace_and_source_replacement_bypasses_fail_closed(self) -> None:
        # 1. [patch.crates-io] in Cargo.toml patching serde_json -> fake-shim -> guanxi-dendrem.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "crates" / "fake-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[patch.crates-io]\nserde_json = { path = "crates/fake-shim" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            joined = "\n".join(errors)
            self.assertTrue(errors, "Expected [patch.crates-io] bypass to fail")
            self.assertIn("guanxi-dendrem", joined)

        # 2. [patch.crates-io] in .cargo/config.toml.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "crates" / "cfg-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ws / ".cargo").mkdir()
            (ws / ".cargo" / "config.toml").write_text(
                '[patch.crates-io]\nserde_json = { path = "crates/cfg-shim" }\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(any("guanxi-dendrem" in e for e in errors), f"Unexpected errors: {errors}")

        # 3. Non-crates-io [patch."https://..."] with package rename to isolated crate.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[patch."https://github.com/example/repo"]\n'
                'alias = { package = "guanxi-dendrem", path = "crates/guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(any("guanxi-dendrem" in e for e in errors), f"Unexpected errors: {errors}")

        # 4. [replace] overriding serde_json:1.0.0.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "crates" / "rep-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.0"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[replace]\n"serde_json:1.0.0" = { path = "crates/rep-shim" }\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(any("guanxi-dendrem" in e for e in errors), f"Unexpected errors: {errors}")

        # 5. [source.crates-io.replace-with].
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / ".cargo").mkdir()
            (ws / ".cargo" / "config.toml").write_text(
                '[source.crates-io]\nreplace-with = "vendored"\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(any("replace-with" in e for e in errors), f"Unexpected errors: {errors}")

    def test_cargo_lock_multiversion_and_local_shim_name_collision(self) -> None:
        # Cargo.lock keyed by (name, version, source): v0.1.0 is clean, v0.2.0 pulls guanxi-dendrem.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "Cargo.lock").write_text(
                "\n".join(
                    [
                        "version = 4",
                        "",
                        "[[package]]",
                        'name = "guanxi-contract"',
                        'version = "0.9.0"',
                        "",
                        "[[package]]",
                        'name = "guanxi-dendrem"',
                        'version = "0.1.0"',
                        'dependencies = ["guanxi-contract"]',
                        "",
                        "[[package]]",
                        'name = "guanxi-orchestrator"',
                        'version = "0.1.0"',
                        'dependencies = ["shared 0.1.0"]',
                        "",
                        "[[package]]",
                        'name = "guanxid"',
                        'version = "0.1.0"',
                        'dependencies = ["shared 0.2.0"]',
                        "",
                        "[[package]]",
                        'name = "shared"',
                        'version = "0.1.0"',
                        'source = "registry+https://github.com/rust-lang/crates.io-index"',
                        "",
                        "[[package]]",
                        'name = "shared"',
                        'version = "0.2.0"',
                        'source = "registry+https://github.com/rust-lang/crates.io-index"',
                        'dependencies = ["guanxi-dendrem"]',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            lock_errs = [e for e in errors if "Cargo.lock" in e]
            self.assertEqual(len(lock_errs), 1, f"Expected exactly 1 lockfile error, got: {errors}")
            self.assertIn("guanxid", lock_errs[0])
            self.assertIn("shared@0.2.0", lock_errs[0])
            self.assertIn("guanxi-dendrem", lock_errs[0])

        # Two local non-workspace path shims sharing name "dup-shim" (v0.1.0 clean, v0.2.0 forbidden)
        # resolved separately via `cargo metadata --no-deps` on each local path dependency.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            v1 = ws / "crates" / "shim-v1"
            v2 = ws / "crates" / "shim-v2"
            (v1 / "src").mkdir(parents=True)
            (v2 / "src").mkdir(parents=True)
            v1_manifest = (v1 / "Cargo.toml").resolve()
            v2_manifest = (v2 / "Cargo.toml").resolve()
            v1_manifest.write_text(
                '[package]\nname = "dup-shim"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (v1 / "src" / "lib.rs").write_text("", encoding="utf-8")
            v2_manifest.write_text(
                '[package]\nname = "dup-shim"\nversion = "0.2.0"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (v2 / "src" / "lib.rs").write_text("", encoding="utf-8")
            root_manifest = (ws / "Cargo.toml").resolve()
            dendrem_manifest = (ws / "crates" / "guanxi-dendrem" / "Cargo.toml").resolve()
            contract_manifest = (ws / "crates" / "guanxi-contract" / "Cargo.toml").resolve()
            orch_manifest = (ws / "crates" / "guanxi-orchestrator" / "Cargo.toml").resolve()
            gx_manifest = (ws / "crates" / "guanxid" / "Cargo.toml").resolve()

            def fake_metadata(_cargo: str, manifest: pathlib.Path, _timeout: float):
                mp = manifest.resolve()
                if mp == root_manifest:
                    return (
                        {
                            "packages": [
                                {"name": "guanxi-contract", "version": "0.9.0", "manifest_path": str(contract_manifest), "dependencies": []},
                                {"name": "guanxi-dendrem", "version": "0.1.0", "manifest_path": str(dendrem_manifest), "dependencies": []},
                                {
                                    "name": "guanxi-orchestrator",
                                    "version": "0.1.0",
                                    "manifest_path": str(orch_manifest),
                                    "dependencies": [{"name": "dup-shim", "path": str(v1)}],
                                },
                                {
                                    "name": "guanxid",
                                    "version": "0.1.0",
                                    "manifest_path": str(gx_manifest),
                                    "dependencies": [{"name": "dup-shim", "path": str(v2)}],
                                },
                            ]
                        },
                        None,
                    )
                if mp == v1_manifest:
                    return (
                        {"packages": [{"name": "dup-shim", "version": "0.1.0", "manifest_path": str(v1_manifest), "dependencies": []}]},
                        None,
                    )
                if mp == v2_manifest:
                    return (
                        {
                            "packages": [
                                {
                                    "name": "dup-shim",
                                    "version": "0.2.0",
                                    "manifest_path": str(v2_manifest),
                                    "dependencies": [{"name": "guanxi-dendrem", "path": str(ws / "crates" / "guanxi-dendrem")}],
                                }
                            ]
                        },
                        None,
                    )
                return None, f"unexpected manifest {manifest}"

            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", side_effect=fake_metadata):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("guanxid" in e and "guanxi-dendrem" in e and "dup-shim@0.2.0" in e for e in errors),
                f"Expected dup-shim@0.2.0 collision violation, got: {errors}",
            )
            self.assertFalse(
                any("guanxi-orchestrator" in e for e in errors),
                f"Expected safe v0.1.0 shim not to trigger violation for orchestrator, got: {errors}",
            )

    @unittest.skipIf(os.name == "nt", "POSIX execute bit unavailable on Windows")
    def test_find_cargo_rejects_non_exec_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = pathlib.Path(tmp)
            fake_cargo = fake_home / ".cargo" / "bin" / "cargo"
            fake_cargo.parent.mkdir(parents=True)
            fake_cargo.write_text("#!/bin/sh\necho nope\n", encoding="utf-8")
            os.chmod(fake_cargo, 0o644)
            with (
                mock.patch("fitness_lib.crate_boundaries.shutil.which", return_value=None),
                mock.patch("fitness_lib.crate_boundaries.Path.home", return_value=fake_home),
            ):
                self.assertIsNone(arch_fitness.find_cargo())

    def test_find_cargo_rejects_non_exec_cross_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = pathlib.Path(tmp)
            fake_cargo = fake_home / ".cargo" / "bin" / "cargo"
            fake_cargo.parent.mkdir(parents=True)
            fake_cargo.write_text("#!/bin/sh\necho nope\n", encoding="utf-8")
            with (
                mock.patch("fitness_lib.crate_boundaries.shutil.which", return_value=None),
                mock.patch("fitness_lib.crate_boundaries.Path.home", return_value=fake_home),
                mock.patch("fitness_lib.crate_boundaries.os.access", return_value=False),
            ):
                self.assertIsNone(arch_fitness.find_cargo())

    def test_cargo_metadata_timeout_and_rust_includes(self) -> None:
        # TimeoutExpired fails closed.
        with mock.patch(
            "fitness_lib.crate_boundaries.subprocess.run",
            side_effect=arch_fitness._crate_boundaries.subprocess.TimeoutExpired(cmd="cargo", timeout=1),
        ):
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ROOT, errors, cargo_bin=sys.executable, timeout=1)
            self.assertTrue(any("timed out" in e for e in errors), f"Unexpected errors: {errors}")

        # Rust #[path] / include_str! cross-crate & Windows absolute paths (ignoring comments, raw strings, '\'').
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            bad_rs = ws / "crates" / "guanxid" / "src" / "sneaky.rs"
            bad_rs.write_text(
                "\n".join(
                    [
                        '/// #[path = "../../guanxi-dendrem/src/lib.rs"]',
                        '/* include_str!("../../guanxi-dendrem/Cargo.toml") */',
                        'pub const LITERAL: &str = r#"include!("../../guanxi-dendrem/src/lib.rs")"#;',
                        "pub const QUOTE: char = '\\'';",
                        '#[path = "../../guanxi-dendrem/src/lib.rs"]',
                        "mod leaked;",
                        'pub const DATA: &str = include_str!("../../guanxi-dendrem/Cargo.toml");',
                        'pub const WIN1: &str = include_str!(r"C:\\Windows\\secret.txt");',
                        'pub const WIN2: &str = include_str!(r"\\\\server\\share\\secret.txt");',
                        'pub const WIN3: &str = include_str!(r"\\etc\\passwd");',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            sneaky_errs = [e for e in errors if "sneaky.rs" in e]
            joined = "\n".join(sneaky_errs)
            self.assertIn("#[path]", joined)
            self.assertIn("include_str!", joined)
            self.assertIn("C:\\Windows\\secret.txt", joined)
            self.assertIn("share\\secret.txt", joined)
            self.assertIn("\\etc\\passwd", joined)
            self.assertEqual(
                len(sneaky_errs),
                5,
                f"Comments/raw strings/char literals should not false-positive: {errors}",
            )

    def test_rust_source_and_subdir_symlinks_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            self._create_symlink_or_skip(
                ws / "crates" / "guanxid" / "src" / "sym.rs",
                ws / "crates" / "guanxi-dendrem" / "src" / "lib.rs",
            )
            self._create_symlink_or_skip(
                ws / "crates" / "guanxid" / "src" / "sym_sub",
                ws / "crates" / "guanxi-dendrem" / "src",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("sym.rs", joined)
            self.assertIn("sym_sub", joined)

    def test_crate_boundary_escapes_cfg_attr_non_literal_and_custom_subdirs(self) -> None:
        # 1. Hex/Unicode escapes and malformed escapes fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            bad_rs = ws / "crates" / "guanxid" / "src" / "esc.rs"
            bad_rs.write_text(
                "\n".join(
                    [
                        r'#[path = "\x2e\x2e/\x2e\x2e/guanxi-dendrem/src/lib.rs"]',
                        "mod hex_leak;",
                        r'pub const UNI: &str = include_str!("\u{2e}\u{2e}/\u{2e}\u{2e}/guanxi-dendrem/Cargo.toml");',
                        r'#[path = "\q"]',
                        "mod bad_esc1;",
                        r'pub const BAD2: &str = include_str!("\x2");',
                        r'pub const BAD3: &str = include_str!("\u{}");',
                        r'pub const BAD4: &str = include_str!("\u{1234567}");',
                        r'pub const BAD5: &str = include_str!("\u{D800}");',
                        'pub const OK: &str = "normal \\x2e \\u{2e} escape";',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            esc_errs = [e for e in errors if "esc.rs" in e]
            self.assertEqual(len(esc_errs), 7, f"Expected 7 escape violations, got: {esc_errs}")

        # 2. #[cfg_attr(..., path = ...)], nested cfg_attr, non-literal #[path] / include*!, and #[doc = include_str!(...)].
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            bad_rs = ws / "crates" / "guanxid" / "src" / "attrs.rs"
            bad_rs.write_text(
                "\n".join(
                    [
                        '#[cfg_attr(all(unix, not(windows), feature = "a,b"), path = "../../guanxi-dendrem/src/lib.rs")]',
                        "mod cfg1;",
                        '#[cfg_attr(unix, cfg_attr(any(), path = "../../guanxi-dendrem/src/lib.rs"))]',
                        "mod cfg2;",
                        '#[path = concat!("a", "b")]',
                        "mod dyn_path;",
                        'include!(concat!("..", "/x.rs"));',
                        'pub const DYN_STR: &str = include_str!(env!("OUT_DIR"));',
                        'pub const DYN_BYTES: &[u8] = include_bytes!(concat!("a", "b"));',
                        '#[doc = include_str!("../../guanxi-dendrem/Cargo.toml")]',
                        "pub fn doc_leak() {}",
                        '#[cfg_attr(unix, doc = "#[path = \\"../../guanxi-dendrem/src/lib.rs\\"]")]',
                        "pub fn safe_doc() {}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            attr_errs = [e for e in errors if "attrs.rs" in e]
            self.assertEqual(len(attr_errs), 7, f"Expected 7 cfg_attr/non-literal violations, got: {attr_errs}")

        # 3. Custom in-crate source subdir (outside src/tests/benches/examples).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            custom_dir = ws / "crates" / "guanxid" / "custom_mods"
            custom_dir.mkdir(parents=True)
            (custom_dir / "hidden.rs").write_text(
                'pub const LEAK: &str = include_str!("../../guanxi-dendrem/Cargo.toml");\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(
                any("custom_mods/hidden.rs" in e for e in errors),
                f"Expected custom subdir scan violation, got: {errors}",
            )

    def test_cargo_toml_target_and_build_paths_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            gx_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            gx_cargo.write_text(
                gx_cargo.read_text(encoding="utf-8")
                + '\n[package.metadata]\nok = true\n'
                + '[[bin]]\nname = "b1"\npath = "../guanxi-dendrem/src/lib.rs"\n'
                + '[[test]]\nname = "t1"\npath = "C:\\\\evil.rs"\n'
                + '[[bench]]\nname = "be1"\npath = "../nonexistent/bench.rs"\n'
                + '[[example]]\nname = "ex1"\npath = "../../fixtures/x.rs"\n'
                + '[lib]\npath = "../guanxi-dendrem/src/lib.rs"\n',
                encoding="utf-8",
            )
            gx_cargo.write_text(
                gx_cargo.read_text(encoding="utf-8").replace(
                    '[package]\nname = "guanxid"',
                    '[package]\nname = "guanxid"\nbuild = "../guanxi-dendrem/src/lib.rs"',
                ),
                encoding="utf-8",
            )
            # `[package].build = false` is allowed and must not false-positive.
            contract_cargo = ws / "crates" / "guanxi-contract" / "Cargo.toml"
            contract_cargo.write_text(
                contract_cargo.read_text(encoding="utf-8").replace(
                    '[package]\nname = "guanxi-contract"',
                    '[package]\nname = "guanxi-contract"\nbuild = false',
                ),
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch(
                "fitness_lib.crate_boundaries._run_cargo_metadata",
                return_value=(None, "mocked"),
            ):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            joined = "\n".join(errors)
            for label in (
                "[package].build",
                "[lib].path",
                "[[bin]][0].path",
                "[[test]][0].path",
                "[[bench]][0].path",
                "[[example]][0].path",
            ):
                self.assertIn(label, joined, f"Expected {label} violation, got: {errors}")
            self.assertFalse(
                any("guanxi-contract/Cargo.toml" in e and "build" in e for e in errors),
                f"build = false must not false-positive: {errors}",
            )

    def test_patched_crate_workspace_dep_non_path_and_nested_cargo_configs(self) -> None:
        # 1. Patched crate with workspace = true (local path) AND non-path transitive dep in Cargo.lock.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "crates" / "ws-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[dependencies]\nmy_dendrem = { workspace = true }\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[workspace.dependencies]\n'
                + 'my_dendrem = { package = "guanxi-dendrem", path = "crates/guanxi-dendrem" }\n'
                + '\n[patch.crates-io]\nserde_json = { path = "crates/ws-shim" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(
                any("guanxi-dendrem" in e and "serde_json" in e for e in errors),
                f"Expected workspace = true patch violation, got: {errors}",
            )

        # 2. Patched crate with non-path dep linking through Cargo.lock `by_name` (no dead-end leaf).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "crates" / "lock-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[dependencies]\nmid-helper = "0.1.0"\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[patch.crates-io]\nserde_json = { path = "crates/lock-shim" }\n',
                encoding="utf-8",
            )
            (ws / "Cargo.lock").write_text(
                "\n".join(
                    [
                        "version = 4",
                        "",
                        "[[package]]",
                        'name = "guanxid"',
                        'version = "0.1.0"',
                        'dependencies = ["serde_json"]',
                        "",
                        "[[package]]",
                        'name = "serde_json"',
                        'version = "1.0.99"',
                        "",
                        "[[package]]",
                        'name = "mid-helper"',
                        'version = "0.1.0"',
                        'dependencies = ["guanxi-dendrem"]',
                        "",
                        "[[package]]",
                        'name = "guanxi-dendrem"',
                        'version = "0.1.0"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            with mock.patch(
                "fitness_lib.crate_boundaries._run_cargo_metadata",
                return_value=(None, "mocked"),
            ):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("Cargo.lock" in e and "mid-helper@0.1.0" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected non-path patch dep to traverse Cargo.lock, got: {errors}",
            )

        # 3. Nested .cargo/config.toml and .cargo/config under crates/ and crate member.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            nested_shim = ws / "crates" / "nested-shim"
            (nested_shim / "src").mkdir(parents=True)
            (nested_shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[dependencies]\nguanxi-dendrem = { path = "../guanxi-dendrem" }\n',
                encoding="utf-8",
            )
            (nested_shim / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ws / "crates" / ".cargo").mkdir()
            (ws / "crates" / ".cargo" / "config.toml").write_text(
                '[patch.crates-io]\nserde_json = { path = "nested-shim" }\n',
                encoding="utf-8",
            )
            (ws / "crates" / "guanxid" / ".cargo").mkdir()
            (ws / "crates" / "guanxid" / ".cargo" / "config").write_text(
                '[source.crates-io]\nreplace-with = "vendored"\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("serde_json@1.0.99", joined)
            self.assertIn("guanxi-dendrem", joined)
            self.assertIn("crates/guanxid/.cargo/config", joined)
            self.assertIn("replace-with", joined)

    def test_patch_and_source_symlink_collapse_bypass_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            ws = base / "repo"
            ws.mkdir()
            copy_minimal_workspace(ws)
            vendor = ws / "vendor"
            (vendor / "decoy").mkdir(parents=True)
            (vendor / "decoy" / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            self._create_symlink_or_skip(vendor / "sym", outside)
            (ws / ".cargo").mkdir()
            (ws / ".cargo" / "config.toml").write_text(
                '[patch.crates-io]\nserde_json = { path = "vendor/sym/../decoy" }\n'
                '[source.vendored]\ndirectory = "vendor/sym/../decoy"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch(
                "fitness_lib.crate_boundaries._run_cargo_metadata",
                return_value=(None, "mocked"),
            ):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            patch_errs = [e for e in errors if "[patch.crates-io]" in e and "escapes" in e]
            src_errs = [e for e in errors if "[source.vendored]" in e and "escapes" in e]
            self.assertTrue(patch_errs, f"Expected symlink-collapse escape for [patch], got: {errors}")
            self.assertTrue(src_errs, f"Expected symlink-collapse escape for [source], got: {errors}")

    def test_contract_ts_artifacts_check(self) -> None:
        errors: list[str] = []
        arch_fitness.check_contract_ts_artifacts(ROOT, errors)
        self.assertEqual(errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            src = ws / "packages" / "contract-ts" / "src"
            src.mkdir(parents=True)
            (src / "index.ts").write_text("export type X = 1;\n", encoding="utf-8")
            (src / "legacy.ts").write_text("export type Y = 2;\n", encoding="utf-8")
            errors = []
            arch_fitness.check_contract_ts_artifacts(ws, errors)
            self.assertTrue(any("legacy.ts" in e for e in errors), f"Unexpected errors: {errors}")

        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            src = ws / "packages" / "contract-ts" / "src"
            src.mkdir(parents=True)
            real = ws / "real.ts"
            real.write_text("export type X = 1;\n", encoding="utf-8")
            self._create_symlink_or_skip(src / "index.ts", real)
            errors = []
            arch_fitness.check_contract_ts_artifacts(ws, errors)
            self.assertTrue(any("symlinked" in e for e in errors), f"Unexpected errors: {errors}")

    def test_commonmark_abrupt_comments_refdef_hr_html_blocks_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            (docs / "cases.md").write_text(
                "\n".join(
                    [
                        "<!--> [evil1](../../x.md) <!-- -->",
                        "<!---> [evil2](../../y.md) <!-- -->",
                        "",
                        "[r1]: cases.md",
                        "---",
                        '[r2]: cases.md "[title-after-hr](../../ignored-after-hr-title.md)"',
                        "[r2b]: ../../after-hr.md",
                        "",
                        "[r3]: cases.md",
                        "--",
                        '[r4]: cases.md "[inline-after-double-dash](../../caught-after-double-dash.md)"',
                        "",
                        "<script>",
                        "const x = '[ignored](missing-script.md)';",
                        "</script>",
                        "[after-script](../../after-script.md)",
                        "",
                        "<pre>",
                        "[ignored](missing-pre.md)",
                        "</pre>",
                        "",
                        "<style>",
                        "[ignored](missing-style.md)",
                        "</style>",
                        "",
                        "<!--",
                        "",
                        "[ignored-multiline-comment](missing-comment.md)",
                        "",
                        "-->",
                        "",
                        "<script>const s = '[ignored-one-line](missing-1l.md)';</script> [after-1l](../../after-1l.md)",
                        "",
                        "<!--",
                        "",
                        "[unclosed-comment-leak](../../unclosed-comment-leak.md)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            for must_hit in (
                "../../x.md",
                "../../y.md",
                "../../after-hr.md",
                "../../caught-after-double-dash.md",
                "../../after-script.md",
                "../../after-1l.md",
                "../../unclosed-comment-leak.md",
            ):
                self.assertIn(must_hit, joined, f"Expected '{must_hit}' in errors: {errors}")
            for must_ignore in (
                "ignored-after-hr-title.md",
                "missing-script.md",
                "missing-pre.md",
                "missing-style.md",
                "missing-comment.md",
                "missing-1l.md",
            ):
                self.assertNotIn(must_ignore, joined, f"Did not expect '{must_ignore}' in errors: {errors}")

        # CommonMark §2.2 line splitting: \x0c and \u2028 do NOT shift line numbers; \r\n and \r do.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            raw = "line1\x0cstill1\u2028still1\r\n[broken](missing-line2.md)\rline3\n[b4](missing-line4.md)\n"
            (docs / "lines.md").write_bytes(raw.encode("utf-8"))
            errors = []
            arch_fitness.check_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("docs/lines.md:2", joined, f"Expected line 2, got: {errors}")
            self.assertIn("docs/lines.md:4", joined, f"Expected line 4, got: {errors}")

    def test_structural_checks_adr_rfc_external_skills_case_and_non_docs_links(self) -> None:
        # ADR/RFC duplicate numeric ID, lowercase typo, H3 vs H2, fenced H2, bare filename, missing RFC H2.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            adr_dir = ws / "docs" / "adrs"
            adr_dir.mkdir(parents=True)
            adr_body = (
                "## Context\n## Decision\n## Rejected Alternatives\n"
                "## Risks and Rollback\n## Acceptance Criteria\n## Independent Subagent Review\n"
            )
            (adr_dir / "ADR-0001-a.md").write_text(adr_body, encoding="utf-8")
            (adr_dir / "ADR-0001-b.md").write_text(
                adr_body.replace("## Context", "### Context").replace("## Decision", "```\n## Decision\n```"),
                encoding="utf-8",
            )
            (adr_dir / "adr-0002-lower.md").write_text(adr_body, encoding="utf-8")
            (adr_dir / "README.md").write_text(
                "[a](ADR-0001-a.md)\nADR-0001-b.md\n",
                encoding="utf-8",
            )
            rfc_dir = ws / "docs" / "rfcs"
            rfc_dir.mkdir(parents=True)
            (rfc_dir / "RFC-0001-bad.md").write_text("## Context\n", encoding="utf-8")
            (rfc_dir / "README.md").write_text("[r](RFC-0001-bad.md)\n", encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_adrs_and_rfcs(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("Duplicate ADR numeric ID ADR-0001", joined)
            self.assertIn("Bad ADR filename: adr-0002-lower.md", joined)
            self.assertIn("ADR-0001-b.md is not linked via markdown link", joined)
            self.assertIn("ADR-0001-b.md missing required H2 heading '## Context'", joined)
            self.assertIn("ADR-0001-b.md missing required H2 heading '## Decision'", joined)
            self.assertIn("RFC-0001-bad.md missing required H2 heading '## Sources and Analogs'", joined)

        # External docs bidirectional 1-to-1 parity.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            ext_dir = ws / "docs" / "external"
            ext_dir.mkdir(parents=True)
            (ext_dir / "present.md").write_text("# Present\n", encoding="utf-8")
            (ext_dir / "unlisted.md").write_text("# Unlisted\n", encoding="utf-8")
            (ext_dir / "README.md").write_text(
                "[present](present.md)\n[ghost](ghost.md)\n[skill](../../.agents/skills/s/SKILL.md)\n",
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_external_docs_index(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("unlisted.md is not linked", joined)
            self.assertIn("docs/external/ghost.md", joined)
            self.assertNotIn("SKILL.md", joined)

        # Strict YAML frontmatter in SKILL.md (CRLF allowed; body description ignored; missing closing --- rejected).
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            for idx, skill in enumerate(sorted(arch_fitness._checks.REQUIRED_SKILLS)):
                sdir = ws / ".agents" / "skills" / skill
                sdir.mkdir(parents=True)
                if idx == 0:
                    (sdir / "SKILL.md").write_bytes(
                        f"---\r\nname: {skill}\r\ndescription: valid crlf\r\n---\r\n".encode("utf-8")
                    )
                elif idx == 1:
                    (sdir / "SKILL.md").write_text(
                        f"---\nname: {skill}\n---\ndescription: outside frontmatter\n",
                        encoding="utf-8",
                    )
                elif idx == 2:
                    (sdir / "SKILL.md").write_text(
                        f"---\nname: {skill}\ndescription: unclosed\n",
                        encoding="utf-8",
                    )
                else:
                    (sdir / "SKILL.md").write_text(
                        f"---\nname: {skill}\ndescription: ok\n---\n",
                        encoding="utf-8",
                    )
            errors = []
            arch_fitness.check_skills(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("missing non-empty description in frontmatter", joined)
            self.assertIn("missing valid YAML frontmatter delimited by ---", joined)
            self.assertEqual(len(errors), 2, f"Unexpected skill errors: {errors}")

        # Exact-case segment check (catches APFS case-insensitivity on macOS).
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            (docs / "README.md").write_text("# Docs\n", encoding="utf-8")
            (docs / "link.md").write_text("[wrong-case](readme.md)\n", encoding="utf-8")
            errors = []
            arch_fitness.check_docs_relative_links(ws, errors)
            self.assertTrue(any("readme.md" in e for e in errors), f"Expected exact-case error, got: {errors}")

        # Non-docs markdown relative link checks (root maps, module READMEs, SKILL.md).
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "AGENTS.md").write_text("[bad](no-agents-target.md)\n", encoding="utf-8")
            (ws / "README.md").write_text("[bad](no-readme-target.md)\n", encoding="utf-8")
            (ws / "apps" / "guanxi-ui").mkdir(parents=True)
            (ws / "apps" / "guanxi-ui" / "README.md").write_text("[bad](no-ui-target.md)\n", encoding="utf-8")
            sdir = ws / ".agents" / "skills" / "guanxi-adr"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text(
                "---\nname: guanxi-adr\ndescription: ok\n---\n[bad](no-skill-target.md)\n",
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_non_docs_relative_links(ws, errors)
            joined = "\n".join(errors)
            for missing in ("no-agents-target.md", "no-readme-target.md", "no-ui-target.md", "no-skill-target.md"):
                self.assertIn(missing, joined, f"Expected '{missing}' in errors: {errors}")

    def test_oserror_in_directory_enumeration_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            (ws / "fixtures" / "golden").mkdir(parents=True)
            errors: list[str] = []
            with mock.patch("pathlib.Path.glob", side_effect=PermissionError("denied")):
                arch_fitness.check_golden_fixtures(ws, errors)
            self.assertTrue(any("denied" in e for e in errors), f"Unexpected errors: {errors}")

    def test_checks_frontmatter_fixtures_html_comments_and_slugs(self) -> None:
        # 1. _parse_skill_frontmatter: malformed lines, duplicates, unclosed quotes, inline comments.
        parse_fm = arch_fitness._checks._parse_skill_frontmatter
        self.assertIsNone(parse_fm("---\nname: s\ngarbage without colon\ndescription: ok\n---\n"))
        self.assertIsNone(parse_fm("---\nname: s\nname: dup\ndescription: ok\n---\n"))
        self.assertIsNone(parse_fm('---\nname: s\ndescription: "unclosed\n---\n'))
        self.assertIsNone(parse_fm("---\nname: s\ndescription: 'unclosed\n---\n"))
        fm_empty_desc = parse_fm("---\nname: s\ndescription: # just a comment\n---\n")
        self.assertIsNotNone(fm_empty_desc)
        self.assertEqual(fm_empty_desc["description"], "")
        fm_quoted_hash = parse_fm('---\nname: s\ndescription: "ok # not comment" # trailing\n---\n')
        self.assertIsNotNone(fm_quoted_hash)
        self.assertEqual(fm_quoted_hash["description"], "ok # not comment")

        # 2. _check_json_fixture_dir: unexpected subdir, nested invalid JSON, uppercase .JSON.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            gdir = ws / "fixtures" / "golden"
            (gdir / "sub").mkdir(parents=True)
            (gdir / "ok.json").write_text("{}\n", encoding="utf-8")
            (gdir / "UPPER.JSON").write_text("{bad\n", encoding="utf-8")
            (gdir / "sub" / "nested.json").write_text("{bad\n", encoding="utf-8")
            errors: list[str] = []
            arch_fitness.check_golden_fixtures(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("Unexpected subdirectory", joined)
            self.assertIn("UPPER.JSON", joined)
            self.assertIn("sub/nested.json", joined)

        # 3. _extract_h2_headings_outside_fences masks HTML comments including multiline and abrupt.
        extract_h2 = arch_fitness._checks._extract_h2_headings_outside_fences
        md = "\n".join(
            [
                "<!-- ## HiddenSingle -->",
                "<!--",
                "## HiddenMulti",
                "-->",
                "<!--> ## HiddenAfterAbrupt1",
                "<!--->",
                "## VisibleAfterAbrupt",
                "<!-- pre -->## HiddenAfterInlineComment",
                "`<!--`",
                "## VisibleAfterInlineCode",
                "<!--",
                "## HiddenUnclosed",
            ]
        )
        headings = extract_h2(md)
        self.assertEqual(headings, {"## VisibleAfterAbrupt", "## VisibleAfterInlineCode"})

        # 4. _check_doc_collection forbids '..', leading/trailing '.', and trailing '-' in slugs.
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            adr_dir = ws / "docs" / "adrs"
            adr_dir.mkdir(parents=True)
            adr_body = (
                "## Context\n## Decision\n## Rejected Alternatives\n"
                "## Risks and Rollback\n## Acceptance Criteria\n## Independent Subagent Review\n"
            )
            names = [
                "ADR-0001-a..b.md",
                "ADR-0002-.hidden.md",
                "ADR-0003-end..md",
                "ADR-0004-end-.md",
                "ADR-0005-v3.1-ok.md",
            ]
            for name in names:
                (adr_dir / name).write_text(adr_body, encoding="utf-8")
            (adr_dir / "README.md").write_text(
                "\n".join(f"[{n}]({n})" for n in names) + "\n",
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_adrs_and_rfcs(ws, errors)
            joined = "\n".join(errors)
            for bad in ("ADR-0001-a..b.md", "ADR-0002-.hidden.md", "ADR-0003-end..md", "ADR-0004-end-.md"):
                self.assertIn(f"Bad ADR filename: {bad}", joined, f"Expected bad slug error for {bad}: {errors}")
            self.assertNotIn("Bad ADR filename: ADR-0005-v3.1-ok.md", joined)

        # 5. External docs index catches uppercase .MD cards on case-sensitive filesystems (CR2-C-09).
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            ext_dir = ws / "docs" / "external"
            ext_dir.mkdir(parents=True)
            (ext_dir / "present.md").write_text("# Present\n", encoding="utf-8")
            (ext_dir / "TOOL.MD").write_text("# Tool\n", encoding="utf-8")
            (ext_dir / "README.md").write_text("[present](present.md)\n", encoding="utf-8")
            errors = []
            arch_fitness.check_external_docs_index(ws, errors)
            self.assertTrue(
                any("TOOL.MD is not linked" in e for e in errors),
                f"Expected uppercase TOOL.MD to be flagged: {errors}",
            )

    def test_round2_crate_boundary_regressions(self) -> None:
        # CR2-C-01: whitespace and comments between `#`, `!`, and `[` in inner attributes.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            bad_rs = ws / "crates" / "guanxid" / "src" / "spaced_inner.rs"
            bad_rs.write_text(
                "\n".join(
                    [
                        '# ! [ path = "../../guanxi-dendrem/src/lib.rs" ]',
                        '# /* c */ ! /* c */ [ cfg_attr(all(), path = "../../guanxi-dendrem/src/lib.rs") ]',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            inner_errs = [e for e in errors if "spaced_inner.rs" in e]
            self.assertEqual(len(inner_errs), 2, f"Expected 2 spaced inner attr violations: {inner_errs}")

        # CR2-C-02: _validate_manifest_target_paths resolves `crate_dir` even through a symlinked repo root parent.
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            real_ws = base / "real_repo"
            real_ws.mkdir()
            copy_minimal_workspace(real_ws)
            link_ws = base / "link_repo"
            self._create_symlink_or_skip(link_ws, real_ws)

            self._create_symlink_or_skip(
                real_ws / "crates" / "guanxid" / "src" / "sym_lib.rs",
                pathlib.Path("../../guanxi-orchestrator/src/lib.rs"),
            )
            self._create_symlink_or_skip(
                real_ws / "crates" / "guanxid" / "src" / "sym_dir",
                pathlib.Path("../../guanxi-dendrem/src"),
            )
            orch_cargo = real_ws / "crates" / "guanxi-orchestrator" / "Cargo.toml"
            orch_cargo.write_text(
                orch_cargo.read_text(encoding="utf-8")
                + '\n[lib]\npath = "../guanxid/src/sym_lib.rs"\n'
                + '[[bin]]\nname = "sym_missing"\npath = "../guanxid/src/sym_dir/missing.rs"\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(link_ws, errors, cargo_bin="mock-cargo")
            joined = "\n".join(errors)
            self.assertIn("Forbidden symlinked [lib].path", joined, f"Got: {errors}")
            self.assertIn("Forbidden symlinked [[bin]][0].path", joined, f"Got: {errors}")

        # CR2-C-03: .cargo/config.toml top-level `paths` and non-path `[patch.*]` / `[replace]`.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / ".cargo").mkdir()
            (ws / ".cargo" / "config.toml").write_text(
                'paths = ["crates/paths-shim"]\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("paths" in e and ".cargo/config.toml" in e for e in errors),
                f"Expected top-level paths override violation: {errors}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[patch.crates-io]\nserde_json = { git = "https://example.invalid/serde_json" }\n'
                + '[replace]\n"serde_json:1.0.0" = { registry = "https://example.invalid/index" }\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("[patch.crates-io]" in e and "git" in e for e in errors),
                f"Expected git patch override violation: {errors}",
            )
            self.assertTrue(
                any("[replace]" in e and "registry" in e for e in errors),
                f"Expected registry replace override violation: {errors}",
            )

        # CR2-C-04: 2-hop bounce via outside_crates/bridge.rs (and .rs inside fixtures/) rejected;
        # regular non-symlink fixture JSON include_str! remains allowed.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            outside_crates = ws / "outside_crates"
            outside_crates.mkdir()
            (outside_crates / "bridge.rs").write_text(
                'include!("../crates/guanxi-dendrem/src/lib.rs");\n',
                encoding="utf-8",
            )
            (ws / "fixtures" / "sneaky.rs").write_text("pub fn leak() {}\n", encoding="utf-8")
            bounce_rs = ws / "crates" / "guanxid" / "src" / "bounce.rs"
            bounce_rs.write_text(
                "\n".join(
                    [
                        '#[path = "../../../outside_crates/bridge.rs"]',
                        "mod bridge;",
                        'include!("../../../outside_crates/bridge.rs");',
                        'pub const RAW_BRIDGE: &str = include_str!("../../../outside_crates/bridge.rs");',
                        'pub const FIX_RS: &str = include_str!("../../../fixtures/sneaky.rs");',
                        'pub const OK_FIX: &str = include_str!("../../../fixtures/golden/contract_v0_1_smoke.json");',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            bounce_errs = [e for e in errors if "bounce.rs" in e]
            self.assertEqual(len(bounce_errs), 4, f"Expected 4 bounce/fixtures.rs violations: {bounce_errs}")
            self.assertFalse(
                any("contract_v0_1_smoke.json" in e for e in bounce_errs),
                f"Valid fixture JSON include_str! must be allowed: {bounce_errs}",
            )

        # CR2-C-05: _parse_rust_normal_string CRLF line continuation vs `\r` escape.
        parse_rs_str = arch_fitness._crate_boundaries._parse_rust_normal_string
        self.assertEqual(parse_rs_str('"a\\\r\n  b"', 0)[0], "ab")
        self.assertEqual(parse_rs_str(r'"a\rb"', 0)[0], "a\rb")
        bad_cont, _ = parse_rs_str(r'"a\r' + '\n  b"', 0)
        self.assertNotEqual(bad_cont, "ab")
        self.assertIsNone(parse_rs_str('"a\\\r  b"', 0)[0])

        # CR2-C-10: find_cargo uses cargo.exe fallback on Windows (os.name == "nt").
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = pathlib.Path(tmp)
            fake_cargo_exe = fake_home / ".cargo" / "bin" / "cargo.exe"
            fake_cargo_exe.parent.mkdir(parents=True)
            fake_cargo_exe.write_text("", encoding="utf-8")
            with (
                mock.patch("fitness_lib.crate_boundaries.shutil.which", return_value=None),
                mock.patch("fitness_lib.crate_boundaries.Path.home", return_value=fake_home),
                mock.patch("fitness_lib.crate_boundaries.os.name", "nt"),
                mock.patch("fitness_lib.crate_boundaries.os.access", return_value=True),
            ):
                self.assertEqual(arch_fitness.find_cargo(), str(fake_cargo_exe))

    def test_round2_checks_regressions(self) -> None:
        # CR2-C-08: multiline comment close emits space & backslash-escaped backtick does not hide `<!--`.
        extract_h2 = arch_fitness._checks._extract_h2_headings_outside_fences
        md = "\n".join(
            [
                "<!--",
                "-->## HiddenNoSpace",
                r"\`<!--`",
                "## HiddenAfterEscapedTick",
                "-->",
                r"\\`<!--`",
                "## VisibleAfterEscapedBackslash",
            ]
        )
        self.assertEqual(extract_h2(md), {"## VisibleAfterEscapedBackslash"})

        # CR2-C-09: quoted YAML block indicators remain literal scalars.
        parse_fm = arch_fitness._checks._parse_skill_frontmatter
        fm_pipe = parse_fm('---\nname: s\ndescription: "|"\n---\n')
        self.assertIsNotNone(fm_pipe)
        self.assertEqual(fm_pipe["description"], "|")
        fm_folded = parse_fm("---\nname: s\ndescription: '>'\n---\n")
        self.assertIsNotNone(fm_folded)
        self.assertEqual(fm_folded["description"], ">")
        fm_block = parse_fm("---\nname: s\ndescription: |\n  line one\n  line two\n---\n")
        self.assertIsNotNone(fm_block)
        self.assertEqual(fm_block["description"], "line one line two")

    def test_fixture_dir_rejects_symlink_entry(self) -> None:
        from fitness_lib import paths as fitness_paths

        strip_prefix = fitness_paths._strip_windows_extended_drive_prefix
        self.assertEqual(strip_prefix(r"\\?\C:\repo\ext.json"), r"C:\repo\ext.json")
        self.assertEqual(strip_prefix(r"\\?\c:\repo\ext.json"), r"c:\repo\ext.json")
        self.assertEqual(strip_prefix(r"\\?\C:/repo/ext.json"), r"\\?\C:/repo/ext.json")
        self.assertEqual(strip_prefix(r"\\?\C:\repo/ext.json"), r"\\?\C:\repo/ext.json")
        self.assertEqual(strip_prefix(r"\\.\C:\repo\ext.json"), r"\\.\C:\repo\ext.json")
        self.assertEqual(strip_prefix(r"\\?\UNC\server\share\ext.json"), r"\\?\UNC\server\share\ext.json")
        self.assertEqual(strip_prefix(r"\\?\Volume{1234}\ext.json"), r"\\?\Volume{1234}\ext.json")
        self.assertEqual(strip_prefix(r"\\?\C:rel.json"), r"\\?\C:rel.json")
        self.assertEqual(strip_prefix(r"\\?\C:"), r"\\?\C:")
        self.assertEqual(strip_prefix("\\\\?\\\u212a:\\repo\\ext.json"), "\\\\?\\\u212a:\\repo\\ext.json")
        with tempfile.TemporaryDirectory() as tmp:
            ws = pathlib.Path(tmp)
            gdir = ws / "fixtures" / "golden"
            gdir.mkdir(parents=True)
            (gdir / "ok.json").write_text("{}\n", encoding="utf-8")
            ext = ws / "ext.json"
            ext.write_text("{}\n", encoding="utf-8")
            self._create_symlink_or_skip(gdir / "link.json", ext)
            errors: list[str] = []
            arch_fitness.check_golden_fixtures(ws, errors)
            self.assertTrue(any("symlinked" in e and "link.json" in e for e in errors), f"Got: {errors}")

    def test_pull_request_template_is_checked_for_links(self) -> None:
        self.assertIn(
            ".github/pull_request_template.md",
            arch_fitness._markdown_links.NON_DOC_MARKDOWN_FILES,
        )
        errors: list[str] = []
        arch_fitness.check_non_docs_relative_links(ROOT, errors)
        self.assertEqual(errors, [])

    def test_round3_crate_boundary_regressions(self) -> None:
        # CR3-C-06: dead unused `crate_dir` parameter removed from _validate_manifest_target_paths.
        params = list(
            inspect.signature(arch_fitness._crate_boundaries._validate_manifest_target_paths).parameters
        )
        self.assertNotIn("crate_dir", params)

        # CR3-C-01 (a): non-workspace local path dep outside crates/ (`extra/shim`).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "extra" / "shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "extra-shim"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text(
                '#[path = "../../../crates/guanxi-dendrem/src/lib.rs"]\nmod leak;\n',
                encoding="utf-8",
            )
            gx_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            gx_cargo.write_text(
                gx_cargo.read_text(encoding="utf-8") + '\nextra-shim = { path = "../../extra/shim" }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(
                any("extra/shim/src/lib.rs" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected local path dep extra/shim violation, got: {errors}",
            )

        # CR3-C-01 (b): workspace member outside crates/ (`extra/shim`).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "extra" / "shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "extra-ws-shim"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text(
                '#[path = "../../../crates/guanxi-dendrem/src/lib.rs"]\nmod leak;\n',
                encoding="utf-8",
            )
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8").replace(
                    '"crates/guanxi-orchestrator",',
                    '"crates/guanxi-orchestrator",\n    "extra/shim",',
                ),
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(
                any("extra/shim/src/lib.rs" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected workspace member extra/shim violation, got: {errors}",
            )

        # CR3-C-01 (c): [patch.crates-io] shim in vendor/fake-shim with [lib].path + include!(...).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            shim = ws / "vendor" / "fake-shim"
            (shim / "src").mkdir(parents=True)
            (shim / "Cargo.toml").write_text(
                '[package]\nname = "serde_json"\nversion = "1.0.99"\nedition = "2021"\n\n'
                '[lib]\npath = "../../crates/guanxi-dendrem/src/lib.rs"\n',
                encoding="utf-8",
            )
            (shim / "src" / "lib.rs").write_text(
                'include!("../../../crates/guanxi-dendrem/src/lib.rs");\n',
                encoding="utf-8",
            )
            root_cargo = ws / "Cargo.toml"
            root_cargo.write_text(
                root_cargo.read_text(encoding="utf-8")
                + '\n[patch.crates-io]\nserde_json = { path = "vendor/fake-shim" }\n',
                encoding="utf-8",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            self.assertTrue(
                any("vendor/fake-shim/Cargo.toml" in e and "[lib].path" in e for e in errors),
                f"Expected vendor/fake-shim [lib].path violation, got: {errors}",
            )
            self.assertTrue(
                any("vendor/fake-shim/src/lib.rs" in e and "include!" in e for e in errors),
                f"Expected vendor/fake-shim include! violation, got: {errors}",
            )

        # CR3-C-02: case-insensitive .CARGO/CONFIG.TOML (and nested lowercase cargo.toml).
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / ".CARGO").mkdir()
            (ws / ".CARGO" / "CONFIG.TOML").write_text(
                'paths = ["crates/paths-shim"]\n',
                encoding="utf-8",
            )
            sub_manifest = ws / "crates" / "guanxid" / "nested_pkg"
            sub_manifest.mkdir(parents=True)
            (sub_manifest / "cargo.toml").write_text(
                '[package]\nname = "nested"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[lib]\npath = "../../guanxi-dendrem/src/lib.rs"\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("paths" in e and ".CARGO/CONFIG.TOML" in e for e in errors),
                f"Expected .CARGO/CONFIG.TOML paths override violation, got: {errors}",
            )
            self.assertTrue(
                any("nested_pkg/cargo.toml" in e and "[lib].path" in e for e in errors),
                f"Expected nested lowercase cargo.toml [lib].path violation, got: {errors}",
            )

        # CR3-C-05: trailing dot/space normalization on fixtures/*.rs targets.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "fixtures" / "sneaky.rs").write_text("pub fn leak() {}\n", encoding="utf-8")
            win_rs = ws / "crates" / "guanxid" / "src" / "win_dot_space.rs"
            win_rs.write_text(
                "\n".join(
                    [
                        'pub const DOT: &str = include_str!("../../../fixtures/sneaky.rs.");',
                        'pub const SPACE: &str = include_str!("../../../fixtures/sneaky.rs ");',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            win_errs = [e for e in errors if "win_dot_space.rs" in e]
            self.assertEqual(len(win_errs), 2, f"Expected 2 trailing dot/space .rs violations, got: {win_errs}")
            joined = "\n".join(win_errs)
            self.assertIn("sneaky.rs.", joined)
            self.assertIn("sneaky.rs ", joined)

        # CR4-C-02: worklist follows non-.rs in-crate indirection, manifest targets, and ../target/ files.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            # (a) include!("evil.inc") chaining to ../../guanxi-dendrem/src/lib.rs.
            (ws / "crates" / "guanxid" / "src" / "evil.inc").write_text(
                'include!("../../guanxi-dendrem/src/lib.rs");\n',
                encoding="utf-8",
            )
            (ws / "crates" / "guanxid" / "src" / "chain_inc.rs").write_text(
                'include!("evil.inc");\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("crates/guanxid/src/evil.inc" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected include!('evil.inc') chain violation, got: {errors}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            # (b) [lib] path = "src/evil.inc" chaining to ../../guanxi-dendrem/src/lib.rs.
            (ws / "crates" / "guanxid" / "src" / "evil.inc").write_text(
                '#[path = "../../guanxi-dendrem/src/lib.rs"]\nmod leak;\n',
                encoding="utf-8",
            )
            gx_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            gx_cargo.write_text(
                gx_cargo.read_text(encoding="utf-8") + '\n[lib]\npath = "src/evil.inc"\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("crates/guanxid/src/evil.inc" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected [lib] path = 'src/evil.inc' chain violation, got: {errors}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            # (c) #[path = "../target/evil.rs"] chaining to ../../guanxi-dendrem/src/lib.rs.
            target_dir = ws / "crates" / "guanxid" / "target"
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / "evil.rs").write_text(
                'include!("../../guanxi-dendrem/src/lib.rs");\n',
                encoding="utf-8",
            )
            (ws / "crates" / "guanxid" / "src" / "chain_target.rs").write_text(
                '#[path = "../target/evil.rs"]\nmod from_target;\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("crates/guanxid/target/evil.rs" in e and "guanxi-dendrem" in e for e in errors),
                f"Expected #[path = '../target/evil.rs'] chain violation, got: {errors}",
            )

        # CR4-C-03: Windows NTFS Alternate Data Stream suffixes on fixtures/ include_str! targets.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "fixtures" / "sneaky.rs").write_text("pub fn leak() {}\n", encoding="utf-8")
            ads_rs = ws / "crates" / "guanxid" / "src" / "win_ads.rs"
            ads_rs.write_text(
                "\n".join(
                    [
                        'pub const A: &str = include_str!("../../../fixtures/sneaky.rs::$DATA");',
                        'pub const B: &str = include_str!("../../../fixtures/sneaky.rs:stream");',
                        'pub const C: &str = include_str!("../../../fixtures/sneaky.rs.:$DATA");',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            ads_errs = [e for e in errors if "win_ads.rs" in e]
            self.assertEqual(len(ads_errs), 3, f"Expected 3 NTFS ADS .rs violations, got: {ads_errs}")
            joined_ads = "\n".join(ads_errs)
            self.assertIn("sneaky.rs::$DATA", joined_ads)
            self.assertIn("sneaky.rs:stream", joined_ads)
            self.assertIn("sneaky.rs.:$DATA", joined_ads)

        # Also reject non-.rs ':' segments in cross-crate fixtures/ include_str!/include_bytes! paths.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "fixtures" / "data.json").write_text("{}\n", encoding="utf-8")
            ads_data_rs = ws / "crates" / "guanxid" / "src" / "win_ads_data.rs"
            ads_data_rs.write_text(
                'pub const D: &[u8] = include_bytes!("../../../fixtures/data.json:stream");\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("win_ads_data.rs" in e and "data.json:stream" in e for e in errors),
                f"Expected non-.rs NTFS ADS violation, got: {errors}",
            )

    def test_round5_noncanonical_in_crate_targets_and_ads_bypass_rejected(self) -> None:
        # CR5-C-01: all 12 reproducers across include!, #[path], #[cfg_attr(..., path)], and [lib].path.
        evil_inc_body = 'include!("../../guanxi-dendrem/src/lib.rs");\n'

        source_cases = [
            ('include!("evil.inc::$DATA");', "NTFS alternate data stream"),
            ('include!("evil.inc:stream");', "NTFS alternate data stream"),
            ('include!("evil.inc.");', "trailing dot/space"),
            ('include!("evil.inc ");', "trailing dot/space"),
            ('include!("EVIL.INC");', "non-canonical path casing"),
            (r'include!(r"sub\..\evil.inc::$DATA");', "NTFS alternate data stream"),
            (r'include!("sub\\..\\evil.inc::$DATA");', "NTFS alternate data stream"),
            ('#[path = "evil.inc::$DATA"] mod m;', "NTFS alternate data stream"),
            ('#[cfg_attr(all(), path = "evil.inc.")] mod m;', "trailing dot/space"),
        ]
        for snippet, expected_phrase in source_cases:
            with self.subTest(source=snippet):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = copy_minimal_workspace(pathlib.Path(tmp))
                    src_dir = ws / "crates" / "guanxid" / "src"
                    (src_dir / "sub").mkdir(parents=True, exist_ok=True)
                    (src_dir / "evil.inc").write_text(evil_inc_body, encoding="utf-8")
                    (src_dir / "repro.rs").write_text(snippet + "\n", encoding="utf-8")
                    errors: list[str] = []
                    with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    repro_errs = [e for e in errors if "repro.rs" in e and expected_phrase in e]
                    self.assertTrue(
                        repro_errs,
                        f"Expected {expected_phrase!r} for {snippet!r}, got: {errors}",
                    )
                    if expected_phrase == "non-canonical path casing":
                        self.assertTrue(
                            any("crates/guanxid/src/evil.inc" in e and "guanxi-dendrem" in e for e in errors),
                            f"Expected case-mismatched evil.inc to also be enqueued and scanned, got: {errors}",
                        )

        manifest_cases = [
            ("src/evil.inc::$DATA", "NTFS alternate data stream", False),
            ("src/evil.inc.", "trailing dot/space", False),
            ("src/EVIL.INC", "non-canonical path casing", True),
            ("src/SUB/evil.inc", "non-canonical path casing", True),
        ]
        for lib_path, expected_phrase, expect_enqueued in manifest_cases:
            with self.subTest(manifest=lib_path):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = copy_minimal_workspace(pathlib.Path(tmp))
                    src_dir = ws / "crates" / "guanxid" / "src"
                    (src_dir / "sub").mkdir(parents=True, exist_ok=True)
                    (src_dir / "evil.inc").write_text(evil_inc_body, encoding="utf-8")
                    (src_dir / "sub" / "evil.inc").write_text(
                        'include!("../../../guanxi-dendrem/src/lib.rs");\n',
                        encoding="utf-8",
                    )
                    gx_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
                    gx_cargo.write_text(
                        gx_cargo.read_text(encoding="utf-8") + f'\n[lib]\npath = "{lib_path}"\n',
                        encoding="utf-8",
                    )
                    errors = []
                    with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    manifest_errs = [e for e in errors if "[lib].path" in e and expected_phrase in e]
                    self.assertTrue(
                        manifest_errs,
                        f"Expected {expected_phrase!r} for [lib] path={lib_path!r}, got: {errors}",
                    )
                    if expect_enqueued:
                        expected_file = "crates/guanxid/src/sub/evil.inc" if "SUB" in lib_path else "crates/guanxid/src/evil.inc"
                        self.assertTrue(
                            any(expected_file in e and "guanxi-dendrem" in e for e in errors),
                            f"Expected {expected_file} to also be enqueued and scanned, got: {errors}",
                        )

        # Genuinely absent canonical in-crate include target must not false-positive.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "crates" / "guanxid" / "src" / "missing_ok.rs").write_text(
                'include!("does_not_exist.inc");\n',
                encoding="utf-8",
            )
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertFalse(
                any("missing_ok.rs" in e for e in errors),
                f"Expected absent canonical target not to false-positive, got: {errors}",
            )

        # Case-mismatch pointing at a symlink must fail closed without following the symlink.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            src_dir = ws / "crates" / "guanxid" / "src"
            self._create_symlink_or_skip(
                src_dir / "sym_evil.inc",
                ws / "crates" / "guanxi-dendrem" / "src" / "lib.rs",
            )
            (src_dir / "sym_case.rs").write_text('include!("SYM_EVIL.INC");\n', encoding="utf-8")
            errors = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("sym_case.rs" in e and "Forbidden symlinked" in e for e in errors),
                f"Expected symlink via non-canonical casing violation, got: {errors}",
            )

            # CR6-C-03: simulate case-sensitive Linux ext4 so report_symlink=True branch is exercised on APFS.
            with self.subTest(fs="simulated-ext4"):
                real_is_symlink = arch_fitness._crate_boundaries._safe_is_symlink

                def _ext4_is_symlink(p: pathlib.Path) -> bool | None:
                    if p.name == "SYM_EVIL.INC":
                        return False
                    return real_is_symlink(p)

                errors_ext4: list[str] = []
                with (
                    mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")),
                    mock.patch("fitness_lib.crate_boundaries._safe_is_symlink", side_effect=_ext4_is_symlink),
                ):
                    arch_fitness.check_crate_boundaries(ws, errors_ext4, cargo_bin="mock-cargo")
                self.assertTrue(
                    any(
                        "sym_case.rs" in e
                        and "Forbidden symlinked" in e
                        and "via non-canonical path casing" in e
                        for e in errors_ext4
                    ),
                    f"Expected report_symlink=True non-canonical casing symlink violation, got: {errors_ext4}",
                )

    def test_round6_data_includes_noncanonical_casing_trailing_dot_ads_and_symlinks_rejected(self) -> None:
        # CR6-C-01 (a): root crate (root_is_virtual=False) include_str!/include_bytes! non-canonical casing/trailing dot/ADS.
        # On Windows, WindowsPath.is_relative_to is case-insensitive so '../CRATES/...' is caught immediately
        # as a cross-crate violation; on POSIX it falls through to the non-canonical path casing check.
        root_case_phrase = "crosses into another crate" if os.name == "nt" else "non-canonical path casing"
        root_cases = [
            ('pub const A: &str = include_str!("../CRATES/guanxi-dendrem/src/lib.rs");', root_case_phrase),
            ('pub const B: &[u8] = include_bytes!("../CRATES/guanxi-dendrem/src/lib.rs");', root_case_phrase),
            ('pub const C: &str = include_str!("../crates./guanxi-dendrem/src/lib.rs");', "trailing dot/space"),
            ('pub const D: &str = include_str!("../crates::$DATA/guanxi-dendrem/src/lib.rs");', "NTFS alternate data stream"),
        ]
        for snippet, expected_phrase in root_cases:
            with self.subTest(root_crate=snippet):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = copy_minimal_workspace(pathlib.Path(tmp))
                    ws_cargo = ws / "Cargo.toml"
                    ws_cargo.write_text(
                        ws_cargo.read_text(encoding="utf-8")
                        + '\n[package]\nname = "root-pkg"\nversion = "0.1.0"\nedition = "2021"\n',
                        encoding="utf-8",
                    )
                    (ws / "src").mkdir(parents=True, exist_ok=True)
                    (ws / "src" / "main.rs").write_text(snippet + "\nfn main() {}\n", encoding="utf-8")
                    errors: list[str] = []
                    with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    self.assertTrue(
                        any("src/main.rs" in e and expected_phrase in e for e in errors),
                        f"Expected {expected_phrase!r} for root crate {snippet!r}, got: {errors}",
                    )

        # CR6-C-01 (b): in-crate symlinked non-.rs with trailing dot/space, ADS, and mocked ext4 non-canonical casing.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            sub_dir = ws / "crates" / "guanxid" / "src" / "sub"
            sub_dir.mkdir(parents=True, exist_ok=True)
            self._create_symlink_or_skip(
                sub_dir / "sym.inc",
                ws / "crates" / "guanxi-dendrem" / "src" / "lib.rs",
            )
            in_crate_cases = [
                ('pub const A: &str = include_str!("sub/sym.inc.");', "trailing dot/space"),
                ('pub const B: &str = include_str!("sub/sym.inc ");', "trailing dot/space"),
                ('pub const C: &str = include_str!("sub/sym.inc::$DATA");', "NTFS alternate data stream"),
                ('pub const D: &str = include_str!("SUB/sym.inc");', "via non-canonical path casing"),
                ('pub const E: &[u8] = include_bytes!("SUB/sym.inc");', "via non-canonical path casing"),
            ]
            real_is_symlink = arch_fitness._crate_boundaries._safe_is_symlink

            def _ext4_sub_is_symlink(p: pathlib.Path) -> bool | None:
                if "SUB" in p.parts:
                    return False
                return real_is_symlink(p)

            for snippet, expected_phrase in in_crate_cases:
                with self.subTest(in_crate=snippet):
                    repro = ws / "crates" / "guanxid" / "src" / "repro_data.rs"
                    repro.write_text(snippet + "\n", encoding="utf-8")
                    errors = []
                    with (
                        mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")),
                        mock.patch("fitness_lib.crate_boundaries._safe_is_symlink", side_effect=_ext4_sub_is_symlink),
                    ):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    self.assertTrue(
                        any("repro_data.rs" in e and expected_phrase in e for e in errors),
                        f"Expected {expected_phrase!r} for {snippet!r}, got: {errors}",
                    )
                    if "SUB/" in snippet:
                        self.assertTrue(
                            any("repro_data.rs" in e and "Forbidden symlinked" in e for e in errors),
                            f"Expected symlink violation for {snippet!r}, got: {errors}",
                        )

        # CR6-C-01 (c): fixtures/ symlink with trailing dot and mocked ext4 case mismatch, plus regular case mismatch,
        # while genuinely absent canonical fixture does not false-positive.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            fix_sub = ws / "fixtures" / "sub"
            fix_sub.mkdir(parents=True, exist_ok=True)
            (fix_sub / "file.json").write_text("{}\n", encoding="utf-8")
            self._create_symlink_or_skip(
                fix_sub / "link.txt",
                ws / "crates" / "guanxi-dendrem" / "src" / "lib.rs",
            )
            real_is_symlink = arch_fitness._crate_boundaries._safe_is_symlink

            def _ext4_fix_is_symlink(p: pathlib.Path) -> bool | None:
                if "SUB" in p.parts:
                    return False
                return real_is_symlink(p)

            fixture_cases = [
                ('pub const A: &str = include_str!("../../../fixtures/sub/link.txt.");', "trailing dot/space"),
                ('pub const B: &str = include_str!("../../../fixtures/SUB/link.txt");', "via non-canonical path casing"),
                ('pub const C: &str = include_str!("../../../fixtures/SUB/file.json");', "non-canonical path casing"),
            ]
            for snippet, expected_phrase in fixture_cases:
                with self.subTest(fixtures=snippet):
                    repro = ws / "crates" / "guanxid" / "src" / "repro_fix.rs"
                    repro.write_text(snippet + "\n", encoding="utf-8")
                    errors = []
                    with (
                        mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")),
                        mock.patch("fitness_lib.crate_boundaries._safe_is_symlink", side_effect=_ext4_fix_is_symlink),
                    ):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    self.assertTrue(
                        any("repro_fix.rs" in e and expected_phrase in e for e in errors),
                        f"Expected {expected_phrase!r} for {snippet!r}, got: {errors}",
                    )
                    if "SUB/link.txt" in snippet:
                        self.assertTrue(
                            any("repro_fix.rs" in e and "Forbidden symlinked" in e for e in errors),
                            f"Expected symlink violation for {snippet!r}, got: {errors}",
                        )

            repro_absent = ws / "crates" / "guanxid" / "src" / "repro_fix.rs"
            repro_absent.write_text(
                'pub const OK: &str = include_str!("../../../fixtures/nonexistent.json");\n',
                encoding="utf-8",
            )
            errors_absent: list[str] = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors_absent, cargo_bin="mock-cargo")
            self.assertFalse(
                any("repro_fix.rs" in e for e in errors_absent),
                f"Expected absent canonical fixture not to false-positive, got: {errors_absent}",
            )

    def test_round6_use_import_aliases_of_include_macros_rejected(self) -> None:
        # CR6-C-02: reject use imports/aliases of built-in include*! macros while preserving benign use statements.
        scan = arch_fitness._crate_boundaries._scan_rust_directives
        rejected_cases = [
            ("use core::include as inc;", "include"),
            ("use std::include_str as s;", "include_str"),
            ("use core::include_bytes as b;", "include_bytes"),
            ("use std::{include as inc};", "include"),
            ("pub use core::include as f;", "include"),
            ("use ::core::prelude::v1::include as i;", "include"),
            ("pub(crate) use std::{self, include_str as s};", "include_str"),
            ("use core::{fmt, prelude::{v1::{include_bytes as ib}}};", "include_bytes"),
            ("use core::r#include as inc;", "include"),
            ("use core::include as _;", "include"),
            ("use core::include;", "include"),
            ("use core::include::{self};", "include"),
            ("use /* c */ core :: include /* c */ as /* c */ inc /* c */ ;", "include"),
            ("use\u200ecore::include as inc;", "include"),
            ("fn r#use() { use core::include as inc; }", "include"),
            ("// :\nuse core::include as inc;", "include"),
            ("/* . */ use core::include as inc;", "include"),
        ]
        for snippet, macro_name in rejected_cases:
            with self.subTest(rejected=snippet):
                findings, derrs = scan(snippet)
                self.assertEqual(findings, [])
                self.assertTrue(
                    any("forbidden use import/alias" in e and f"'{macro_name}'" in e for e in derrs),
                    f"Expected use alias rejection for {macro_name!r} in {snippet!r}, got: {derrs}",
                )

        # Follow-up include_str! after a rejected use item must still be scanned.
        findings_after, derrs_after = scan(
            'use core::include as inc; include_str!("../../guanxi-dendrem/src/lib.rs");'
        )
        self.assertEqual(findings_after, [("include_str!", "../../guanxi-dendrem/src/lib.rs")])
        self.assertEqual(len(derrs_after), 1)

        benign_cases = [
            "use std::collections::HashMap;",
            "use crate::foo::include_helper;",
            "use crate::include::helper;",
            "use std::prelude::v1::*;",
            "use core::fmt::{self, Debug};",
            "fn r#use() {}",
            "fn foo() { macro_rules! m { (use core) => {}; } }",
            "// use core::include as inc;",
            'let s = "use core::include as inc;";',
        ]
        for snippet in benign_cases:
            with self.subTest(benign=snippet):
                findings, derrs = scan(snippet)
                self.assertEqual((findings, derrs), ([], []), f"Unexpected error for benign snippet: {snippet!r}")

        # End-to-end check_crate_boundaries wiring.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            (ws / "crates" / "guanxid" / "src" / "alias_bypass.rs").write_text(
                "use core::include as inc;\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
            self.assertTrue(
                any("alias_bypass.rs" in e and "forbidden use import/alias" in e for e in errors),
                f"Expected check_crate_boundaries to reject use alias, got: {errors}",
            )

    def test_round5_rust_pattern_whitespace_bypass_rejected(self) -> None:
        # CR5-C-02: all 7 non-ASCII/control Rust Pattern_White_Space characters across 6 directive forms.
        non_ascii_ws = (
            ("\x0b", "VT"),
            ("\x0c", "FF"),
            ("\u0085", "NEL"),
            ("\u200e", "LRM"),
            ("\u200f", "RLM"),
            ("\u2028", "LS"),
            ("\u2029", "PS"),
        )
        for ws_ch, label in non_ascii_ws:
            with self.subTest(whitespace=label):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = copy_minimal_workspace(pathlib.Path(tmp))
                    src_dir = ws / "crates" / "guanxid" / "src"
                    (src_dir / "ws_bypass.rs").write_text(
                        "\n".join(
                            [
                                f'include{ws_ch}!{ws_ch}({ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch});',
                                f'include{ws_ch}!{ws_ch}{{{ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch}}};',
                                f'#{ws_ch}[{ws_ch}path{ws_ch}={ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch}] mod m1;',
                                f'#{ws_ch}[{ws_ch}cfg_attr{ws_ch}(all(),{ws_ch}path{ws_ch}={ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch})] mod m2;',
                                f'#{ws_ch}!{ws_ch}[{ws_ch}path{ws_ch}={ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch}]',
                                f'#{ws_ch}[{ws_ch}core{ws_ch}::{ws_ch}cfg_attr{ws_ch}(all(),{ws_ch}path{ws_ch}={ws_ch}"../../guanxi-dendrem/src/lib.rs"{ws_ch})] mod m3;',
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                        arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")
                    ws_errs = [e for e in errors if "ws_bypass.rs" in e]
                    self.assertEqual(
                        len(ws_errs),
                        6,
                        f"Expected 6 violations for Pattern_White_Space {label} (U+{ord(ws_ch):04X}), got: {ws_errs}",
                    )

        # Verify `//` line comments only terminate on `\n` (not \u0085, \u2028, \u2029, or bare \r).
        for sep in ("\u0085", "\u2028", "\u2029", "\r"):
            src = f'// comment{sep}include!("../../guanxi-dendrem/src/lib.rs");\n'
            findings, derrs = arch_fitness._crate_boundaries._scan_rust_directives(src)
            self.assertEqual((findings, derrs), ([], []), f"Line comment must not terminate on U+{ord(sep):04X}")

        # Verify string continuation `\\\n` still skips only ASCII whitespace (not \u200e).
        parsed, _ = arch_fitness._crate_boundaries._parse_rust_normal_string('"a\\\n  \u200eb"', 0)
        self.assertEqual(parsed, "a\u200eb")

    def test_round5_cargo_metadata_uses_explicit_utf8_and_handles_decode_error(self) -> None:
        # CR5-C-03: _run_cargo_metadata passes encoding="utf-8", errors="strict" and catches UnicodeDecodeError.
        manifest = ROOT / "Cargo.toml"
        fake_proc = mock.Mock(returncode=0, stdout='{"packages": []}', stderr="")
        with mock.patch("fitness_lib.crate_boundaries.subprocess.run", return_value=fake_proc) as mocked_run:
            data, err = arch_fitness._crate_boundaries._run_cargo_metadata("cargo", manifest, 5)
        self.assertIsNone(err)
        self.assertEqual(data, {"packages": []})
        self.assertEqual(mocked_run.call_args.kwargs.get("encoding"), "utf-8")
        self.assertEqual(mocked_run.call_args.kwargs.get("errors"), "strict")

        with mock.patch(
            "fitness_lib.crate_boundaries.subprocess.run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ):
            data, err = arch_fitness._crate_boundaries._run_cargo_metadata("cargo", manifest, 5)
        self.assertIsNone(data)
        self.assertIsNotNone(err)
        self.assertIn("UTF-8", err)

    def test_strip_html_comments_backtick_scan_is_linear_time(self) -> None:
        # CR3-C-04: eliminate O(N^3) backtick scan in _strip_html_comments_for_headings.
        strip_fn = arch_fitness._checks._strip_html_comments_for_headings
        line = " ".join("`" * k for k in range(1, 500))
        start = time.monotonic()
        cleaned, in_comment = strip_fn(line, False)
        elapsed = time.monotonic() - start
        self.assertFalse(in_comment)
        self.assertEqual(cleaned, line)
        self.assertLess(
            elapsed,
            0.1,
            f"_strip_html_comments_for_headings took too long ({elapsed:.3f}s; expected O(N) < 0.1s)",
        )
        # Backticks inside a comment or a literal backslash inside a code span behave accurately.
        self.assertEqual(strip_fn("<!-- ` --> `<!--` ## Keep", False), ("  `<!--` ## Keep", False))
        self.assertEqual(strip_fn(r"`a \` b` <!-- hide", False), (r"`a \` b` ", True))

    def test_round7_unicode_xid_identifiers_and_precise_capturing(self) -> None:
        # CR7-C-01: Unicode XID_Start/XID_Continue identifiers across all 3 Rust lexer paths.
        scan = arch_fitness._crate_boundaries._scan_rust_directives
        read_attr_path = arch_fitness._crate_boundaries._read_rust_attr_path
        unicode_idents = (
            ("Mn_macOS_NFD", "a\u0301"),
            ("Mc_spacing_mark", "\u0915\u093e"),
            ("Pc_connector", "a\u203fb"),
            ("Po_middle_dot", "a\u00b7b"),
            ("Nl_runic_start", "\u16ee"),
        )
        for label, ident in unicode_idents:
            with self.subTest(unicode_ident=label):
                # _read_rust_use_ident: alias and raw alias and sibling inside brace group.
                for snippet in (
                    f"use core::include as {ident};",
                    f"use core::include_str as r#{ident};",
                    f"use core::{{{ident}, include as inc}};",
                ):
                    findings, derrs = scan(snippet)
                    self.assertEqual(findings, [])
                    self.assertTrue(
                        any("forbidden use import/alias" in e for e in derrs),
                        f"Expected rejection for {snippet!r} ({label}), got: {derrs}",
                    )

                # _scan_rust_directives: identifier must not split at Unicode continuation char.
                benign_concat = (
                    f'let x = {ident}include!("../../guanxi-dendrem/src/lib.rs");\n'
                    f"let y = {ident}use core::include as inc;\n"
                    f'#[{ident}path = "../../guanxi-dendrem/src/lib.rs"] mod m;\n'
                )
                self.assertEqual(
                    scan(benign_concat),
                    ([], []),
                    f"Unicode ident {label} must not split into fake keyword/macro/attr",
                )

                # _read_rust_attr_path: full segment preserved for normal and raw identifiers.
                attr_src = f"{ident}::path"
                self.assertEqual(read_attr_path(attr_src, 0, len(attr_src))[0], (ident, "path"))
                raw_attr_src = f"r#{ident}::path"
                self.assertEqual(read_attr_path(raw_attr_src, 0, len(raw_attr_src))[0], (ident, "path"))

        # Rust 1.82+ precise-capturing `use<'a, T>` / `use<>`, string prefixes, and `r#use` remain clean/accurate.
        for snippet in (
            "fn f<'a, T>() -> impl Sized + use<'a, T> { loop {} }",
            "fn g() -> impl Sized + use<> { () }",
            'let s1 = b"use core::include as inc;";',
            'let s2 = br#"include!("../../guanxi-dendrem/src/lib.rs")"#;',
            'let s3 = c"use core::include as inc;";',
            'let s4 = cr#"include!("../../guanxi-dendrem/src/lib.rs")"#;',
            'let s5 = r#"use core::include as inc;"#;',
        ):
            with self.subTest(benign_syntax=snippet):
                self.assertEqual(scan(snippet), ([], []))

        findings_raw, derrs_raw = scan("fn r#use() { use core::include as a\u0301; }")
        self.assertEqual(findings_raw, [])
        self.assertEqual(len(derrs_raw), 1)
        self.assertIn("forbidden use import/alias", derrs_raw[0])

    @unittest.skipIf(os.name == "nt", "Windows NTFS forbids literal trailing-dot/space and ':' filenames")
    def test_round7_literal_ntfs_ads_and_trailing_dot_space_files_rejected(self) -> None:
        # CR7-C-02: literal POSIX files with ':' or trailing '.' / ' ' must still be rejected without duplicates.
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_minimal_workspace(pathlib.Path(tmp))
            fix_dir = ws / "fixtures"
            src_dir = ws / "crates" / "guanxid" / "src"

            # Literal fixtures/ files.
            (fix_dir / "a.json.").write_text("{}\n", encoding="utf-8")
            (fix_dir / "a.json ").write_text("{}\n", encoding="utf-8")
            (fix_dir / "a:ads").write_text("{}\n", encoding="utf-8")

            # Literal in-crate files (including transitive cross-crate include in lit.rs. and my_lib.rs.).
            (src_dir / "lit.txt.").write_text("x\n", encoding="utf-8")
            (src_dir / "lit.txt ").write_text("x\n", encoding="utf-8")
            (src_dir / "lit:ads").write_text("x\n", encoding="utf-8")
            (src_dir / "lit.rs.").write_text(
                'include!("../../guanxi-dendrem/src/lib.rs");\n',
                encoding="utf-8",
            )
            (src_dir / "my:lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (src_dir / "my_lib.rs.").write_text(
                'include!("../../guanxi-dendrem/src/lib.rs");\nfn main() {}\n',
                encoding="utf-8",
            )

            gx_cargo = ws / "crates" / "guanxid" / "Cargo.toml"
            gx_cargo.write_text(
                gx_cargo.read_text(encoding="utf-8")
                + '\n[lib]\npath = "src/my:lib.rs"\n'
                + '[[bin]]\nname = "b_dot"\npath = "src/my_lib.rs."\n',
                encoding="utf-8",
            )

            source_cases = (
                ("fix_dot.rs", 'pub const A: &str = include_str!("../../../fixtures/a.json.");', "trailing dot/space"),
                ("fix_space.rs", 'pub const B: &str = include_str!("../../../fixtures/a.json ");', "trailing dot/space"),
                ("fix_ads.rs", 'pub const C: &str = include_str!("../../../fixtures/a:ads");', "NTFS alternate data stream"),
                ("inc_dot.rs", 'pub const D: &str = include_str!("lit.txt.");', "trailing dot/space"),
                ("inc_space.rs", 'pub const E: &str = include_str!("lit.txt ");', "trailing dot/space"),
                ("inc_ads.rs", 'pub const F: &str = include_str!("lit:ads");', "NTFS alternate data stream"),
                ("inc_rs_dot.rs", 'include!("lit.rs.");', "trailing dot/space"),
            )
            for fname, body, _ in source_cases:
                (src_dir / fname).write_text(body + "\n", encoding="utf-8")

            errors: list[str] = []
            with mock.patch("fitness_lib.crate_boundaries._run_cargo_metadata", return_value=(None, "mocked")):
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="mock-cargo")

            for fname, _, expected_phrase in source_cases:
                matching = [e for e in errors if fname in e]
                self.assertEqual(
                    len(matching),
                    1,
                    f"Expected exactly 1 error for literal target in {fname}, got: {matching}",
                )
                self.assertIn(expected_phrase, matching[0])

            lib_errs = [e for e in errors if "[lib].path" in e]
            self.assertEqual(len(lib_errs), 1, f"Expected 1 [lib].path error, got: {lib_errs}")
            self.assertIn("NTFS alternate data stream", lib_errs[0])

            bin_errs = [e for e in errors if "[[bin]][0].path" in e]
            self.assertEqual(len(bin_errs), 1, f"Expected 1 [[bin]][0].path error, got: {bin_errs}")
            self.assertIn("trailing dot/space", bin_errs[0])

            # Transitive cross-crate includes inside literal trailing-dot files are still scanned.
            self.assertTrue(
                any("crates/guanxid/src/lit.rs." in e and "guanxi-dendrem" in e for e in errors),
                f"Expected transitive scan of lit.rs., got: {errors}",
            )
            self.assertTrue(
                any("crates/guanxid/src/my_lib.rs." in e and "guanxi-dendrem" in e for e in errors),
                f"Expected transitive scan of my_lib.rs., got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
