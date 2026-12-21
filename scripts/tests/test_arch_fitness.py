import importlib.util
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
                (base / "sub").mkdir(parents=True)
                (base / target_name).write_text(target_body, encoding="utf-8")

                for idx in range(10):
                    nxt = target_name if idx == 9 else f"z{idx + 1}"
                    self._create_symlink_or_skip(base / f"z{idx}", pathlib.Path("sub/../" * 20 + nxt))
                for idx in range(32):
                    self._create_symlink_or_skip(base / f"alias{idx}.{ext}", pathlib.Path("z0"))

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
                arch_fitness.check_crate_boundaries(ws, errors, cargo_bin="/bin/echo")
            self.assertTrue(
                any("guanxid" in e and "guanxi-dendrem" in e and "dup-shim@0.2.0" in e for e in errors),
                f"Expected dup-shim@0.2.0 collision violation, got: {errors}",
            )
            self.assertFalse(
                any("guanxi-orchestrator" in e for e in errors),
                f"Expected safe v0.1.0 shim not to trigger violation for orchestrator, got: {errors}",
            )

    def test_cargo_metadata_timeout_non_exec_cargo_and_rust_includes(self) -> None:
        # find_cargo rejects non-executable file.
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

        # TimeoutExpired fails closed.
        with (
            mock.patch(
                "fitness_lib.crate_boundaries.subprocess.run",
                side_effect=arch_fitness._crate_boundaries.subprocess.TimeoutExpired(cmd="cargo", timeout=1),
            ),
        ):
            errors: list[str] = []
            arch_fitness.check_crate_boundaries(ROOT, errors, cargo_bin="/bin/echo", timeout=1)
            self.assertTrue(any("timed out" in e for e in errors), f"Unexpected errors: {errors}")

        # Rust #[path] / include_str! cross-crate & symlink detection (ignoring comments, raw strings, '\'').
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
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self._create_symlink_or_skip(
                ws / "crates" / "guanxid" / "src" / "sym.rs",
                ws / "crates" / "guanxi-dendrem" / "src" / "lib.rs",
            )
            errors = []
            arch_fitness.check_crate_boundaries(ws, errors)
            joined = "\n".join(errors)
            self.assertIn("#[path]", joined)
            self.assertIn("include_str!", joined)
            self.assertIn("sym.rs", joined)
            self.assertEqual(
                len([e for e in errors if "sneaky.rs" in e]),
                2,
                f"Comments/raw strings/char literals should not false-positive: {errors}",
            )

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


if __name__ == "__main__":
    unittest.main()
