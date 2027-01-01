"""Stdlib invariant tests for fixtures/epic32/contract_scope.json (S1 allowlist before #35)."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCOPE_JSON = ROOT / "fixtures" / "epic32" / "contract_scope.json"
REPLAY_CATALOG_JSON = ROOT / "fixtures" / "epic32" / "replay_catalog.json"
RESOURCES_JSON = ROOT / "fixtures" / "epic32" / "resources.json"
METHODS_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs"
REPLAY_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "replay.rs"
RPC_MOD_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "mod.rs"
CONTRACT_SPEC_MD = ROOT / "docs" / "architecture" / "contract-v1-spec.md"
RPC_REPLAY_MD = ROOT / "docs" / "architecture" / "rpc-replay.md"

EXPECTED_DOMAIN_BINDING_RPCS = [
    "vault.list_domain_bindings",
    "vault.grant_domain_binding",
    "vault.revoke_domain_binding",
]
EXPECTED_DEFERRED_GROUP_IDS = {
    "domain_trust_binding_rpcs",
    "replay_extended_methods_and_fields",
    "legacy_n_minus_1_and_client_modes",
    "sessions_ownership_and_inbox",
    "memory_and_wake_subscriptions",
    "sharing_interagent_and_groups",
    "resources_secrets_recovery_autonomy",
    "local_test_profile_v3_and_internal_storage",
    "integration_stages_33_to_53_and_post_mvp",
}
REQUIRED_ALLOWLIST_FIELDS = (
    "id",
    "kind",
    "name",
    "status",
    "source_ref",
    "reason",
    "old_client_protection",
    "next_stage",
    "owners",
)
REQUIRED_GROUP_FIELDS = (
    "id",
    "title",
    "status",
    "reason",
    "old_client_protection",
    "next_stage",
    "owners",
    "references",
)


def _load_json_unique(path: pathlib.Path) -> object:
    def _reject_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key {k!r} in {path}")
            obj[k] = v
        return obj

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_dups)


def _resolve_repo_file(rel_path: str) -> pathlib.Path:
    p = pathlib.PurePosixPath(rel_path)
    if p.is_absolute() or ".." in p.parts:
        raise AssertionError(f"unsafe relative path: {rel_path!r}")
    full = (ROOT / p).resolve()
    try:
        full.relative_to(ROOT.resolve())
    except ValueError as exc:
        raise AssertionError(f"path escapes repo root: {rel_path!r}") from exc
    if not full.is_file():
        raise AssertionError(f"missing referenced file: {rel_path!r}")
    return full


def _resolve_json_pointer(doc: object, pointer: str) -> object:
    if not pointer.startswith("/"):
        raise AssertionError(f"invalid JSON pointer: {pointer!r}")
    cur = doc
    for raw_token in pointer[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if token not in cur:
                raise AssertionError(f"missing JSON pointer key {token!r} in {pointer!r}")
            cur = cur[token]
        elif isinstance(cur, list):
            try:
                idx = int(token)
            except ValueError as exc:
                raise AssertionError(f"non-integer list index {token!r} in {pointer!r}") from exc
            if idx < 0 or idx >= len(cur):
                raise AssertionError(f"list index {idx} out of bounds in {pointer!r}")
            cur = cur[idx]
        else:
            raise AssertionError(f"cannot traverse non-container at {token!r} in {pointer!r}")
    return cur


def _parse_rpc_methods(text: str) -> tuple[list[str], list[str]]:
    pattern = re.compile(r'\(\s*"([a-z0-9_.]+)"\s*,\s*read_only:\s*(true|false)\s*\)')
    ro: list[str] = []
    mut: list[str] = []
    for method, is_ro in pattern.findall(text):
        if is_ro == "true":
            ro.append(method)
        else:
            mut.append(method)
    return ro, mut


class ContractScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scope = _load_json_unique(SCOPE_JSON)
        cls.catalog = _load_json_unique(REPLAY_CATALOG_JSON)
        cls.resources = _load_json_unique(RESOURCES_JSON)
        cls.methods_rs = METHODS_RS.read_text(encoding="utf-8")
        cls.replay_rs = REPLAY_RS.read_text(encoding="utf-8")
        cls.rpc_mod_rs = RPC_MOD_RS.read_text(encoding="utf-8")
        cls.contract_spec = CONTRACT_SPEC_MD.read_text(encoding="utf-8")
        cls.rpc_replay_doc = RPC_REPLAY_MD.read_text(encoding="utf-8")

    def test_agreement_and_s1_boundaries(self) -> None:
        ag = self.scope["agreement"]
        self.assertEqual(ag["date"], "2026-12-26")
        self.assertEqual(ag["confirmed_by"], "@MattoYuzuru")
        self.assertEqual(ag["agreed_with"], "@essmohvalova")
        self.assertFalse(ag["github_review_attributed"])
        self.assertFalse(ag["v1_frozen"])
        self.assertFalse(ag["issue_35_closed"])
        self.assertFalse(ag["epic_32_requires_closing_35"])
        self.assertEqual(ag["default_rule"], "defer")

        vb = self.scope["verification_boundary"]
        self.assertTrue(vb["s1_excludes_real_ui"])
        self.assertEqual(vb["integration_stages_range"], "#33-#53")
        self.assertEqual(vb["domain_binding_rpcs_remaining_in_35"], EXPECTED_DOMAIN_BINDING_RPCS)

    def test_exact_allowlist_and_no_implicit_expansion(self) -> None:
        allowlist = self.scope["issue_97_allowlist"]
        seen_ids: set[str] = set()
        for entry in allowlist:
            for field in REQUIRED_ALLOWLIST_FIELDS:
                self.assertIn(field, entry)
                self.assertTrue(entry[field], f"empty {field} in {entry.get('id')}")
            self.assertEqual(entry["status"], "included_now")
            self.assertNotIn(entry["id"], seen_ids)
            seen_ids.add(entry["id"])
            self.assertIsInstance(entry["owners"], list)
            ref = entry["source_ref"]
            target = _resolve_repo_file(ref["path"])
            self.assertIn(ref["symbol"], target.read_text(encoding="utf-8"))

        # Sync constants with crates/guanxi-contract source of truth.
        cap_m = re.search(
            r'pub const RPC_REPLAY_V1_CAPABILITY: &str = "([^"]+)";', self.replay_rs
        )
        self.assertIsNotNone(cap_m)
        get_m = re.search(
            r'pub const OPERATION_GET_RECEIPT_METHOD: &str = "([^"]+)";', self.replay_rs
        )
        self.assertIsNotNone(get_m)
        min_m = re.search(
            r"pub const REPLAY_MINIMAL_MUTATING_METHODS: \[&str; 2\] = \[([^\]]+)\];",
            self.replay_rs,
        )
        self.assertIsNotNone(min_m)
        rs_minimal = re.findall(r'"([^"]+)"', min_m.group(1))
        self.assertRegex(
            self.rpc_mod_rs, r"pub const IDEMPOTENCY_CONFLICT: Self = Self\(-32008\);"
        )

        allow_tokens = {
            tok
            for entry in allowlist
            for tok in re.findall(r"[A-Za-z0-9_.-]+", entry["name"])
        }
        self.assertIn(cap_m.group(1), allow_tokens)
        self.assertIn(get_m.group(1), allow_tokens)
        for method in rs_minimal:
            self.assertIn(method, allow_tokens)

        # Partition all 21 methods strictly against methods.rs.
        ro_rs, mut_rs = _parse_rpc_methods(self.methods_rs)
        self.assertEqual(len(ro_rs), 7)
        self.assertEqual(len(mut_rs), 14)
        self.assertNotIn(get_m.group(1), ro_rs + mut_rs)

        vb = self.scope["verification_boundary"]
        self.assertEqual(vb["mutating_allowlist_exact"], rs_minimal)
        self.assertEqual(set(vb["read_only_methods_not_requiring_key"]), set(ro_rs))
        self.assertEqual(len(vb["read_only_methods_not_requiring_key"]), len(ro_rs))

        mut_allow_set = set(vb["mutating_allowlist_exact"])
        mut_excl_list = vb["excluded_from_97_but_in_21_methods"]
        mut_excl_set = set(mut_excl_list)
        self.assertEqual(len(mut_excl_list), len(mut_excl_set))
        self.assertTrue(mut_allow_set.isdisjoint(mut_excl_set))
        self.assertEqual(mut_allow_set | mut_excl_set, set(mut_rs))

        # No #35 domain binding RPC or excluded mutator sneaks into allowlist (incl. compound names).
        planned_names = [m["method"] for m in self.catalog["planned_methods"]]
        self.assertEqual(planned_names, EXPECTED_DOMAIN_BINDING_RPCS)
        self.assertEqual(
            self.resources["proposed_v1_35_rpc_methods_excluded_from_v09"],
            EXPECTED_DOMAIN_BINDING_RPCS,
        )
        for forbidden in EXPECTED_DOMAIN_BINDING_RPCS + list(mut_excl_set):
            self.assertNotIn(forbidden, allow_tokens)

        # Check allowlist mutating entries match exact constant.
        allow_mut_entries = [
            e["name"] for e in allowlist if e["kind"] == "mutating_method_allowlist"
        ]
        self.assertEqual(allow_mut_entries, rs_minimal)

    def test_deferred_groups_and_all_references_resolve(self) -> None:
        groups = self.scope["deferred_groups"]
        group_ids: set[str] = set()
        for grp in groups:
            for field in REQUIRED_GROUP_FIELDS:
                self.assertIn(field, grp)
                self.assertTrue(grp[field], f"empty {field} in {grp.get('id')}")
            self.assertEqual(grp["status"], "deferred")
            self.assertNotIn(grp["id"], group_ids)
            group_ids.add(grp["id"])
            self.assertIsInstance(grp["owners"], list)
            self.assertNotIn("included_now", json.dumps(grp))

            for ref in grp["references"]:
                full = _resolve_repo_file(ref["path"])
                has_ptr = "json_pointer" in ref
                has_sym = "symbol" in ref
                self.assertTrue(has_ptr or has_sym, f"reference lacks target in {grp['id']}: {ref}")
                if has_ptr:
                    doc = _load_json_unique(full)
                    _resolve_json_pointer(doc, ref["json_pointer"])
                if has_sym:
                    self.assertIn(ref["symbol"], full.read_text(encoding="utf-8"))

        self.assertEqual(group_ids, EXPECTED_DEFERRED_GROUP_IDS)

        # Verify baseline source files and internal runtime markers.
        base = self.scope["baseline_v0_9"]
        self.assertEqual(base["contract_version"], "0.9.0")
        self.assertEqual(base["modules_count"], 9)
        self.assertEqual(base["registered_rpc_method_count"], 21)
        for src in base["source_files"]:
            _resolve_repo_file(src)
        for rt in base["implemented_internal_runtime"]:
            full = _resolve_repo_file(rt["path"])
            self.assertIn(rt["symbol"], full.read_text(encoding="utf-8"))

        # Extended #35 fields in replay_catalog stay accounted for in deferred group pointer.
        ext_fields = self.catalog["proposed_additions"]["extended_fields"]
        non_97 = [f["field"] for f in ext_fields if f["field"] != "capabilities"]
        self.assertIn("boot_id", non_97)
        self.assertIn("expected_pause_epoch", non_97)
        self.assertIn("view_epoch", non_97)

    def test_docs_aligned_with_scope_and_internal_storage_status(self) -> None:
        required_markers = (
            "2026-12-26",
            "contract_scope.json",
            "atomic_receipts",
            "atomic_outbox",
            "vault.*_domain_binding",
            "без заморозки",
        )
        for doc in (self.contract_spec, self.rpc_replay_doc):
            for marker in required_markers:
                self.assertIn(marker, doc)

        # Ensure outdated "receipt table only planned" claim is gone from rpc-replay.md.
        self.assertNotIn(
            "Запланировано (`#35`, `#92`, `#38`, `#44`, `#109`):** таблица квитанций в SQLCipher профиля",
            self.rpc_replay_doc,
        )


if __name__ == "__main__":
    unittest.main()
