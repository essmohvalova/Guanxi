import copy
import json
import pathlib
import sys
import unicodedata
import unittest
from typing import Any

TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from schema_validator import (
    SchemaError,
    is_non_bool_int,
    validate_against_def,
    validate_against_schema,
)

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "fixtures" / "schema" / "guanxi-contract-v0.9.schema.json"
GOLDEN_DIR = ROOT / "fixtures" / "golden"

COMPAT_FILE = "v0_9_n_minus_1_compat.json"
EXPECTED_CANONICAL_FILES = [
    "v0_9_agui.json",
    "v0_9_capability.json",
    "v0_9_governor.json",
    "v0_9_intake.json",
    "v0_9_memory_otel.json",
    "v0_9_mesh_ops.json",
    "v0_9_policy.json",
    "v0_9_rpc.json",
    "v0_9_task_handoff.json",
    "v0_9_vault_ipc.json",
]
EXPECTED_V09_FILES = sorted([*EXPECTED_CANONICAL_FILES, COMPAT_FILE])


def has_future_key_recursive(val: Any) -> bool:
    if isinstance(val, dict):
        return any(k.startswith("future_") or has_future_key_recursive(v) for k, v in val.items())
    if isinstance(val, list):
        return any(has_future_key_recursive(item) for item in val)
    return False


def assert_otel_record_valid(tc: unittest.TestCase, rec: dict[str, Any]) -> None:
    tc.assertEqual(rec["schema_namespace"], "guanxi.v1")
    event_name = rec["event_name"]
    tc.assertIsInstance(event_name, str)
    tc.assertTrue(event_name.startswith("guanxi.v1."))
    suffix = event_name[len("guanxi.v1.") :]
    tc.assertTrue(bool(suffix), "OtelRecordV1.event_name suffix must be non-empty")
    tc.assertFalse(
        any(ch.isspace() or unicodedata.category(ch).startswith("C") for ch in suffix),
        f"OtelRecordV1.event_name suffix contains whitespace or control chars: {suffix!r}",
    )
    tc.assertFalse(event_name.lower().startswith("gen_ai."))
    for counter in (
        "input_tokens",
        "output_tokens",
        "cached_tokens",
        "latency_ms",
        "cost_usd_micros",
        "timestamp_ms",
    ):
        tc.assertTrue(is_non_bool_int(rec[counter]), f"OtelRecordV1.{counter} must be non-bool int")
        tc.assertGreaterEqual(rec[counter], 0)
    attrs = rec.get("attributes", {})
    tc.assertIsInstance(attrs, dict)
    for attr_key, attr_val in attrs.items():
        tc.assertIsInstance(attr_key, str)
        tc.assertFalse(attr_key.lower().startswith("gen_ai."), f"forbidden gen_ai attr {attr_key}")
        tc.assertIsInstance(attr_val, str, f"OtelRecordV1.attributes[{attr_key!r}] must be str")


def assert_task_spec_valid(tc: unittest.TestCase, spec: dict[str, Any]) -> None:
    tc.assertIsInstance(spec["task_id"], str)
    tc.assertTrue(spec["task_id"].strip() == spec["task_id"] and spec["task_id"])
    tc.assertIsInstance(spec["goal"], str)
    tc.assertTrue(bool(spec["goal"].strip()), "TaskSpec.goal must be non-empty and non-whitespace")
    budget = spec["budget"]
    for field in ("max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"):
        tc.assertTrue(is_non_bool_int(budget[field]), f"budget.{field} must be non-bool int")
        tc.assertGreater(budget[field], 0)
    tc.assertIn(spec["locality"], {"migratable", "local_bound"})
    tc.assertIn(spec["lease_scope"], {"LocalSingleNode", "FleetLinearizable"})


def assert_handoff_envelope_valid(tc: unittest.TestCase, env: dict[str, Any]) -> None:
    tc.assertTrue(is_non_bool_int(env["from_cycle"]), "HandoffEnvelope.from_cycle must be int")
    tc.assertTrue(is_non_bool_int(env["to_cycle"]), "HandoffEnvelope.to_cycle must be int")
    tc.assertGreaterEqual(env["from_cycle"], 0)
    tc.assertGreater(env["to_cycle"], env["from_cycle"])
    comp = env["compaction"]
    for field in ("original_tokens", "compacted_tokens", "preserved_requirements_count"):
        tc.assertTrue(is_non_bool_int(comp[field]), f"CompactionSummary.{field} must be int")
        tc.assertGreaterEqual(comp[field], 0)
    tc.assertLessEqual(comp["compacted_tokens"], comp["original_tokens"])
    tc.assertTrue(is_non_bool_int(env["fencing_epoch"]) and env["fencing_epoch"] >= 0)
    for list_field in ("confirmed_progress", "open_requirements", "artifact_refs"):
        tc.assertIsInstance(env[list_field], list)


def assert_verifier_verdict_valid(tc: unittest.TestCase, verdict: dict[str, Any]) -> None:
    tc.assertIn(verdict["outcome"], {"pass", "retry", "escalate"})
    tc.assertIsInstance(verdict["reason"], str)
    tc.assertTrue(
        bool(verdict["reason"].strip()), "VerifierVerdict.reason must be non-empty and non-whitespace"
    )
    for list_field in ("checks_passed", "checks_failed", "evidence_refs"):
        tc.assertIsInstance(verdict[list_field], list)


def assert_covered_defs_complete(
    tc: unittest.TestCase, covered_defs: set[str], expected_defs: set[str]
) -> None:
    missing = sorted(expected_defs - covered_defs)
    extra = sorted(covered_defs - expected_defs)
    tc.assertEqual(
        covered_defs,
        expected_defs,
        f"canonical $defs coverage mismatch (missing={missing}, extra={extra})",
    )


class TestGoldenContractV09(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.defs = cls.schema["$defs"]

    def test_schema_has_draft_2020_12_and_defs(self) -> None:
        self.assertEqual(
            self.schema.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.assertIsInstance(self.defs, dict)
        self.assertGreaterEqual(len(self.defs), 90)

    def test_all_v0_9_fixtures_validate_against_schema_and_cover_all_defs(self) -> None:
        actual_files = sorted(p.name for p in GOLDEN_DIR.glob("v0_9_*.json"))
        self.assertEqual(actual_files, EXPECTED_V09_FILES)

        covered_defs: set[str] = set()
        total_cases = 0
        for fname in actual_files:
            data = json.loads((GOLDEN_DIR / fname).read_text(encoding="utf-8"))
            self.assertEqual(data.get("contract_version"), "0.9.0", fname)
            cases = data.get("cases")
            self.assertIsInstance(cases, list, fname)
            self.assertGreater(len(cases), 0, fname)

            seen_names: set[str] = set()
            for case in cases:
                name = case.get("name")
                def_name = case.get("def")
                self.assertIsInstance(name, str, fname)
                self.assertNotIn(name, seen_names, f"duplicate case {name} in {fname}")
                seen_names.add(name)
                self.assertIn(def_name, self.defs, f"{fname}/{name}: missing $defs/{def_name}")
                self.assertIn("payload", case, f"{fname}/{name}: missing payload")

                errs = validate_against_def(self.schema, def_name, case["payload"])
                self.assertEqual(
                    errs,
                    [],
                    f"{fname}/{name} (#/$defs/{def_name}) failed schema validation:\n"
                    + "\n".join(errs),
                )
                if fname != COMPAT_FILE:
                    covered_defs.add(def_name)
                total_cases += 1

        assert_covered_defs_complete(self, covered_defs, set(self.defs))
        self.assertGreaterEqual(total_cases, len(self.defs))

    def test_n_minus_1_compat_scenarios_and_defaults(self) -> None:
        compat_doc = json.loads((GOLDEN_DIR / COMPAT_FILE).read_text(encoding="utf-8"))
        cases = compat_doc["cases"]
        required_scenarios = [
            ("TaskSpec", None, ("parent_task_id", "constraints", "acceptance_criteria")),
            ("PolicyRequestContext", None, ("taint_level", "target_origin", "sensitivity_class")),
            ("VaultResolveRequest", None, ("target_host", "target_origin", "sensitivity_class")),
            ("PeerRevokeCommand", None, ("sla_ms",)),
            ("StructuredPanelNode", "card", ("children",)),
            ("StructuredPanelNode", "action_button", ("style",)),
            ("RpcResponse", None, ()),
            (
                "DomainTrustBinding",
                None,
                ("peer_scope", "revoked", "allowed_methods", "path_prefixes"),
            ),
            ("VersionCapabilitiesResponse", None, ("capabilities",)),
            ("IdempotentRpcRequest", None, ("operation_key", "params_schema_version")),
            ("GetOperationReceiptRequest", None, ()),
            (
                "OperationReceipt",
                None,
                (
                    "delivery_state",
                    "replayed",
                    "result",
                    "approval_id",
                    "approval_status",
                    "lease_still_current",
                ),
            ),
        ]
        for def_name, node_type, omitted in required_scenarios:
            matched = any(
                c["def"] == def_name
                and (node_type is None or c["payload"].get("node_type") == node_type)
                and has_future_key_recursive(c["payload"])
                and all(field not in c["payload"] for field in omitted)
                for c in cases
            )
            self.assertTrue(
                matched,
                f"missing N-1 compat scenario for {def_name} (node_type={node_type}, omitted={omitted})",
            )

        self.assertTrue(
            any(
                c["def"] == "PolicyRequestContext"
                and c["payload"].get("web_tainted") is True
                and c["payload"].get("taint_level") == "clean_user_intent"
                and has_future_key_recursive(c["payload"])
                for c in cases
            ),
            "missing contradictory PolicyRequestContext N-1 scenario",
        )
        self.assertTrue(
            any(
                c["def"] == "RpcResponse"
                and "error" in c["payload"]
                and has_future_key_recursive(c["payload"])
                for c in cases
            ),
            "missing RpcResponse::Err N-1 scenario with future_* extension",
        )

    def test_deep_benchmark_fields_otel_task_handoff_and_verdict(self) -> None:
        memory_cases = json.loads((GOLDEN_DIR / "v0_9_memory_otel.json").read_text(encoding="utf-8"))[
            "cases"
        ]
        otel_cases = [c["payload"] for c in memory_cases if c["def"] == "OtelRecordV1"]
        self.assertGreaterEqual(len(otel_cases), 1)
        for rec in otel_cases:
            assert_otel_record_valid(self, rec)

        th_cases = json.loads((GOLDEN_DIR / "v0_9_task_handoff.json").read_text(encoding="utf-8"))[
            "cases"
        ]

        task_specs = [c["payload"] for c in th_cases if c["def"] == "TaskSpec"]
        self.assertGreaterEqual(len(task_specs), 1)
        for spec in task_specs:
            assert_task_spec_valid(self, spec)

        handoffs = [c["payload"] for c in th_cases if c["def"] == "HandoffEnvelope"]
        self.assertGreaterEqual(len(handoffs), 1)
        for env in handoffs:
            assert_handoff_envelope_valid(self, env)

        verdicts = [c["payload"] for c in th_cases if c["def"] == "VerifierVerdict"]
        self.assertGreaterEqual(len(verdicts), 1)
        for verdict in verdicts:
            assert_verifier_verdict_valid(self, verdict)

    def test_negative_validator_and_domain_field_checks(self) -> None:
        # 1. Missing $def detection
        with self.assertRaises(AssertionError):
            assert_covered_defs_complete(self, set(self.defs) - {"TaskId"}, set(self.defs))

        # 2. Mutated enum and RpcResponse XOR
        self.assertTrue(validate_against_def(self.schema, "MemoryTier", "BROKEN"))
        self.assertTrue(
            validate_against_def(
                self.schema,
                "RpcResponse",
                {"jsonrpc": "2.0", "id": 1, "result": {}, "error": None},
            )
        )
        self.assertTrue(
            validate_against_def(
                self.schema,
                "RpcResponse",
                {"jsonrpc": "2.0", "id": 1, "result": None, "error": None},
            )
        )

        # 3. bool-is-int traps rejected by schema validator AND deep helpers
        self.assertTrue(validate_against_def(self.schema, "FencingEpoch", True))
        self.assertTrue(validate_against_def(self.schema, "FencingEpoch", 1.0))
        self.assertTrue(
            validate_against_schema(self.schema, {"type": "integer", "const": 1}, True)
        )
        # `1` and `True` are distinct in JSON Schema (unlike Python `set([1, True])`).
        self.assertEqual(
            validate_against_schema(self.schema, {"type": "array", "uniqueItems": True}, [1, True]),
            [],
        )
        self.assertEqual(
            len(
                validate_against_schema(
                    self.schema, {"type": "array", "uniqueItems": True}, [1, 1, 1]
                )
            ),
            2,
        )
        self.assertTrue(
            validate_against_schema(self.schema, {"type": "array", "uniqueItems": True}, [1, 1.0])
        )

        th_cases = json.loads((GOLDEN_DIR / "v0_9_task_handoff.json").read_text(encoding="utf-8"))[
            "cases"
        ]
        base_handoff = next(c["payload"] for c in th_cases if c["def"] == "HandoffEnvelope")
        for mut in (
            lambda h: h.__setitem__("from_cycle", True),
            lambda h: h.__setitem__("to_cycle", True),
            lambda h: h["compaction"].__setitem__("compacted_tokens", True),
            lambda h: h["compaction"].__setitem__("original_tokens", True),
            lambda h: h["compaction"].__setitem__("preserved_requirements_count", True),
        ):
            bad = copy.deepcopy(base_handoff)
            mut(bad)
            with self.assertRaises(AssertionError):
                assert_handoff_envelope_valid(self, bad)

        # 4. Invalid regex pattern, inline flag rejection, ECMA-262 `$` end-anchor parity, & VaultRef
        with self.assertRaises(SchemaError):
            validate_against_schema(self.schema, {"pattern": "["}, 42)
        for unsupported_pat in (
            "(?m:^a$)",
            "(?m)^a$",
            "(?-m:^a$)",
            "(?i)foo",
            r"(?#[)(?m)^a$",
            r"(?#[)^a$",
            "(?P<foo>a$)",
            "(?P<foo>a)(?P=foo)$",
            "(?>a$)",
            "(?(1)a$|b$)",
            "a++$",
            "a*+$",
            "a?+$",
            "a{1,3}+$",
            "a{2}+$",
            "a{2,}+$",
            r"\Afoo\Z",
            r"\Afoo\z",
            "[^]]$",
            "[]]$",
            "[]a]$",
            r"\d",
            r"\D",
            r"\w",
            r"\W",
            r"[\d]",
            r"[\w]",
            r"\bfoo\b",
            r"\Bfoo\B",
            r"\s",
            r"\S",
            r"[\s]",
            r"[\S]",
            r"\a",
            r"\N{SPACE}",
            r"[\A]",
            r"[\Z]",
            r"[\z]",
            r"[\a]",
            r"[\N{SPACE}]",
            r"\01",
            r"\08",
            r"[\01]",
            "(?<=a)+",
            "(?<!a)+",
            "(?=a)+",
            "(?!a)?",
            "(?=a){1,2}",
            "(?=(a))+",
            "^+",
            "$*",
            "a]",
            "a{",
            "a{1,2}}",
            "a{,3}",
            "a{,3}+",
            "a{}",
            "a{3,1}",
            # CR7-A-04: oversized brace quantifiers must raise SchemaError (not ValueError/OverflowError)
            "a{9999999999999999999999999}",
            "a{1,9999999999999999999999999}",
            "a{" + "9" * 5000 + "}",
            "a{1," + "9" * 5000 + "}",
            # CR7-A-05: strict ECMA-262 /u ∩ Python re escape allowlist
            r"[\1]",
            r"[\7]",
            r"[\10]",
            r"\100",
            r"\377",
            r"(a)\100",
            r"\1",
            r"(a)\10",
            r"\-",
            r"\=",
            r"\:",
            r"\_",
            r"\!",
            r"\@",
            r"\%",
            r"\x4",
            r"\xGG",
            r"[\x4G]",
            r"\u{41}",
            r"\u004",
            r"\u004G",
            r"[\u0041]",
            # CR8-A-01: backreferences unsupported (ECMA-262 /u vs Python re divergence)
            r"^(a)\1$",
            r"^(a)?\1$",
            r"^(?:(a)|b)+\1$",
            # CR8-A-02: UTF-16 surrogate escapes unsupported
            r"^\uD83D\uDE00$",
            r"^\uD83D$",
            r"^\uD800$",
            r"^\uDFFF$",
            "\\",
        ):
            with self.assertRaises(SchemaError, msg=f"expected rejection for {unsupported_pat!r}") as ctx:
                validate_against_schema(self.schema, {"type": "string", "pattern": unsupported_pat}, "a")
            self.assertIs(type(ctx.exception), SchemaError, f"raw exception leaked for {unsupported_pat!r}")
        for pattern, good, bad in (
            (r"^abc\\$", "abc\\", "abc\\\n"),
            ("^(a$|b$)", "a", "a\n"),
            ("(?:^a$)", "a", "a\n"),
            ("(^a$)", "a", "a\n"),
            (r"^a\$", "a$", "a"),
            (r"^\(\?m\)$", "(?m)", "(?m)\n"),
            (r"^\(\?#\)$", "(?#)", "(?#)\n"),
            ("[a$]", "$", "b"),
            (r"^a\++$", "a++", "a++\n"),
            (r"^[++]+$", "++", "++\n"),
            (r"^a+?$", "a", "a\n"),
            (r"^a{1,3}?$", "aa", "aa\n"),
            (r"^[\]]+$", "]", "]\n"),
            (r"^\\d$", r"\d", r"\d" + "\n"),
            (r"^\\A$", r"\A", r"\A" + "\n"),
            (r"^\\Z$", r"\Z", r"\Z" + "\n"),
            (r"^[\b]$", "\x08", "b"),
            (r"^a\{1,3\}+$", "a{1,3}}", "a{1,3}}\n"),
            (r"^a[\]]+$", "a]]", "a]]\n"),
            (r"^a{1,3}$", "aa", "aaaa"),
            (r"^a{2}$", "aa", "a"),
            (r"^a{2,}$", "aaa", "a"),
            (r"^(?:a)+$", "aaa", "b"),
            (r"^(a)+$", "aaa", "b"),
            # CR7-A-05: allowed intersection escapes and `.` LineTerminator parity
            (r"^[\-]+$", "--", "a"),
            (r"^a\/b$", "a/b", "axb"),
            (r"^\x41$", "A", "B"),
            (r"^\u0041$", "A", "B"),
            (r"^\u00E9$", "\u00e9", "e"),
            (r"^a.b$", "axb", "a\rb"),
            (r"^a.b$", "a\u0085b", "a\u2028b"),
            (r"^a.b$", "axb", "a\u2029b"),
            (r"^a.b$", "axb", "a\nb"),
        ):
            pat_schema = {"type": "string", "pattern": pattern}
            self.assertEqual(
                validate_against_schema(self.schema, pat_schema, good),
                [],
                f"expected pattern {pattern!r} to match {good!r}",
            )
            self.assertTrue(
                validate_against_schema(self.schema, pat_schema, bad),
                f"expected pattern {pattern!r} to reject {bad!r}",
            )
        self.assertTrue(
            validate_against_def(self.schema, "VaultRef", "vault://../../etc/passwd")
        )
        self.assertTrue(
            validate_against_def(self.schema, "VaultRef", "vault://demo/key\n")
        )
        self.assertEqual(
            validate_against_def(self.schema, "VaultRef", "vault://demo/key"),
            [],
        )

        # 5. Whitespace goal & reason
        base_spec = next(c["payload"] for c in th_cases if c["def"] == "TaskSpec")
        bad_spec = copy.deepcopy(base_spec)
        bad_spec["goal"] = "   \t "
        with self.assertRaises(AssertionError):
            assert_task_spec_valid(self, bad_spec)

        base_verdict = next(c["payload"] for c in th_cases if c["def"] == "VerifierVerdict")
        bad_verdict = copy.deepcopy(base_verdict)
        bad_verdict["reason"] = "\n  "
        with self.assertRaises(AssertionError):
            assert_verifier_verdict_valid(self, bad_verdict)

        # 6. OtelRecordV1 suffix whitespace/control & non-string attributes
        memory_cases = json.loads((GOLDEN_DIR / "v0_9_memory_otel.json").read_text(encoding="utf-8"))[
            "cases"
        ]
        base_otel = next(c["payload"] for c in memory_cases if c["def"] == "OtelRecordV1")
        for bad_event_name in ("guanxi.v1.bad event", "guanxi.v1.bad\x00name", "guanxi.v1."):
            bad_otel = copy.deepcopy(base_otel)
            bad_otel["event_name"] = bad_event_name
            with self.assertRaises(AssertionError):
                assert_otel_record_valid(self, bad_otel)

        bad_attrs = copy.deepcopy(base_otel)
        bad_attrs["attributes"]["guanxi.v1.tier"] = 123
        with self.assertRaises(AssertionError):
            assert_otel_record_valid(self, bad_attrs)

        # 7. Cycle and depth guards do not raise RecursionError
        cyclic = {"$defs": {"Loop": {"$ref": "#/$defs/Loop"}}}
        cyclic_errs = validate_against_def(cyclic, "Loop", {})
        self.assertTrue(any("cyclic $ref" in e for e in cyclic_errs))

        deep: dict[str, Any] = {"node_type": "markdown", "text": "leaf"}
        for _ in range(400):
            deep = {"node_type": "card", "title": "c", "children": [deep]}
        deep_errs = validate_against_def(self.schema, "StructuredPanelNode", deep)
        self.assertTrue(any("MAX_VALIDATION_DEPTH" in e for e in deep_errs))

    def test_replay_contract_v0_9_scenarios(self) -> None:
        rpc_cases = json.loads((GOLDEN_DIR / "v0_9_rpc.json").read_text(encoding="utf-8"))["cases"]
        compat_cases = json.loads((GOLDEN_DIR / COMPAT_FILE).read_text(encoding="utf-8"))["cases"]
        by_name = {c["name"]: c["payload"] for c in rpc_cases}
        compat_by_name = {c["name"]: c["payload"] for c in compat_cases}

        # Schema invariants: no profile_id in DTO, absent excluded from success states, id has no default: null
        self.assertNotIn(
            "profile_id",
            self.defs["GetOperationReceiptRequest"]["properties"],
        )
        self.assertNotIn("absent", self.defs["OperationReceiptState"]["enum"])
        self.assertEqual(self.defs["AbsentReceiptState"]["enum"], ["absent"])
        self.assertNotIn("default", self.defs["IdempotentRpcRequest"]["properties"]["id"])

        # OperationKey bounds and disallowed delimiters
        self.assertEqual(validate_against_def(self.schema, "OperationKey", "A" * 22), [])
        self.assertEqual(validate_against_def(self.schema, "OperationKey", "A" * 128), [])
        for bad_key in (
            "",
            "A" * 21,
            "A" * 129,
            "opk:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
            "opk/9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
            "opk%9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
        ):
            self.assertTrue(
                validate_against_def(self.schema, "OperationKey", bad_key),
                f"expected rejection for OperationKey {bad_key!r}",
            )

        sample_key = "opk-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"
        for bad_method in ("", " task.create ", "a\nb", "a\x00b", "é" * 100, "a" * 129):
            self.assertTrue(
                validate_against_def(
                    self.schema,
                    "GetOperationReceiptRequest",
                    {"method": bad_method, "operation_key": sample_key},
                ),
                f"expected rejection for GetOperationReceiptRequest.method {bad_method!r}",
            )

        # Missing vs explicit null vs value id; same key preserved across restart and new id
        first = by_name["idempotent_rpc_request_task_append_journal"]
        retry = by_name["idempotent_rpc_request_task_append_journal_restart_new_id"]
        self.assertEqual(first["operation_key"], retry["operation_key"])
        self.assertNotEqual(first["id"], retry["id"])
        self.assertEqual(first["params"], retry["params"])
        self.assertEqual(validate_against_def(self.schema, "TaskJournalEntry", first["params"]), [])

        # Conflict pairs reuse operation_key with changed params or params_schema_version
        conflict_params = by_name["idempotent_rpc_request_task_append_journal_conflict_params"]
        conflict_ver = by_name["idempotent_rpc_request_task_append_journal_conflict_schema_version"]
        self.assertEqual(conflict_params["operation_key"], first["operation_key"])
        self.assertNotEqual(conflict_params["params"], first["params"])
        self.assertEqual(
            validate_against_def(self.schema, "TaskJournalEntry", conflict_params["params"]), []
        )
        self.assertEqual(conflict_ver["operation_key"], first["operation_key"])
        self.assertNotEqual(conflict_ver["params_schema_version"], first["params_schema_version"])
        self.assertEqual(
            validate_against_def(self.schema, "TaskJournalEntry", conflict_ver["params"]), []
        )

        notif = by_name["idempotent_rpc_request_notification_without_id"]
        self.assertNotIn("id", notif)
        self.assertNotIn("operation_key", notif)
        self.assertNotIn(notif["method"], {"task.create", "task.append_journal"})
        null_req = by_name["idempotent_rpc_request_null_id_no_key"]
        self.assertIn("id", null_req)
        self.assertIsNone(null_req["id"])
        self.assertEqual(validate_against_def(self.schema, "TaskSpec", null_req["params"]), [])

        # Bidirectional N-1 and zero blind retries on legacy servers / uncertain outcomes
        legacy_ver = compat_by_name["n_minus_1_version_capabilities_omitted_capabilities"]
        self.assertNotIn("capabilities", legacy_ver)
        legacy_req = compat_by_name["n_minus_1_idempotent_rpc_request_legacy_without_key"]
        self.assertEqual(validate_against_def(self.schema, "TaskSpec", legacy_req["params"]), [])
        rev_ver = compat_by_name["n_minus_1_reverse_version_capabilities_parsed_as_v0_9"]
        rev_req = compat_by_name["n_minus_1_reverse_idempotent_request_parsed_as_v0_9"]
        self.assertEqual(validate_against_def(self.schema, "VersionResponse", rev_ver), [])
        self.assertEqual(validate_against_def(self.schema, "RpcRequest", rev_req), [])
        self.assertEqual(validate_against_def(self.schema, "TaskJournalEntry", rev_req["params"]), [])

        def allows_safe_retry(payload: Any) -> bool:
            if not isinstance(payload, dict):
                return False
            if payload.get("receipt_state") != "rejected_pre_commit":
                return False
            if "replayed" in payload and payload["replayed"] is not False:
                return False
            if "result" in payload:
                return False
            if payload.get("lease_still_current") is not None:
                return False
            return payload.get("delivery_state") in (None, "not_sent")

        extra_effects = sum(
            1
            for name in (
                "operation_receipt_committed_replayed",
                "operation_receipt_committed_task_create",
                "operation_receipt_in_progress",
                "operation_receipt_expired_ttl",
                "operation_receipt_storage_unavailable",
            )
            if allows_safe_retry(by_name[name])
        )
        for bad_receipt in (
            None,
            [],
            {"receipt_state": "rejected_pre_commit", "delivery_state": "maybe_sent", "replayed": False},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "acked", "replayed": False},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "future_unknown", "replayed": False},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "replayed": True},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "replayed": "yes"},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "replayed": 0},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "replayed": None},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "result": None},
            {"receipt_state": "rejected_pre_commit", "delivery_state": "not_sent", "lease_still_current": False},
        ):
            if allows_safe_retry(bad_receipt):
                extra_effects += 1
        self.assertEqual(extra_effects, 0)
        self.assertTrue(allows_safe_retry(by_name["operation_receipt_rejected_pre_commit"]))
        self.assertTrue(allows_safe_retry({"receipt_state": "rejected_pre_commit", "replayed": False}))

        # Paired receipt lookups and committed result shapes match task.create / task.append_journal.
        # Local operations without external outbox delivery omit delivery_state (ADR-0007).
        task_create_req = by_name["idempotent_rpc_request_task_create"]
        task_create_receipt = by_name["operation_receipt_committed_task_create"]
        append_journal_receipt = by_name["operation_receipt_committed_replayed"]
        self.assertNotIn("delivery_state", task_create_receipt)
        self.assertNotIn("delivery_state", append_journal_receipt)
        self.assertEqual(
            by_name["rpc_request_operation_get_receipt"]["params"],
            by_name["get_operation_receipt_request_task_create"],
        )
        self.assertEqual(
            by_name["get_operation_receipt_request_task_create"]["operation_key"],
            task_create_req["operation_key"],
        )
        self.assertEqual(
            validate_against_def(self.schema, "TaskRecord", task_create_receipt["result"]),
            [],
        )
        self.assertEqual(
            by_name["rpc_request_operation_get_receipt_append_journal"]["params"],
            by_name["get_operation_receipt_request_task_append_journal"],
        )
        self.assertEqual(
            by_name["get_operation_receipt_request_task_append_journal"]["operation_key"],
            first["operation_key"],
        )
        self.assertEqual(
            validate_against_def(self.schema, "AppendJournalAck", append_journal_receipt["result"]),
            [],
        )

        # Omitted vs explicit serde(default) fields match DTO schema; null on Vec<String> is rejected.
        explicit_create = {
            **task_create_req["params"],
            "parent_task_id": None,
            "acceptance_criteria": [],
            "constraints": [],
        }
        self.assertEqual(validate_against_def(self.schema, "TaskSpec", task_create_req["params"]), [])
        self.assertEqual(validate_against_def(self.schema, "TaskSpec", explicit_create), [])
        self.assertEqual(explicit_create, task_create_receipt["result"]["spec"])
        for vec_field in ("acceptance_criteria", "constraints"):
            bad_spec = {**explicit_create, vec_field: None}
            self.assertTrue(validate_against_def(self.schema, "TaskSpec", bad_spec))

        explicit_journal = {**first["params"], "artifacts": [], "verdict": None}
        self.assertEqual(validate_against_def(self.schema, "TaskJournalEntry", explicit_journal), [])
        self.assertTrue(
            validate_against_def(self.schema, "TaskJournalEntry", {**explicit_journal, "artifacts": None})
        )
        verdict_omitted = {**first["params"], "verdict": {"outcome": "pass", "reason": "ok"}}
        verdict_explicit = {
            **first["params"],
            "verdict": {
                "outcome": "pass",
                "reason": "ok",
                "checks_passed": [],
                "checks_failed": [],
                "evidence_refs": [],
            },
        }
        self.assertEqual(validate_against_def(self.schema, "TaskJournalEntry", verdict_omitted), [])
        self.assertEqual(validate_against_def(self.schema, "TaskJournalEntry", verdict_explicit), [])
        self.assertTrue(
            validate_against_def(
                self.schema,
                "TaskJournalEntry",
                {
                    **verdict_explicit,
                    "verdict": {**verdict_explicit["verdict"], "checks_passed": None},
                },
            )
        )

        # Error envelope oracle checks (including explicit foreign-owner vs revoked-access cases).
        absent_err = by_name["rpc_error_response_receipt_absent"]
        foreign_err = by_name["rpc_error_response_receipt_foreign_owner"]
        for not_found_err in (absent_err, foreign_err):
            self.assertEqual(not_found_err["error"]["code"], -32006)
            self.assertEqual(not_found_err["error"]["data"], {"receipt_state": "absent"})
        denied_err = by_name["rpc_error_response_receipt_policy_denied"]
        revoked_err = by_name["rpc_error_response_receipt_revoked_access"]
        for policy_err in (denied_err, revoked_err):
            self.assertEqual(policy_err["error"]["code"], -32001)
            self.assertNotIn("data", policy_err["error"])
        self.assertEqual(by_name["rpc_error_response_receipt_idempotency_conflict"]["error"]["code"], -32008)
        self.assertEqual(by_name["rpc_error_response_receipt_method_not_found"]["error"]["code"], -32601)

    def test_historical_v0_1_smoke_fixture_preserved(self) -> None:
        smoke = json.loads((GOLDEN_DIR / "contract_v0_1_smoke.json").read_text(encoding="utf-8"))
        self.assertEqual(smoke["contract_version"], "0.1.0-alpha")
        self.assertEqual(smoke["schema_namespace"], "guanxi.v1")
        self.assertEqual(len(smoke["ports"]), 9)


if __name__ == "__main__":
    unittest.main()
