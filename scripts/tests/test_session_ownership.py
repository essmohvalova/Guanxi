"""Contract specification checks for Epic #32 / #78 session ownership model and fixtures."""
from __future__ import annotations

import json
import pathlib
import re
import unittest
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "fixtures" / "epic32"
MODEL_PATH = FIXTURE_DIR / "ownership_model.json"
MATRIX_PATH = FIXTURE_DIR / "ownership_access_matrix.json"
RPC_PATH = FIXTURE_DIR / "ownership_rpc_and_lifecycle.json"
DOC_PATH = ROOT / "docs" / "architecture" / "session-ownership.md"
CONTRACT_LIB_PATH = ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs"

EXPECTED_ACTIONS = [
    "list_and_metadata",
    "read_message",
    "observe_action",
    "read_tool_args",
    "read_tool_result",
    "inject_result_to_llm",
    "open_artifact",
    "write_message",
    "resume_task",
    "forward_share",
]

REQUIRED_SUBJECTS = {
    "owner",
    "project_member_default",
    "project_member_result_only_before_revoke",
    "project_member_result_only_after_revoke",
    "child_agent",
    "external_recipient_before_share",
    "external_recipient_with_snapshot",
    "external_recipient_after_revoke",
    "other_project_member_carol",
}

LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_KEY_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_SAFE_JS_INT = 9_007_199_254_740_991
API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"
    r"|ghp_[A-Za-z0-9]{16,}(?![A-Za-z0-9])"
    r"|AKIA[0-9A-Z]{16}(?![0-9A-Z])"
    r")"
)
CARD_LIKE_RE = re.compile(r"(?<!\d)\d{13,19}(?!\d)")


def is_safe_key_segment(segment: str) -> bool:
    return bool(SAFE_KEY_SEG_RE.fullmatch(segment)) and segment not in {".", ".."}


def _encode_segment(segment: str) -> str:
    if segment == ".":
        return "%2E"
    if segment == "..":
        return "%2E%2E"
    return urllib.parse.quote(segment, safe="-._")


def encode_cross_node_key(segments: list[str]) -> str:
    return ":".join(_encode_segment(seg) for seg in segments)


def load_json_unique(path: pathlib.Path) -> dict:
    """Parse JSON rejecting duplicate object keys at any nesting depth."""

    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            out[k] = v
        return out

    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw, object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise AssertionError(f"Expected top-level JSON object in {path}")
    return data


def _extract_contract_ports(lib_rs_text: str) -> list[str]:
    match = re.search(
        r"pub const CONTRACT_PORTS:\s*\[&str;\s*9\]\s*=\s*\[(.*?)\];",
        lib_rs_text,
        re.DOTALL,
    )
    if match is None:
        raise AssertionError("Failed to locate CONTRACT_PORTS in crates/guanxi-contract/src/lib.rs")
    return re.findall(r'"([a-z0-9_]+)"', match.group(1))


def _walk_strings(value: object):
    # Scans strings only: JSON integer epoch-ms timestamps (e.g. 1797991500000) can be
    # 13-digit Luhn-valid numbers and must not trigger CARD_LIKE_RE false positives.
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _walk_strings(v)


def _budget_within(child: dict, parent: dict) -> bool:
    return (
        child["max_usd_micros"] <= parent["max_usd_micros"]
        and child["max_tokens"] <= parent["max_tokens"]
        and child["max_wall_time_ms"] <= parent["max_wall_time_ms"]
        and child["max_steps"] <= parent["max_steps"]
    )


class TestSessionOwnershipSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = load_json_unique(MODEL_PATH)
        cls.matrix = load_json_unique(MATRIX_PATH)
        cls.rpc = load_json_unique(RPC_PATH)
        cls.doc = DOC_PATH.read_text(encoding="utf-8")
        cls.contract_ports = _extract_contract_ports(
            CONTRACT_LIB_PATH.read_text(encoding="utf-8")
        )

    def test_synthetic_fixtures_contain_no_secrets_or_card_numbers(self) -> None:
        for label, payload in [
            ("model", self.model),
            ("matrix", self.matrix),
            ("rpc", self.rpc),
        ]:
            for text in _walk_strings(payload):
                self.assertNotIn("PRIVATE KEY", text, f"Unexpected key material in {label}")
                self.assertNotIn("file:///", text, f"Unexpected local file URI in {label}")
                self.assertIsNone(
                    API_KEY_RE.search(text), f"Unexpected API key token in {label}: {text}"
                )
                if LOWER_SHA256_RE.fullmatch(text):
                    continue
                for m in CARD_LIKE_RE.findall(text):
                    self._assert_not_pan_like(m, label)
        self.assertNotIn("PRIVATE KEY", self.doc)
        self.assertNotIn("file:///", self.doc)
        self.assertIsNone(API_KEY_RE.search(self.doc))
        for m in CARD_LIKE_RE.findall(re.sub(r"\b[0-9a-f]{64}\b", "", self.doc)):
            self._assert_not_pan_like(m, "doc")

    def test_secret_and_card_detectors_boundary_examples(self) -> None:
        # Positive synthetic tokens (constructed dynamically to avoid literal key blobs).
        fake_sk = "sk" + "-" + ("a1" * 10)
        fake_ghp = "ghp" + "_" + ("bC" * 10)
        fake_akia = "AK" + "IA" + "0123456789ABCDEF"
        for sample in (
            fake_sk,
            f"Bearer {fake_sk}",
            f"OPENAI_API_KEY={fake_sk}",
            f"env_{fake_sk}",
            fake_ghp,
            fake_akia,
            f"id={fake_akia};ok",
        ):
            self.assertIsNotNone(API_KEY_RE.search(sample), f"Expected detection for {sample!r}")

        # Negative boundary controls (must NOT false-positive on task-*, words, or longer tokens).
        for benign in (
            "task-A",
            "task-" + ("a1" * 10),
            "subtask-" + ("x9" * 10),
            "flask-" + ("a1" * 10),
            "myghp_" + ("bC" * 10),
            fake_akia + "Z",
        ):
            self.assertIsNone(API_KEY_RE.search(benign), f"False positive on {benign!r}")

        # Card-like detector control examples (synthetic zeros only).
        with self.assertRaises(AssertionError):
            self._assert_not_pan_like("0" * 16, "control-16")
        with self.assertRaises(AssertionError):
            self._assert_not_pan_like("0" * 13, "control-luhn")
        self._assert_not_pan_like("0" * 12 + "1", "control-non-luhn")

    def test_cross_node_key_uniqueness_and_delimiter_injection(self) -> None:
        # Same local result_id under different call_id/run_id/task_id must produce distinct keys.
        k1 = encode_cross_node_key(
            ["gx1", "usr-alice-001", "prof-alice-work", "result", "task-alpha-check", "run-03", "call-01", "res-01"]
        )
        k2 = encode_cross_node_key(
            ["gx1", "usr-alice-001", "prof-alice-work", "result", "task-alpha-check", "run-03", "call-02", "res-01"]
        )
        k3 = encode_cross_node_key(
            ["gx1", "usr-alice-001", "prof-alice-work", "result", "task-alpha-check", "run-04", "call-01", "res-01"]
        )
        k4 = encode_cross_node_key(
            ["gx1", "usr-alice-001", "prof-alice-work", "result", "task-other", "run-03", "call-01", "res-01"]
        )
        self.assertEqual(len({k1, k2, k3, k4}), 4)

        # Delimiter injection via legacy v0.9 TaskId containing ':', '/', or '%'.
        seg_a = ["gx1", "usr-alice-001", "prof-alice-work", "result", "a:b", "c", "call-1", "res-1"]
        seg_b = ["gx1", "usr-alice-001", "prof-alice-work", "result", "a", "b:c", "call-1", "res-1"]
        self.assertEqual(":".join(seg_a), ":".join(seg_b))
        self.assertNotEqual(encode_cross_node_key(seg_a), encode_cross_node_key(seg_b))
        for bad_seg in ("a:b", "a/b", "a%20b", ".", ".."):
            self.assertFalse(is_safe_key_segment(bad_seg), f"Expected rejection for {bad_seg!r}")
        # Legacy v0.9 TaskId permits "." and ".."; wrapping must percent-encode dot segments.
        self.assertEqual(_encode_segment("."), "%2E")
        self.assertEqual(_encode_segment(".."), "%2E%2E")
        self.assertIn("%2E%2E", encode_cross_node_key(["gx1", "u", "p", "task", ".."]))
        dot_uri = "result://" + "/".join(
            _encode_segment(seg)
            for seg in ("usr-alice-001", "prof-alice-work", "..", "run-1", "call-1", "res-1")
        )
        self.assertNotIn("/../", dot_uri)
        self.assertIn("/%2E%2E/", dot_uri)

    def _assert_not_pan_like(self, digits: str, label: str) -> None:
        # Reject any 16-digit (typical PAN) or Luhn-passing 13-19 digit string.
        self.assertNotEqual(len(digits), 16, f"PAN-length digit sequence in {label}: {digits}")
        total = 0
        for idx, ch in enumerate(reversed(digits)):
            n = int(ch)
            if idx % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        self.assertNotEqual(total % 10, 0, f"Luhn-valid digit sequence in {label}: {digits}")

    def test_model_counts_uniqueness_and_foreign_keys(self) -> None:
        self.assertEqual(
            self.model["permission_revision_scope"],
            "per_session_acl_with_independent_share_revision",
        )
        ent = self.model["entities"]

        self.assertEqual(len(ent["profiles"]), 2)
        self.assertEqual(len(ent["projects"]), 2)
        self.assertEqual(len(ent["sessions"]), 2)
        self.assertEqual(len(ent["runs"]), 3)

        # No SQL access for agents, plugins, Dendrem, or DuckDB.
        sql_pol = self.model["sql_access_policy"]
        self.assertFalse(sql_pol["llm_agent_sql_access"])
        self.assertFalse(sql_pol["plugin_sql_access"])
        self.assertFalse(sql_pol["direct_dendrem_sql_to_executor"])
        self.assertFalse(sql_pol["direct_duckdb_sql_to_executor"])

        users = {u["user_id"]: u for u in ent["users"]}
        self.assertEqual(len(users), len(ent["users"]))

        profiles = {}
        seen_profile_keys: set[tuple[str, str]] = set()
        for p in ent["profiles"]:
            key = (p["owner_user_id"], p["profile_id"])
            self.assertNotIn(key, seen_profile_keys)
            seen_profile_keys.add(key)
            self.assertIn(p["owner_user_id"], users)
            profiles[p["profile_id"]] = p

        devices = {}
        for d in ent["devices"]:
            self.assertNotIn(d["device_id"], devices)
            self.assertIn(d["owner_user_id"], users)
            for pid in d["profile_ids"]:
                self.assertIn(pid, profiles)
            devices[d["device_id"]] = d

        projects = {}
        for proj in ent["projects"]:
            self.assertIn(proj["owner_profile_id"], profiles)
            self.assertNotIn(proj["project_id"], projects)
            self.assertRegex(proj["rules"]["rules_sha256"], LOWER_SHA256_RE)
            self.assertFalse(proj["rules"]["can_expand_permissions"])
            for dev_id in proj["device_bindings"]:
                self.assertIn(dev_id, devices)
            auto = proj["auto_grant_on_join"]
            self.assertFalse(auto["local_folder"])
            self.assertFalse(auto["personal_notes"])
            self.assertFalse(auto["vault"])
            self.assertFalse(auto["compute_node"])
            projects[proj["project_id"]] = proj

        # Distinct audiences for the two projects.
        members_by_proj: dict[str, set[str]] = {pid: set() for pid in projects}
        membership_keys: set[tuple[str, str, int]] = set()
        for m in ent["memberships"]:
            mk = (m["project_id"], m["subject_id"], m["revision"])
            self.assertNotIn(mk, membership_keys)
            membership_keys.add(mk)
            self.assertIn(m["project_id"], projects)
            self.assertIn(m["subject_id"], users)
            self.assertLessEqual(m["revision"], projects[m["project_id"]]["membership_revision"])
            members_by_proj[m["project_id"]].add(m["subject_id"])
        self.assertIn("usr-bob-002", members_by_proj["proj-alpha-team"])
        self.assertNotIn("usr-carol-003", members_by_proj["proj-alpha-team"])
        self.assertIn("usr-carol-003", members_by_proj["proj-beta-client"])
        self.assertNotIn("usr-bob-002", members_by_proj["proj-beta-client"])
        self.assertNotIn("usr-dave-004", members_by_proj["proj-alpha-team"])
        self.assertNotIn("usr-dave-004", members_by_proj["proj-beta-client"])

        sessions: dict[tuple[str, str], dict] = {}
        sessions_by_id_unique: dict[str, dict] = {}
        for s in ent["sessions"]:
            sk = (s["profile_id"], s["session_id"])
            self.assertNotIn(sk, sessions)
            self.assertIn((s["owner_user_id"], s["profile_id"]), seen_profile_keys)
            if s["project_id"] is not None:
                self.assertIn(s["project_id"], projects)
                self.assertEqual(s["profile_id"], projects[s["project_id"]]["owner_profile_id"])
            sessions[sk] = s
            self.assertNotIn(s["session_id"], sessions_by_id_unique)
            sessions_by_id_unique[s["session_id"]] = s

        # ActorRole != agent_id: at least two distinct agents share the same actor_role.
        agents: dict[tuple[str, str], dict] = {}
        roles_to_agents: dict[tuple[str, str], set[str]] = {}
        for a in ent["agents"]:
            ak = (a["profile_id"], a["agent_id"])
            self.assertNotIn(ak, agents)
            self.assertIn(a["profile_id"], profiles)
            self.assertNotEqual(a["agent_id"], a["actor_role"])
            agents[ak] = a
            roles_to_agents.setdefault((a["profile_id"], a["actor_role"]), set()).add(a["agent_id"])
        self.assertTrue(
            any(len(ids) >= 2 for ids in roles_to_agents.values()),
            "Expected at least two distinct agent_id instances sharing an ActorRole",
        )
        for (profile_id, agent_id), a in agents.items():
            parent_agent_id = a.get("parent_agent_id")
            if parent_agent_id is not None:
                self.assertNotEqual(parent_agent_id, agent_id)
                self.assertIn((profile_id, parent_agent_id), agents)

        # message_id unique within (profile_id, session_id); task_id and actor_role match FKs.
        seen_msgs: set[tuple[str, str, str]] = set()
        for msg in ent["messages"]:
            sess = sessions_by_id_unique[msg["session_id"]]
            self.assertIn(msg["author_subject_id"], users)
            if msg["author_agent_id"] is not None:
                agent = agents[(sess["profile_id"], msg["author_agent_id"])]
                self.assertEqual(msg["actor_role"], agent["actor_role"])
            else:
                self.assertEqual(msg["actor_role"], "human")
            key = (sess["profile_id"], msg["session_id"], msg["message_id"])
            self.assertNotIn(key, seen_msgs)
            seen_msgs.add(key)

        # Tasks: keyed by (owner_user_id, profile_id, task_id); parent_task_id != session_id.
        tasks: dict[tuple[str, str, str], dict] = {}
        for t in ent["tasks"]:
            tk = (t["owner_user_id"], t["profile_id"], t["task_id"])
            self.assertNotIn(tk, tasks)
            self.assertIn((t["owner_user_id"], t["profile_id"]), seen_profile_keys)
            if t["project_id"] is not None:
                self.assertIn(t["project_id"], projects)
                self.assertEqual(t["profile_id"], projects[t["project_id"]]["owner_profile_id"])
            if t["session_id"] is not None:
                sess_key = (t["profile_id"], t["session_id"])
                self.assertIn(sess_key, sessions)
                self.assertEqual(t["project_id"], sessions[sess_key]["project_id"])
                self.assertNotEqual(t["parent_task_id"], t["session_id"])
            tasks[tk] = t

        for msg in ent["messages"]:
            sess = sessions_by_id_unique[msg["session_id"]]
            task_key = (sess["owner_user_id"], sess["profile_id"], msg["task_id"])
            self.assertIn(task_key, tasks)
            self.assertEqual(tasks[task_key]["session_id"], msg["session_id"])

        for tk, t in tasks.items():
            if t["parent_task_id"] is not None:
                self.assertNotEqual(t["parent_task_id"], t["task_id"])
                parent_key = (t["owner_user_id"], t["profile_id"], t["parent_task_id"])
                self.assertIn(parent_key, tasks)
                parent = tasks[parent_key]
                self.assertEqual(t["session_id"], parent["session_id"])
                self.assertTrue(_budget_within(t["budget"], parent["budget"]))
                if parent["state"] == "completed":
                    self.assertNotEqual(t["state"], "pending")
            if t.get("assigned_agent_id") is not None:
                self.assertIn((t["profile_id"], t["assigned_agent_id"]), agents)

        task_a = tasks[("usr-alice-001", "prof-alice-personal", "task-A")]
        task_b = tasks[("usr-alice-001", "prof-alice-personal", "task-B")]
        task_a_sub = tasks[("usr-alice-001", "prof-alice-personal", "task-A-sub")]
        self.assertIsNone(task_a["parent_task_id"])
        self.assertIsNone(task_b["parent_task_id"])
        self.assertEqual(task_a["session_id"], "sess-personal-S")
        self.assertEqual(task_b["session_id"], "sess-personal-S")
        self.assertEqual(task_a_sub["parent_task_id"], "task-A")

        # Runs: keyed by (profile_id, run_id); device/profile/agent consistency.
        runs: dict[tuple[str, str], dict] = {}
        for r in ent["runs"]:
            rk = (r["profile_id"], r["run_id"])
            self.assertNotIn(rk, runs)
            self.assertIn(r["device_id"], devices)
            self.assertIn(r["profile_id"], devices[r["device_id"]]["profile_ids"])
            owner_uid = profiles[r["profile_id"]]["owner_user_id"]
            task_key = (owner_uid, r["profile_id"], r["task_id"])
            agent_key = (r["profile_id"], r["agent_id"])
            self.assertIn(task_key, tasks)
            self.assertIn(agent_key, agents)
            self.assertEqual(r["session_id"], tasks[task_key]["session_id"])
            self.assertEqual(r["actor_role"], agents[agent_key]["actor_role"])
            self.assertNotEqual(r["actor_role"], r["agent_id"])
            runs[rk] = r

        for r in runs.values():
            if r["previous_run_id"] is not None:
                prev = runs[(r["profile_id"], r["previous_run_id"])]
                self.assertNotEqual(prev["run_id"], r["run_id"])
                self.assertEqual(prev["task_id"], r["task_id"])
                self.assertGreater(r["fencing_epoch"], prev["fencing_epoch"])
        run_01 = runs[("prof-alice-personal", "run-01")]
        run_02 = runs[("prof-alice-personal", "run-02")]
        self.assertEqual(run_02["previous_run_id"], "run-01")
        self.assertNotEqual(run_01["agent_id"], run_02["agent_id"])
        self.assertEqual(run_01["actor_role"], run_02["actor_role"])
        # delegated_from_run_id consistency for task-A-sub.
        delegated_from = task_a_sub["delegated_from_run_id"]
        self.assertIn((task_a_sub["profile_id"], delegated_from), runs)
        self.assertEqual(
            runs[(task_a_sub["profile_id"], delegated_from)]["task_id"],
            task_a_sub["parent_task_id"],
        )

        # Calls & results: strictly keyed by (run_id, call_id) and (call_id, result_id).
        runs_by_id_unique: dict[str, dict] = {}
        for (_, rid), r in runs.items():
            self.assertNotIn(rid, runs_by_id_unique)
            runs_by_id_unique[rid] = r

        calls: dict[tuple[str, str], dict] = {}
        op_keys: set[str] = set()
        for c in ent["tool_calls"]:
            self.assertIn(c["run_id"], runs_by_id_unique)
            ck = (c["run_id"], c["call_id"])
            self.assertNotIn(ck, calls)
            self.assertNotIn(c["operation_key"], op_keys)
            self.assertNotEqual(c["operation_key"], c["call_id"])
            self.assertNotEqual(c["operation_key"], c["run_id"])
            op_keys.add(c["operation_key"])
            calls[ck] = c

        results: dict[tuple[str, str, str], dict] = {}
        for res in ent["tool_results"]:
            self.assertIn(res["run_id"], runs_by_id_unique)
            ck = (res["run_id"], res["call_id"])
            self.assertIn(ck, calls)
            rk = (res["run_id"], res["call_id"], res["result_id"])
            self.assertNotIn(rk, results)
            results[rk] = res

        # Ensure immutable internal result_ref uses canonical safe segments and excludes project_id.
        for res in results.values():
            if "result_ref" not in res:
                continue
            self.assertEqual(res.get("result_ref_scope"), "internal_never_in_share_card")
            r_run = runs_by_id_unique[res["run_id"]]
            r_segs = [
                profiles[r_run["profile_id"]]["owner_user_id"],
                r_run["profile_id"],
                r_run["task_id"],
                res["run_id"],
                res["call_id"],
                res["result_id"],
            ]
            for seg in r_segs:
                self.assertTrue(is_safe_key_segment(seg), f"Unsafe result_ref segment {seg!r}")
            self.assertEqual(res["result_ref"], "result://" + "/".join(r_segs))
            for proj_id in projects:
                self.assertNotIn(proj_id, res["result_ref"])

        # Artifacts preserve full provenance and valid SHA-256 within one profile.
        artifacts: dict[tuple[str, str], dict] = {}
        for art in ent["artifacts"]:
            self.assertRegex(art["sha256"], LOWER_SHA256_RE)
            self.assertIn((art["owner_user_id"], art["profile_id"]), seen_profile_keys)
            self.assertIn(art["project_id"], projects)
            self.assertEqual(art["profile_id"], projects[art["project_id"]]["owner_profile_id"])
            self.assertIn((art["profile_id"], art["source_session_id"]), sessions)
            self.assertIn(
                (art["owner_user_id"], art["profile_id"], art["source_task_id"]), tasks
            )
            self.assertIn((art["profile_id"], art["source_run_id"]), runs)
            self.assertIn((art["source_run_id"], art["source_call_id"]), calls)
            self.assertIn(
                (art["source_run_id"], art["source_call_id"], art["source_result_id"]),
                results,
            )
            art_key = (art["profile_id"], art["artifact_id"])
            self.assertNotIn(art_key, artifacts)
            artifacts[art_key] = art

        # Memory T2_PROPOSED remains invisible to prompts and never auto-shared.
        for m in ent["memory_entries"]:
            self.assertIn((m["owner_user_id"], m["profile_id"]), seen_profile_keys)
            self.assertIn((m["owner_user_id"], m["profile_id"], m["source_task_id"]), tasks)
            self.assertIn((m["profile_id"], m["source_run_id"]), runs)
            if m["project_id"] is not None:
                self.assertIn(m["project_id"], projects)
                self.assertEqual(m["profile_id"], projects[m["project_id"]]["owner_profile_id"])
            if m["session_id"] is not None:
                sk = (m["profile_id"], m["session_id"])
                self.assertIn(sk, sessions)
                self.assertEqual(m["project_id"], sessions[sk]["project_id"])
            if m["tier"] == "T2_CONFIRMED":
                self.assertTrue(m["visible_in_prompt"])
        proposed = [m for m in ent["memory_entries"] if m["tier"] == "T2_PROPOSED"]
        self.assertGreaterEqual(len(proposed), 1)
        for m in proposed:
            self.assertFalse(m["visible_in_prompt"])
            self.assertFalse(m["auto_shared_with_projects"])

        # Share objects: FKs, active + expired + revoked coverage, and independent revision checks.
        ref_now = self.model["reference_now_ms"]
        shares_by_id: dict[str, dict] = {}
        active_count = 0
        expired_count = 0
        revoked_count = 0
        for share in ent["share_objects"]:
            for required in (
                "owner_user_id",
                "owner_profile_id",
                "source_visibility",
                "source_ref",
                "recipient_subject_id",
                "allowed_fields",
                "data_version",
                "source_session_permission_revision",
                "permission_revision",
                "expires_at_ms",
            ):
                self.assertIn(required, share)
            self.assertIn((share["owner_user_id"], share["owner_profile_id"]), seen_profile_keys)
            self.assertIn(share["recipient_subject_id"], users)
            sref = share["source_ref"]
            self.assertIn(sref["project_id"], projects)
            self.assertEqual(
                share["owner_profile_id"], projects[sref["project_id"]]["owner_profile_id"]
            )
            if sref["kind"] == "tool_result":
                sk = (share["owner_profile_id"], sref["session_id"])
                self.assertIn(sk, sessions)
                self.assertIn(
                    (share["owner_user_id"], share["owner_profile_id"], sref["task_id"]), tasks
                )
                src_run = runs[(share["owner_profile_id"], sref["run_id"])]
                self.assertIn((sref["run_id"], sref["call_id"]), calls)
                self.assertIn((sref["run_id"], sref["call_id"], sref["result_id"]), results)
                src_sess = sessions[sk]
            elif sref["kind"] == "artifact":
                art = artifacts[(share["owner_profile_id"], sref["artifact_id"])]
                self.assertEqual(art["source_result_id"], sref["source_result_id"])
                src_run = runs[(share["owner_profile_id"], art["source_run_id"])]
                src_sess = sessions[(share["owner_profile_id"], art["source_session_id"])]
            else:
                self.fail(f"Unexpected source_ref kind: {sref['kind']}")

            self.assertTrue(set(share["allowed_fields"]).isdisjoint(set(share["denied_fields"])))
            for internal_field in (
                "source_session_permission_revision",
                "permission_revision",
                "owner_user_id",
                "owner_profile_id",
                "source_visibility",
                "source_ref",
            ):
                self.assertIn(internal_field, share["denied_fields"])
                self.assertNotIn(internal_field, share["allowed_fields"])
            self.assertEqual(share["mode"], "static_sanitized_snapshot")
            self.assertFalse(share["allow_llm_inject"])
            self.assertFalse(share["allow_forward"])
            self.assertFalse(share["allow_export"])
            self.assertLessEqual(share["data_version"], MAX_SAFE_JS_INT)
            self.assertGreaterEqual(share["permission_revision"], 1)
            self.assertLessEqual(share["permission_revision"], MAX_SAFE_JS_INT)
            self.assertGreaterEqual(share["source_session_permission_revision"], 1)
            self.assertLessEqual(share["source_session_permission_revision"], MAX_SAFE_JS_INT)
            self.assertLessEqual(share["expires_at_ms"], MAX_SAFE_JS_INT)
            # Only source_session_permission_revision is comparable to src_sess["permission_revision"];
            # share["permission_revision"] is an independent per-share-object counter.
            self.assertLessEqual(
                share["source_session_permission_revision"], src_sess["permission_revision"]
            )
            self.assertLessEqual(src_sess["created_at_ms"], src_run["started_at_ms"])
            self.assertLessEqual(src_run["started_at_ms"], src_run["ended_at_ms"])
            self.assertGreater(share["expires_at_ms"], src_run["ended_at_ms"])
            if sref["kind"] == "tool_result":
                self.assertIn("result_ref", share["denied_fields"])
                self.assertNotIn("result_ref", share["allowed_fields"])
            if share["revoked_at_ms"] is not None:
                self.assertGreaterEqual(share["revoked_at_ms"], src_sess["created_at_ms"])
                self.assertIsNotNone(share["revocation_reason"])
                revoked_count += 1
            elif share["expires_at_ms"] <= ref_now:
                expired_count += 1
            else:
                self.assertEqual(
                    share["source_session_permission_revision"], src_sess["permission_revision"]
                )
                active_count += 1
            shares_by_id[share["share_id"]] = share
        self.assertIn("share-bob-result-01", shares_by_id)
        self.assertIn("share-dave-snapshot-02", shares_by_id)
        self.assertIsNone(shares_by_id["share-bob-result-01"]["revoked_at_ms"])
        self.assertIsNone(shares_by_id["share-dave-snapshot-02"]["revoked_at_ms"])
        self.assertEqual(
            shares_by_id["share-bob-result-01"]["source_session_permission_revision"],
            sessions_by_id_unique["sess-shared-alpha"]["permission_revision"],
        )
        self.assertEqual(
            shares_by_id["share-dave-snapshot-02"]["source_session_permission_revision"],
            sessions_by_id_unique["sess-shared-alpha"]["permission_revision"],
        )
        self.assertEqual(
            shares_by_id["share-bob-old-revoked-04"]["source_session_permission_revision"],
            sessions_by_id_unique["sess-shared-alpha"]["permission_revision"],
        )
        self.assertGreater(
            shares_by_id["share-bob-old-revoked-04"]["permission_revision"],
            sessions_by_id_unique["sess-shared-alpha"]["permission_revision"],
        )
        self.assertGreaterEqual(active_count, 2)
        self.assertGreaterEqual(expired_count, 1)
        self.assertGreaterEqual(revoked_count, 1)

        # Quota ledger entries: FKs and valid peer endpoint binding.
        device_endpoints = {d["peer_endpoint_id"] for d in devices.values()}
        quota_entries: dict[tuple[str, str, str], dict] = {}
        for qe in ent["quota_ledger_entries"]:
            qk = (qe["owner_user_id"], qe["profile_id"], qe["entry_id"])
            self.assertNotIn(qk, quota_entries)
            self.assertIn((qe["owner_user_id"], qe["profile_id"]), seen_profile_keys)
            self.assertIn(qe["project_id"], projects)
            self.assertEqual(qe["profile_id"], projects[qe["project_id"]]["owner_profile_id"])
            self.assertIn(qe["peer_endpoint_id"], device_endpoints)
            self.assertIn((qe["owner_user_id"], qe["profile_id"], qe["task_id"]), tasks)
            self.assertIn(qe["state"], {"reserved", "settled", "released", "revoked"})
            quota_entries[qk] = qe

        # Cross-node keys: immutable (no project_id), full chain, safe segments, strictly unique.
        seen_cnk: set[str] = set()
        for cnk in self.model["cross_node_keys"]:
            segs = cnk["segments"]
            for seg in segs:
                self.assertTrue(is_safe_key_segment(seg), f"Unsafe segment {seg!r}")
            self.assertEqual(cnk["key"], ":".join(segs))
            self.assertEqual(cnk["key"], encode_cross_node_key(segs))
            self.assertNotIn(cnk["key"], seen_cnk)
            seen_cnk.add(cnk["key"])
            for proj_id in projects:
                self.assertNotIn(proj_id, cnk["key"])
            if cnk["entity_kind"] == "task":
                self.assertEqual(
                    segs, ["gx1", cnk["owner_user_id"], cnk["profile_id"], "task", cnk["local_id"]]
                )
                self.assertIn((cnk["owner_user_id"], cnk["profile_id"], cnk["local_id"]), tasks)
            elif cnk["entity_kind"] == "tool_result":
                self.assertEqual(
                    segs,
                    [
                        "gx1",
                        cnk["owner_user_id"],
                        cnk["profile_id"],
                        "result",
                        cnk["task_id"],
                        cnk["run_id"],
                        cnk["call_id"],
                        cnk["local_id"],
                    ],
                )
                self.assertIn((cnk["owner_user_id"], cnk["profile_id"], cnk["task_id"]), tasks)
                self.assertIn((cnk["profile_id"], cnk["run_id"]), runs)
                self.assertIn((cnk["run_id"], cnk["call_id"]), calls)
                self.assertIn((cnk["run_id"], cnk["call_id"], cnk["local_id"]), results)
            elif cnk["entity_kind"] == "quota_ledger_entry":
                self.assertEqual(
                    segs, ["gx1", cnk["owner_user_id"], cnk["profile_id"], "quota", cnk["local_id"]]
                )
                self.assertIn(
                    (cnk["owner_user_id"], cnk["profile_id"], cnk["local_id"]), quota_entries
                )
            else:
                self.fail(f"Unexpected entity_kind: {cnk['entity_kind']}")

        # First-launch walkthrough checks (incl. cross-profile move restriction).
        steps = self.model["first_launch_walkthrough"]
        self.assertEqual([s["step"] for s in steps], [1, 2, 3, 4, 5])
        self.assertIsNone(steps[0]["project_id"])
        self.assertEqual(steps[0]["tasks_count"], 0)
        self.assertEqual(steps[3]["new_runs_started"], 0)
        self.assertEqual(steps[3]["effects_replayed"], 0)
        step5 = steps[4]
        src_sess = sessions_by_id_unique[step5["session_id"]]
        dst_proj = projects[step5["to_project_id"]]
        self.assertEqual(step5["source_profile_id"], src_sess["profile_id"])
        self.assertEqual(step5["target_profile_id"], dst_proj["owner_profile_id"])
        if src_sess["profile_id"] != dst_proj["owner_profile_id"]:
            self.assertFalse(step5["cross_profile_in_place_move_allowed"])
            self.assertFalse(step5["profiles_merged"])
            self.assertTrue(step5["new_session_id_required"])
        self.assertFalse(step5["old_history_visible_to_project_members"])
        self.assertTrue(step5["explicit_share_required_for_old_records"])

    def test_access_matrix_invariants_before_and_after_revoke(self) -> None:
        actions = self.matrix["actions"]
        self.assertEqual(actions, EXPECTED_ACTIONS)

        mat = self.matrix["matrix"]
        self.assertTrue(REQUIRED_SUBJECTS.issubset(set(mat.keys())))

        for subject, row in mat.items():
            self.assertEqual(set(row.keys()), set(actions), f"Incomplete actions for {subject}")
            for action, cell in row.items():
                self.assertTrue(cell["recheck_required"], f"Missing recheck on {subject}.{action}")
                if cell["decision"].startswith("allow"):
                    self.assertIsNone(
                        cell["error_code_if_denied"], f"Unexpected error code on {subject}.{action}"
                    )
                if cell["decision"].startswith("deny"):
                    self.assertIsNotNone(
                        cell["error_code_if_denied"],
                        f"Missing error code on {subject}.{action}",
                    )
                if cell["decision"] == "deny_hidden":
                    self.assertFalse(cell["exposes_existence"], f"{subject}.{action} leaked existence")
                    self.assertFalse(
                        cell["exposes_title_or_preview"],
                        f"{subject}.{action} leaked title/preview",
                    )
                    self.assertFalse(
                        cell["exposes_hidden_counts"],
                        f"{subject}.{action} leaked hidden counts",
                    )
                    self.assertEqual(
                        cell["error_code_if_denied"],
                        -32006,
                        f"{subject}.{action} must return -32006 when hidden",
                    )
                if cell["error_code_if_denied"] is not None:
                    if not cell["exposes_existence"]:
                        self.assertEqual(
                            cell["decision"],
                            "deny_hidden",
                            f"{subject}.{action} denied with exposes_existence=False must be deny_hidden",
                        )
                        self.assertEqual(
                            cell["error_code_if_denied"],
                            -32006,
                            f"{subject}.{action} existence oracle: expected -32006",
                        )
                    else:
                        self.assertEqual(
                            cell["error_code_if_denied"],
                            -32001,
                            f"{subject}.{action} visible-resource denial must use -32001",
                        )

        # Result-only member BEFORE revoke: scoped read_tool_result ONLY; hidden session/task return -32006.
        bob_pre = mat["project_member_result_only_before_revoke"]
        self.assertEqual(bob_pre["read_tool_result"]["decision"], "allow_scoped_fields")
        for denied_hidden in (
            "list_and_metadata",
            "read_message",
            "observe_action",
            "read_tool_args",
            "open_artifact",
            "write_message",
            "resume_task",
        ):
            self.assertEqual(bob_pre[denied_hidden]["decision"], "deny_hidden")
            self.assertEqual(bob_pre[denied_hidden]["error_code_if_denied"], -32006)
        self.assertEqual(bob_pre["inject_result_to_llm"]["decision"], "deny_separate_grant_required")
        self.assertEqual(bob_pre["inject_result_to_llm"]["error_code_if_denied"], -32001)
        self.assertEqual(bob_pre["forward_share"]["decision"], "deny_separate_grant_required")
        self.assertTrue(bob_pre["forward_share"]["exposes_existence"])
        self.assertEqual(bob_pre["forward_share"]["error_code_if_denied"], -32001)

        # Result-only member AFTER revoke: everything hidden including direct result_ref.
        bob_post = mat["project_member_result_only_after_revoke"]
        for action in actions:
            self.assertEqual(bob_post[action]["decision"], "deny_hidden")
            self.assertFalse(bob_post[action]["exposes_existence"])

        # Child agent cannot resume hidden parent/sibling tasks or forward visible packet.
        child = mat["child_agent"]
        self.assertEqual(child["forward_share"]["decision"], "deny_separate_grant_required")
        self.assertEqual(child["forward_share"]["error_code_if_denied"], -32001)
        self.assertEqual(child["resume_task"]["decision"], "deny_hidden")
        self.assertEqual(child["resume_task"]["error_code_if_denied"], -32006)
        self.assertEqual(child["list_and_metadata"]["decision"], "deny_hidden")

        # External recipient with snapshot: raw res-03 inject is hidden (-32006), visible snapshot inject is -32001.
        dave_snap = mat["external_recipient_with_snapshot"]
        self.assertEqual(dave_snap["inject_result_to_llm"]["decision"], "deny_hidden")
        self.assertEqual(dave_snap["inject_result_to_llm"]["error_code_if_denied"], -32006)
        self.assertEqual(dave_snap["forward_share"]["decision"], "deny_separate_grant_required")
        self.assertTrue(dave_snap["forward_share"]["exposes_existence"])
        self.assertEqual(dave_snap["forward_share"]["error_code_if_denied"], -32001)
        snap_checks = self.matrix["snapshot_inject_checks"]
        self.assertEqual(
            snap_checks["inject_hidden_res_03"]["check_kind"],
            "previously_obtained_direct_link_only",
        )
        self.assertFalse(snap_checks["inject_hidden_res_03"]["exposed_in_share_card"])
        self.assertEqual(snap_checks["inject_hidden_res_03"]["rpc_error_code"], -32006)
        self.assertFalse(snap_checks["inject_hidden_res_03"]["exposes_existence"])
        self.assertEqual(
            snap_checks["inject_visible_snapshot_art_alpha_report_v1"]["rpc_error_code"], -32001
        )
        self.assertTrue(
            snap_checks["inject_visible_snapshot_art_alpha_report_v1"]["exposes_existence"]
        )
        self.assertFalse(
            snap_checks["inject_visible_snapshot_art_alpha_report_v1"]["allow_llm_inject"]
        )

        # External recipient before share & after revoke sees nothing (incl. counters).
        for subj in ("external_recipient_before_share", "external_recipient_after_revoke"):
            for action in actions:
                self.assertEqual(mat[subj][action]["decision"], "deny_hidden")
                self.assertFalse(mat[subj][action]["exposes_hidden_counts"])

        # Carol (member of Beta only) sees nothing in Alpha.
        for action in actions:
            self.assertEqual(mat["other_project_member_carol"][action]["decision"], "deny_hidden")

        # Direct previously-obtained result_ref parity across model and matrix (never in share card).
        res_03 = next(
            r for r in self.model["entities"]["tool_results"] if r["result_id"] == "res-03"
        )
        direct = self.matrix["direct_result_ref_checks"]
        self.assertEqual(direct["check_kind"], "previously_obtained_direct_link_only")
        self.assertFalse(direct["exposed_in_share_card"])
        self.assertEqual(direct["result_ref"], res_03["result_ref"])
        shares_by_id = {s["share_id"]: s for s in self.model["entities"]["share_objects"]}
        bob_share = shares_by_id["share-bob-result-01"]
        dave_share = shares_by_id["share-dave-snapshot-02"]
        art_alpha = next(
            a
            for a in self.model["entities"]["artifacts"]
            if a["artifact_id"] == "art-alpha-report-v1"
        )
        self.assertEqual(
            bob_pre["read_tool_result"]["allowed_fields"],
            bob_share["allowed_fields"],
        )
        self.assertEqual(
            dave_snap["open_artifact"]["allowed_fields"],
            dave_share["allowed_fields"],
        )
        self.assertTrue(
            set(bob_pre["read_tool_result"]["allowed_fields"]) <= set(res_03.keys())
        )
        self.assertTrue(
            set(dave_snap["open_artifact"]["allowed_fields"]) <= set(art_alpha.keys())
        )
        pre = direct["before_revoke"]
        post = direct["after_revoke"]
        self.assertEqual(
            pre["source_session_permission_revision"],
            bob_share["source_session_permission_revision"],
        )
        self.assertEqual(pre["permission_revision"], bob_share["permission_revision"])
        self.assertEqual(pre["returned_fields"], bob_share["allowed_fields"])
        self.assertIn("result_ref", pre["withheld_fields"])
        self.assertNotIn("result_ref", pre["returned_fields"])
        for internal_field in (
            "source_session_permission_revision",
            "permission_revision",
            "owner_user_id",
            "owner_profile_id",
            "source_visibility",
            "source_ref",
        ):
            self.assertIn(internal_field, pre["withheld_fields"])
            self.assertNotIn(internal_field, pre["returned_fields"])
        for hidden_id in direct["withheld_hidden_ids"]:
            self.assertNotIn(hidden_id, pre["returned_fields"])
        self.assertFalse(pre["llm_inject_allowed"])
        self.assertTrue(set(pre["returned_fields"]).isdisjoint(set(pre["withheld_fields"])))
        self.assertEqual(
            post["source_session_permission_revision"],
            bob_share["source_session_permission_revision"],
        )
        self.assertEqual(post["source_session_permission_revision"], 2)
        self.assertEqual(post["permission_revision"], bob_share["permission_revision"] + 1)
        self.assertEqual(post["permission_revision"], 2)
        self.assertEqual(
            dave_share["source_session_permission_revision"],
            post["source_session_permission_revision"],
        )
        self.assertEqual(post["decision"], "deny_hidden")
        self.assertEqual(post["rpc_error_code"], -32006)
        self.assertEqual(post["returned_fields"], [])
        self.assertFalse(post["exposes_existence"])
        self.assertTrue(post["previously_exported_copies_caveat"])

    def test_rpc_envelopes_spoofing_n_minus_1_and_lifecycle(self) -> None:
        scenarios = {s["scenario_id"]: s for s in self.rpc["rpc_scenarios"]}
        self.assertEqual(len(scenarios), len(self.rpc["rpc_scenarios"]))

        # Verify strict JSON-RPC 2.0 envelope shape, id echo, XOR result ^ error, and error types.
        for sid, s in scenarios.items():
            req = s["request"]
            resp = s["response"]
            self.assertEqual(req["jsonrpc"], "2.0", sid)
            self.assertIn("method", req, sid)
            self.assertEqual(resp["jsonrpc"], "2.0", sid)
            self.assertIn("id", resp, sid)
            self.assertEqual(resp["id"], req["id"], f"id mismatch in {sid}")
            self.assertNotEqual("result" in resp, "error" in resp, f"XOR violated in {sid}")
            if "error" in resp:
                err = resp["error"]
                self.assertIsInstance(err, dict, sid)
                self.assertIs(type(err["code"]), int, f"Non-int error.code in {sid}")
                self.assertIsInstance(err["message"], str, f"Non-str error.message in {sid}")

        # Spoofing attempts and ambiguous N-1 check return exact error codes without mutating state.
        for sid, expected_code in (
            ("spoofed_profile_id_rejected", -32001),
            ("spoofed_project_id_rejected", -32006),
            ("spoofed_actor_role_and_author_rejected", -32001),
            ("n_minus_1_client_ambiguous_multi_profile_rejected", -32001),
        ):
            s = scenarios[sid]
            self.assertIn("error", s["response"], sid)
            self.assertEqual(s["response"]["error"]["code"], expected_code, sid)
            self.assertFalse(s["assertions"]["access_expanded"], sid)
            self.assertFalse(s["assertions"]["state_mutated"], sid)

        # N-1 behavior and legacy unscoped task quarantine.
        n1_ok = scenarios["n_minus_1_client_single_local_profile"]
        self.assertIn("result", n1_ok["response"])
        n1_req_params = n1_ok["request"]["params"]
        n1_res = n1_ok["response"]["result"]
        required_task_spec_fields = {"task_id", "goal", "budget", "locality", "lease_scope"}
        optional_task_spec_fields = {"parent_task_id", "acceptance_criteria", "constraints"}
        self.assertTrue(required_task_spec_fields <= set(n1_req_params.keys()))
        self.assertTrue(
            set(n1_req_params.keys()) <= required_task_spec_fields | optional_task_spec_fields
        )
        self.assertEqual(
            set(n1_req_params["budget"].keys()),
            {"max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"},
        )
        self.assertEqual(
            set(n1_res.keys()),
            {"spec", "state", "fencing_epoch", "created_at_ms", "effective_context"},
        )
        self.assertEqual(n1_res["spec"], n1_req_params)
        self.assertIn(
            n1_res["state"],
            {
                "pending",
                "running",
                "paused_on_sleep",
                "paused_by_governor",
                "verifying",
                "completed",
                "failed",
                "cancelled",
            },
        )
        self.assertIs(type(n1_res["fencing_epoch"]), int)
        self.assertIs(type(n1_res["created_at_ms"]), int)
        eff = n1_res["effective_context"]
        self.assertEqual(eff["visibility"], "personal")
        self.assertFalse(eff["visible_to_members"])
        self.assertFalse(eff["auto_export"])
        self.assertIsNone(eff["project_id"])

        legacy = scenarios["legacy_task_without_project_id_hidden_from_members"]
        self.assertIn("error", legacy["response"])
        self.assertEqual(legacy["response"]["error"]["code"], -32006)
        self.assertFalse(legacy["owner_quarantine_view"]["visible_to_members"])

        # Result-only member RPC before & after revoke (previously obtained direct link; no hidden IDs in response).
        res_03 = next(
            r for r in self.model["entities"]["tool_results"] if r["result_id"] == "res-03"
        )
        sessions_by_id = {s["session_id"]: s for s in self.model["entities"]["sessions"]}
        shares_by_id = {s["share_id"]: s for s in self.model["entities"]["share_objects"]}
        arts_by_key = {
            (a["profile_id"], a["artifact_id"]): a
            for a in self.model["entities"]["artifacts"]
        }
        ref_now = self.model["reference_now_ms"]
        active_session_shares = {
            sh["share_id"]
            for sh in self.model["entities"]["share_objects"]
            if sh["revoked_at_ms"] is None
            and sh["expires_at_ms"] > ref_now
            and (
                sh["source_ref"].get("session_id") == "sess-shared-alpha"
                or (
                    sh["source_ref"]["kind"] == "artifact"
                    and arts_by_key[(sh["owner_profile_id"], sh["source_ref"]["artifact_id"])][
                        "source_session_id"
                    ]
                    == "sess-shared-alpha"
                )
            )
        }
        self.assertEqual(active_session_shares, {"share-bob-result-01", "share-dave-snapshot-02"})
        scn07 = scenarios["result_only_member_before_revoke"]
        scn08 = scenarios["result_only_member_after_revoke"]
        self.assertEqual(scn07["link_origin"], "previously_obtained_direct_link")
        self.assertEqual(scn08["link_origin"], "previously_obtained_direct_link")
        self.assertEqual(scn07["request"]["params"]["result_ref"], res_03["result_ref"])
        self.assertEqual(scn08["request"]["params"]["result_ref"], res_03["result_ref"])
        self.assertFalse(scn07["assertions"]["result_ref_in_share_card"])
        self.assertTrue(scn07["assertions"]["hidden_ids_absent_from_response"])
        for category in (
            "result_ref",
            "source_session_permission_revision",
            "permission_revision",
            "owner_user_id",
            "owner_profile_id",
            "source_visibility",
            "source_ref",
        ):
            self.assertIn(category, scn07["assertions"]["withheld_categories"])
        # Internal double-check revisions stay on guanxid/scenario state, never in wire response.
        self.assertEqual(
            scn07["source_session_permission_revision"],
            shares_by_id["share-bob-result-01"]["source_session_permission_revision"],
        )
        self.assertEqual(
            scn07["source_session_permission_revision"],
            sessions_by_id["sess-shared-alpha"]["permission_revision"],
        )
        self.assertEqual(
            scn07["permission_revision"],
            shares_by_id["share-bob-result-01"]["permission_revision"],
        )
        res_pre = scn07["response"]["result"]
        self.assertEqual(
            set(res_pre.keys()),
            {"share_id", "data_version", "payload", "llm_inject_allowed"},
        )
        self.assertEqual(res_pre["share_id"], "share-bob-result-01")
        self.assertEqual(
            res_pre["data_version"], shares_by_id["share-bob-result-01"]["data_version"]
        )
        self.assertFalse(res_pre["llm_inject_allowed"])
        self.assertEqual(
            set(res_pre["payload"].keys()),
            set(shares_by_id["share-bob-result-01"]["allowed_fields"]),
        )
        for forbidden in (
            "tool_args",
            "other_messages",
            "personal_files",
            "hidden_counts",
            "stderr_raw",
            "result_ref",
            "source_session_permission_revision",
            "permission_revision",
            "owner_user_id",
            "owner_profile_id",
            "source_visibility",
            "source_ref",
        ):
            self.assertNotIn(forbidden, res_pre)
            self.assertNotIn(forbidden, res_pre["payload"])
        hidden_markers = (
            "prof-alice-work",
            "proj-alpha-team",
            "sess-shared-alpha",
            "task-alpha-check",
            "run-03",
            "call-03",
            "result_ref",
            "result://",
            "source_ref",
            "usr-alice-001",
            "source_session_permission_revision",
            "permission_revision",
            "owner_user_id",
            "owner_profile_id",
            "source_visibility",
            "hidden_counts",
            "revocation_reason",
            "revoked_at_ms",
            "expires_at_ms",
            "fencing_epoch",
            "membership_revision",
            "build_epoch",
            "view_epoch",
            "stderr_raw",
            "tool_args",
        )
        for text in _walk_strings(res_pre):
            for marker in hidden_markers:
                self.assertNotIn(marker, text, f"Hidden ID/ref {marker!r} leaked in scn-07 response")
        rev_hist = scn08["revision_history"]
        self.assertEqual([h["source_session_permission_revision"] for h in rev_hist], [2, 2])
        self.assertEqual([h["permission_revision"] for h in rev_hist], [1, 2])
        self.assertEqual(
            scn08["source_session_permission_revision"],
            sessions_by_id["sess-shared-alpha"]["permission_revision"],
        )
        self.assertEqual(
            scn08["permission_revision"],
            shares_by_id["share-bob-result-01"]["permission_revision"] + 1,
        )
        self.assertTrue(scn08["assertions"]["session_permission_revision_unchanged"])
        self.assertTrue(scn08["assertions"]["other_recipient_rights_unchanged"])
        self.assertTrue(scn08["assertions"]["previous_share_links_blocked"])
        unaffected_shares = active_session_shares - {"share-bob-result-01"}
        self.assertEqual(unaffected_shares, {"share-dave-snapshot-02"})
        self.assertEqual(
            set(scn08["assertions"]["unaffected_active_share_ids"]), unaffected_shares
        )
        for sh_id in unaffected_shares:
            sh = shares_by_id[sh_id]
            self.assertIsNone(sh["revoked_at_ms"], sh_id)
            self.assertGreater(sh["expires_at_ms"], ref_now, sh_id)
            self.assertEqual(
                sh["source_session_permission_revision"],
                scn08["source_session_permission_revision"],
                sh_id,
            )
        res_post = scn08["response"]
        self.assertIn("error", res_post)
        self.assertEqual(res_post["error"]["code"], -32006)

        # Profile switch drops a NON-EMPTY late response (cursor shape matches scn-10).
        sw = scenarios["profile_switch_drops_late_response"]
        self.assertIn("cursor", sw["request"]["params"])
        late_events = sw["response"]["result"]["events"]
        self.assertGreaterEqual(len(late_events), 1)
        self.assertEqual(sw["client_handling"]["dropped_events_count"], len(late_events))
        self.assertNotEqual(sw["request_profile_id"], sw["active_profile_at_response"])
        self.assertLess(sw["request_view_epoch"], sw["active_view_epoch_at_response"])
        self.assertFalse(sw["client_handling"]["rendered_in_active_profile"])
        self.assertFalse(sw["client_handling"]["merged_into_work_profile"])
        self.assertTrue(sw["client_handling"]["old_subscriptions_cleared"])

        # Lifecycle preservation rules cover all 4 transitions.
        self.assertEqual(
            set(self.rpc["lifecycle_preservation_rules"].keys()),
            {"transfer_a_b_a", "delete_session", "profile_switch", "build_rollback_a_b_a"},
        )

        # A -> B -> A transfer invalidates old cursor without existence/revision oracle or -32003 overload.
        tr = scenarios["session_transfer_a_to_b_to_a_cursor_invalidated"]
        revs = [step["permission_revision"] for step in tr["transfer_history"]]
        self.assertEqual(revs, sorted(revs))
        self.assertEqual(len(revs), len(set(revs)))
        self.assertEqual(tr["transfer_history"][0]["project_id"], tr["transfer_history"][-1]["project_id"])
        self.assertEqual(tr["bound_subject_id"], "usr-bob-002")
        bob_pre_mat = self.matrix["matrix"]["project_member_result_only_before_revoke"]
        self.assertEqual(bob_pre_mat["list_and_metadata"]["decision"], "deny_hidden")
        self.assertEqual(bob_pre_mat["observe_action"]["decision"], "deny_hidden")
        self.assertIn("error", tr["response"])
        self.assertEqual(tr["response"]["error"]["code"], -32006)
        self.assertNotIn("cursor_status", tr["response"]["error"].get("data", {}))
        self.assertFalse(tr["assertions"]["exposes_existence"])
        self.assertFalse(tr["assertions"]["exposes_revision_change"])
        self.assertEqual(tr["assertions"]["missed_events_returned"], 0)
        self.assertFalse(tr["assertions"]["missed_count_exposed"])
        self.assertEqual(set(tr["assertions"]["invalidated_share_ids"]), active_session_shares)
        self.assertEqual(
            set(tr["assertions"]["share_statuses_after_transfer"].keys()), active_session_shares
        )
        for sh_id in active_session_shares:
            self.assertEqual(
                tr["assertions"]["share_statuses_after_transfer"][sh_id],
                "invalidated_requires_reauth",
                sh_id,
            )
            self.assertLess(
                shares_by_id[sh_id]["source_session_permission_revision"],
                revs[-1],
                sh_id,
            )
        self.assertTrue(tr["assertions"]["share_bob_result_01_invalidated"])
        self.assertEqual(
            tr["assertions"]["share_bob_result_01_status_after_transfer"],
            "invalidated_requires_reauth",
        )
        self.assertTrue(tr["assertions"]["share_dave_snapshot_02_invalidated"])
        self.assertEqual(
            tr["assertions"]["share_dave_snapshot_02_status_after_transfer"],
            "invalidated_requires_reauth",
        )
        self.assertEqual(
            tr["assertions"]["invalidation_reason"],
            "source_session_permission_revision_mismatch_2_vs_4",
        )
        self.assertTrue(tr["assertions"]["already_exported_copy_notice"])
        self.assertFalse(tr["assertions"]["prior_rights_restored"])

        # A -> B -> A transfer also resets an initially authorized owner stream cursor (isolated from -32006 and -32003).
        tr_auth = scenarios["session_transfer_a_to_b_to_a_authorized_cursor_reset"]
        auth_revs = [step["permission_revision"] for step in tr_auth["transfer_history"]]
        self.assertEqual(auth_revs, sorted(auth_revs))
        self.assertEqual(len(auth_revs), len(set(auth_revs)))
        self.assertEqual(
            tr_auth["transfer_history"][0]["project_id"],
            tr_auth["transfer_history"][-1]["project_id"],
        )
        self.assertEqual(tr_auth["bound_subject_id"], "usr-alice-001")
        owner_mat = self.matrix["matrix"]["owner"]
        self.assertEqual(owner_mat["list_and_metadata"]["decision"], "allow")
        self.assertEqual(owner_mat["observe_action"]["decision"], "allow")
        auth_base = tr_auth["baseline_check_before_transfer"]
        self.assertEqual(auth_base["decision"], "allow")
        self.assertTrue(auth_base["subject_authorized"])
        self.assertEqual(auth_base["permission_revision"], auth_revs[0])
        self.assertEqual(
            tr_auth["request"]["params"]["cursor"]["permission_revision"], auth_revs[0]
        )
        self.assertIn("error", tr_auth["response"])
        self.assertEqual(tr_auth["response"]["error"]["code"], -32001)
        self.assertNotEqual(tr_auth["response"]["error"]["code"], -32003)
        self.assertEqual(tr_auth["assertions"]["missed_events_returned"], 0)
        self.assertFalse(tr_auth["assertions"]["missed_count_exposed"])
        self.assertFalse(tr_auth["assertions"]["fencing_conflict_code_overloaded"])
        self.assertEqual(
            tr_auth["assertions"]["server_cursor_action"],
            "invalidate_require_fresh_authorized_snapshot",
        )
        self.assertEqual(
            set(tr_auth["assertions"]["invalidated_share_ids"]), active_session_shares
        )
        self.assertEqual(
            set(tr_auth["assertions"]["share_statuses_after_transfer"].keys()),
            active_session_shares,
        )
        for sh_id in active_session_shares:
            self.assertEqual(
                tr_auth["assertions"]["share_statuses_after_transfer"][sh_id],
                "invalidated_requires_reauth",
                sh_id,
            )
            self.assertLess(
                shares_by_id[sh_id]["source_session_permission_revision"],
                auth_revs[-1],
                sh_id,
            )
        self.assertTrue(tr_auth["assertions"]["already_exported_copy_notice"])
        self.assertFalse(tr_auth["assertions"]["prior_rights_restored"])
        self.assertTrue(tr_auth["assertions"]["revision_monotonic"])

        # Deletion bumps permission_revision, decides/revokes ALL active session shares (incl. snapshots), and preserves audit.
        dl = scenarios["session_delete_preserves_audit_and_revocations"]
        dl_res = dl["response"]["result"]
        del_session_id = dl["request"]["params"]["session_id"]
        self.assertEqual(del_session_id, "sess-shared-alpha")
        self.assertGreater(dl_res["permission_revision_after"], dl_res["permission_revision_before"])
        self.assertEqual(set(dl_res["revoked_share_ids"]), active_session_shares)
        self.assertEqual(set(dl_res["share_statuses"].keys()), active_session_shares)
        self.assertEqual(set(dl_res["share_permission_revisions_after"].keys()), active_session_shares)
        for sh_id in active_session_shares:
            self.assertEqual(dl_res["share_statuses"][sh_id], "revoked", sh_id)
            self.assertGreater(
                dl_res["share_permission_revisions_after"][sh_id],
                shares_by_id[sh_id]["permission_revision"],
                sh_id,
            )
        self.assertTrue(dl_res["live_subscriptions_cancelled"])
        self.assertTrue(dl_res["already_exported_copy_notice"])
        self.assertTrue(dl_res["decision_replay_blocked"])
        self.assertFalse(dl["assertions"]["revocations_erased"])
        self.assertFalse(dl["assertions"]["billing_erased"])
        self.assertFalse(dl["assertions"]["artifact_provenance_erased"])
        self.assertFalse(dl["assertions"]["duplicate_decision_applied"])

        # Build rollback A -> B -> A uses profile.switch_build full CAS, increments generation_epoch,
        # preserves revocation_epoch/permission_revision, and never restores access.
        rb = scenarios["build_rollback_a_to_b_to_a_does_not_resurrect_access"]
        epochs = [step["generation_epoch"] for step in rb["build_history"]]
        rb_revs = [step["permission_revision"] for step in rb["build_history"]]
        rb_rev_epochs = [step["revocation_epoch"] for step in rb["build_history"]]
        self.assertEqual(epochs, sorted(epochs))
        self.assertEqual(len(epochs), len(set(epochs)))
        self.assertEqual(rb_revs, [2, 3, 3])
        self.assertEqual(rb_rev_epochs, [1, 2, 2])
        self.assertEqual(rb["build_history"][0]["generation_id"], rb["build_history"][-1]["generation_id"])
        self.assertEqual(
            rb["build_history"][1]["event"], "source_acl_and_share_revoked_on_build_b"
        )
        self.assertEqual(rb["request"]["method"], "profile.switch_build")
        rb_params = rb["request"]["params"]
        rb_res = rb["response"]["result"]
        self.assertEqual(rb_params["expected_generation_id"], rb["build_history"][1]["generation_id"])
        self.assertEqual(rb["request"]["params_schema_version"], 1)
        self.assertNotIn("params_schema_version", rb_params)
        self.assertNotIn("operation_key", rb_params)
        op_key_re = re.compile(r"^[A-Za-z0-9._-]{22,128}$")
        for mut_sid in (
            "session_delete_preserves_audit_and_revocations",
            "build_rollback_a_to_b_to_a_does_not_resurrect_access",
        ):
            mut_req = scenarios[mut_sid]["request"]
            self.assertRegex(mut_req["operation_key"], op_key_re, mut_sid)
            self.assertIs(type(mut_req["params_schema_version"]), int, mut_sid)
            self.assertEqual(mut_req["params_schema_version"], 1, mut_sid)
            self.assertNotIn("operation_key", mut_req["params"], mut_sid)
            self.assertNotIn("params_schema_version", mut_req["params"], mut_sid)
        for compat_sid in (
            "n_minus_1_client_single_local_profile",
            "n_minus_1_client_ambiguous_multi_profile_rejected",
        ):
            compat_req = scenarios[compat_sid]["request"]
            self.assertNotIn("operation_key", compat_req, compat_sid)
            self.assertNotIn("params_schema_version", compat_req, compat_sid)
        self.assertEqual(rb_res["active_generation_id"], rb_params["target_generation_id"])
        self.assertEqual(rb_res["active_generation_id"], rb["build_history"][-1]["generation_id"])
        self.assertGreater(rb_res["generation_epoch"], rb_params["expected_epoch"])
        self.assertEqual(rb_res["generation_epoch"], epochs[-1])
        self.assertEqual(rb_res["permission_revision"], 3)
        self.assertEqual(rb_res["revocation_epoch"], rb_rev_epochs[-1])
        self.assertTrue(rb["assertions"]["generation_epoch_monotonic"])
        self.assertTrue(rb["assertions"]["revocation_epoch_monotonic"])
        self.assertTrue(rb["assertions"]["revocation_epoch_checked_on_replay"])
        self.assertFalse(rb_res["revoked_grant_restored"])
        self.assertFalse(rb_res["old_subscription_restored"])
        self.assertFalse(rb_res["applied_decisions_replayed"])
        self.assertFalse(rb_res["journal_rolled_back"])
        self.assertFalse(rb_res["billing_rolled_back"])

        # Expired and previously revoked shares are rejected with -32006 (no existence oracle).
        exp_scn = scenarios["expired_share_rejected"]
        exp_share = shares_by_id[exp_scn["request"]["params"]["share_id"]]
        self.assertLessEqual(exp_share["expires_at_ms"], exp_scn["reference_now_ms"])
        self.assertEqual(exp_scn["response"]["error"]["code"], -32006)
        self.assertFalse(exp_scn["assertions"]["exposes_existence"])
        self.assertTrue(exp_scn["assertions"]["expired_rejected"])

        old_rev_scn = scenarios["old_revoked_share_rejected"]
        old_rev_share = shares_by_id[old_rev_scn["request"]["params"]["share_id"]]
        self.assertIsNotNone(old_rev_share["revoked_at_ms"])
        self.assertEqual(old_rev_scn["response"]["error"]["code"], -32006)
        self.assertFalse(old_rev_scn["assertions"]["exposes_existence"])
        self.assertTrue(old_rev_scn["assertions"]["revoked_rejected"])
        self.assertTrue(old_rev_scn["assertions"]["already_exported_copy_notice"])

    def test_contract_ports_alignment_and_doc_consistency(self) -> None:
        domain_entries = self.rpc["n_minus_1_placement_table"]["domain_modules"]
        table_modules = [entry["module"] for entry in domain_entries]
        # Exact alignment with the frozen 9 modules in ADR-0003 / lib.rs (no 10th domain module).
        self.assertEqual(len(self.contract_ports), 9)
        self.assertEqual(set(table_modules), set(self.contract_ports))
        self.assertEqual(len(table_modules), 9)
        modules_by_name = {entry["module"]: set(entry["proposed_fields"]) for entry in domain_entries}
        self.assertIn("share_id", modules_by_name["policy"])
        self.assertIn("visibility", modules_by_name["task_handoff"])
        self.assertTrue(
            {"owner_user_id", "auto_shared_with_projects"} <= modules_by_name["memory_otel"]
        )
        for field in ("share_id", "visibility", "owner_user_id", "auto_shared_with_projects"):
            self.assertIn(field, self.doc)
        for entry in domain_entries:
            note = entry["n_minus_1_old_server"]
            self.assertIn("deny_unknown_fields", note, entry["module"])
            self.assertIn("sender/version-gate", note, entry["module"])

        memory_otel_entry = next(e for e in domain_entries if e["module"] == "memory_otel")
        self.assertIn(
            "auto_shared_with_projects=false", memory_otel_entry["missing_field_default"]
        )
        self.assertNotIn("auto_export=false", memory_otel_entry["missing_field_default"])
        mem_doc_row = next(
            line for line in self.doc.splitlines() if line.startswith("| `memory_otel` |")
        )
        self.assertIn("auto_shared_with_projects = false", mem_doc_row)
        self.assertNotIn("auto_export = false", mem_doc_row)

        for helper in self.rpc["n_minus_1_placement_table"]["transport_helpers"]:
            self.assertTrue(helper.get("n_minus_1_old_client"), helper["module"])
            self.assertTrue(helper.get("missing_field_default"), helper["module"])
            note = helper["n_minus_1_old_server"]
            self.assertIn("deny_unknown_fields", note, helper["module"])
            self.assertIn("sender/version-gate", note, helper["module"])

        # Criterion 8: verify proposed fixture keys are placed in N-1 table and Markdown spec.
        placed_fields = {
            f
            for entry in domain_entries
            for f in entry["proposed_fields"]
        }
        transport_fields = {
            f
            for entry in self.rpc["n_minus_1_placement_table"]["transport_helpers"]
            for f in entry["proposed_fields"]
        }
        all_placed_fields = placed_fields | transport_fields

        ent = self.model["entities"]
        fixture_profile_fields = {
            k for p in ent["profiles"] for k in p.keys() if k != "label"
        }
        fixture_membership_fields = {"project_role", "device_confirmed"}
        self.assertTrue(
            fixture_membership_fields <= {k for m in ent["memberships"] for k in m.keys()}
        )
        fixture_agent_fields = {"parent_agent_id"}
        self.assertTrue(
            fixture_agent_fields <= {k for a in ent["agents"] for k in a.keys()}
        )
        fixture_run_fields = {"attempt", "device_id", "status", "started_at_ms", "ended_at_ms"}
        self.assertTrue(
            fixture_run_fields <= {k for r in ent["runs"] for k in r.keys()}
        )
        fixture_device_fields = {"device_id", "verification_state"}
        self.assertTrue(
            fixture_device_fields <= {k for d in ent["devices"] for k in d.keys()}
        )
        fixture_session_fields = {"initial_visibility", "current_visibility"}
        self.assertTrue(
            fixture_session_fields <= {k for s in ent["sessions"] for k in s.keys()}
        )
        fixture_share_fields = {k for s in ent["share_objects"] for k in s.keys()}
        fixture_project_fields = {
            "allowed_roots",
            "rules_version",
            "rules_sha256",
            "device_bindings",
            "membership_revision",
        }
        for proj in ent["projects"]:
            for key in ("allowed_roots", "device_bindings", "membership_revision"):
                self.assertIn(key, proj)
            for key in ("rules_version", "rules_sha256"):
                self.assertIn(key, proj["rules"])

        fixture_delegation_fields = {
            "project_attribution_status",
            "delegated_from_run_id",
            "assigned_agent_id",
        }
        self.assertTrue(
            fixture_delegation_fields <= {k for t in ent["tasks"] for k in t.keys()}
        )

        scn_by_id = {s["scenario_id"]: s for s in self.rpc["rpc_scenarios"]}
        scn12 = scn_by_id["build_rollback_a_to_b_to_a_does_not_resurrect_access"]
        scn12_fields = set(scn12["request"]["params"].keys()) | {
            k
            for k in scn12["response"]["result"].keys()
            if k in {"active_generation_id", "generation_epoch", "permission_revision", "revocation_epoch"}
        }
        msg_author_fields = {"author_subject_id", "author_agent_id"}
        self.assertTrue(msg_author_fields <= {k for m in ent["messages"] for k in m.keys()})
        self.assertIn(
            "author_subject_id",
            scn_by_id["spoofed_actor_role_and_author_rejected"]["request"]["params"],
        )
        tool_result_new_fields = {"result_ref", "result_ref_scope", "llm_inject_policy"}
        self.assertTrue(
            tool_result_new_fields <= {k for r in ent["tool_results"] for k in r.keys()}
        )
        self.assertIn(
            "result_ref",
            scn_by_id["result_only_member_before_revoke"]["request"]["params"],
        )
        artifact_provenance_fields = {
            "source_session_id",
            "source_task_id",
            "source_run_id",
            "source_call_id",
            "source_result_id",
        }
        self.assertTrue(
            artifact_provenance_fields <= {k for a in ent["artifacts"] for k in a.keys()}
        )

        self.assertIn("owner_user_id", modules_by_name["task_handoff"])
        self.assertTrue(msg_author_fields <= modules_by_name["task_handoff"])
        self.assertTrue({"result_ref", "result_ref_scope"} <= modules_by_name["task_handoff"])
        self.assertTrue(artifact_provenance_fields <= modules_by_name["task_handoff"])
        self.assertTrue(fixture_agent_fields <= modules_by_name["task_handoff"])
        self.assertTrue(fixture_run_fields <= modules_by_name["task_handoff"])
        self.assertTrue(fixture_session_fields <= modules_by_name["task_handoff"])
        self.assertTrue(fixture_membership_fields <= modules_by_name["policy"])
        self.assertIn("source_session_permission_revision", modules_by_name["policy"])
        self.assertTrue(fixture_device_fields <= modules_by_name["mesh_ops"])
        self.assertTrue(
            {
                "subject_binding",
                "subject_id",
                "storage_isolation",
                "default_session_visibility",
                "default_project_id",
            }
            <= modules_by_name["vault_ipc"]
        )
        self.assertNotIn("active_build_id", modules_by_name["vault_ipc"])
        self.assertNotIn("build_epoch", modules_by_name["vault_ipc"])
        self.assertIn("stop_scope", modules_by_name["governor"])
        self.assertNotIn("scope", modules_by_name["governor"])
        self.assertTrue(
            {
                "active_generation_id",
                "generation_id",
                "generation_epoch",
                "expected_generation_id",
                "expected_epoch",
                "target_generation_id",
            }
            <= modules_by_name["mesh_ops"]
        )
        self.assertTrue(
            {"llm_inject_policy", "stderr_visibility"} <= modules_by_name["capability"]
        )
        self.assertTrue(
            {"params_schema_version", "expected_generation_id", "expected_epoch", "target_generation_id"}
            <= transport_fields
        )

        for required_field in (
            fixture_profile_fields
            | fixture_membership_fields
            | fixture_agent_fields
            | fixture_run_fields
            | fixture_device_fields
            | fixture_session_fields
            | fixture_share_fields
            | fixture_project_fields
            | fixture_delegation_fields
            | msg_author_fields
            | tool_result_new_fields
            | artifact_provenance_fields
            | {"stderr_visibility", "subject_binding"}
        ):
            self.assertIn(required_field, placed_fields, required_field)
            self.assertIn(required_field, self.doc, required_field)
        for required_field in scn12_fields:
            self.assertIn(required_field, all_placed_fields, required_field)
            self.assertIn(required_field, self.doc, required_field)

        # Open decisions D-01..D-10 unique, pending joint review, and present in Markdown spec.
        decisions = self.rpc["open_decisions_for_issue_35"]
        decision_ids = [d["decision_id"] for d in decisions]
        self.assertEqual(len(decision_ids), len(set(decision_ids)))
        self.assertGreaterEqual(len(decision_ids), 10)
        for d in decisions:
            self.assertEqual(d["status"], "pending_joint_review")
            self.assertIn(d["decision_id"], self.doc)

        # Required IDs, UI screens, cross-links, and review markers in doc.
        for token in (
            "user_id",
            "profile_id",
            "(project_id, subject_id, revision)",
            "project_id",
            "session_id",
            "message_id",
            "task_id",
            "parent_task_id",
            "agent_id",
            "run_id",
            "call_id",
            "result_id",
            "Создать проект",
            "Состав проекта и доступ",
            "Профили",
            "Связи агентов",
            "needs:joint-review",
            "#35",
            "#34",
            "#38",
            "#39",
            "#88",
            "#89",
            "#90",
            "#91",
            "ownership_model.json",
            "ownership_access_matrix.json",
            "ownership_rpc_and_lifecycle.json",
            "test_session_ownership.py",
        ):
            self.assertIn(token, self.doc, f"Missing required term {token!r} in session-ownership.md")


if __name__ == "__main__":
    unittest.main()
