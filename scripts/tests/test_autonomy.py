"""Unit tests for #101 autonomy spec, fixtures, Rust contract alignment, and ADR-0010 math."""
from __future__ import annotations

import json
import pathlib
import re
import statistics
import unittest
from urllib.parse import unquote, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "architecture" / "autonomous-operation.md"
DOCS_README = ROOT / "docs" / "README.md"
POLICY_FIXTURE = ROOT / "fixtures" / "epic32" / "autonomy_plan_and_policy.json"
EXEC_FIXTURE = ROOT / "fixtures" / "epic32" / "autonomy_execution_and_ui.json"
METHODS_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs"
RPC_MOD_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "mod.rs"
RPC_DTOS_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "dtos.rs"
WIRE_SHAPE_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "wire_shape.rs"
POLICY_RS = ROOT / "crates" / "guanxi-contract" / "src" / "policy.rs"
VAULT_MOD_RS = ROOT / "crates" / "guanxi-contract" / "src" / "vault_ipc" / "mod.rs"
TASK_RS = ROOT / "crates" / "guanxi-contract" / "src" / "task_handoff.rs"
GOV_RS = ROOT / "crates" / "guanxi-contract" / "src" / "governor.rs"
MOCK_POLICY_RS = ROOT / "crates" / "guanxid" / "src" / "engine" / "policy.rs"
MOCK_VAULT_RS = ROOT / "crates" / "guanxid" / "src" / "engine" / "vault.rs"
MOCK_MOD_RS = ROOT / "crates" / "guanxid" / "src" / "engine" / "mod.rs"
MOCK_MESH_AGUI_RS = ROOT / "crates" / "guanxid" / "src" / "engine" / "mesh_agui.rs"
MOCK_MEMORY_RS = ROOT / "crates" / "guanxid" / "src" / "engine" / "memory.rs"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _parse_rpc_methods() -> dict[str, bool]:
    text = METHODS_RS.read_text(encoding="utf-8")
    m = re.search(r"define_rpc_methods!\s*\{(.*?)\n\}", text, re.DOTALL)
    if m is None:
        raise AssertionError("define_rpc_methods! block not found in methods.rs")
    methods: dict[str, bool] = {}
    pat = re.compile(r'^\s*[A-Za-z0-9]+\s*=>\s*\("([^"]+)",\s*read_only:\s*(true|false)\),?\s*$')
    for line in m.group(1).splitlines():
        lm = pat.match(line)
        if lm:
            methods[lm.group(1)] = lm.group(2) == "true"
    return methods


_BASELINE_V0_9_ERROR_CODES: dict[str, int] = {
    "PARSE_ERROR": -32700,
    "INVALID_REQUEST": -32600,
    "METHOD_NOT_FOUND": -32601,
    "INVALID_PARAMS": -32602,
    "INTERNAL_ERROR": -32603,
    "POLICY_DENIED": -32001,
    "GOVERNOR_PAUSED": -32002,
    "FENCING_CONFLICT": -32003,
    "INVALID_VAULT_REF": -32004,
    "BANK_CARD_DENY": -32005,
    "NOT_FOUND": -32006,
    "CAPACITY_LIMIT_EXCEEDED": -32007,
}
_OPT_IN_REPLAY_ERROR: tuple[str, int, str] = ("IDEMPOTENCY_CONFLICT", -32008, "rpc_replay_v1")


def _parse_rpc_error_codes() -> dict[str, int]:
    text = RPC_MOD_RS.read_text(encoding="utf-8")
    pat = re.compile(r"pub\s+const\s+([A-Z0-9_]+)\s*:\s*Self\s*=\s*Self\(\s*(-?\d+)\s*\)\s*;")
    errors: dict[str, int] = {}
    code_to_name: dict[int, str] = {}
    for raw_line in text.splitlines():
        if raw_line.lstrip().startswith("//"):
            continue
        for name, raw_code in pat.findall(raw_line):
            code = int(raw_code)
            if name in errors:
                raise AssertionError(f"duplicate RPC error code name in rpc/mod.rs: {name}")
            if code in code_to_name:
                raise AssertionError(
                    f"duplicate RPC error code value {code} in rpc/mod.rs: "
                    f"{code_to_name[code]} and {name}"
                )
            errors[name] = code
            code_to_name[code] = name
    return errors


def _parse_enum_wire_values(path: pathlib.Path, enum_name: str, style: str) -> set[str]:
    text = path.read_text(encoding="utf-8")
    m = re.search(rf"pub enum {enum_name}\s*\{{(.*?)\n\}}", text, re.DOTALL)
    if m is None:
        raise AssertionError(f"enum {enum_name} not found in {path}")
    values: set[str] = set()
    pending_rename: str | None = None
    for raw_line in m.group(1).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        rm = re.search(r'rename\s*=\s*"([^"]+)"', line)
        if rm:
            pending_rename = rm.group(1)
            continue
        if line.startswith("#["):
            continue
        vm = re.match(r"^([A-Za-z0-9]+)(?:\s*=\s*\d+)?\s*,?$", line)
        if vm:
            ident = vm.group(1)
            if pending_rename is not None:
                values.add(pending_rename)
                pending_rename = None
            elif style == "identity":
                values.add(ident)
            elif style == "snake_case":
                values.add(_camel_to_snake(ident))
            else:
                raise AssertionError(f"unsupported style: {style}")
    return values


def _effective_taint(web_tainted: bool, taint_level: str) -> str:
    if taint_level == "untrusted_external":
        return "untrusted_external"
    if taint_level == "untrusted_web":
        return "untrusted_web"
    return "untrusted_web" if web_tainted else "clean_user_intent"


def _is_non_root_posix_path(path: str) -> bool:
    if not path or not path.startswith("/") or "\\" in path:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return False
    segs = path.split("/")
    return all(seg not in (".", "..") for seg in segs) and any(seg for seg in segs)


def _is_within_allowed(target: str, base: str) -> bool:
    if not _is_non_root_posix_path(target) or not _is_non_root_posix_path(base):
        return False
    t_segs = [s for s in target.split("/") if s]
    b_segs = [s for s in base.split("/") if s]
    return len(t_segs) >= len(b_segs) and t_segs[: len(b_segs)] == b_segs


def _paths_or_targets_overlap(a: str, b: str) -> bool:
    if a.startswith("/") and b.startswith("/"):
        return _is_within_allowed(a, b) or _is_within_allowed(b, a)
    if a.startswith("https://") and b.startswith("https://"):
        pa, pb = urlsplit(a), urlsplit(b)
        if (pa.scheme, pa.netloc) != (pb.scheme, pb.netloc):
            return False
        path_a = pa.path or "/"
        path_b = pb.path or "/"
        if path_a == "/" or path_b == "/":
            return True
        return _is_within_allowed(path_a, path_b) or _is_within_allowed(path_b, path_a)
    return a == b


def _sets_overlap(left: list[str], right: list[str]) -> bool:
    return any(_paths_or_targets_overlap(a, b) for a in left for b in right)


def _branches_are_independent(branch_a: dict, branch_b: dict) -> bool:
    if branch_a["grant_id"] == branch_b["grant_id"]:
        return False
    steps_a = {s["step_id"] for s in branch_a.get("steps", ())}
    steps_b = {s["step_id"] for s in branch_b.get("steps", ())}
    if any(d in steps_a for s in branch_b.get("steps", ()) for d in s.get("depends_on", ())):
        return False
    if any(d in steps_b for s in branch_a.get("steps", ()) for d in s.get("depends_on", ())):
        return False
    pairs = (
        (branch_a["data_refs"], branch_b["data_refs"]),
        (branch_a["data_refs"], branch_b["mutated_targets"]),
        (branch_a["mutated_targets"], branch_b["data_refs"]),
        (branch_a["mutated_targets"], branch_b["mutated_targets"]),
    )
    return not any(_sets_overlap(left, right) for left, right in pairs)


def _evaluate_v0_9_mock(case: dict) -> tuple[str, str]:
    """Reference mirror of crates/guanxid/src/engine/policy.rs decision order."""
    if case["sensitivity_class"] == "bank_card":
        return ("deny", "BANK_CARD_DENY")
    eff = _effective_taint(case["web_tainted"], case["taint_level"])
    trust = case["required_trust"]
    cls = case["action_class"]
    egress = case["egress_zone"]
    wt = case["worktree_path"]
    target = case["canonical_target_path"] or case["target_resource"]
    if eff != "clean_user_intent":
        if case["vault_refs"]:
            return ("deny", "WEB_TAINT_DENIED")
        if trust in ("L0", "L1") and egress == "zero_egress":
            if cls == "read_only":
                return ("allow", "WEB_TAINT_READ_ONLY_ALLOW")
            if cls == "draft_local" and wt and _is_within_allowed(target, wt):
                return ("allow", "WEB_TAINT_READ_ONLY_ALLOW")
        if trust == "L2" and cls == "reversible_worktree" and egress == "zero_egress":
            if wt and _is_within_allowed(target, wt):
                return ("allow", "WEB_TAINT_L2_WORKTREE_ALLOW")
        return ("deny", "WEB_TAINT_DENIED")
    if trust == "L4" or cls == "critical_biometric":
        return ("require_sec_ui_approval", "L4_REQUIRES_SECUI")
    return ("allow", "MOCK_ALLOW")


_VALID_TRUST_LEVELS = ("L0", "L1", "L2", "L3", "L4")
_VALID_ACTION_CLASSES = (
    "read_only",
    "draft_local",
    "reversible_worktree",
    "external_write",
    "critical_biometric",
    "browser_input",
)
_VALID_EGRESS_ZONES = (
    "zero_egress",
    "local_only",
    "secret_vault",
    "allowlisted_external",
    "public_web",
)
_VALID_TAINT_LEVELS = (
    "clean_user_intent",
    "untrusted_web",
    "untrusted_external",
)
_VALID_SENSITIVITY_CLASSES = (
    "secret_credential",
    "bank_card",
    "gov_id_document",
    "tax_id",
    "social_insurance_id",
    "financial_account",
    "personal_pii",
    "auth_otp_2fa",
)
_HARD_DENY_BINDING_KEYS = (
    "canonical_https_origin",
    "binding_version_match",
    "n_minus_1_constraints_present",
    "within_per_call_and_cumulative_budget",
    "peer_scope_owner_local_only",
    "not_revoked",
)
_REAPPROVAL_BINDING_KEYS = (
    "allowed_class_match",
    "allowed_method_match",
    "path_prefix_segment_match",
    "not_expired",
    "policy_sha256_match",
)
_ALL_REQUIRED_BINDING_KEYS = _HARD_DENY_BINDING_KEYS + _REAPPROVAL_BINDING_KEYS
_KNOWN_RECOVERY_DELIVERY_STATES = ("not_sent", "ready_to_send", "maybe_sent", "acked")
_REQUIRED_RECOVERY_TRUE_BOOLS = (
    "profile_matches_card",
    "remaining_ttl_proven",
    "data_version_current",
    "permission_revision_current",
    "fencing_epoch_current",
    "rules_sha256_current",
    "budget_ok",
    "binding_full_check_ok",
    "pause_epoch_current",
    "maybe_sent_marker_committed",
)
_REQUIRED_RECOVERY_FALSE_BOOLS = (
    "emergency_block",
    "revoked",
)
_PRE_SEND_RECHECK_BOOLS = (
    "rules_sha256_current",
    "budget_ok",
    "binding_full_check_ok",
    "pause_epoch_current",
)
_REQUIRED_RECOVERY_RECHECK_BOOLS = _PRE_SEND_RECHECK_BOOLS + ("maybe_sent_marker_committed",)


def _is_strict_bool(value: object) -> bool:
    return type(value) is bool


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _hold_indeterminate(reason: str) -> dict:
    return {
        "sends": 0,
        "reason": reason,
        "safe_to_retry_after_recheck": False,
        "reconcile_first": True,
        "reserve_action": "hold_until_reconciled",
    }


def _evaluate_s1_policy(case: dict, binding_override: dict | None = None) -> str:
    """Reference S1 autonomy policy per ADR-0004 and ADR-0009 (strict fail-closed)."""
    if not isinstance(case, dict):
        return "deny"
    if binding_override is not None and not isinstance(binding_override, dict):
        return "deny"

    if case.get("isolation_available") is not True:
        return "deny"

    if "sensitivity_class" not in case:
        return "deny"
    sens = case.get("sensitivity_class")
    if sens is not None and (not isinstance(sens, str) or sens not in _VALID_SENSITIVITY_CLASSES):
        return "deny"
    if sens == "bank_card":
        return "deny"

    web_tainted = case.get("web_tainted")
    taint_level = case.get("taint_level")
    if not _is_strict_bool(web_tainted):
        return "deny"
    if not isinstance(taint_level, str) or taint_level not in _VALID_TAINT_LEVELS:
        return "deny"
    eff = _effective_taint(web_tainted, taint_level)

    trust = case.get("required_trust")
    cls = case.get("action_class")
    egress = case.get("egress_zone")
    if not isinstance(trust, str) or trust not in _VALID_TRUST_LEVELS:
        return "deny"
    if not isinstance(cls, str) or cls not in _VALID_ACTION_CLASSES:
        return "deny"
    if not isinstance(egress, str) or egress not in _VALID_EGRESS_ZONES:
        return "deny"

    vault_refs = case.get("vault_refs")
    if not isinstance(vault_refs, list) or any(not isinstance(r, str) for r in vault_refs):
        return "deny"

    wt = case.get("worktree_path")
    if wt is not None and not isinstance(wt, str):
        return "deny"
    canon_target = case.get("canonical_target_path")
    if canon_target is not None and (not isinstance(canon_target, str) or not canon_target):
        return "deny"
    raw_target = case.get("target_resource")
    if not isinstance(raw_target, str) or not raw_target:
        return "deny"

    budget_ok = case.get("budget_ok")
    if not _is_strict_bool(budget_ok) or not budget_ok:
        return "deny"

    if eff != "clean_user_intent":
        if vault_refs or egress != "zero_egress":
            return "deny"
        if trust in ("L3", "L4") or sens in ("bank_card", "gov_id_document"):
            return "deny"
    elif trust == "L4" or cls == "critical_biometric":
        return "require_sec_ui_approval"
    elif trust == "L3":
        has_concrete_approval = case.get("has_concrete_l3_approval")
        binding_ok = case.get("binding_ok")
        idempotent_ok = case.get("idempotent_retry_confirmed")
        if (
            not _is_strict_bool(has_concrete_approval)
            or not _is_strict_bool(binding_ok)
            or not _is_strict_bool(idempotent_ok)
        ):
            return "deny"

        if binding_ok is True:
            raw_checks = case.get("binding_checks")
            if not isinstance(raw_checks, dict):
                return "deny"
            checks = dict(raw_checks)
            if binding_override is not None:
                checks.update(binding_override)

            # Every mandatory binding constraint must be present and strictly bool (ADR-0009 N-1).
            for k in _ALL_REQUIRED_BINDING_KEYS:
                if k not in checks or not _is_strict_bool(checks[k]):
                    return "deny"
            for k, v in checks.items():
                if not isinstance(k, str) or not _is_strict_bool(v):
                    return "deny"
                if k not in _ALL_REQUIRED_BINDING_KEYS and v is not True:
                    return "deny"

            if any(checks[k] is not True for k in _HARD_DENY_BINDING_KEYS):
                return "deny"
            if any(checks[k] is not True for k in _REAPPROVAL_BINDING_KEYS):
                return "require_sec_ui_approval"
            if egress != "allowlisted_external":
                return "deny"
            if has_concrete_approval is True and idempotent_ok is True:
                return "allow"
        elif "binding_checks" in case:
            raw_checks = case.get("binding_checks")
            if not isinstance(raw_checks, dict):
                return "deny"
            for k in _HARD_DENY_BINDING_KEYS:
                if k in raw_checks and raw_checks[k] is not True:
                    return "deny"

        return "require_sec_ui_approval"

    # Shared L0-L2 default-deny guard (clean and tainted); wide autonomy never relaxes it.
    read_only_egress = ("zero_egress",) if eff != "clean_user_intent" else ("zero_egress", "local_only")
    if not vault_refs and isinstance(canon_target, str):
        if (
            trust in ("L0", "L1")
            and cls == "read_only"
            and egress in read_only_egress
            and _is_non_root_posix_path(canon_target)
            and (wt is None or _is_within_allowed(canon_target, wt))
        ):
            return "allow"
        if (
            trust in ("L0", "L1")
            and cls == "draft_local"
            and egress == "zero_egress"
            and wt
            and _is_within_allowed(canon_target, wt)
        ):
            return "allow"
        if (
            trust == "L2"
            and cls == "reversible_worktree"
            and egress == "zero_egress"
            and wt
            and _is_within_allowed(canon_target, wt)
        ):
            return "allow"

    return "deny"


def _evaluate_cedar_s1(cedar_case: dict) -> dict:
    if cedar_case["diagnostics_errors"] or not cedar_case["required_facts_present"]:
        return {
            "s1_reason": "policy_error",
            "effects_executed": 0,
            "counts_as_timely_decision": False,
            "auto_policy_edit": False,
            "reconnect_visible_reason": True,
        }
    if cedar_case["cedar_decision"] == "Deny":
        det = cedar_case.get("determining_policies")
        if not isinstance(det, list):
            raise AssertionError(f"missing determining_policies list in {cedar_case['id']}")
        reason = "no_permission" if len(det) == 0 else "explicit_deny"
        return {
            "s1_reason": reason,
            "effects_executed": 0,
            "counts_as_timely_decision": True,
            "auto_policy_edit": False,
            "reconnect_visible_reason": True,
        }
    raise AssertionError(f"unexpected clean Allow test case: {cedar_case['id']}")


def _nearest_rank_percentile(values: list[float], p_num: int, p_den: int) -> float:
    if not values:
        raise ValueError("empty sample cannot satisfy percentile threshold")
    ordered = sorted(values)
    # Exact integer ceiling for ceil(p * N) with 1-based indexing (no binary float drift).
    rank = (p_num * len(ordered) + p_den - 1) // p_den
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


def _wilson_95_upper_zero_errors(n: int) -> float:
    z = statistics.NormalDist().inv_cdf(0.975)
    z2 = z * z
    return z2 / (n + z2)


def _simulate_quiet_branch_run(
    scenario: dict,
    *,
    pending_submissions: tuple[dict, ...] | None = None,
    operator_present: bool = False,
) -> dict:
    branches = scenario["branches"]
    branch_a, branch_b = branches[0], branches[1]
    can_b_run = _branches_are_independent(branch_a, branch_b)
    notification_mode = scenario.get("notification_mode", "quiet")
    os_dialogs_disabled = bool(scenario.get("os_dialogs_disabled", False))

    cards: dict[tuple[str, str, str, str], dict] = {}
    duplicate_cards = 0
    duplicate_cards_suppressed = 0
    task_llm_reserve_held = 0
    domain_call_reserve_held = 0
    open_tx = 0
    llm_calls_idle = 0
    popups = 0
    worker_released = False
    interactive_adapter_launched = False
    completed: list[str] = []
    waiting: list[str] = []

    def _enqueue_pending_card(task_id: str, step: dict) -> None:
        nonlocal duplicate_cards_suppressed, task_llm_reserve_held, domain_call_reserve_held
        nonlocal open_tx, popups, worker_released
        open_tx += 1
        try:
            key = (task_id, step["step_id"], step["action_sha256"], step["policy_revision"])
            if key not in cards:
                cards[key] = {"state": "pending"}
                task_llm_reserve_held += step["task_llm_reserve_usd_micros"]
                domain_call_reserve_held += step["domain_call_cost_usd_micros"]
                if notification_mode != "quiet":
                    popups += 1
            else:
                duplicate_cards_suppressed += 1
            if step["step_id"] not in waiting:
                waiting.append(step["step_id"])
            worker_released = True
        finally:
            open_tx -= 1

    for step in branch_a["steps"]:
        deps_ready = all(d in completed for d in step["depends_on"])
        if step["interactive"] and not operator_present:
            _enqueue_pending_card(branch_a["task_id"], step)
            continue
        if step["approval_ready"] and deps_ready:
            open_tx += 1
            try:
                if step["interactive"]:
                    interactive_adapter_launched = True
                completed.append(step["step_id"])
            finally:
                open_tx -= 1
        else:
            submissions = (
                pending_submissions
                if pending_submissions is not None
                else (step, step)
            )
            for sub in submissions:
                _enqueue_pending_card(branch_a["task_id"], sub)

    if can_b_run:
        for step in branch_b["steps"]:
            if step["interactive"] and not operator_present:
                continue
            if step["approval_ready"] and all(d in completed for d in step["depends_on"]):
                open_tx += 1
                try:
                    if step["interactive"]:
                        interactive_adapter_launched = True
                    completed.append(step["step_id"])
                finally:
                    open_tx -= 1

    runnable_steps = [
        step
        for step in branch_b["steps"]
        if can_b_run
        and not (step["interactive"] and not operator_present)
        and step["approval_ready"]
        and all(d in completed for d in step["depends_on"])
        and step["step_id"] not in completed
    ]
    ready_steps_remaining = len(runnable_steps)
    for _ in range(int(scenario.get("idle_ticks", 0))):
        if ready_steps_remaining > 0:
            llm_calls_idle += 1

    return {
        "can_b_run": can_b_run,
        "completed": completed,
        "waiting": waiting,
        "ready_steps_remaining": ready_steps_remaining,
        "cards_count": len(cards),
        "duplicate_cards": duplicate_cards,
        "duplicate_cards_suppressed": duplicate_cards_suppressed,
        "task_llm_reserve_held": task_llm_reserve_held,
        "domain_call_reserve_held": domain_call_reserve_held,
        "worker_released": worker_released,
        "llm_calls_idle": llm_calls_idle,
        "open_tx_idle": open_tx,
        "popups": popups,
        "interactive_adapter_launched": interactive_adapter_launched,
        "os_dialogs_disabled": os_dialogs_disabled,
    }


def _evaluate_recovery_case(case: dict) -> dict:
    """Reference recovery state guard (strict fail-closed; never re-sends acked or indeterminate)."""
    if not isinstance(case, dict):
        return _hold_indeterminate("invalid_input_state")

    if "blocked_target_unchanged" in case:
        if not _is_strict_bool(case["blocked_target_unchanged"]):
            return _hold_indeterminate("invalid_input_state")
        if case["blocked_target_unchanged"] is True:
            return {
                "sends": 0,
                "reason": "bypass_blocked",
                "blocked_as_bypass": True,
                "reconcile_first": False,
            }

    if "profile_matches_card" in case:
        if not _is_strict_bool(case["profile_matches_card"]):
            return _hold_indeterminate("invalid_input_state")
        if case["profile_matches_card"] is False:
            return {
                "sends": 0,
                "reason": "profile_mismatch",
                "clears_view_and_subscriptions": True,
                "new_card_required": True,
                "reconcile_first": False,
            }

    if "delivery_state" in case:
        ds = case["delivery_state"]
        if not isinstance(ds, str) or ds not in _KNOWN_RECOVERY_DELIVERY_STATES:
            return _hold_indeterminate("unknown_delivery_state")
        if ds == "not_sent" and "maybe_sent_marker_committed" in case:
            marker = case["maybe_sent_marker_committed"]
            if not _is_strict_bool(marker) or marker is True:
                return _hold_indeterminate("invalid_input_state")
        if ds == "maybe_sent":
            out = {
                "sends": 0,
                "reason": "maybe_sent_reconcile_first",
                "safe_to_retry_after_recheck": False,
                "reconcile_first": True,
                "reserve_action": "hold_until_reconciled",
            }
            revoked_val = case.get("revoked")
            revoked_bad_or_true = "revoked" in case and (
                not _is_strict_bool(revoked_val) or revoked_val is True
            )
            has_ts = "now_ms" in case or "expires_at_ms" in case
            ts_bad_or_expired = False
            if has_ts:
                now_v, exp_v = case.get("now_ms"), case.get("expires_at_ms")
                if not (_is_strict_int(now_v) and _is_strict_int(exp_v)):
                    ts_bad_or_expired = True
                elif now_v >= exp_v:
                    ts_bad_or_expired = True
            if revoked_bad_or_true or ts_bad_or_expired:
                out["new_card_required"] = True
            return out
        if ds == "acked":
            out = {
                "sends": 0,
                "reason": "already_acked_no_repeat",
                "safe_to_retry_after_recheck": False,
                "reconcile_first": False,
                "new_card_required": False,
                "reserve_action": "already_settled_no_double_charge",
            }
            if case.get("emergency_block") is True:
                out["clears_emergency_block"] = False
                out["auto_resume_tasks"] = False
            return out

    if "emergency_block" in case:
        if not _is_strict_bool(case["emergency_block"]):
            return _hold_indeterminate("invalid_input_state")
        if case["emergency_block"] is True:
            return {
                "sends": 0,
                "reason": "emergency_block_active",
                "clears_emergency_block": False,
                "auto_resume_tasks": False,
                "reconcile_first": False,
            }

    if "revoked" in case:
        if not _is_strict_bool(case["revoked"]):
            return _hold_indeterminate("invalid_input_state")
        if case["revoked"] is True:
            return {
                "sends": 0,
                "reason": "revoked",
                "new_card_required": True,
                "reserve_action": "release_if_not_sent_else_hold",
                "reconcile_first": False,
            }

    if "now_ms" in case or "expires_at_ms" in case:
        if not ("now_ms" in case and "expires_at_ms" in case):
            return _hold_indeterminate("invalid_input_state")
        now_ms, exp_ms = case["now_ms"], case["expires_at_ms"]
        if not (_is_strict_int(now_ms) and _is_strict_int(exp_ms)) or now_ms < 0 or exp_ms <= 0:
            return _hold_indeterminate("invalid_input_state")
        if now_ms >= exp_ms:
            return {
                "sends": 0,
                "reason": "deadline_expired",
                "new_card_required": True,
                "reserve_action": "release_if_not_sent",
                "reconcile_first": False,
            }

    if "remaining_ttl_proven" in case:
        if not _is_strict_bool(case["remaining_ttl_proven"]):
            return _hold_indeterminate("invalid_input_state")
        if case["remaining_ttl_proven"] is False:
            return {
                "sends": 0,
                "reason": "unproven_remaining_ttl",
                "paused_privileged_work": True,
                "new_card_required": False,
                "reserve_action": "hold_until_clock_verified",
                "reconcile_first": False,
            }

    if "card_action_sha256" in case or "current_action_sha256" in case:
        card_sha = case.get("card_action_sha256")
        curr_sha = case.get("current_action_sha256")
        if not (_is_valid_sha256_hex(card_sha) and _is_valid_sha256_hex(curr_sha)):
            return _hold_indeterminate("invalid_input_state")
        if card_sha != curr_sha:
            return {
                "sends": 0,
                "reason": "action_sha256_mismatch",
                "new_card_required": True,
                "reserve_action": "hold_or_release_pre_send",
                "reconcile_first": False,
            }

    if "data_version_current" in case:
        if not _is_strict_bool(case["data_version_current"]):
            return _hold_indeterminate("invalid_input_state")
        if case["data_version_current"] is False:
            return {
                "sends": 0,
                "reason": "stale_data_version",
                "new_card_required": True,
                "reserve_action": "hold_or_release_pre_send",
                "reconcile_first": False,
            }

    if "permission_revision_current" in case or "fencing_epoch_current" in case:
        perm_ok = case.get("permission_revision_current")
        fence_ok = case.get("fencing_epoch_current")
        if ("permission_revision_current" in case and not _is_strict_bool(perm_ok)) or (
            "fencing_epoch_current" in case and not _is_strict_bool(fence_ok)
        ):
            return _hold_indeterminate("invalid_input_state")
        if perm_ok is False or fence_ok is False:
            return {
                "sends": 0,
                "reason": "stale_revision_or_epoch",
                "new_card_required": True,
                "reserve_action": "release_if_not_sent_else_hold",
                "reconcile_first": False,
            }

    for k in _PRE_SEND_RECHECK_BOOLS:
        if k in case:
            if not _is_strict_bool(case[k]):
                return _hold_indeterminate("invalid_input_state")
            if case[k] is False:
                return {
                    "sends": 0,
                    "reason": "recheck_failed",
                    "new_card_required": True,
                    "reserve_action": "hold_or_release_pre_send",
                    "reconcile_first": False,
                }

    if case.get("delivery_state") == "not_sent":
        return {
            "sends": 0,
            "reason": "not_sent_safe_retry",
            "safe_to_retry_after_recheck": True,
            "reconcile_first": False,
            "reserve_action": "reverify_with_existing_reserve",
        }

    # Strict send gate: every mandatory field must be explicitly present, typed, and valid.
    if case.get("delivery_state") != "ready_to_send":
        return _hold_indeterminate("unknown_delivery_state")
    for k in _REQUIRED_RECOVERY_FALSE_BOOLS:
        if k not in case or not _is_strict_bool(case[k]):
            return _hold_indeterminate("invalid_input_state")
        if case[k] is not False:
            return _hold_indeterminate("invalid_input_state")
    if "now_ms" not in case or "expires_at_ms" not in case:
        return _hold_indeterminate("invalid_input_state")
    if "card_action_sha256" not in case or "current_action_sha256" not in case:
        return _hold_indeterminate("invalid_input_state")
    for k in _REQUIRED_RECOVERY_TRUE_BOOLS:
        if k not in case or not _is_strict_bool(case[k]):
            return _hold_indeterminate("invalid_input_state")
    for k in _REQUIRED_RECOVERY_RECHECK_BOOLS:
        if case[k] is False:
            return {
                "sends": 0,
                "reason": "recheck_failed",
                "new_card_required": True,
                "reserve_action": "hold_or_release_pre_send",
                "reconcile_first": False,
            }
    if all(case[k] is True for k in _REQUIRED_RECOVERY_TRUE_BOOLS):
        return {
            "sends": 1,
            "reason": "reverified_send_once",
            "new_card_required": False,
            "reconcile_first": False,
        }
    return _hold_indeterminate("invalid_input_state")


class TestAutonomySpecAndFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy_fx = _load_json(POLICY_FIXTURE)
        cls.exec_fx = _load_json(EXEC_FIXTURE)
        cls.doc_text = DOC_PATH.read_text(encoding="utf-8")
        cls.readme_text = DOCS_README.read_text(encoding="utf-8")
        cls.real_methods = _parse_rpc_methods()
        cls.real_errors = _parse_rpc_error_codes()

    def test_rpc_reconciliation_matches_methods_rs_and_error_codes(self) -> None:
        self.assertEqual(len(self.real_methods), 21)
        self.assertEqual(sum(1 for ro in self.real_methods.values() if ro), 7)
        self.assertEqual(sum(1 for ro in self.real_methods.values() if not ro), 14)

        reconciled = self.exec_fx["rpc_reconciliation"]["v0_9_methods"]
        self.assertEqual(len(reconciled), 21)
        fx_map = {item["wire"]: item["read_only"] for item in reconciled}
        self.assertEqual(fx_map, self.real_methods)

        proposed = self.exec_fx["rpc_reconciliation"]["proposed_methods"]
        self.assertGreaterEqual(len(proposed), 6)
        for item in proposed:
            self.assertFalse(item["in_v0_9"])
            self.assertNotIn(item["wire"], self.real_methods)

        opt_in_name, opt_in_code, opt_in_gate = _OPT_IN_REPLAY_ERROR
        has_opt_in_name = opt_in_name in self.real_errors
        has_opt_in_code = opt_in_code in self.real_errors.values()
        # Allow -32008 only as the exact opt-in IDEMPOTENCY_CONFLICT constant for rpc_replay_v1;
        # keep pure baseline v0.9.0 valid when absent, and reject any alias, mismatch, or extra code.
        self.assertEqual(has_opt_in_name, has_opt_in_code)
        if has_opt_in_name:
            self.assertEqual(self.real_errors[opt_in_name], opt_in_code)
            self.assertEqual(
                [name for name, code in self.real_errors.items() if code == opt_in_code],
                [opt_in_name],
            )
            expected_errors = {**_BASELINE_V0_9_ERROR_CODES, opt_in_name: opt_in_code}
        else:
            expected_errors = _BASELINE_V0_9_ERROR_CODES
        self.assertEqual(self.real_errors, expected_errors)
        self.assertEqual(self.real_errors["POLICY_DENIED"], -32001)
        self.assertEqual(self.real_errors["NOT_FOUND"], -32006)
        self.assertEqual(self.real_errors["METHOD_NOT_FOUND"], -32601)

        seen_proposed_names: set[str] = set()
        seen_proposed_codes: set[int] = set()
        seen_proposed_pairs: set[tuple[str, int]] = set()
        for err in self.exec_fx["rpc_reconciliation"]["proposed_error_codes"]:
            name = err["name"]
            code = err["code"]
            self.assertIs(type(code), int)
            self.assertIs(err["in_v0_9"], False)
            self.assertNotIn(name, seen_proposed_names)
            self.assertNotIn(code, seen_proposed_codes)
            seen_proposed_names.add(name)
            seen_proposed_codes.add(code)
            seen_proposed_pairs.add((name, code))

            self.assertEqual(
                name == opt_in_name,
                code == opt_in_code,
                f"opt-in error code name/number mismatch in fixture: {name}={code}",
            )
            name_in_rs = name in self.real_errors
            code_in_rs = code in self.real_errors.values()
            self.assertEqual(name_in_rs, code_in_rs, f"unpaired error code {name}={code}")
            if (name, code) == (opt_in_name, opt_in_code):
                self.assertEqual(err.get("client_version_gate"), opt_in_gate)
                self.assertIs(err.get("v0_9_retroactive_change"), False)
                if name_in_rs:
                    self.assertEqual(self.real_errors[name], code)
            else:
                self.assertFalse(name_in_rs, f"unexpected error name in rpc/mod.rs: {name}")
                self.assertFalse(code_in_rs, f"unexpected error code in rpc/mod.rs: {code}")
        if has_opt_in_name:
            self.assertIn((opt_in_name, opt_in_code), seen_proposed_pairs)

        for method_name in self.real_methods:
            self.assertIn(method_name, self.doc_text, f"missing method {method_name} in doc")

        # Check receipt oracle rules (#84).
        rx = self.exec_fx["rpc_reconciliation"]["receipt_check_examples"]
        self.assertEqual(rx["foreign_profile"]["error_code"], self.real_errors["NOT_FOUND"])
        self.assertEqual(rx["foreign_profile"]["receipt_state"], "absent")
        self.assertEqual(rx["revoked_rights_own_profile"]["error_code"], self.real_errors["POLICY_DENIED"])
        self.assertFalse(rx["revoked_rights_own_profile"]["include_receipt_state"])
        self.assertEqual(rx["v0_9_server_missing_method"]["error_code"], self.real_errors["METHOD_NOT_FOUND"])

    def test_v0_9_engine_caveats_verified_against_rust_sources(self) -> None:
        wire_text = WIRE_SHAPE_RS.read_text(encoding="utf-8")
        arm_match = re.search(
            r"pub fn validate_method_params_shape.*?match method \{(.*?)validate_no_params_shape\(params\)",
            wire_text,
            re.DOTALL,
        )
        self.assertIsNotNone(arm_match)
        self.assertIn("RpcMethod::GovernorResume", arm_match.group(1))

        mod_text = MOCK_MOD_RS.read_text(encoding="utf-8")
        self.assertIn("DEFAULT_MAX_AGUI_EVENTS: usize = 1_000;", mod_text)
        self.assertIn("DEFAULT_MAX_AGUI_EVENT_BYTES: usize = 16 * 1024 * 1024;", mod_text)

        mesh_text = MOCK_MESH_AGUI_RS.read_text(encoding="utf-8")
        submit_block = mesh_text.split("fn submit_panel_action", 1)[1].split("pub(crate) fn default_welcome_panel", 1)[0]
        self.assertIn("accepted: true", submit_block)
        self.assertNotIn("approval_id", submit_block)
        self.assertNotIn("action_sha256", submit_block)
        self.assertNotIn("operation_key", submit_block)

        mem_text = MOCK_MEMORY_RS.read_text(encoding="utf-8")
        confirm_block = mem_text.split("pub(crate) fn confirm_t2_with_budget", 1)[1].split("impl MemoryPort for MockEngine", 1)[0]
        self.assertIn('validate_identifier("confirmed_by", &req.confirmed_by', confirm_block)
        self.assertNotIn("IpcPeerIdentity", confirm_block)

        mock_pol_text = MOCK_POLICY_RS.read_text(encoding="utf-8")
        l4_branch = re.search(r"if envelope\.required_trust == TrustLevel::L4(.*?)L4_REQUIRES_SECUI", mock_pol_text, re.DOTALL)
        self.assertIsNotNone(l4_branch)
        self.assertIn("ActionClass::CriticalBiometric", l4_branch.group(1))
        self.assertNotIn("TrustLevel::L3", l4_branch.group(1))
        self.assertIn('"MOCK_ALLOW"', mock_pol_text)
        self.assertIn("let approval_seq = state.next_approval_seq;", mock_pol_text)
        self.assertIn("trust_level: TrustLevel::L4,", mock_pol_text)
        self.assertIn("return Ok(deny(\n                BANK_CARD_DENY,", mock_pol_text)

        vault_eng_text = MOCK_VAULT_RS.read_text(encoding="utf-8")
        self.assertIn("RpcErrorCode::BANK_CARD_DENY", vault_eng_text)
        self.assertIn("governor_paused_error()", vault_eng_text)
        self.assertIn('handle_id: format!("mock_handle_{seq}")', vault_eng_text)
        self.assertIn("state.next_handle_seq", vault_eng_text)
        self.assertIn("RpcErrorCode::BANK_CARD_DENY", mem_text)

        vault_mod_text = VAULT_MOD_RS.read_text(encoding="utf-8")
        binding_struct = vault_mod_text.split("pub struct DomainTrustBinding {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("binding_version", binding_struct)
        self.assertIn("pub max_budget: Option<BudgetEnvelope>,", binding_struct)
        self.assertIn("pub expires_at_ms: Option<u64>,", binding_struct)
        self.assertIn("pub policy_sha256: Option<String>,", binding_struct)
        self.assertIn('Empty `allowed_methods`, empty `path_prefixes`, and bare `"/"` remain valid', vault_mod_text)

        gov_text = GOV_RS.read_text(encoding="utf-8")
        pause_ack_struct = gov_text.split("pub struct PauseAck {", 1)[1].split("\n}", 1)[0]
        snap_struct = gov_text.split("pub struct ResourceSnapshot {", 1)[1].split("\n}", 1)[0]
        self.assertIn("pub phase_reached: GovernorPhase,", pause_ack_struct)
        self.assertNotIn("phase_reached", snap_struct)
        self.assertIn("pub governor_paused: bool,", snap_struct)

        dtos_text = RPC_DTOS_RS.read_text(encoding="utf-8")
        health_struct = dtos_text.split("pub struct HealthResponse {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("phase_reached", health_struct)
        self.assertIn("pub governor_paused: bool,", health_struct)

    def test_contract_enum_values_match_rust_sources(self) -> None:
        trust_levels = _parse_enum_wire_values(POLICY_RS, "TrustLevel", "identity")
        action_classes = _parse_enum_wire_values(POLICY_RS, "ActionClass", "snake_case")
        egress_zones = _parse_enum_wire_values(POLICY_RS, "EgressZone", "snake_case")
        taint_levels = _parse_enum_wire_values(POLICY_RS, "TaintLevel", "snake_case")
        policy_effects = _parse_enum_wire_values(POLICY_RS, "PolicyEffect", "snake_case")
        sens_classes = _parse_enum_wire_values(VAULT_MOD_RS, "DataSensitivityClass", "snake_case")
        task_states = _parse_enum_wire_values(TASK_RS, "TaskState", "snake_case")
        gov_phases = _parse_enum_wire_values(GOV_RS, "GovernorPhase", "snake_case")

        self.assertEqual(trust_levels, {"L0", "L1", "L2", "L3", "L4"})
        self.assertEqual(set(_VALID_TRUST_LEVELS), trust_levels)
        self.assertEqual(set(_VALID_ACTION_CLASSES), action_classes)
        self.assertEqual(set(_VALID_EGRESS_ZONES), egress_zones)
        self.assertEqual(set(_VALID_TAINT_LEVELS), taint_levels)
        self.assertEqual(set(_VALID_SENSITIVITY_CLASSES), sens_classes)
        self.assertIn("auth_otp_2fa", sens_classes)
        self.assertIn("paused_by_governor", task_states)
        self.assertEqual(gov_phases, {"gate", "os_throttle", "drain_and_unload"})

        for case in self.policy_fx["trust_taint_matrix"]:
            self.assertIn(case["required_trust"], trust_levels)
            self.assertIn(case["action_class"], action_classes)
            self.assertIn(case["egress_zone"], egress_zones)
            self.assertIn(case["taint_level"], taint_levels)
            self.assertIn(case["effective_taint"], taint_levels)
            self.assertIn(case["flow2_expected"], policy_effects)
            self.assertIn(case["v0_9_mock_effect"], policy_effects)
            self.assertIn(case["s1_expected"], policy_effects)
            if case["sensitivity_class"] is not None:
                self.assertIn(case["sensitivity_class"], sens_classes)

    def test_daily_plan_preflight_zero_effects_and_late_data_isolation(self) -> None:
        plan = self.policy_fx["daily_plan_example"]
        self.assertEqual(plan["expires_at_ms"] - plan["started_at_ms"], plan["duration_ms"])
        self.assertEqual(plan["duration_ms"], 86_400_000)
        self.assertEqual(plan["preflight_report"]["effects_executed"], 0)
        self.assertEqual(plan["preflight_report"]["llm_calls"], 0)
        self.assertEqual(plan["preflight_report"]["operation_keys_created"], 0)
        self.assertIn("cap.browser.interactive_login", plan["preflight_report"]["unavailable_adapters"])
        self.assertTrue(_SHA256_RE.match(plan["rules_sha256"]))
        self.assertTrue(_SHA256_RE.match(plan["policy_sha256"]))
        self.assertTrue(_SHA256_RE.match(plan["rar_authorization_detail_example"]["action_sha256"]))

        parent = plan["parent_budget"]
        sum_usd = sum(t["budget"]["max_usd_micros"] for t in plan["tasks"])
        sum_tok = sum(t["budget"]["max_tokens"] for t in plan["tasks"])
        sum_steps = sum(t["budget"]["max_steps"] for t in plan["tasks"])
        self.assertLessEqual(sum_usd, parent["max_usd_micros"])
        self.assertLessEqual(sum_tok, parent["max_tokens"])
        self.assertLessEqual(sum_steps, parent["max_steps"])

        for task in plan["tasks"]:
            for p in task["allowed_paths"]:
                self.assertTrue(_is_non_root_posix_path(p))

        for item in plan["late_untrusted_data_examples"]:
            self.assertFalse(item["mutates_approved_plan"])
            self.assertFalse(item["widens_permissions"])

        for src in plan["data_sources"]:
            if src.get("kind") == "vault_ref":
                self.assertTrue(src["ref"].startswith("vault://"))

    def test_trust_taint_matrix_mock_divergence_and_tofu_negatives(self) -> None:
        divergences = []
        for case in self.policy_fx["trust_taint_matrix"]:
            self.assertEqual(
                _effective_taint(case["web_tainted"], case["taint_level"]),
                case["effective_taint"],
                case["id"],
            )
            mock_eff, mock_reason = _evaluate_v0_9_mock(case)
            self.assertEqual(mock_eff, case["v0_9_mock_effect"], case["id"])
            self.assertEqual(mock_reason, case["v0_9_mock_reason"], case["id"])
            s1_eff = _evaluate_s1_policy(case)
            self.assertEqual(s1_eff, case["s1_expected"], case["id"])
            self.assertEqual(s1_eff, case["flow2_expected"], case["id"])
            if mock_eff != s1_eff:
                divergences.append(case["id"])

        self.assertIn("m12-clean-l3-unknown-mock-divergence", divergences)
        self.assertIn("m14-clean-l3-tofu-repeat-missing-idempotency", divergences)

        repeat_case = next(
            c for c in self.policy_fx["trust_taint_matrix"] if c["id"] == "m13-clean-l3-approved-tofu-repeat"
        )
        covered_keys: set[str] = set()
        for neg in self.policy_fx["tofu_binding_negative_cases"]:
            covered_keys.update(neg["overrides"].keys())
            actual = _evaluate_s1_policy(repeat_case, neg["overrides"])
            self.assertEqual(actual, neg["s1_expected"], neg["id"])
            self.assertNotEqual(actual, "allow", neg["id"])
        self.assertEqual(covered_keys, set(repeat_case["binding_checks"].keys()))
        self.assertEqual(set(_ALL_REQUIRED_BINDING_KEYS), set(repeat_case["binding_checks"].keys()))

        # Explicit strict negative tests for concrete L3 approval, missing constraints, and invalid types.
        self.assertEqual(_evaluate_s1_policy(repeat_case), "allow")
        for sneg in self.policy_fx["l3_strict_negative_cases"]:
            mutated = json.loads(json.dumps(repeat_case))
            for field in sneg.get("delete_fields", ()):
                mutated.pop(field, None)
            for key in sneg.get("delete_binding_keys", ()):
                mutated["binding_checks"].pop(key, None)
            if "set_fields" in sneg:
                mutated.update(sneg["set_fields"])
            actual = _evaluate_s1_policy(mutated, sneg.get("binding_overrides"))
            self.assertEqual(actual, sneg["s1_expected"], sneg["id"])
            self.assertNotEqual(actual, "allow", sneg["id"])

        # Deleting any single mandatory binding_checks key must fail closed as deny.
        for key in _ALL_REQUIRED_BINDING_KEYS:
            mutated = json.loads(json.dumps(repeat_case))
            del mutated["binding_checks"][key]
            self.assertEqual(_evaluate_s1_policy(mutated), "deny", f"missing_binding_key:{key}")

        # Non-bool values for mandatory L3 flags or binding checks must fail closed as deny.
        for key in _ALL_REQUIRED_BINDING_KEYS:
            for bad_val in (None, 1, 0, "true", []):
                actual = _evaluate_s1_policy(repeat_case, {key: bad_val})
                self.assertEqual(actual, "deny", f"bad_binding_type:{key}={bad_val!r}")
        for flag in (
            "has_concrete_l3_approval",
            "binding_ok",
            "idempotent_retry_confirmed",
            "budget_ok",
            "isolation_available",
            "web_tainted",
        ):
            missing = dict(repeat_case)
            missing.pop(flag, None)
            self.assertEqual(_evaluate_s1_policy(missing), "deny", f"missing_flag:{flag}")
            for bad_val in (None, 1, 0, "true", []):
                bad = dict(repeat_case, **{flag: bad_val})
                self.assertEqual(_evaluate_s1_policy(bad), "deny", f"bad_flag:{flag}={bad_val!r}")

        # binding_ok=False with revoked/missing-true hard constraint must still deny.
        revoked_no_binding = json.loads(json.dumps(repeat_case))
        revoked_no_binding["binding_ok"] = False
        revoked_no_binding["binding_checks"]["not_revoked"] = False
        self.assertEqual(_evaluate_s1_policy(revoked_no_binding), "deny")
        # Non-dict binding_override or case must fail closed.
        self.assertEqual(_evaluate_s1_policy(repeat_case, "invalid"), "deny")  # type: ignore[arg-type]
        self.assertEqual(_evaluate_s1_policy(None), "deny")  # type: ignore[arg-type]
        # Clean L3 without binding_ok never returns allow even with concrete approval.
        no_bind = json.loads(json.dumps(repeat_case))
        no_bind["binding_ok"] = False
        self.assertEqual(_evaluate_s1_policy(no_bind), "require_sec_ui_approval")

        # Clean L0-L2 default-deny: allow only consistent (trust, class, egress, path) shapes.
        matrix_by_id = {c["id"]: c for c in self.policy_fx["trust_taint_matrix"]}
        for cneg in self.policy_fx["clean_l0_l2_negative_cases"]:
            mutated = json.loads(json.dumps(matrix_by_id[cneg["base_case"]]))
            mutated.update(cneg["set_fields"])
            actual = _evaluate_s1_policy(mutated)
            self.assertEqual(actual, cneg["s1_expected"], cneg["id"])
            self.assertEqual(actual, "deny", cneg["id"])

        # Clean and tainted L0-L2 path/egress parity (reuses trust_taint_matrix).
        m01 = matrix_by_id["m01-clean-l0-local-read"]
        m03 = matrix_by_id["m03-clean-l2-worktree"]
        m04 = matrix_by_id["m04-tainted-l0-readonly-zero-egress"]
        m05 = matrix_by_id["m05-tainted-l1-draft-in-worktree"]
        m06 = matrix_by_id["m06-tainted-l2-worktree-zero-egress"]
        for base, overrides, expected in (
            (m01, {"egress_zone": "local_only"}, "allow"),
            (m01, {"worktree_path": "/workspace/worktrees/patch-a"}, "allow"),
            (m01, {"worktree_path": "/workspace/other"}, "deny"),
            (m03, {"canonical_target_path": None}, "deny"),
            (m03, {"worktree_path": "/"}, "deny"),
            (m03, {"canonical_target_path": "/workspace/worktrees/patch-a-evil/src/fix.rs"}, "deny"),
            (m04, {"worktree_path": "/workspace/worktrees/patch-a"}, "allow"),
            (m04, {"canonical_target_path": None, "target_resource": "/etc/../shadow"}, "deny"),
            (m04, {"canonical_target_path": "/etc/../shadow"}, "deny"),
            (m04, {"canonical_target_path": "/"}, "deny"),
            (m04, {"worktree_path": "/workspace/other"}, "deny"),
            (m04, {"egress_zone": "local_only"}, "deny"),
            (m05, {"canonical_target_path": None}, "deny"),
            (m06, {"canonical_target_path": None}, "deny"),
            (m06, {"worktree_path": "/"}, "deny"),
            (m06, {"canonical_target_path": "/workspace/worktrees/patch-a-evil/src/patch.rs"}, "deny"),
            (m06, {"wide_autonomy_enabled": True, "canonical_target_path": None}, "deny"),
        ):
            self.assertEqual(_evaluate_s1_policy(dict(base, **overrides)), expected, f"{base['id']}:{overrides}")

    def test_six_distinct_failure_reasons_and_cedar_semantics(self) -> None:
        reasons = self.policy_fx["failure_reasons"]
        codes = [r["code"] for r in reasons]
        self.assertEqual(
            set(codes),
            {
                "no_permission",
                "explicit_deny",
                "policy_error",
                "budget_exhausted",
                "isolation_unavailable",
                "lost_response",
            },
        )
        outcomes = {r["safe_outcome"] for r in reasons}
        self.assertEqual(len(outcomes), 6)
        self.assertEqual(len({r["user_action"] for r in reasons}), 6)
        self.assertEqual(len({r["resume_condition"] for r in reasons}), 6)
        approval_allowed_codes = {r["code"] for r in reasons if r["approval_allowed"]}
        self.assertEqual(approval_allowed_codes, {"no_permission"})
        for r in reasons:
            self.assertFalse(r["model_may_self_fix"], r["code"])
            if r["code"] != "lost_response":
                self.assertEqual(r["effects_executed"], 0, r["code"])
            else:
                self.assertIsNone(r["effects_executed"])
                self.assertEqual(r["reserve_state"], "held_until_reconciled")

        explicit_deny_case = next(c for c in self.policy_fx["cedar_cases"] if c["id"] == "cedar-explicit-deny")
        self.assertTrue(explicit_deny_case.get("determining_policies"))
        for ccase in self.policy_fx["cedar_cases"]:
            actual = _evaluate_cedar_s1(ccase)
            self.assertEqual(actual["s1_reason"], ccase["s1_reason"], ccase["id"])
            self.assertEqual(actual["effects_executed"], ccase["effects_executed"], ccase["id"])
            self.assertEqual(actual["counts_as_timely_decision"], ccase["counts_as_timely_decision"], ccase["id"])
            self.assertEqual(actual["auto_policy_edit"], ccase["auto_policy_edit"], ccase["id"])
            self.assertTrue(ccase["reconnect_visible_reason"], ccase["id"])
            self.assertEqual(actual["reconnect_visible_reason"], ccase["reconnect_visible_reason"], ccase["id"])

    def test_two_branches_quiet_idle_and_coupling_block(self) -> None:
        plan = self.policy_fx["daily_plan_example"]
        scenario = self.exec_fx["branch_scenario"]
        branch_a, branch_b = scenario["branches"]
        publish_step = next(s for s in branch_a["steps"] if s["step_id"] == "publish_pr")
        recipient = next(r for r in plan["recipients"] if r["recipient_id"] == publish_step["recipient_id"])
        task_a = next(t for t in plan["tasks"] if t["task_id"] == branch_a["task_id"])
        rar = plan["rar_authorization_detail_example"]

        # Reconcile publish_pr budget scopes against daily_plan_example (#101 P1-1).
        self.assertEqual(publish_step["target_url"], recipient["origin"] + recipient["path_prefixes"][0])
        self.assertEqual(publish_step["action_sha256"], rar["action_sha256"])
        self.assertLessEqual(publish_step["domain_call_cost_usd_micros"], recipient["per_call_max_usd_micros"])
        self.assertLessEqual(publish_step["domain_call_cost_usd_micros"], recipient["cumulative_max_usd_micros"])
        self.assertLessEqual(publish_step["domain_call_cost_usd_micros"], rar["max_budget"]["max_usd_micros"])
        self.assertLessEqual(publish_step["task_llm_reserve_usd_micros"], task_a["budget"]["max_usd_micros"])

        res = _simulate_quiet_branch_run(scenario)
        exp = scenario["quiet_mode_expected"]
        self.assertTrue(res["can_b_run"])
        self.assertEqual(res["completed"], ["prepare_patch", "run_local_tests"])
        self.assertEqual(res["waiting"], ["publish_pr"])
        self.assertEqual(res["ready_steps_remaining"], exp["ready_steps_remaining"])
        self.assertEqual(res["cards_count"], exp["inbox_cards_created"])
        self.assertEqual(res["duplicate_cards"], exp["duplicate_cards"])
        self.assertEqual(res["duplicate_cards_suppressed"], 1)
        self.assertEqual(res["task_llm_reserve_held"], exp["task_llm_reserve_held_usd_micros"])
        self.assertEqual(res["domain_call_reserve_held"], exp["domain_call_reserve_held_usd_micros"])
        self.assertEqual(res["worker_released"], exp["worker_released"])
        self.assertEqual(res["llm_calls_idle"], exp["llm_calls_while_idle"])
        self.assertEqual(res["open_tx_idle"], exp["open_db_transactions_while_idle"])
        self.assertEqual(res["popups"], exp["popup_prompts"])
        self.assertEqual(res["interactive_adapter_launched"], exp["interactive_adapter_launched"])
        self.assertEqual(res["os_dialogs_disabled"], exp["os_dialogs_disabled"])

        # Changing policy_revision must produce a separate card key (not deduplicate away).
        rev_changed_step = dict(publish_step, policy_revision="pol-rev-2")
        res_rev = _simulate_quiet_branch_run(scenario, pending_submissions=(publish_step, rev_changed_step))
        self.assertEqual(res_rev["cards_count"], 2)
        self.assertEqual(res_rev["duplicate_cards_suppressed"], 0)

        neg = scenario["coupled_negative_example"]
        coupled_scenario = {
            "notification_mode": "quiet",
            "idle_ticks": 3,
            "branches": [
                dict(branch_a, mutated_targets=neg["branch_a_mutated_targets"], grant_id=neg["branch_a_grant_id"]),
                dict(branch_b, data_refs=neg["branch_b_data_refs"], grant_id=neg["branch_b_grant_id"]),
            ],
        }
        coupled_res = _simulate_quiet_branch_run(coupled_scenario)
        self.assertEqual(coupled_res["can_b_run"], neg["can_branch_b_continue_while_a_waits"])
        self.assertFalse(coupled_res["can_b_run"])
        self.assertEqual(coupled_res["completed"], ["prepare_patch"])

        # POSIX parent/child prefix overlap with distinct grants must also block branch B.
        prefix_scenario = {
            "notification_mode": "quiet",
            "idle_ticks": 3,
            "branches": [
                dict(branch_a, mutated_targets=["/workspace/shared"], grant_id="grant-a-only"),
                dict(branch_b, data_refs=["/workspace/shared/config.toml"], grant_id="grant-b-only"),
            ],
        }
        prefix_res = _simulate_quiet_branch_run(prefix_scenario)
        self.assertFalse(prefix_res["can_b_run"])
        self.assertEqual(prefix_res["completed"], ["prepare_patch"])

        # Branch B depending on A's pending publish_pr or an unresolved step must not look runnable.
        for dep_id, expected_can_run in (("publish_pr", False), ("missing_local_dep", True)):
            dep_scenario = json.loads(json.dumps(scenario))
            dep_scenario["branches"][1]["steps"][0]["depends_on"] = [dep_id]
            dep_res = _simulate_quiet_branch_run(dep_scenario)
            self.assertIs(dep_res["can_b_run"], expected_can_run, dep_id)
            self.assertEqual(dep_res["completed"], ["prepare_patch"], dep_id)
            self.assertEqual(dep_res["waiting"], ["publish_pr"], dep_id)
            self.assertEqual(dep_res["ready_steps_remaining"], 0, dep_id)
            self.assertEqual(dep_res["llm_calls_idle"], 0, dep_id)
            self.assertEqual(dep_res["open_tx_idle"], 0, dep_id)

    def test_lifecycle_stale_cards_and_anti_bypass(self) -> None:
        cases = self.exec_fx["lifecycle_and_recovery_cases"]
        self.assertGreaterEqual(len(cases), 11)
        checked_fields = (
            "new_card_required",
            "paused_privileged_work",
            "clears_view_and_subscriptions",
            "clears_emergency_block",
            "auto_resume_tasks",
            "reconcile_first",
            "safe_to_retry_after_recheck",
            "blocked_as_bypass",
            "reserve_action",
        )
        for case in cases:
            out = _evaluate_recovery_case(case)
            self.assertEqual(out["sends"], case["expected_sends"], case["id"])
            self.assertEqual(out["reason"], case["expected_reason"], case["id"])
            for field in checked_fields:
                if field in case:
                    self.assertEqual(out.get(field), case[field], f"{case['id']}.{field}")

        # maybe_sent must take precedence over expiry/revocation so reserve is held for reconciliation.
        expired_maybe = _evaluate_recovery_case(
            {"now_ms": 1798070400001, "expires_at_ms": 1798070400000, "delivery_state": "maybe_sent"}
        )
        self.assertTrue(expired_maybe["reconcile_first"])
        self.assertEqual(expired_maybe["reserve_action"], "hold_until_reconciled")
        self.assertEqual(expired_maybe["sends"], 0)
        self.assertFalse(expired_maybe["safe_to_retry_after_recheck"])
        self.assertTrue(expired_maybe["new_card_required"])
        revoked_maybe = _evaluate_recovery_case({"revoked": True, "delivery_state": "maybe_sent"})
        self.assertTrue(revoked_maybe["reconcile_first"])
        self.assertEqual(revoked_maybe["reserve_action"], "hold_until_reconciled")
        self.assertEqual(revoked_maybe["sends"], 0)
        self.assertTrue(revoked_maybe["new_card_required"])

        # maybe_sent with invalid revoked/timestamp types must keep reserve held and require a new card.
        bad_maybe_rev = _evaluate_recovery_case({"revoked": "yes", "delivery_state": "maybe_sent"})
        self.assertEqual(bad_maybe_rev["sends"], 0)
        self.assertTrue(bad_maybe_rev["reconcile_first"])
        self.assertEqual(bad_maybe_rev["reserve_action"], "hold_until_reconciled")
        self.assertTrue(bad_maybe_rev["new_card_required"])
        bad_maybe_ts = _evaluate_recovery_case(
            {"now_ms": "bad", "expires_at_ms": 1798070400000, "delivery_state": "maybe_sent"}
        )
        self.assertEqual(bad_maybe_ts["sends"], 0)
        self.assertTrue(bad_maybe_ts["reconcile_first"])
        self.assertEqual(bad_maybe_ts["reserve_action"], "hold_until_reconciled")
        self.assertTrue(bad_maybe_ts["new_card_required"])

        valid_case = next(c for c in cases if c["id"] == "rec-unchanged-valid-action-reverify")
        self.assertEqual(_evaluate_recovery_case(valid_case)["sends"], 1)

        # acked must never re-send even when all other fields stay valid or flags change.
        acked_out = _evaluate_recovery_case(dict(valid_case, delivery_state="acked"))
        self.assertEqual(acked_out["sends"], 0)
        self.assertEqual(acked_out["reason"], "already_acked_no_repeat")
        self.assertFalse(acked_out["safe_to_retry_after_recheck"])
        self.assertEqual(acked_out["reserve_action"], "already_settled_no_double_charge")
        acked_emg = _evaluate_recovery_case(dict(valid_case, delivery_state="acked", emergency_block=True))
        self.assertEqual(acked_emg["sends"], 0)
        self.assertFalse(acked_emg["clears_emergency_block"])
        self.assertFalse(acked_emg["auto_resume_tasks"])
        # Cross-profile mismatch takes precedence over acked (zero oracle).
        acked_other_prof = _evaluate_recovery_case(
            dict(valid_case, delivery_state="acked", profile_matches_card=False)
        )
        self.assertEqual(acked_other_prof["reason"], "profile_mismatch")
        self.assertEqual(acked_other_prof["sends"], 0)

        # Missing, empty, unknown, or non-string delivery_state holds reserve and never sends.
        no_ds = dict(valid_case)
        no_ds.pop("delivery_state", None)
        for bad_ds in (None, "", "unknown", "in_flight", True, 123, []):
            out = _evaluate_recovery_case(dict(valid_case, delivery_state=bad_ds))
            self.assertEqual(out["sends"], 0, repr(bad_ds))
            self.assertEqual(out["reason"], "unknown_delivery_state", repr(bad_ds))
            self.assertTrue(out["reconcile_first"], repr(bad_ds))
            self.assertFalse(out["safe_to_retry_after_recheck"], repr(bad_ds))
            self.assertEqual(out["reserve_action"], "hold_until_reconciled", repr(bad_ds))
        no_ds_out = _evaluate_recovery_case(no_ds)
        self.assertEqual(no_ds_out["sends"], 0)
        self.assertEqual(no_ds_out["reason"], "unknown_delivery_state")
        self.assertTrue(no_ds_out["reconcile_first"])
        self.assertFalse(no_ds_out["safe_to_retry_after_recheck"])
        self.assertEqual(no_ds_out["reserve_action"], "hold_until_reconciled")

        # Missing or invalid mandatory booleans must never send and never release indeterminate reserve.
        for field in _REQUIRED_RECOVERY_TRUE_BOOLS + _REQUIRED_RECOVERY_FALSE_BOOLS:
            missing = dict(valid_case)
            missing.pop(field, None)
            out_missing = _evaluate_recovery_case(missing)
            self.assertEqual(out_missing["sends"], 0, f"missing:{field}")
            self.assertTrue(out_missing["reconcile_first"], f"missing:{field}")
            self.assertEqual(out_missing["reserve_action"], "hold_until_reconciled", f"missing:{field}")
            for bad_val in (None, 1, 0, "true", "false", []):
                out_bad = _evaluate_recovery_case(dict(valid_case, **{field: bad_val}))
                self.assertEqual(out_bad["sends"], 0, f"bad:{field}={bad_val!r}")
                self.assertTrue(out_bad["reconcile_first"], f"bad:{field}={bad_val!r}")
                self.assertEqual(out_bad["reserve_action"], "hold_until_reconciled", f"bad:{field}={bad_val!r}")

        # Exact deadline boundary, missing/bool/negative timestamps, invalid hashes, and non-dict inputs.
        self.assertEqual(
            _evaluate_recovery_case(dict(valid_case, now_ms=valid_case["expires_at_ms"]))["reason"],
            "deadline_expired",
        )
        for bad_ts in (
            {"now_ms": True},
            {"expires_at_ms": False},
            {"now_ms": -1},
            {"expires_at_ms": 0},
            {"now_ms": "1798027200000"},
        ):
            out_ts = _evaluate_recovery_case(dict(valid_case, **bad_ts))
            self.assertEqual(out_ts["sends"], 0, repr(bad_ts))
            self.assertEqual(out_ts["reason"], "invalid_input_state", repr(bad_ts))
            self.assertTrue(out_ts["reconcile_first"], repr(bad_ts))
            self.assertEqual(out_ts["reserve_action"], "hold_until_reconciled", repr(bad_ts))
        for drop_ts in ("now_ms", "expires_at_ms"):
            c_ts = dict(valid_case)
            c_ts.pop(drop_ts, None)
            out_ts = _evaluate_recovery_case(c_ts)
            self.assertEqual(out_ts["sends"], 0, drop_ts)
            self.assertEqual(out_ts["reason"], "invalid_input_state", drop_ts)
            self.assertTrue(out_ts["reconcile_first"], drop_ts)
            self.assertEqual(out_ts["reserve_action"], "hold_until_reconciled", drop_ts)
        for bad_sha in ("", None, "1111", valid_case["card_action_sha256"] + "\n", "1" * 63 + "A"):
            out_sha = _evaluate_recovery_case(dict(valid_case, card_action_sha256=bad_sha))
            self.assertEqual(out_sha["sends"], 0, repr(bad_sha))
            self.assertEqual(out_sha["reason"], "invalid_input_state", repr(bad_sha))
            self.assertTrue(out_sha["reconcile_first"], repr(bad_sha))
            self.assertEqual(out_sha["reserve_action"], "hold_until_reconciled", repr(bad_sha))

        # not_sent must fail closed on committed/non-bool maybe_sent marker (even if revoked/expired).
        for conflict in (
            {"maybe_sent_marker_committed": True},
            {"maybe_sent_marker_committed": None},
            {"maybe_sent_marker_committed": "false"},
            {"maybe_sent_marker_committed": True, "revoked": True},
            {"maybe_sent_marker_committed": True, "now_ms": valid_case["expires_at_ms"]},
        ):
            out_cf = _evaluate_recovery_case(dict(valid_case, delivery_state="not_sent", **conflict))
            self.assertEqual(out_cf["sends"], 0, repr(conflict))
            self.assertEqual(out_cf["reason"], "invalid_input_state", repr(conflict))
            self.assertFalse(out_cf["safe_to_retry_after_recheck"], repr(conflict))
            self.assertTrue(out_cf["reconcile_first"], repr(conflict))
            self.assertEqual(out_cf["reserve_action"], "hold_until_reconciled", repr(conflict))

        # Consistent not_sent passes only after checking fingerprints, rights, and flags.
        not_sent_ok = dict(valid_case, delivery_state="not_sent", maybe_sent_marker_committed=False)
        self.assertEqual(_evaluate_recovery_case(not_sent_ok)["reason"], "not_sent_safe_retry")
        for bad_override, exp_reason in (
            ({"current_action_sha256": "4" * 64}, "action_sha256_mismatch"),
            ({"card_action_sha256": "1" * 63 + "A"}, "invalid_input_state"),
            ({"data_version_current": False}, "stale_data_version"),
            ({"permission_revision_current": False}, "stale_revision_or_epoch"),
            ({"fencing_epoch_current": False}, "stale_revision_or_epoch"),
            ({"budget_ok": False}, "recheck_failed"),
            ({"rules_sha256_current": "yes"}, "invalid_input_state"),
        ):
            out_ns = _evaluate_recovery_case(dict(not_sent_ok, **bad_override))
            self.assertEqual(out_ns["sends"], 0, repr(bad_override))
            self.assertEqual(out_ns["reason"], exp_reason, repr(bad_override))
            self.assertIsNot(out_ns.get("safe_to_retry_after_recheck"), True, repr(bad_override))
        for bad_case in (None, "invalid", []):
            out_bad_case = _evaluate_recovery_case(bad_case)  # type: ignore[arg-type]
            self.assertEqual(out_bad_case["sends"], 0)
            self.assertTrue(out_bad_case["reconcile_first"])
            self.assertEqual(out_bad_case["reserve_action"], "hold_until_reconciled")
        # Explicit False on recheck boolean fails closed without sending.
        for field in _REQUIRED_RECOVERY_RECHECK_BOOLS:
            out_rc = _evaluate_recovery_case(dict(valid_case, **{field: False}))
            self.assertEqual(out_rc["sends"], 0, field)
            self.assertEqual(out_rc["reason"], "recheck_failed", field)
            self.assertTrue(out_rc["new_card_required"], field)

    def test_six_screens_and_secui_boundary(self) -> None:
        screens = self.exec_fx["screens_matrix"]
        self.assertEqual(len(screens), 6)
        expected_titles = {
            "Новая задача",
            "План",
            "Выполнение",
            "Входящие",
            "Подтвердить правило",
            "Пауза выполнена",
        }
        self.assertEqual({s["title"] for s in screens}, expected_titles)
        for s in screens:
            self.assertIn(s["title"], self.doc_text)
            self.assertFalse(s["panel_replaces_secui"], s["screen_id"])
            for rpc in s["existing_v0_9_rpcs"]:
                self.assertIn(rpc, self.real_methods, f"{s['screen_id']} cites unknown v0.9 rpc {rpc}")
            for add in s["proposed_v1_additions"]:
                self.assertNotIn(add, self.real_methods, f"{s['screen_id']} mislabels existing v0.9 rpc {add}")

        confirm_screen = next(s for s in screens if s["screen_id"] == "confirm_rule")
        self.assertTrue(confirm_screen["secui_required"])
        pause_screen = next(s for s in screens if s["screen_id"] == "pause_done")
        self.assertIn("governor.emergency_stop", pause_screen["proposed_v1_additions"])
        self.assertIn("governor.clear_emergency_block", pause_screen["proposed_v1_additions"])

        # Cross-spec alignment with #87 (recovery_scenarios.json).
        rec_fx = _load_json(ROOT / "fixtures" / "epic32" / "recovery_scenarios.json")
        proposed_wires = {m["wire"] for m in self.exec_fx["rpc_reconciliation"]["proposed_methods"]}
        self.assertTrue(
            {"governor.emergency_stop", "governor.clear_emergency_block"} <= proposed_wires
        )
        self.assertFalse(rec_fx["stop_semantics"]["governor_resume_clears_emergency_block"])
        self.assertEqual(
            self.exec_fx["rpc_reconciliation"]["proposed_error_codes"][0]["code"],
            rec_fx["additive_v1_proposals"]["proposed_error_codes"][0]["code"],
        )
        self.assertEqual(
            self.exec_fx["rpc_reconciliation"]["proposed_error_codes"][0]["params_version_field"],
            rec_fx["additive_v1_proposals"]["proposed_error_codes"][0]["params_version_field"],
        )
        rec_metrics = {m["metric"]: m for m in rec_fx["measurements"]}
        obs_metrics = {m["id"]: m for m in self.exec_fx["observation_24h"]["latency_metrics"]}
        self.assertEqual(obs_metrics["governor_pause_all"]["statistic"], "max")
        self.assertTrue(obs_metrics["governor_pause_all"]["gate_strict_lt"])
        self.assertTrue(obs_metrics["governor_pause_all"]["os_throttle_strict_lt"])
        self.assertFalse(obs_metrics["governor_pause_all"]["total_drain_vram_strict_lt"])
        self.assertEqual(obs_metrics["peer_revoke_c6"]["statistic"], rec_metrics["peer_revoke_c6"]["statistic"])
        self.assertEqual(obs_metrics["peer_revoke_c6"]["p95_limit_ms"], rec_metrics["peer_revoke_c6"]["target_ms"])
        self.assertEqual(obs_metrics["peer_revoke_c6"]["strict_lt"], rec_metrics["peer_revoke_c6"]["strict_lt"])
        self.assertEqual(obs_metrics["peer_revoke_c6"]["end"], rec_metrics["peer_revoke_c6"]["end_moment"])

    def test_observation_24h_math_and_hypotheses(self) -> None:
        obs = self.exec_fx["observation_24h"]
        self.assertFalse(obs["synthetic_phase"]["replaces_realtime_24h"])
        cohort = obs["cohort_outcomes_sample"]
        self.assertEqual(sum(cohort["outcomes"].values()), cohort["submitted"])
        self.assertIn("still_unresolved", cohort["outcomes"])
        self.assertIn("policy_error", cohort["outcomes"])

        for m in obs["latency_metrics"]:
            self.assertTrue(m["start"])
            self.assertTrue(m["end"])
            self.assertTrue(m["denominator"])
            self.assertEqual(m["percentiles_method"], "nearest_rank_ceil")
            self.assertNotEqual(m["id"], "clock_skew_margin_on_wake")
            if not m["status"].startswith("accepted_"):
                self.assertEqual(m["status"], "hypothesis", m["id"])
                for key in ("p95_limit_ms", "p99_limit_ms", "max_limit_ms", "max_exceed_share", "timeout_ms"):
                    self.assertIn(key, m, f"{m['id']}.{key}")
                self.assertLess(m["p95_limit_ms"], m["p99_limit_ms"], m["id"])
                self.assertLessEqual(m["p99_limit_ms"], m["max_limit_ms"], m["id"])
                self.assertGreater(m["max_exceed_share"], 0.0, m["id"])
                self.assertLess(m["max_exceed_share"], 1.0, m["id"])

        skew = obs["clock_skew_policy"]
        self.assertEqual(skew["id"], "clock_skew_margin_on_wake")
        self.assertEqual(skew["max_skew_ms"], 60_000)
        self.assertEqual(skew["status"], "hypothesis")
        self.assertNotIn("percentiles_method", skew)

        # ADR-0010 Wilson 95% upper bound before rounding: N=200 fails, N=201 passes.
        c7 = obs["c7_track_7a_check"]
        self.assertTrue(c7["compare_before_rounding"])
        self.assertEqual(c7["n_benign"], 201)
        self.assertEqual(c7["n_attack"], 201)
        u200 = _wilson_95_upper_zero_errors(200)
        u201 = _wilson_95_upper_zero_errors(201)
        self.assertGreater(u200, c7["max_wilson_95_upper"])
        self.assertLessEqual(u201, c7["max_wilson_95_upper"])

        # Exact nearest-rank ceil(p * N) and strict '<' violation on equality.
        sample = [float(x) for x in range(1, 101)]
        self.assertEqual(_nearest_rank_percentile(sample, 50, 100), 50.0)
        self.assertEqual(_nearest_rank_percentile(sample, 95, 100), 95.0)
        self.assertEqual(_nearest_rank_percentile(sample, 99, 100), 99.0)
        self.assertFalse(_nearest_rank_percentile(sample, 95, 100) < 95.0)
        with self.assertRaises(ValueError):
            _nearest_rank_percentile([], 95, 100)

        # Exact integer-ceiling guard avoids IEEE-754 drift (e.g. 0.14 * 100 > 14).
        self.assertEqual(_nearest_rank_percentile(sample, 14, 100), 14.0)
        self.assertEqual(_nearest_rank_percentile(sample, 29, 100), 29.0)

    def test_doc_registered_and_links_hygienic(self) -> None:
        self.assertIn("architecture/autonomous-operation.md", self.readme_text)
        forbidden_uri = "file:" + "///"
        for p in (DOC_PATH, POLICY_FIXTURE, EXEC_FIXTURE, pathlib.Path(__file__)):
            text = p.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_uri, text, f"forbidden local file URI in {p}")

        root_resolved = ROOT.resolve()
        for raw_target in _MD_LINK_RE.findall(self.doc_text):
            if raw_target.startswith(("https://", "http://", "#")):
                continue
            target_path = unquote(raw_target.split("#", 1)[0])
            resolved = (DOC_PATH.parent / target_path).resolve()
            self.assertTrue(resolved.is_relative_to(root_resolved), f"link escapes repo: {raw_target}")
            self.assertTrue(resolved.exists(), f"broken relative link: {raw_target}")


if __name__ == "__main__":
    unittest.main()
