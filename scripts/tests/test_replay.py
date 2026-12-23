"""Stdlib invariant tests for the #84 RPC replay specification and synthetic fixtures."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
METHODS_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs"
RPC_MOD_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "mod.rs"
DTOS_RS = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "dtos.rs"
CONTRACT_SPEC_MD = ROOT / "docs" / "architecture" / "contract-v1-spec.md"
REPLAY_DOC_MD = ROOT / "docs" / "architecture" / "rpc-replay.md"
CATALOG_JSON = ROOT / "fixtures" / "epic32" / "replay_catalog.json"
SCENARIOS_JSON = ROOT / "fixtures" / "epic32" / "replay_scenarios.json"

FORBIDDEN_LEAK_KEYS = frozenset(
    {
        "secret",
        "raw_secret",
        "hmac_key",
        "access_token",
        "pan",
        "cvv",
        "fresh_lease",
        "new_vault_handle",
        "stale_allow",
    }
)
EXPECTED_VAULT_BINDING_METHODS = (
    "vault.list_domain_bindings",
    "vault.grant_domain_binding",
    "vault.revoke_domain_binding",
)
MAX_SAFE_JS_INT = 9_007_199_254_740_991
MAX_CANONICAL_DEPTH = 126
TYPED_FLOAT_FIELDS = frozenset({("memory.put", ("confidence",))})
ALLOWED_PRE_ADMISSION_CODES = frozenset(
    {-32700, -32600, -32602, -32002, -32003, -32004, -32005, -32007}
)
EXCLUDED_PRE_ADMISSION_CODES = frozenset({-32601, -32603, -32001, -32006, -32008})
CAPACITY_RETRY_CLASSES: dict[str, str] = {
    "queue_full": "transient_same_key",
    "frame_size_exceeded": "permanent_new_key_after_fix",
    "payload_too_large": "permanent_new_key_after_fix",
    "quota_exceeded": "permanent_new_key_after_fix",
}
PRE_ADMISSION_RETRY_CLASS_BY_CODE: dict[int, str] = {
    -32700: "permanent_new_key_after_fix",
    -32600: "permanent_new_key_after_fix",
    -32602: "permanent_new_key_after_fix",
    -32002: "transient_same_key",
    -32003: "permanent_new_key_after_fix",
    -32004: "permanent_new_key_after_fix",
    -32005: "permanent_new_key_after_fix",
}
GOVERNOR_PAUSED_ALLOWED_METHODS = frozenset(
    {
        "system.health",
        "system.version",
        "system.shutdown",
        "task.get_handoff",
        "memory.query_prompt",
        "governor.pause_all",
        "governor.resume",
        "governor.snapshot",
        "capability.list",
        "mesh.revoke_peer",
        "agui.poll_events",
        "vault.list_domain_bindings",
        "vault.revoke_domain_binding",
    }
)
TTL_DOC_MARKERS: dict[str, tuple[str, ...]] = {
    "none": ("нет",),
    "24h_proposed": ("24 ч",),
    "approval_15m_tombstone_24h_proposed": ("15 мин", "24 ч"),
    "gte_max_24h_parent_grant_ttl_proposed": (">= max(24 ч, parent_ttl)",),
    "handle_15m_receipt_24h_proposed": ("15 мин", "24 ч"),
    "7d_tombstone_proposed": ("7 д",),
    "7d_proposed": ("7 д",),
    "lease_ttl_plus_grace_min_24h_proposed": ("lease_ttl + grace", "24 ч"),
    "7d_local_plus_adapter_window_unknown_default": ("7 д",),
    "persistent_never_rolled_back": ("постоянно",),
    "ring_buffer_1000_or_16mib_mock": ("1 000", "16 MiB"),
    "gte_max_30d_binding_ttl_proposed": (">= max(30 д, binding_ttl)",),
}
TRANSPORT_DIGEST_EXCLUDES = frozenset(
    {"jsonrpc", "id", "connection_id", "attempt_number", "operation_key"}
)
READ_ONLY_RPC_METHODS = frozenset({"system.version"})
MINIMAL_ISSUE97_REPLAY_METHODS = frozenset({"task.create", "task.append_journal"})
PER_METHOD_REPLAY_PREFIX = "rpc_replay_v1:"
FULL_REPLAY_METHODS = frozenset(
    {
        "system.shutdown",
        "policy.evaluate",
        "policy.mint_subgrant",
        "vault.resolve_ref",
        "task.create",
        "task.append_journal",
        "task.acquire_lease",
        "memory.put",
        "memory.confirm_t2",
        "governor.pause_all",
        "governor.resume",
        "capability.invoke",
        "mesh.revoke_peer",
        "agui.submit_panel_action",
        "vault.grant_domain_binding",
        "vault.revoke_domain_binding",
    }
)
SYNTHETIC_IDENTITY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
VALID_MEMORY_TIERS = frozenset({"T0", "T1", "T2_PROPOSED", "T2_CONFIRMED"})
VALID_MEMORY_DECAY = frozenset({"episodic", "semantic", "procedural", "pinned_hard"})
VALID_TASK_LOCALITY = frozenset({"migratable", "local_bound"})
VALID_LEASE_SCOPES = frozenset({"LocalSingleNode", "FleetLinearizable"})
VALID_TRUST_LEVELS = frozenset({"L0", "L1", "L2", "L3", "L4"})
VALID_ACTION_CLASSES = frozenset(
    {
        "read_only",
        "draft_local",
        "reversible_worktree",
        "external_write",
        "critical_biometric",
        "browser_input",
    }
)
VALID_VAULT_MODES = frozenset(
    {"reverse_proxy_oauth2", "protocol_sidecar", "sandbox_mcp_env"}
)
VALID_CAPABILITY_KINDS = frozenset({"typed_invoke", "cap_cli_run"})
OPTIONAL_KEY_METHODS = frozenset(
    {
        "governor.pause_all",
        "mesh.revoke_peer",
        "vault.revoke_domain_binding",
        "policy.evaluate",
    }
)
OWNER_OUT_OF_BAND_METHODS = frozenset(
    {"governor.pause_all", "mesh.revoke_peer", "vault.revoke_domain_binding"}
)
KNOWN_RECEIPT_STATES = frozenset(
    {"committed", "in_progress", "expired_ttl", "storage_unavailable"}
)
UNRESOLVED_CLIENT_STATUSES = frozenset(
    {
        "pending_send",
        "pending_delivery",
        "outcome_unknown",
        "in_progress",
        "expired_ttl",
        "storage_unavailable",
        "unsupported_server",
    }
)
PARAM_DEFAULTS: dict[tuple[str, int], dict[str, object]] = {
    ("system.shutdown", 1): {"reason": None},
    ("policy.evaluate", 1): {"vault_refs": []},
    ("policy.mint_subgrant", 1): {},
    ("vault.resolve_ref", 1): {
        "target_host": None,
        "target_origin": None,
        "sensitivity_class": None,
    },
    ("task.create", 1): {
        "parent_task_id": None,
        "acceptance_criteria": [],
        "constraints": [],
    },
    ("task.append_journal", 1): {
        "artifacts": [],
        "verdict": None,
    },
    ("task.acquire_lease", 1): {"expected_epoch": None},
    ("memory.put", 1): {
        "source_task_id": None,
        "confirmed_by": None,
    },
    ("governor.pause_all", 1): {"unload_vram": False},
    ("governor.resume", 1): {"expected_pause_epoch": None},
    ("mesh.revoke_peer", 1): {"sla_ms": 500},
    ("agui.submit_panel_action", 1): {"form_values": {}},
    ("vault.grant_domain_binding", 1): {
        "peer_scope": "owner_local_only",
        "allowed_classes": [],
        "allowed_methods": [],
        "path_prefixes": [],
        "max_budget": None,
        "expires_at_ms": None,
        "policy_sha256": None,
        "revoked": False,
    },
}
NESTED_PARAM_DEFAULTS: dict[tuple[str, int, str], dict[str, object]] = {
    ("policy.evaluate", 1, "context"): {
        "grant_id": None,
        "web_tainted": False,
        "taint_level": "clean_user_intent",
        "worktree_path": None,
        "canonical_target_path": None,
        "peer_id": None,
        "target_origin": None,
        "sensitivity_class": None,
        "input_field_hint": None,
        "input_text_preview": None,
    },
    ("policy.mint_subgrant", 1, "request"): {
        "allowed_paths": [],
        "expires_at_ms": None,
    },
    ("task.append_journal", 1, "verdict"): {
        "checks_passed": [],
        "checks_failed": [],
        "evidence_refs": [],
    },
}
HANDOFF_INTENT_FIELDS = (
    "operation_key",
    "method",
    "params_schema_version",
    "request_digest",
    "task_id",
    "run_id",
    "previous_run_id",
    "status",
)
OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{22,128}$")
TRANSIENT_AUTO_RETRY_LIMIT = 1
SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
WIRE_RESULT_CHECK_KEYS = (
    "receipt_state",
    "replayed",
    "delivery_state",
    "result_epoch",
    "server_epoch",
    "lease_still_current",
    "binding_revoked",
    "governor_paused",
    "pause_epoch",
    "result_paused",
    "result_pause_epoch",
    "superseded_by_newer_pause",
    "result_view_epoch",
    "effect",
    "approval_id",
    "approval_status",
    "revoked",
    "shutting_down",
    "boot_id",
    "memory_id",
    "tier",
    "quarantined",
    "confirmed_by",
    "grant_id",
    "max_trust",
    "event_id",
    "attempt_id",
    "call_id",
)


def _parse_json_unique(raw: str, label: str) -> dict:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    data = json.loads(raw, object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object root in {label}")
    return data


def _load_json_unique(path: pathlib.Path) -> dict:
    return _parse_json_unique(path.read_text(encoding="utf-8", errors="strict"), path.name)


def _assert_js_safe_ints(value: object, test: unittest.TestCase) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        test.assertGreaterEqual(value, 0)
        test.assertLessEqual(value, MAX_SAFE_JS_INT)
    elif isinstance(value, list):
        for item in value:
            _assert_js_safe_ints(item, test)
    elif isinstance(value, dict):
        for item in value.values():
            _assert_js_safe_ints(item, test)


def _assert_no_forbidden_keys(value: object, test: unittest.TestCase, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            test.assertNotIn(key, FORBIDDEN_LEAK_KEYS, f"forbidden key {key!r} at {path}")
            _assert_no_forbidden_keys(item, test, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_forbidden_keys(item, test, f"{path}[{idx}]")


def _extract_define_rpc_methods(text: str) -> list[tuple[str, bool]]:
    m = re.search(r"define_rpc_methods!\s*\{(.*?)\n\}", text, re.DOTALL)
    if m is None:
        raise AssertionError("define_rpc_methods! block not found in methods.rs")
    entries = re.findall(
        r'\w+\s*=>\s*\(\s*"([^"]+)"\s*,\s*read_only:\s*(true|false)\s*\)',
        m.group(1),
    )
    return [(wire, ro == "true") for wire, ro in entries]


def _extract_rpc_error_codes(text: str) -> dict[str, int]:
    return {
        name: int(val)
        for name, val in re.findall(
            r"pub const ([A-Z0-9_]+):\s*Self\s*=\s*Self\((-?\d+)\);",
            text,
        )
    }


def _validate_operation_key(opk: object) -> bool:
    return isinstance(opk, str) and bool(OPERATION_KEY_RE.fullmatch(opk))


def _validate_schema_version(ver: object) -> bool:
    return isinstance(ver, int) and not isinstance(ver, bool) and 1 <= ver <= 0xFFFF_FFFF


def _is_safe_int(value: object, *, minimum: int = 0) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and minimum <= value <= MAX_SAFE_JS_INT
    )


def _is_clean_str(value: object, *, nonempty: bool = True) -> bool:
    return isinstance(value, str) and (not nonempty or bool(value))


def _is_valid_budget(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    return all(
        _is_safe_int(value.get(field))
        for field in ("max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps")
    )


def _static_params_error(
    method: str, params: object, *, legacy_no_key: bool = False
) -> int | None:
    """Returns the bare error code for static (model-used) params before lookup/effects."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return -32602
    if method == "memory.put":
        if params.get("confirmed_by") is not None:
            return -32602
        conf = params.get("confidence")
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            return -32602
        if isinstance(conf, float) and not math.isfinite(conf):
            return -32602
        if not (0.0 <= float(conf) <= 1.0):
            return -32602
        if not _is_clean_str(params.get("memory_id")):
            return -32602
        if params.get("source_task_id") is not None and not _is_clean_str(
            params.get("source_task_id")
        ):
            return -32602
        if params.get("tier") not in VALID_MEMORY_TIERS:
            return -32602
        if params.get("decay_class") not in VALID_MEMORY_DECAY:
            return -32602
        if not isinstance(params.get("content"), str):
            return -32602
        if not _is_safe_int(params.get("created_at_ms")):
            return -32602
        if params.get("tier") == "T2_CONFIRMED":
            return -32001
    elif method == "memory.confirm_t2":
        if not _is_clean_str(params.get("memory_id")):
            return -32602
        if not _is_clean_str(params.get("confirmed_by")):
            return -32602
    elif method == "task.create":
        if not _is_clean_str(params.get("task_id")):
            return -32602
        if not isinstance(params.get("goal"), str):
            return -32602
        if not _is_valid_budget(params.get("budget")):
            return -32602
        if params.get("locality") not in VALID_TASK_LOCALITY:
            return -32602
        if params.get("lease_scope") not in VALID_LEASE_SCOPES:
            return -32602
        if params.get("parent_task_id") is not None and not _is_clean_str(
            params.get("parent_task_id")
        ):
            return -32602
        for list_field in ("acceptance_criteria", "constraints"):
            value = params.get(list_field)
            if value is not None and (
                not isinstance(value, list) or not all(isinstance(v, str) for v in value)
            ):
                return -32602
    elif method == "task.append_journal":
        if not _is_clean_str(params.get("task_id")):
            return -32602
        if not _is_safe_int(params.get("step_index")):
            return -32602
        if not _is_safe_int(params.get("fencing_epoch")):
            return -32602
    elif method == "task.acquire_lease":
        if not _is_clean_str(params.get("task_id")):
            return -32602
        if params.get("scope") not in VALID_LEASE_SCOPES:
            return -32602
        if params.get("expected_epoch") is not None and not _is_safe_int(
            params.get("expected_epoch")
        ):
            return -32602
    elif method == "policy.evaluate":
        if params.get("action_class") not in VALID_ACTION_CLASSES:
            return -32602
        if params.get("required_trust") not in VALID_TRUST_LEVELS:
            return -32602
        for opt_field in ("task_id", "action_id"):
            if params.get(opt_field) is not None and not _is_clean_str(params.get(opt_field)):
                return -32602
    elif method == "policy.mint_subgrant":
        if not _is_clean_str(params.get("parent_grant_id")):
            return -32602
        sub = params.get("request")
        if not isinstance(sub, dict):
            return -32602
        if not _is_clean_str(sub.get("requested_grant_id")):
            return -32602
        if sub.get("max_trust") not in VALID_TRUST_LEVELS:
            return -32602
        if not _is_valid_budget(sub.get("budget")):
            return -32602
        if sub.get("allowed_paths") is not None and (
            not isinstance(sub.get("allowed_paths"), list)
            or not all(isinstance(v, str) for v in sub.get("allowed_paths"))
        ):
            return -32602
        if sub.get("expires_at_ms") is not None and not _is_safe_int(sub.get("expires_at_ms")):
            return -32602
    elif method == "vault.resolve_ref":
        if not _is_clean_str(params.get("vault_ref")):
            return -32602
        if params.get("requested_mode") not in VALID_VAULT_MODES:
            return -32602
        for opt_field in ("target_host", "target_origin", "sensitivity_class"):
            if params.get(opt_field) is not None and not isinstance(params.get(opt_field), str):
                return -32602
    elif method == "governor.pause_all":
        if "unload_vram" in params and not isinstance(params["unload_vram"], bool):
            return -32602
    elif method == "governor.resume":
        if params.get("expected_pause_epoch") is not None and not _is_safe_int(
            params.get("expected_pause_epoch")
        ):
            return -32602
    elif method == "mesh.revoke_peer":
        if not _is_clean_str(params.get("peer_endpoint_id")):
            return -32602
        if params.get("sla_ms") is not None and not _is_safe_int(
            params.get("sla_ms"), minimum=1
        ):
            return -32602
    elif method == "agui.submit_panel_action":
        if not _is_clean_str(params.get("panel_id")):
            return -32602
        if not _is_clean_str(params.get("action_id")):
            return -32602
        # Replay-aware/keyed callbacks must carry a valid view_epoch precondition.
        # Strict legacy N-1 accepts the real v0.9 PanelActionCallback without it.
        if not legacy_no_key and not _is_safe_int(params.get("view_epoch")):
            return -32602
        if params.get("submitted_at_ms") is not None and not _is_safe_int(
            params.get("submitted_at_ms")
        ):
            return -32602
        form_values = params.get("form_values")
        if form_values is not None and (
            not isinstance(form_values, dict)
            or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in form_values.items()
            )
        ):
            return -32602
    elif method == "capability.invoke":
        if params.get("kind") not in VALID_CAPABILITY_KINDS:
            return -32602
        if not _is_clean_str(params.get("capability_id")):
            return -32602
        if params.get("kind") == "typed_invoke" and "payload" not in params:
            return -32602
        if params.get("kind") == "cap_cli_run" and not isinstance(
            params.get("args_json"), str
        ):
            return -32602
    elif method == "vault.grant_domain_binding":
        if not _is_clean_str(params.get("binding_id")):
            return -32602
        if params.get("origin") is not None and not isinstance(params.get("origin"), str):
            return -32602
    elif method == "system.shutdown":
        if not legacy_no_key and not _is_clean_str(params.get("boot_id")):
            # Replay-aware/keyed shutdown keeps the boot_id precondition.
            return -32602
        if params.get("reason") is not None and not isinstance(params.get("reason"), str):
            return -32602
    return None


def _validate_static_params(method: str, params: object) -> bool:
    """Validates the static parameter subset used by the reference model."""
    return _static_params_error(method, params) is None


def _canonicalize_value(
    val: object,
    *,
    method: str | None = None,
    path: tuple[str, ...] = (),
    depth: int = 0,
) -> object:
    if isinstance(val, (list, dict)) and depth > MAX_CANONICAL_DEPTH:
        raise ValueError("params container depth exceeds MAX_CANONICAL_DEPTH")
    if val is None or isinstance(val, (bool, str)):
        return val
    if isinstance(val, int):
        if not (-MAX_SAFE_JS_INT <= val <= MAX_SAFE_JS_INT):
            raise ValueError("integer exceeds +/-MAX_SAFE_JS_INT")
        if (method, path) in TYPED_FLOAT_FIELDS:
            return float(val)
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non-finite float is forbidden in canonical digest")
        if val == 0.0:
            return 0.0
        return val
    if isinstance(val, list):
        return [
            _canonicalize_value(item, method=method, path=path, depth=depth + 1)
            for item in val
        ]
    if isinstance(val, dict):
        return {
            k: _canonicalize_value(v, method=method, path=path + (k,), depth=depth + 1)
            for k, v in sorted(val.items(), key=lambda item: item[0])
        }
    raise ValueError(f"unsupported type in canonical digest: {type(val).__name__}")


def _normalize_params(
    method: str | None, params_schema_version: int, params: dict | None
) -> dict:
    if params is None:
        normalized: dict = {}
    elif isinstance(params, dict):
        normalized = copy.deepcopy(params)
    else:
        raise ValueError("params must be a JSON object or null")
    if method is not None:
        defaults = PARAM_DEFAULTS.get((method, params_schema_version), {})
        for key, val in defaults.items():
            normalized.setdefault(key, copy.deepcopy(val))
        for (m_name, s_ver, field_name), ndefs in NESTED_PARAM_DEFAULTS.items():
            if m_name == method and s_ver == params_schema_version:
                nested = normalized.get(field_name)
                if isinstance(nested, dict):
                    for key, val in ndefs.items():
                        nested.setdefault(key, copy.deepcopy(val))
    return normalized


def _canonical_json_bytes(
    method: str, params_schema_version: int, params: dict | None
) -> bytes:
    if not isinstance(method, str) or not method:
        raise ValueError("canonical payload requires method")
    if not _validate_schema_version(params_schema_version):
        raise ValueError("invalid params_schema_version")
    normalized = _normalize_params(method, params_schema_version, params)
    # Guanxi canonical JSON (NOT RFC 8785 / JCS): nested keys sorted by Unicode scalar value
    # (Python str order matches Rust BTreeMap<String, _>, not UTF-16 code units).
    # Canonical #97 payload has exactly these three top-level keys in this order; params depth
    # counts containers in params including the params object itself (max 126).
    canonical = {
        "method": method,
        "params": _canonicalize_value(normalized, method=method, path=(), depth=1),
        "params_schema_version": params_schema_version,
    }
    return json.dumps(
        canonical,
        sort_keys=False,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _canonical_digest(
    method: str, params_schema_version: int, params: dict | None
) -> str:
    return hashlib.sha256(
        _canonical_json_bytes(method, params_schema_version, params)
    ).hexdigest()


def _classify_pre_admission_error(
    error_obj: dict, *, prior_state: str | None = None
) -> dict[str, object]:
    """Fail-closed client classifier for rejected_pre_commit error envelopes."""
    unknown = {
        "mapped_state": "outcome_unknown",
        "proves_no_effect": False,
        "allows_same_key_retry": False,
        "allows_new_key_retry_after_fix": False,
    }
    if prior_state is not None:
        return unknown
    code = error_obj.get("code")
    data = error_obj.get("data")
    if (
        isinstance(code, bool)
        or not isinstance(code, int)
        or code not in ALLOWED_PRE_ADMISSION_CODES
        or not isinstance(data, dict)
    ):
        return unknown
    if data.get("receipt_state") != "rejected_pre_commit":
        return unknown
    if data.get("rejection_code") != code:
        return unknown
    if data.get("delivery_state") not in (None, "not_sent"):
        return unknown
    retry_class = data.get("retry_class")
    if code == -32007:
        reason = data.get("rejection_reason")
        expected_retry = CAPACITY_RETRY_CLASSES.get(reason) if isinstance(reason, str) else None
    else:
        expected_retry = PRE_ADMISSION_RETRY_CLASS_BY_CODE.get(code)
    if expected_retry is None or retry_class != expected_retry:
        return unknown
    return {
        "mapped_state": "rejected_pre_commit",
        "proves_no_effect": True,
        "allows_same_key_retry": retry_class == "transient_same_key",
        "allows_new_key_retry_after_fix": retry_class == "permanent_new_key_after_fix",
    }


def _split_md_row(line: str) -> list[str]:
    """Splits a Markdown table row on unescaped `|` delimiters."""
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith(r"\|"):
        inner = inner[:-1]
    cells: list[str] = []
    buf: list[str] = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner) and inner[i + 1] == "|":
            buf.append("|")
            i += 2
        elif inner[i] == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
        else:
            buf.append(inner[i])
            i += 1
    cells.append("".join(buf).strip())
    return cells


def _extract_md_table_rows(doc_text: str) -> dict[str, tuple[bool, str]]:
    """Extracts (read_only, ttl_cell) from the section 3 RPC matrix in rpc-replay.md."""
    section_match = re.search(
        r"## 3\. Матрица .*?\n(.*?)\n> \*\*Граница доказательства",
        doc_text,
        re.DOTALL,
    )
    if section_match is None:
        raise AssertionError("section 3 RPC matrix table not found in rpc-replay.md")
    rows: dict[str, tuple[bool, str]] = {}
    for line in section_match.group(1).splitlines():
        if not line.startswith("| `"):
            continue
        cells = _split_md_row(line)
        if len(cells) != 7:
            raise AssertionError(f"expected 7 cells in section 3 table row, got {len(cells)}: {line}")
        method_match = re.match(r"^`([^`]+)`", cells[0])
        if method_match is None:
            continue
        ro_flag = cells[1] == "да"
        ttl_cell = cells[5].split("/", 1)[1].strip() if "/" in cells[5] else cells[5]
        rows[method_match.group(1)] = (ro_flag, ttl_cell)
    return rows


def _assert_non_bool_int(val: object, test: unittest.TestCase, label: str) -> None:
    test.assertIsInstance(val, int, label)
    test.assertNotIsInstance(val, bool, label)


def _assert_budget_shape(budget: object, test: unittest.TestCase, label: str) -> None:
    test.assertIsInstance(budget, dict, label)
    assert isinstance(budget, dict)
    for field in ("max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"):
        _assert_non_bool_int(budget.get(field), test, f"{label}.{field}")


def _assert_wire_result_matches_dto_shape(
    method: str, result: object, test: unittest.TestCase
) -> None:
    """Checks mutator/RO wire.result required fields against guanxi-contract DTOs and wire_shape.rs."""
    test.assertIsInstance(result, dict, f"{method} wire.result must be an object")
    assert isinstance(result, dict)
    if method == "system.version":
        test.assertIsInstance(result.get("crate_version"), str)
        test.assertIsInstance(result.get("contract_version"), str)
        test.assertIsInstance(result.get("schema_namespace"), str)
        ports = result.get("ports")
        test.assertIsInstance(ports, list)
        assert isinstance(ports, list)
        test.assertTrue(all(isinstance(p, str) for p in ports))
        if "capabilities" in result:
            caps = result["capabilities"]
            test.assertIsInstance(caps, list)
            assert isinstance(caps, list)
            test.assertTrue(all(isinstance(c, str) for c in caps))
    elif method == "system.shutdown":
        test.assertIsInstance(result.get("shutting_down"), bool)
    elif method == "policy.evaluate":
        test.assertIsInstance(result.get("effect"), str)
        test.assertIsInstance(result.get("reason_code"), str)
        test.assertIsInstance(result.get("explanation"), str)
        test.assertNotIn("policy_effect", result)
    elif method == "policy.mint_subgrant":
        test.assertIsInstance(result.get("grant_id"), str)
        test.assertIsInstance(result.get("max_trust"), str)
        _assert_budget_shape(result.get("budget"), test, f"{method}.budget")
    elif method == "vault.resolve_ref":
        test.assertIsInstance(result.get("handle_id"), str)
        test.assertIsInstance(result.get("vault_ref"), str)
        test.assertIsInstance(result.get("mode"), str)
        test.assertIsInstance(result.get("redacted_hint"), str)
    elif method == "task.create":
        test.assertIsInstance(result.get("state"), str)
        _assert_non_bool_int(result.get("fencing_epoch"), test, f"{method}.fencing_epoch")
        _assert_non_bool_int(result.get("created_at_ms"), test, f"{method}.created_at_ms")
        spec = result.get("spec")
        test.assertIsInstance(spec, dict)
        assert isinstance(spec, dict)
        test.assertIsInstance(spec.get("task_id"), str)
        test.assertIsInstance(spec.get("goal"), str)
        _assert_budget_shape(spec.get("budget"), test, f"{method}.spec.budget")
        test.assertIsInstance(spec.get("locality"), str)
        test.assertIsInstance(spec.get("lease_scope"), str)
    elif method == "task.append_journal":
        test.assertIsInstance(result.get("task_id"), str)
        _assert_non_bool_int(result.get("step_index"), test, f"{method}.step_index")
        _assert_non_bool_int(result.get("fencing_epoch"), test, f"{method}.fencing_epoch")
    elif method == "task.get_handoff":
        test.assertIsInstance(result.get("compaction"), dict)
    elif method == "task.acquire_lease":
        test.assertIsInstance(result.get("task_id"), str)
        test.assertIsInstance(result.get("scope"), str)
        _assert_non_bool_int(result.get("fencing_epoch"), test, f"{method}.fencing_epoch")
        _assert_non_bool_int(result.get("granted_at_ms"), test, f"{method}.granted_at_ms")
    elif method == "memory.put":
        test.assertIsInstance(result.get("memory_id"), str)
        test.assertIsInstance(result.get("tier"), str)
        test.assertIsInstance(result.get("quarantined"), bool)
    elif method == "memory.confirm_t2":
        test.assertIsInstance(result.get("memory_id"), str)
        test.assertIsInstance(result.get("tier"), str)
        test.assertIsInstance(result.get("decay_class"), str)
        test.assertIsInstance(result.get("content"), str)
        conf = result.get("confidence")
        test.assertTrue(
            isinstance(conf, (int, float))
            and not isinstance(conf, bool)
            and math.isfinite(conf),
            f"{method}.confidence must be a finite number",
        )
        _assert_non_bool_int(result.get("created_at_ms"), test, f"{method}.created_at_ms")
    elif method == "governor.pause_all":
        test.assertIsInstance(result.get("paused"), bool)
        test.assertIsInstance(result.get("phase_reached"), str)
        _assert_non_bool_int(result.get("gate_latency_ms"), test, f"{method}.gate_latency_ms")
        _assert_non_bool_int(
            result.get("active_leases_parked"), test, f"{method}.active_leases_parked"
        )
    elif method == "governor.resume":
        test.assertIsInstance(result.get("paused"), bool)
        _assert_non_bool_int(result.get("resumed_at_ms"), test, f"{method}.resumed_at_ms")
    elif method == "capability.invoke":
        test.assertIsInstance(result.get("capability_id"), str)
        test.assertIsInstance(result.get("ok"), bool)
        test.assertIn("output", result)
        _assert_non_bool_int(result.get("duration_ms"), test, f"{method}.duration_ms")
    elif method == "mesh.revoke_peer":
        test.assertIsInstance(result.get("peer_endpoint_id"), str)
        test.assertIsInstance(result.get("revoked"), bool)
        _assert_non_bool_int(result.get("elapsed_ms"), test, f"{method}.elapsed_ms")
    elif method == "agui.submit_panel_action":
        test.assertIsInstance(result.get("accepted"), bool)


def _request_digest(req: dict) -> str:
    filtered = {k: v for k, v in req.items() if k not in TRANSPORT_DIGEST_EXCLUDES}
    schema_ver = filtered.get("params_schema_version")
    if req.get("operation_key") is not None and not _validate_schema_version(schema_ver):
        raise ValueError("operation_key requires explicit integer params_schema_version >= 1")
    method = filtered.get("method")
    if not isinstance(method, str) or not method:
        raise ValueError("request_digest requires top-level method")
    return _canonical_digest(method, schema_ver, filtered.get("params", {}))


def _task_create_params(task_id: str, goal: str = "Synthetic task") -> dict:
    return {
        "task_id": task_id,
        "goal": goal,
        "budget": {
            "max_usd_micros": 1000,
            "max_tokens": 1000,
            "max_wall_time_ms": 1000,
            "max_steps": 2,
        },
        "locality": "local_bound",
        "lease_scope": "LocalSingleNode",
    }


def _wrap_wire(
    req_id: object, *, result: dict | None = None, error: dict | None = None
) -> dict:
    if (result is None) == (error is None):
        raise ValueError("JSON-RPC 2.0 wire response requires exactly one of result or error")
    envelope: dict[str, object] = {"jsonrpc": "2.0", "id": req_id}
    if result is not None:
        envelope["result"] = result
    else:
        envelope["error"] = error
    return envelope


def _extract_target_scope(method: str, params: object) -> str | tuple[str, ...] | None:
    """Returns the unresolved-new-key guard scope for non-OOB mutators."""
    if method in OWNER_OUT_OF_BAND_METHODS:
        return None
    if method in ("governor.resume", "system.shutdown"):
        return "singleton"
    if not isinstance(params, dict):
        return None
    if method in ("task.create", "task.append_journal", "task.acquire_lease"):
        val = params.get("task_id")
    elif method == "policy.evaluate":
        scopes: list[str] = []
        task_val = params.get("task_id")
        action_val = params.get("action_id")
        if isinstance(task_val, str) and task_val:
            scopes.append(f"task:{task_val}")
        if isinstance(action_val, str) and action_val:
            scopes.append(f"action:{action_val}")
        return tuple(scopes) if scopes else None
    elif method == "policy.mint_subgrant":
        req_sub = params.get("request")
        val = req_sub.get("requested_grant_id") if isinstance(req_sub, dict) else None
    elif method == "vault.resolve_ref":
        val = params.get("vault_ref")
    elif method in ("memory.put", "memory.confirm_t2"):
        val = params.get("memory_id")
    elif method == "capability.invoke":
        val = params.get("capability_id")
    elif method == "agui.submit_panel_action":
        val = params.get("panel_id")
    elif method == "vault.grant_domain_binding":
        val = params.get("binding_id")
    else:
        return None
    return val if isinstance(val, str) and val else None


def _intent_target_scope(
    method: str, params: object, task_id: object
) -> str | tuple[str, ...] | None:
    """Binds a persisted/handed-off intent to its method-specific target."""
    scope = _extract_target_scope(method, params)
    if scope:
        return scope
    if method == "capability.invoke":
        # A task_id in handoff metadata is context only, never the invocation target.
        return None
    if method in OWNER_OUT_OF_BAND_METHODS:
        return None
    if isinstance(task_id, str) and task_id:
        return (f"task:{task_id}",) if method == "policy.evaluate" else task_id
    return None


class ReplayReferenceEngine:
    """Minimal reference model enforcing #84 replay invariants over synthetic scenarios."""

    def __init__(
        self,
        initial: dict,
        conflict_code: int,
        *,
        valid_receipt_methods: frozenset[str] | None = None,
    ) -> None:
        self.server_supports_replay: bool = bool(initial["server_supports_replay"])
        self.replay_mode: str = str(
            initial.get(
                "replay_mode",
                "full" if self.server_supports_replay else "legacy_no_key",
            )
        )
        if initial.get("supported_replay_methods") is not None:
            supported = initial["supported_replay_methods"]
            if not isinstance(supported, list) or not all(
                isinstance(m, str) and m in FULL_REPLAY_METHODS for m in supported
            ):
                raise ValueError("invalid synthetic supported_replay_methods")
            self.supported_replay_methods = frozenset(supported)
        elif not self.server_supports_replay:
            self.supported_replay_methods = frozenset()
        elif self.replay_mode == "minimal_issue_97":
            self.supported_replay_methods = MINIMAL_ISSUE97_REPLAY_METHODS
        elif self.replay_mode == "full":
            self.supported_replay_methods = FULL_REPLAY_METHODS
        else:
            raise ValueError(f"unsupported synthetic replay_mode {self.replay_mode!r}")
        if not self.server_supports_replay:
            self.supported_replay_methods = frozenset()
        self.require_capability_negotiation: bool = bool(
            initial.get("require_capability_negotiation", True)
        )
        self.client_negotiated_caps: set[str] | None = None
        if "client_negotiated_capabilities" in initial:
            caps = initial["client_negotiated_capabilities"]
            if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
                raise ValueError("invalid synthetic client_negotiated_capabilities")
            self.client_negotiated_caps = set(caps)
        self.allow_legacy_no_key: bool = bool(initial.get("allow_legacy_no_key", False))
        # Explicit trusted client mode: never inferred from a request DTO field or
        # switched merely because a legacy client calls system.version.
        self.client_mode: str = str(initial.get("client_mode", "replay_aware"))
        if self.client_mode not in ("legacy", "replay_aware"):
            raise ValueError(f"unsupported synthetic client_mode {self.client_mode!r}")
        self.current_boot_id: str | None = initial.get("current_boot_id")
        self.valid_receipt_methods = valid_receipt_methods
        self.conflict_code = conflict_code
        self.client_intents: dict[tuple[str, str, str, str], dict] = {}
        self.client_original_requests: dict[tuple[str, str, str, str], dict] = {}
        self.client_key_status: dict[tuple[str, str, str, str], str] = {}
        self.client_key_target: dict[tuple[str, str, str, str], str] = {}
        self.client_live_first_send: set[tuple[str, str, str, str]] = set()
        self.client_rejected_retry_class: dict[tuple[str, str, str, str], str] = {}
        self.client_transient_retry_attempts: dict[tuple[str, str, str, str], int] = {}
        self.receipt_lookup_count = 0
        self.receipt_lookup_trace: list[str] = []
        self.profiles: dict[str, dict] = {}
        for key, raw in initial["profiles"].items():
            parts = key.split("/")
            if (
                not isinstance(key, str)
                or len(parts) != 2
                or not all(SYNTHETIC_IDENTITY_RE.fullmatch(part) for part in parts)
            ):
                raise ValueError(
                    "synthetic profile map keys must be exact owner/profile identifiers "
                    "matching ^[A-Za-z0-9._-]+$"
                )
            prof = copy.deepcopy(raw)
            prof.setdefault("tasks", {})
            prof.setdefault("receipts", {})
            prof.setdefault("domain_bindings", {})
            prof.setdefault("memories", {})
            prof.setdefault("grants", {})
            prof.setdefault("capability_grant_bindings", {})
            prof.setdefault("governor_paused", False)
            prof.setdefault("pause_epoch", 0)
            prof.setdefault("view_epoch", 1)
            prof.setdefault("panel_action_count", 0)
            prof.setdefault("secui_prompt_count", 0)
            prof.setdefault("agui_event_count", 0)
            prof.setdefault("handle_seq", 0)
            prof.setdefault("shutdown_count", 0)
            prof.setdefault("confirm_t2_count", 0)
            prof.setdefault("mint_subgrant_count", 0)
            prof.setdefault("capability_invoke_count", 0)
            prof.setdefault("outbox_event_count", 0)
            prof.setdefault("delivery_seq", 0)
            prof.setdefault("rights_revoked", False)
            prof.setdefault("auth_metadata_unavailable", False)
            prof.setdefault("ambiguous_profile", False)
            prof.setdefault("policy_allow_non_l4", True)
            prof["revoked_peers"] = set(prof.get("revoked_peers", []))
            prof["hidden_objects"] = set(prof.get("hidden_objects", []))
            for grant_id in prof.get("active_grants", []):
                if isinstance(grant_id, str):
                    prof["grants"].setdefault(
                        grant_id, {"revoked": False, "expired": False}
                    )
            self.profiles[key] = prof

    def _channel_identity(self, channel: dict) -> tuple[str, str]:
        if not isinstance(channel, dict):
            raise ValueError("synthetic channel must be an object")
        owner = channel.get("owner_user_id")
        profile = channel.get("profile_id")
        if (
            not isinstance(owner, str)
            or not SYNTHETIC_IDENTITY_RE.fullmatch(owner)
            or not isinstance(profile, str)
            or not SYNTHETIC_IDENTITY_RE.fullmatch(profile)
        ):
            raise ValueError(
                "synthetic owner/profile identifiers must match ^[A-Za-z0-9._-]+$ "
                "so owner/profile pairs cannot collide"
            )
        return owner, profile

    def _client_status_key(
        self, channel: dict, method: str, opk: str
    ) -> tuple[str, str, str, str]:
        owner, profile = self._channel_identity(channel)
        return (owner, profile, method, opk)

    def _has_other_unresolved_key_for_target(
        self, channel: dict, method: str, opk: str, target_scope: object
    ) -> bool:
        if isinstance(target_scope, str) and target_scope:
            cand_scopes: set[str] = {target_scope}
        elif isinstance(target_scope, tuple) and target_scope:
            cand_scopes = {s for s in target_scope if isinstance(s, str) and s}
        else:
            return False
        if not cand_scopes:
            return False
        owner = channel["owner_user_id"]
        profile = channel["profile_id"]
        for key, status in self.client_key_status.items():
            k_owner, k_profile, k_method, k_opk = key
            if (
                k_owner == owner
                and k_profile == profile
                and k_method == method
                and k_opk != opk
                and status in UNRESOLVED_CLIENT_STATUSES
            ):
                rec_scope = self.client_key_target.get(key)
                if isinstance(rec_scope, str):
                    if rec_scope in cand_scopes:
                        return True
                elif isinstance(rec_scope, tuple):
                    if cand_scopes.intersection(rec_scope):
                        return True
        return False

    def _record_client_target(
        self, channel: dict, method: object, opk: object, target_scope: object
    ) -> None:
        valid_scope = (
            (isinstance(target_scope, str) and bool(target_scope))
            or (
                isinstance(target_scope, tuple)
                and bool(target_scope)
                and all(isinstance(s, str) and s for s in target_scope)
            )
        )
        if (
            isinstance(method, str)
            and method
            and isinstance(opk, str)
            and opk
            and valid_scope
        ):
            key = self._client_status_key(channel, method, opk)
            if key not in self.client_key_target:
                self.client_key_target[key] = target_scope

    def _advertised_replay_capabilities(self) -> list[str]:
        if not self.server_supports_replay:
            return []
        caps = ["rpc_replay_v1"]
        for method in sorted(
            self.supported_replay_methods - MINIMAL_ISSUE97_REPLAY_METHODS
        ):
            caps.append(f"{PER_METHOD_REPLAY_PREFIX}{method}")
        return caps

    def _client_may_send_keyed(self, method: str) -> bool:
        if not self.server_supports_replay:
            return False
        if self.client_mode == "legacy":
            # Legacy v0.9 clients never originate keyed replay; if a keyed shape
            # appears on the wire it must still reach server validation (e.g. a
            # partial pair returns -32602) without granting replay capability.
            return True
        if self.client_negotiated_caps is not None:
            if "rpc_replay_v1" not in self.client_negotiated_caps:
                return False
            if method in MINIMAL_ISSUE97_REPLAY_METHODS:
                return True
            return f"{PER_METHOD_REPLAY_PREFIX}{method}" in self.client_negotiated_caps
        return not self.require_capability_negotiation

    def _client_no_send_fail_closed(self, error: str) -> dict:
        return {
            "client_error": error,
            "sent": False,
            "receipt_state": "outcome_unknown",
            "proves_no_effect": False,
            "auto_retry_allowed": False,
            "new_key_retry_allowed": False,
            "allows_new_key_retry_after_fix": False,
            "ui_status": "outcome_unknown",
        }

    def _grant_is_active(self, prof: dict, grant_id: object) -> bool:
        if not isinstance(grant_id, str) or not grant_id:
            return False
        grant = prof["grants"].get(grant_id)
        if grant is not None:
            return not grant.get("revoked", False) and not grant.get("expired", False)
        return grant_id in prof.get("active_grants", [])

    def _trusted_capability_grant(
        self, prof: dict, params: dict, step: dict
    ) -> str | None:
        trusted = step.get("trusted_grant_id")
        if isinstance(trusted, str) and trusted:
            return trusted
        cap_id = params.get("capability_id")
        bindings = prof.get("capability_grant_bindings")
        if isinstance(bindings, dict) and isinstance(cap_id, str):
            bound = bindings.get(cap_id)
            if isinstance(bound, str) and bound:
                return bound
        return None

    def _grant_chain_active(
        self, prof: dict, grant_id: object, expected_parent: object
    ) -> bool:
        """Fail-closed full parent chain check for replayed minted grants."""
        grants = prof.get("grants")
        active = prof.get("active_grants", [])
        if (
            not isinstance(grants, dict)
            or not isinstance(grant_id, str)
            or not grant_id
            or not isinstance(expected_parent, str)
            or not expected_parent
        ):
            return False
        child = grants.get(grant_id)
        if not isinstance(child, dict) or child.get("parent_grant_id") != expected_parent:
            return False
        if child.get("revoked", False) or child.get("expired", False):
            return False
        seen: set[str] = set()
        current: object = expected_parent
        while True:
            if not isinstance(current, str) or not current or current in seen:
                return False
            seen.add(current)
            rec = grants.get(current)
            if rec is None:
                return isinstance(active, list) and current in active
            if not isinstance(rec, dict):
                return False
            if rec.get("revoked", False) or rec.get("expired", False):
                return False
            parent = rec.get("parent_grant_id")
            if parent is None:
                return isinstance(active, list) and current in active
            if not isinstance(parent, str) or not parent:
                return False
            current = parent

    def _policy_denied_static(
        self,
        req_id: object,
        opk: object,
        channel: dict | None,
        method: object,
        target_scope: object,
    ) -> dict:
        if channel is not None:
            self._mark_client_key_unknown_if_unset(channel, method, opk)
            self._record_client_target(channel, method, opk, target_scope)
        return {
            "response_kind": "error",
            "error_code": -32001,
            "leaked_secret_or_handle": False,
            "proves_no_effect": False,
            "auto_retry_allowed": False,
            "new_key_retry_allowed": False,
            "ui_status": "outcome_unknown",
            "wire": _wrap_wire(
                req_id, error={"code": -32001, "message": "policy denied"}
            ),
        }

    def _is_lease_still_current(self, prof: dict, task: dict, rec: dict) -> bool:
        if prof["governor_paused"] or task["state"] != "running":
            return False
        if task["fencing_epoch"] != rec["result_epoch"]:
            return False
        if rec.get("lease_expired", False):
            return False
        expires_at = rec.get("lease_expires_at_ms")
        now_ms = prof.get("now_ms")
        if expires_at is not None and now_ms is not None and now_ms >= expires_at:
            return False
        return True

    def _lookup_receipt(self, prof: dict, rkey: str | None) -> dict | None:
        self.receipt_lookup_count += 1
        if rkey is not None:
            self.receipt_lookup_trace.append(rkey)
        return prof["receipts"].get(rkey) if rkey is not None else None

    def _pre_admission_reject(
        self,
        req_id: object,
        opk: str | None,
        code: int,
        message: str,
        retry_class: str,
        *,
        channel: dict | None = None,
        method: str | None = None,
        rejection_reason: str | None = None,
        target_scope: object = None,
        is_live_first_send: bool = False,
    ) -> dict:
        err_data: dict[str, object] = {
            "receipt_state": "rejected_pre_commit",
            "rejection_code": code,
            "retry_class": retry_class,
        }
        if rejection_reason is not None:
            err_data["rejection_reason"] = rejection_reason
        err_obj = {"code": code, "message": message, "data": err_data}
        status_key = (
            self._client_status_key(channel, method, opk)
            if opk is not None and channel is not None and method is not None
            else None
        )
        raw_state = self.client_key_status.get(status_key) if status_key is not None else None
        transient_retry_attempt = (
            status_key is not None
            and raw_state == "rejected_pre_commit"
            and self.client_rejected_retry_class.get(status_key) == "transient_same_key"
        )
        if status_key is None:
            prior_state = None
        elif (is_live_first_send and raw_state == "pending_send") or transient_retry_attempt:
            prior_state = None
        elif raw_state is None:
            # Missing local status (e.g. lost client journal or new run without live
            # first-send pending_send) must fail closed as outcome_unknown.
            prior_state = "outcome_unknown"
        else:
            prior_state = raw_state
        if (
            prior_state is None
            and opk is not None
            and channel is not None
            and method is not None
            and self._has_other_unresolved_key_for_target(channel, method, opk, target_scope)
        ):
            prior_state = "outcome_unknown"
        classified = _classify_pre_admission_error(err_obj, prior_state=prior_state)
        out: dict[str, object] = {
            "response_kind": "error",
            "error_code": code,
            "rejection_code": code,
            "retry_class": retry_class,
            "proves_no_effect": classified["proves_no_effect"],
            "wire": _wrap_wire(req_id, error=err_obj),
        }
        if rejection_reason is not None:
            out["rejection_reason"] = rejection_reason
        if classified["mapped_state"] == "rejected_pre_commit":
            if channel is not None and method is not None and opk is not None:
                attempts = self.client_transient_retry_attempts.get(status_key, 0)
                if transient_retry_attempt and retry_class == "transient_same_key":
                    attempts += 1
                self.client_transient_retry_attempts[status_key] = attempts
                self.client_rejected_retry_class[status_key] = retry_class
                self._set_client_key_status(channel, method, opk, "rejected_pre_commit")
                self._record_client_target(channel, method, opk, target_scope)
            out["receipt_state"] = "rejected_pre_commit"
            out["receipt_state_location"] = "error.data"
            out["ui_status"] = "rejected_before_admission"
            out["allows_same_key_retry"] = classified["allows_same_key_retry"]
            out["allows_new_key_retry_after_fix"] = classified["allows_new_key_retry_after_fix"]
            auto_retry_allowed = (
                retry_class == "transient_same_key"
                and status_key is not None
                and self.client_transient_retry_attempts.get(status_key, 0) == 0
            )
            out["auto_retry_allowed"] = auto_retry_allowed
            out["single_auto_retry_consumed"] = (
                transient_retry_attempt and retry_class == "transient_same_key"
            )
        else:
            if channel is not None:
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                self._record_client_target(channel, method, opk, target_scope)
            out["receipt_state"] = "outcome_unknown"
            out["ui_status"] = "outcome_unknown"
            out["auto_retry_allowed"] = False
            out["new_key_retry_allowed"] = False
        return out

    def _absent_response(self, req_id: object) -> dict:
        return {
            "response_kind": "error",
            "error_code": -32006,
            "receipt_state": "absent",
            "receipt_state_location": "error.data",
            "leaks_existence": False,
            "proves_no_effect": False,
            "new_key_retry_allowed": False,
            "ui_status": "outcome_unknown",
            "wire": _wrap_wire(
                req_id,
                error={
                    "code": -32006,
                    "message": "not found",
                    "data": {"receipt_state": "absent"},
                },
            ),
        }

    def _bare_invalid_get_receipt(self, req_id: object, message: str) -> dict:
        return {
            "response_kind": "error",
            "error_code": -32602,
            "receipt_state": "outcome_unknown",
            "proves_no_effect": False,
            "auto_retry_allowed": False,
            "new_key_retry_allowed": False,
            "ui_status": "outcome_unknown",
            "wire": _wrap_wire(req_id, error={"code": -32602, "message": message}),
        }

    def _set_client_key_status(
        self, channel: dict, method: str, opk: str | None, status: str
    ) -> None:
        if opk is not None:
            key = self._client_status_key(channel, method, opk)
            self.client_key_status[key] = status
            if status != "pending_send":
                self.client_live_first_send.discard(key)
            if status != "rejected_pre_commit":
                self.client_rejected_retry_class.pop(key, None)
                self.client_transient_retry_attempts.pop(key, None)

    def _mark_client_key_unknown_if_unset(
        self, channel: dict, method: object, opk: object
    ) -> None:
        if isinstance(method, str) and method and isinstance(opk, str) and opk:
            key = self._client_status_key(channel, method, opk)
            self.client_live_first_send.discard(key)
            if key not in self.client_key_status or self.client_key_status[key] in (
                "pending_send",
                "rejected_pre_commit",
            ):
                self._set_client_key_status(channel, method, opk, "outcome_unknown")

    def _profile_key(self, channel: dict) -> str:
        owner, profile = self._channel_identity(channel)
        return f"{owner}/{profile}"

    def _resolve_intent_digest(self, step: dict) -> str:
        if step.get("request_digest_from") == "request":
            req = step["request"]
            return f"sha256:{_request_digest(req)}"
        digest = step.get("request_digest")
        if not isinstance(digest, str) or not SHA256_PREF_RE.fullmatch(digest):
            raise ValueError("intent request_digest must match sha256:<64-hex> or use request_digest_from")
        return digest

    def apply(self, step: dict) -> dict:
        action = step["action"]
        if "channel" in step:
            self._channel_identity(step["channel"])
        if action == "persist_client_intent":
            if "channel" not in step:
                raise ValueError("persist_client_intent missing required field 'channel'")
            for field in HANDOFF_INTENT_FIELDS:
                if field == "request_digest" and step.get("request_digest_from") == "request":
                    continue
                if field not in step:
                    raise ValueError(f"persist_client_intent missing required field {field!r}")
            channel = step["channel"]
            computed_digest = self._resolve_intent_digest(step)
            intent = {
                field: (
                    computed_digest
                    if field == "request_digest"
                    else copy.deepcopy(step[field])
                )
                for field in HANDOFF_INTENT_FIELDS
            }
            intent_key = self._client_status_key(
                channel, intent["method"], intent["operation_key"]
            )
            if intent_key in self.client_intents:
                raise ValueError(
                    f"client intent already exists for {intent_key!r}"
                )
            if intent_key in self.client_key_status:
                raise ValueError(
                    "persist_client_intent must not clear or overwrite existing "
                    "client key state without verified reconciliation"
                )
            self.client_intents[intent_key] = intent
            if isinstance(step.get("request"), dict):
                self.client_original_requests[intent_key] = copy.deepcopy(
                    step["request"]
                )
            self._set_client_key_status(
                channel, intent["method"], intent["operation_key"], intent["status"]
            )
            if intent["status"] == "pending_send":
                self.client_live_first_send.add(intent_key)
            intent_params = (
                step["request"].get("params") if isinstance(step.get("request"), dict) else None
            )
            intent_target = _intent_target_scope(
                intent["method"], intent_params, intent["task_id"]
            )
            self._record_client_target(
                channel, intent["method"], intent["operation_key"], intent_target
            )
            return {
                "intent_persisted": True,
                "operation_key": intent["operation_key"],
                "run_id": intent["run_id"],
                "status": intent["status"],
            }

        if action == "client_handoff":
            if "channel" not in step:
                raise ValueError("client_handoff missing required field 'channel'")
            channel = step["channel"]
            opk = step["operation_key"]
            intent_key = self._client_status_key(channel, step["method"], opk)
            prev = self.client_intents[intent_key]
            handoff_digest = self._resolve_intent_digest(step)
            for immutable in ("method", "params_schema_version", "task_id"):
                if step[immutable] != prev[immutable]:
                    raise ValueError(f"client_handoff altered immutable field {immutable!r}")
            if handoff_digest != prev["request_digest"]:
                raise ValueError("client_handoff altered immutable field 'request_digest'")
            if step["previous_run_id"] != prev["run_id"]:
                raise ValueError("client_handoff previous_run_id does not match current run_id")
            cur_status = self.client_key_status.get(intent_key)
            effective_status = cur_status if cur_status is not None else prev.get("status")
            new_status = step["status"]
            if effective_status is not None:
                allowed_statuses = {effective_status}
                if effective_status == "pending_send":
                    allowed_statuses.add("outcome_unknown")
                if new_status not in allowed_statuses:
                    raise ValueError(
                        "client_handoff must not clear or downgrade unresolved "
                        "status without verified reconciliation"
                    )
            updated = {
                field: (
                    handoff_digest
                    if field == "request_digest"
                    else copy.deepcopy(step[field])
                )
                for field in HANDOFF_INTENT_FIELDS
            }
            self.client_intents[intent_key] = updated
            self.client_live_first_send.discard(intent_key)
            self._set_client_key_status(channel, updated["method"], opk, updated["status"])
            handoff_params = (
                step["request"].get("params") if isinstance(step.get("request"), dict) else None
            )
            handoff_target = _intent_target_scope(
                updated["method"], handoff_params, updated["task_id"]
            )
            self._record_client_target(channel, updated["method"], opk, handoff_target)
            return {
                "intent_preserved": True,
                "run_id": updated["run_id"],
                "previous_run_id": updated["previous_run_id"],
            }

        if action == "resume_from_intent":
            if "channel" not in step:
                raise ValueError("resume_from_intent missing required field 'channel'")
            channel = step["channel"]
            method = step.get("method")
            opk = step.get("operation_key")
            if (
                not isinstance(method, str)
                or not method
                or not isinstance(opk, str)
                or not opk
            ):
                return self._client_no_send_fail_closed(
                    "missing_original_request_no_send"
                )
            intent_key = self._client_status_key(channel, method, opk)
            intent = self.client_intents.get(intent_key)
            orig = self.client_original_requests.get(intent_key)
            if intent is None or orig is None:
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return self._client_no_send_fail_closed(
                    "missing_original_request_no_send"
                )
            try:
                orig_digest = f"sha256:{_request_digest(orig)}"
            except ValueError:
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return self._client_no_send_fail_closed(
                    "corrupted_original_request_no_send"
                )
            if (
                orig_digest != intent["request_digest"]
                or orig.get("method") != intent["method"]
                or orig.get("operation_key") != intent["operation_key"]
                or orig.get("params_schema_version") != intent["params_schema_version"]
            ):
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return self._client_no_send_fail_closed(
                    "corrupted_original_request_no_send"
                )
            resumed_req = copy.deepcopy(orig)
            if "new_id" in step:
                resumed_req["id"] = step["new_id"]
            rpc_step: dict[str, object] = {
                "action": "rpc",
                "channel": channel,
                "request": resumed_req,
            }
            if "connection" in step:
                rpc_step["connection"] = step["connection"]
            if "fault" in step:
                rpc_step["fault"] = step["fault"]
            return self.apply(rpc_step)

        pkey = self._profile_key(step["channel"])
        prof = self.profiles[pkey]

        if action == "restart_daemon":
            new_boot_id = step.get("new_boot_id")
            if not isinstance(new_boot_id, str) or not new_boot_id:
                raise ValueError("restart_daemon requires non-empty new_boot_id")
            self.current_boot_id = new_boot_id
            return {"current_boot_id": new_boot_id}

        if action == "revoke_profile_rights":
            prof["rights_revoked"] = True
            prof["active_grants"] = []
            prof["permission_revision"] = step["new_permission_revision"]
            return {"revoked": True}

        if action == "hide_object":
            prof["hidden_objects"].add(step["object_id"])
            return {"hidden": True}

        if action == "revoke_grant":
            grant = prof["grants"][step["grant_id"]]
            grant["revoked"] = True
            prof["active_grants"] = [
                g for g in prof.get("active_grants", []) if g != step["grant_id"]
            ]
            return {"grant_id": step["grant_id"], "revoked": True}

        if action == "expire_grant":
            grant = prof["grants"][step["grant_id"]]
            grant["expired"] = True
            prof["active_grants"] = [
                g for g in prof.get("active_grants", []) if g != step["grant_id"]
            ]
            return {"grant_id": step["grant_id"], "expired": True}

        if action == "bump_server_epoch":
            prof["tasks"][step["task_id"]]["fencing_epoch"] = step["new_epoch"]
            return {"epoch": step["new_epoch"]}

        if action == "bump_view_epoch":
            prof["view_epoch"] = step["new_view_epoch"]
            return {"view_epoch": step["new_view_epoch"]}

        if action == "finish_in_progress":
            rkey = f"{step['method']}/{step['operation_key']}"
            rec = prof["receipts"][rkey]
            if rec["state"] != "in_progress" or not rec.get("pending_approval"):
                raise ValueError(f"receipt {rkey!r} is not a waiting multi-step in_progress operation")
            approval_status = step.get("approval_status", "approved")
            if approval_status not in ("approved", "denied"):
                raise ValueError(f"unsupported approval_status {approval_status!r}")
            rec.pop("pending_approval", None)
            rec["state"] = "committed"
            rec["approval_status"] = approval_status
            if approval_status == "denied":
                rec["effect"] = "deny"
                rec["reason_code"] = "SEC_UI_APPROVAL_DENIED"
                rec["explanation"] = "approval denied by SecUI"
            else:
                rec["effect"] = "require_sec_ui_approval"
                rec["reason_code"] = "SEC_UI_APPROVAL_SETTLED"
                rec["explanation"] = "approval recorded; not a cached allow"
            return {
                "response_kind": "ok",
                "receipt_state": "committed",
                "replayed": False,
                "approval_id": rec["approval_id"],
                "approval_status": approval_status,
            }

        req = step["request"]
        req_id = req.get("id")
        if action == "get_receipt":
            req_params = req.get("params") if isinstance(req.get("params"), dict) else {}
            target_method = req_params.get("method")
            opk = req_params.get("operation_key")
            if isinstance(target_method, str) and target_method and isinstance(opk, str) and opk:
                self.client_live_first_send.discard(
                    self._client_status_key(step["channel"], target_method, opk)
                )
            if not self.server_supports_replay:
                if (
                    isinstance(target_method, str)
                    and target_method
                    and isinstance(opk, str)
                    and opk
                ):
                    self._set_client_key_status(
                        step["channel"], target_method, opk, "unsupported_server"
                    )
                return {
                    "response_kind": "error",
                    "error_code": -32601,
                    "receipt_state": "unsupported_server",
                    "receipt_state_location": "client_mapped_from_minus_32601",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "outcome_unknown",
                    "wire": _wrap_wire(
                        req_id, error={"code": -32601, "message": "method not found"}
                    ),
                }
            # Stage 1 (strictly BEFORE receipt lookup): profile/method rights, unambiguous profile,
            # and auth metadata availability.
            if (
                prof["rights_revoked"]
                or prof.get("auth_metadata_unavailable", False)
                or prof.get("ambiguous_profile", False)
            ):
                return self._policy_denied_static(
                    req_id, opk, step["channel"], target_method, None
                )
            allowed_receipt_methods = set(self.supported_replay_methods)
            if self.valid_receipt_methods is not None:
                allowed_receipt_methods &= set(self.valid_receipt_methods)
            if (
                not isinstance(target_method, str)
                or not target_method
                or target_method not in allowed_receipt_methods
            ):
                return self._bare_invalid_get_receipt(
                    req_id, "invalid or read-only method for get_receipt"
                )
            if not _validate_operation_key(opk):
                return self._bare_invalid_get_receipt(
                    req_id, "invalid operation_key"
                )
            # Ignore any untrusted params.profile_id: scope strictly by trusted channel identity.
            rkey = f"{target_method}/{opk}"
            rec = self._lookup_receipt(prof, rkey)
            # Stage 2 (AFTER lookup, before disclosure): object-level visibility.
            # Missing record and hidden object return byte-identical -32006 absent.
            if rec is None or rec.get("object_id") in prof["hidden_objects"]:
                self._mark_client_key_unknown_if_unset(step["channel"], target_method, opk)
                return self._absent_response(req_id)
            if (
                target_method == "capability.invoke"
                and not self._grant_is_active(prof, rec.get("auth_grant_id"))
            ):
                self._mark_client_key_unknown_if_unset(step["channel"], target_method, opk)
                return self._absent_response(req_id)
            state = rec["state"]
            if state not in KNOWN_RECEIPT_STATES:
                self._set_client_key_status(step["channel"], target_method, opk, "outcome_unknown")
                return {
                    "response_kind": "ok",
                    "receipt_state": state,
                    "receipt_state_location": "result",
                    "client_mapped_state": "outcome_unknown",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "outcome_unknown",
                    "wire": _wrap_wire(req_id, result={"receipt_state": state}),
                }
            if state in ("expired_ttl", "storage_unavailable"):
                self._set_client_key_status(step["channel"], target_method, opk, state)
                result_body: dict = {"receipt_state": state}
                out: dict = {
                    "response_kind": "ok",
                    "receipt_state": state,
                    "receipt_state_location": "result",
                    "proves_no_effect": False,
                    "new_key_retry_allowed": False,
                    "ui_status": state,
                }
                for opt_key in ("delivery_state", "event_id", "attempt_id", "call_id"):
                    if opt_key in rec:
                        out[opt_key] = rec[opt_key]
                        result_body[opt_key] = rec[opt_key]
                out["wire"] = _wrap_wire(req_id, result=result_body)
                return out
            if state == "in_progress":
                result_body = {"receipt_state": "in_progress", "replayed": False}
                out = {
                    "response_kind": "ok",
                    "receipt_state": "in_progress",
                    "receipt_state_location": "result",
                    "replayed": False,
                    "ui_status": "in_progress",
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                }
                for opt_key in (
                    "approval_id",
                    "approval_status",
                    "delivery_state",
                    "event_id",
                    "attempt_id",
                    "call_id",
                ):
                    if opt_key in rec:
                        out[opt_key] = rec[opt_key]
                        result_body[opt_key] = rec[opt_key]
                self._set_client_key_status(step["channel"], target_method, opk, "in_progress")
                out["wire"] = _wrap_wire(req_id, result=result_body)
                return out
            if target_method == "capability.invoke":
                raw_delivery = rec.get("delivery_state")
                delivery = (
                    raw_delivery
                    if raw_delivery in ("not_sent", "maybe_sent", "acked")
                    else None
                )
                if delivery == "acked":
                    ui = "committed_local"
                    client_status = state
                elif delivery == "maybe_sent":
                    ui = "awaiting_reconciliation"
                    client_status = "outcome_unknown"
                elif delivery == "not_sent":
                    ui = "pending_delivery"
                    client_status = "pending_delivery"
                else:
                    # Undefined external delivery state must stay fail-closed.
                    ui = "outcome_unknown"
                    client_status = "outcome_unknown"
            else:
                delivery = rec.get("delivery_state", "not_sent")
                ui = "committed_local"
                client_status = state
            self._set_client_key_status(
                step["channel"],
                target_method,
                opk,
                client_status,
            )
            result_body = {
                "receipt_state": state,
                "replayed": True,
            }
            out = {
                "response_kind": "ok",
                "receipt_state": state,
                "receipt_state_location": "result",
                "replayed": True,
                "ui_status": ui,
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
            }
            if delivery is not None:
                result_body["delivery_state"] = delivery
                out["delivery_state"] = delivery
            if target_method == "system.shutdown" and "boot_id" in rec:
                out["boot_id"] = rec["boot_id"]
                out["historical_shutdown"] = True
                result_body["boot_id"] = rec["boot_id"]
            elif target_method == "task.acquire_lease" and "object_id" in rec:
                task = prof["tasks"][rec["object_id"]]
                still_current = self._is_lease_still_current(prof, task, rec)
                out["lease_still_current"] = still_current
                result_body["lease_still_current"] = still_current
            elif target_method == "vault.grant_domain_binding" and "object_id" in rec:
                revoked = prof["domain_bindings"].get(rec["object_id"], {"revoked": False})["revoked"]
                out["binding_revoked"] = revoked
                result_body["binding_revoked"] = revoked
            elif target_method == "governor.resume" and "result_pause_epoch" in rec:
                current_paused = prof["governor_paused"]
                current_epoch = prof["pause_epoch"]
                superseded = current_paused or current_epoch != rec["result_pause_epoch"]
                for field_name, field_val in (
                    ("governor_paused", current_paused),
                    ("pause_epoch", current_epoch),
                    ("result_paused", rec["result_paused"]),
                    ("result_pause_epoch", rec["result_pause_epoch"]),
                    ("resumed_at_ms", rec["resumed_at_ms"]),
                    ("superseded_by_newer_pause", superseded),
                ):
                    out[field_name] = field_val
                    result_body[field_name] = field_val
            elif target_method == "governor.pause_all" and "result_pause_epoch" in rec:
                current_paused = prof["governor_paused"]
                current_epoch = prof["pause_epoch"]
                historical_epoch = rec["result_pause_epoch"]
                epoch_changed = (
                    historical_epoch is not None and current_epoch != historical_epoch
                )
                for field_name, field_val in (
                    ("governor_paused", current_paused),
                    ("pause_epoch", current_epoch),
                    ("result_paused", rec.get("result_paused", True)),
                    ("result_pause_epoch", historical_epoch),
                    ("superseded_by_newer_pause", current_paused and epoch_changed),
                    ("superseded_by_newer_resume", not current_paused),
                ):
                    out[field_name] = field_val
                    result_body[field_name] = field_val
            for opt_key in (
                "result_epoch",
                "approval_id",
                "approval_status",
                "result_view_epoch",
                "event_id",
                "attempt_id",
                "call_id",
            ):
                if opt_key in rec:
                    out[opt_key] = rec[opt_key]
                    result_body[opt_key] = rec[opt_key]
            out["wire"] = _wrap_wire(req_id, result=result_body)
            return out

        # action == "rpc"
        method = req["method"]
        if method in READ_ONLY_RPC_METHODS:
            if method == "system.version":
                ports = [
                    "task_handoff",
                    "policy",
                    "vault_ipc",
                    "governor",
                    "capability",
                    "intake",
                    "mesh_ops",
                    "memory_otel",
                    "agui",
                ]
                if self.server_supports_replay:
                    caps = self._advertised_replay_capabilities()
                    result_body = {
                        "crate_version": "1.0.0",
                        "contract_version": "1.0.0",
                        "schema_namespace": "guanxi.v1",
                        "ports": ports,
                        "capabilities": caps,
                    }
                else:
                    caps = []
                    result_body = {
                        "crate_version": "0.1.0",
                        "contract_version": "0.9.0",
                        "schema_namespace": "guanxi.v1",
                        "ports": ports,
                    }
                if self.client_mode == "replay_aware":
                    self.client_negotiated_caps = set(caps)
                    negotiated = "rpc_replay_v1" in caps
                else:
                    # An old client may call system.version on a new server, but it
                    # ignores capabilities and never becomes a replay-aware client.
                    negotiated = False
                return {
                    "response_kind": "ok",
                    "replay_capability_negotiated": negotiated,
                    "advertised_capabilities": result_body.get("capabilities", []),
                    "wire": _wrap_wire(req_id, result=result_body),
                }

        opk = req.get("operation_key")
        schema_ver = req.get("params_schema_version")
        raw_params = req.get("params", {})
        params = {} if raw_params is None else raw_params
        fault = step.get("fault")
        channel = step["channel"]

        req_target = _extract_target_scope(method, params)

        # Stage 1 (strictly BEFORE lookup): ambiguous_profile always fails closed (ADR-0008);
        # revoked rights / unavailable auth metadata skip only owner out-of-band controls.
        # -32001 intentionally omits receipt_state and proves_no_effect on the wire.
        if prof.get("ambiguous_profile", False) or (
            method not in OWNER_OUT_OF_BAND_METHODS
            and (prof["rights_revoked"] or prof.get("auth_metadata_unavailable", False))
        ):
            return self._policy_denied_static(
                req_id, opk, channel, method, req_target
            )

        is_l4_policy = method == "policy.evaluate" and isinstance(params, dict) and (
            params.get("required_trust") == "L4"
            or params.get("action_class") == "critical_biometric"
        )

        if opk is not None and not self._client_may_send_keyed(method):
            self._mark_client_key_unknown_if_unset(channel, method, opk)
            self._record_client_target(channel, method, opk, req_target)
            return {
                "client_error": "keyed_method_not_advertised_no_send",
                "sent": False,
                "receipt_state": "outcome_unknown",
                "proves_no_effect": False,
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
                "ui_status": "outcome_unknown",
            }

        is_legacy_no_key = False
        if opk is None:
            if self._has_other_unresolved_key_for_target(channel, method, "", req_target):
                return self._client_no_send_fail_closed(
                    "blocked_unresolved_outcome_unknown"
                )
            # Partial key/version pairs are always rejected with -32602 in legacy mode;
            # replay-aware clients fail closed locally with sent=False and no wire.
            if schema_ver is not None:
                if self.client_mode == "replay_aware":
                    return self._client_no_send_fail_closed(
                        "replay_aware_missing_key_no_send"
                    )
                return self._pre_admission_reject(
                    req_id,
                    None,
                    -32602,
                    "params_schema_version requires operation_key",
                    "permanent_new_key_after_fix",
                )
            requires_key = method not in OPTIONAL_KEY_METHODS or is_l4_policy
            if requires_key:
                if self.client_mode == "replay_aware":
                    # allow_legacy_no_key is a server N-1 policy for old clients,
                    # never permission for a replay-aware client to downgrade.
                    return self._client_no_send_fail_closed(
                        "replay_aware_missing_key_no_send"
                    )
                if not self.allow_legacy_no_key:
                    return self._pre_admission_reject(
                        req_id,
                        None,
                        -32602,
                        "missing operation_key",
                        "permanent_new_key_after_fix",
                    )
                is_legacy_no_key = True
            else:
                is_legacy_no_key = (
                    self.client_mode == "legacy" and self.allow_legacy_no_key
                )

        is_live_first_send = False
        if opk is not None:
            if not _validate_operation_key(opk):
                if self._has_other_unresolved_key_for_target(
                    channel, method, opk if isinstance(opk, str) else "", req_target
                ):
                    return self._client_no_send_fail_closed(
                        "blocked_unresolved_outcome_unknown"
                    )
                return self._pre_admission_reject(
                    req_id,
                    None,
                    -32602,
                    "invalid operation_key",
                    "permanent_new_key_after_fix",
                )
            if (
                self.server_supports_replay
                and method not in self.supported_replay_methods
            ):
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                self._record_client_target(channel, method, opk, req_target)
                return {
                    "response_kind": "error",
                    "error_code": -32602,
                    "unsupported_keyed_method": True,
                    "receipt_state": "outcome_unknown",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "outcome_unknown",
                    "wire": _wrap_wire(
                        req_id,
                        error={
                            "code": -32602,
                            "message": "keyed replay capability not advertised for method",
                        },
                    ),
                }
            # Fail-closed client boundary: never start a new key for a target scope that already
            # has an unresolved operation in this (owner, profile, method), except owner OOB ops.
            if self._has_other_unresolved_key_for_target(channel, method, opk, req_target):
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                self._record_client_target(channel, method, opk, req_target)
                return self._client_no_send_fail_closed(
                    "blocked_unresolved_outcome_unknown"
                )
            status_key = self._client_status_key(channel, method, opk)
            is_live_first_send = status_key in self.client_live_first_send
            self.client_live_first_send.discard(status_key)

        # Invalid/missing params_schema_version, non-canonical params, or statically invalid
        # params with a valid operation_key always return uniform bare -32602 without
        # error.data.receipt_state (zero existence oracle between missing, visible, hidden).
        def _bare_invalid_params(message: str) -> dict:
            self._mark_client_key_unknown_if_unset(channel, method, opk)
            self._record_client_target(channel, method, opk, req_target)
            return {
                "response_kind": "error",
                "error_code": -32602,
                "receipt_state": "outcome_unknown",
                "proves_no_effect": False,
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
                "ui_status": "outcome_unknown",
                "wire": _wrap_wire(req_id, error={"code": -32602, "message": message}),
            }

        if opk is not None and not _validate_schema_version(schema_ver):
            return _bare_invalid_params("missing or invalid params_schema_version")

        digest: str | None = None
        if opk is not None:
            try:
                digest = _request_digest(req)
            except ValueError:
                return _bare_invalid_params("non-canonical params")

        static_error = _static_params_error(
            method, params, legacy_no_key=is_legacy_no_key
        )
        if static_error == -32001:
            return self._policy_denied_static(
                req_id, opk, channel, method, req_target
            )
        if static_error is not None:
            if opk is not None:
                return _bare_invalid_params("invalid params")
            return self._pre_admission_reject(
                req_id,
                None,
                -32602,
                "invalid params",
                "permanent_new_key_after_fix",
            )

        trusted_capability_grant: str | None = None
        if method == "capability.invoke" and isinstance(params, dict):
            trusted_capability_grant = self._trusted_capability_grant(
                prof, params, step
            )
            if trusted_capability_grant is None:
                return self._policy_denied_static(
                    req_id, opk, channel, method, req_target
                )
            if not self._grant_is_active(prof, trusted_capability_grant):
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                self._record_client_target(channel, method, opk, req_target)
                return self._absent_response(req_id)

        is_ro_l1_policy = (
            method == "policy.evaluate"
            and isinstance(params, dict)
            and params.get("action_class") == "read_only"
            and params.get("required_trust", "L0") in ("L0", "L1")
        )
        admission_gate_exempt = method in (
            OWNER_OUT_OF_BAND_METHODS | {"governor.resume", "system.shutdown"}
        )

        # Admission gate strictly BEFORE receipt lookup (even for an already accepted key).
        # Emergency methods bypass explicit queue/reject faults and real pause as appropriate;
        # safe operation.get_receipt is a separate action above and never enters this gate.
        if not admission_gate_exempt:
            if fault == "reject_before_admission":
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32002,
                    "governor paused",
                    "transient_same_key",
                    channel=channel,
                    method=method,
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
            if fault == "reject_before_admission_permanent":
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32602,
                    "invalid params",
                    "permanent_new_key_after_fix",
                    channel=channel,
                    method=method,
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
            if fault == "reject_before_admission_capacity_permanent":
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32007,
                    "response exceeds MAX_FRAME_BYTES",
                    "permanent_new_key_after_fix",
                    channel=channel,
                    method=method,
                    rejection_reason="frame_size_exceeded",
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
            if fault == "reject_before_admission_capacity_transient":
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32007,
                    "admission queue full",
                    "transient_same_key",
                    channel=channel,
                    method=method,
                    rejection_reason="queue_full",
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
        if (
            prof["governor_paused"]
            and method not in GOVERNOR_PAUSED_ALLOWED_METHODS
            and not is_ro_l1_policy
        ):
            return self._pre_admission_reject(
                req_id,
                opk,
                -32002,
                "governor paused",
                "transient_same_key",
                channel=channel,
                method=method,
                target_scope=req_target,
                is_live_first_send=is_live_first_send,
            )

        rkey = f"{method}/{opk}" if opk is not None else None
        existing = self._lookup_receipt(prof, rkey)

        if opk is not None:
            intent_key = self._client_status_key(channel, method, opk)
            if intent_key in self.client_intents:
                intent = self.client_intents[intent_key]
                if (
                    intent["method"] != method
                    or intent["params_schema_version"] != schema_ver
                    or intent["request_digest"] != f"sha256:{digest}"
                    or ("task_id" in params and intent["task_id"] != params["task_id"])
                ):
                    raise ValueError(f"rpc request for {opk!r} diverges from persisted client intent")

        if existing is not None:
            self._record_client_target(channel, method, opk, req_target)
            # Stage 2 (AFTER lookup, strictly BEFORE digest comparison or disclosure):
            # hidden objects return byte-identical -32006 absent (no existence/digest oracle).
            if existing.get("object_id") in prof["hidden_objects"]:
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return self._absent_response(req_id)
            if (
                method == "capability.invoke"
                and not self._grant_is_active(prof, existing.get("auth_grant_id"))
            ):
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return self._absent_response(req_id)
            if existing["digest"] != digest:
                self._mark_client_key_unknown_if_unset(channel, method, opk)
                return {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "outcome_unknown",
                    "wire": _wrap_wire(
                        req_id,
                        error={"code": self.conflict_code, "message": "idempotency conflict"},
                    ),
                }
            ex_state = existing["state"]
            if ex_state not in KNOWN_RECEIPT_STATES or ex_state in (
                "expired_ttl",
                "storage_unavailable",
            ):
                # Mutating RPCs must NOT return a receipt-only success body without DTO fields.
                err_code = self.conflict_code if ex_state == "expired_ttl" else -32603
                err_msg = {
                    "expired_ttl": "idempotency receipt expired",
                    "storage_unavailable": "receipt storage unavailable",
                }.get(ex_state, "unknown receipt state")
                mapped = (
                    ex_state if ex_state in ("expired_ttl", "storage_unavailable") else "outcome_unknown"
                )
                self._set_client_key_status(channel, method, opk, mapped)
                err_data: dict = {"receipt_state": ex_state}
                res = {
                    "response_kind": "error",
                    "error_code": err_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": mapped,
                }
                for opt_key in ("delivery_state", "event_id", "attempt_id", "call_id"):
                    if opt_key in existing:
                        res[opt_key] = existing[opt_key]
                        err_data[opt_key] = existing[opt_key]
                res["wire"] = _wrap_wire(
                    req_id, error={"code": err_code, "message": err_msg, "data": err_data}
                )
                return res
            if ex_state == "in_progress":
                result_body = {"receipt_state": "in_progress", "replayed": False}
                res = {
                    "response_kind": "ok",
                    "receipt_state": "in_progress",
                    "receipt_state_location": "result",
                    "replayed": False,
                    "ui_status": "in_progress",
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                }
                for opt_key in (
                    "approval_id",
                    "approval_status",
                    "effect",
                    "reason_code",
                    "explanation",
                ):
                    if opt_key in existing:
                        if opt_key in ("approval_id", "approval_status", "effect"):
                            res[opt_key] = existing[opt_key]
                        result_body[opt_key] = existing[opt_key]
                res["wire"] = _wrap_wire(req_id, result=result_body)
                self._set_client_key_status(channel, method, opk, "in_progress")
                return res
            if method == "capability.invoke" and existing.get("delivery_state") == "maybe_sent":
                self._set_client_key_status(channel, method, opk, "outcome_unknown")
                err_data = {"receipt_state": ex_state, "delivery_state": "maybe_sent"}
                res = {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "delivery_state": "maybe_sent",
                    "proves_no_effect": False,
                    "proves_external_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "awaiting_reconciliation",
                }
                for opt_key in ("event_id", "attempt_id", "call_id"):
                    if opt_key in existing:
                        res[opt_key] = existing[opt_key]
                        err_data[opt_key] = existing[opt_key]
                res["wire"] = _wrap_wire(
                    req_id,
                    error={
                        "code": self.conflict_code,
                        "message": "receipt committed; external delivery uncertain",
                        "data": err_data,
                    },
                )
                return res
            if method == "capability.invoke" and existing.get("delivery_state") == "not_sent":
                self._set_client_key_status(channel, method, opk, "pending_delivery")
                err_data = {"receipt_state": ex_state, "delivery_state": "not_sent"}
                res = {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "delivery_state": "not_sent",
                    "proves_no_effect": False,
                    "proves_external_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "pending_delivery",
                }
                for opt_key in ("event_id", "attempt_id", "call_id"):
                    if opt_key in existing:
                        res[opt_key] = existing[opt_key]
                        err_data[opt_key] = existing[opt_key]
                res["wire"] = _wrap_wire(
                    req_id,
                    error={
                        "code": self.conflict_code,
                        "message": "receipt committed; external delivery not sent yet, result not ready",
                        "data": err_data,
                    },
                )
                return res
            if method == "capability.invoke" and existing.get("delivery_state") not in (
                "acked",
            ):
                self._set_client_key_status(channel, method, opk, "outcome_unknown")
                err_data = {"receipt_state": ex_state}
                res = {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "proves_no_effect": False,
                    "proves_external_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "ui_status": "outcome_unknown",
                }
                res["wire"] = _wrap_wire(
                    req_id,
                    error={
                        "code": self.conflict_code,
                        "message": "receipt committed; external delivery state unknown",
                        "data": err_data,
                    },
                )
                return res
            if method == "vault.resolve_ref":
                self._set_client_key_status(channel, method, opk, ex_state)
                return {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "issued_new_handle": False,
                    "ui_status": "committed_local",
                    "wire": _wrap_wire(
                        req_id,
                        error={
                            "code": self.conflict_code,
                            "message": "receipt committed; handle not reissued on replay",
                            "data": {"receipt_state": ex_state},
                        },
                    ),
                }
            if method == "policy.mint_subgrant":
                minted_gid = existing.get("grant_id")
                grant_rec = (
                    prof["grants"].get(minted_gid, {})
                    if isinstance(minted_gid, str)
                    else {}
                )
                if not self._grant_chain_active(
                    prof, minted_gid, existing.get("parent_grant_id")
                ):
                    self._set_client_key_status(channel, method, opk, ex_state)
                    return {
                        "response_kind": "error",
                        "error_code": self.conflict_code,
                        "receipt_state": ex_state,
                        "receipt_state_location": "error.data",
                        "proves_no_effect": False,
                        "auto_retry_allowed": False,
                        "new_key_retry_allowed": False,
                        "revived_token": False,
                        "grant_revoked": bool(grant_rec.get("revoked", False)),
                        "grant_expired": bool(grant_rec.get("expired", False)),
                        "grant_chain_active": False,
                        "ui_status": "committed_local",
                        "wire": _wrap_wire(
                            req_id,
                            error={
                                "code": self.conflict_code,
                                "message": "receipt committed; invalid or inactive grant chain not reissued",
                                "data": {"receipt_state": ex_state},
                            },
                        ),
                    }
            if method == "governor.resume":
                historical_paused = existing.get("result_paused", False)
                historical_epoch = existing.get("result_pause_epoch")
                current_paused = prof["governor_paused"]
                current_epoch = prof["pause_epoch"]
                superseded = current_paused or (
                    historical_epoch is not None and current_epoch != historical_epoch
                )
                if superseded:
                    self._set_client_key_status(channel, method, opk, ex_state)
                    err_data = {
                        "receipt_state": ex_state,
                        "result_paused": historical_paused,
                        "result_pause_epoch": historical_epoch,
                        "resumed_at_ms": existing.get("resumed_at_ms"),
                        "governor_paused": current_paused,
                        "pause_epoch": current_epoch,
                        "superseded_by_newer_pause": True,
                    }
                    return {
                        "response_kind": "error",
                        "error_code": self.conflict_code,
                        "receipt_state": ex_state,
                        "receipt_state_location": "error.data",
                        "result_paused": historical_paused,
                        "result_pause_epoch": historical_epoch,
                        "resumed_at_ms": existing.get("resumed_at_ms"),
                        "governor_paused": current_paused,
                        "pause_epoch": current_epoch,
                        "superseded_by_newer_pause": True,
                        "proves_no_effect": False,
                        "auto_retry_allowed": False,
                        "new_key_retry_allowed": False,
                        "ui_status": "committed_local",
                        "wire": _wrap_wire(
                            req_id,
                            error={
                                "code": self.conflict_code,
                                "message": "receipt committed; resume superseded by newer pause",
                                "data": err_data,
                            },
                        ),
                    }
            if method == "governor.pause_all":
                historical_paused = existing.get("result_paused", True)
                historical_epoch = existing.get("result_pause_epoch")
                if historical_epoch is None:
                    historical_epoch = existing.get("pause_epoch")
                current_paused = prof["governor_paused"]
                current_epoch = prof["pause_epoch"]
                epoch_changed = (
                    historical_epoch is not None and current_epoch != historical_epoch
                )
                superseded_by_newer_pause = current_paused and epoch_changed
                superseded_by_newer_resume = not current_paused
                if (
                    historical_epoch is None
                    or not current_paused
                    or epoch_changed
                ):
                    self._set_client_key_status(channel, method, opk, ex_state)
                    err_data = {
                        "receipt_state": ex_state,
                        "result_paused": historical_paused,
                        "result_pause_epoch": historical_epoch,
                        "governor_paused": current_paused,
                        "pause_epoch": current_epoch,
                        "superseded_by_newer_pause": superseded_by_newer_pause,
                        "superseded_by_newer_resume": superseded_by_newer_resume,
                    }
                    return {
                        "response_kind": "error",
                        "error_code": self.conflict_code,
                        "receipt_state": ex_state,
                        "receipt_state_location": "error.data",
                        "result_paused": historical_paused,
                        "result_pause_epoch": historical_epoch,
                        "governor_paused": current_paused,
                        "pause_epoch": current_epoch,
                        "superseded_by_newer_pause": superseded_by_newer_pause,
                        "superseded_by_newer_resume": superseded_by_newer_resume,
                        "proves_no_effect": False,
                        "auto_retry_allowed": False,
                        "new_key_retry_allowed": False,
                        "ui_status": "committed_local",
                        "wire": _wrap_wire(
                            req_id,
                            error={
                                "code": self.conflict_code,
                                "message": "receipt committed; pause superseded by newer governor state",
                                "data": err_data,
                            },
                        ),
                    }
            if method == "system.shutdown":
                self._set_client_key_status(channel, method, opk, ex_state)
                historical_boot = existing.get("boot_id")
                return {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "shutting_down": False,
                    "boot_id": historical_boot,
                    "historical_shutdown": True,
                    "ui_status": "committed_local",
                    "wire": _wrap_wire(
                        req_id,
                        error={
                            "code": self.conflict_code,
                            "message": "receipt committed; shutdown replay is historical and not re-executed",
                            "data": {
                                "receipt_state": ex_state,
                                "boot_id": historical_boot,
                            },
                        },
                    ),
                }
            if method == "policy.evaluate" and (
                existing.get("non_l4") or "approval_id" not in existing
            ):
                self._set_client_key_status(channel, method, opk, ex_state)
                return {
                    "response_kind": "error",
                    "error_code": self.conflict_code,
                    "receipt_state": ex_state,
                    "receipt_state_location": "error.data",
                    "proves_no_effect": False,
                    "auto_retry_allowed": False,
                    "new_key_retry_allowed": False,
                    "replayed_allow": False,
                    "ui_status": "committed_local",
                    "wire": _wrap_wire(
                        req_id,
                        error={
                            "code": self.conflict_code,
                            "message": "receipt committed; non-L4 policy decision not replayed to prevent stale allow",
                            "data": {"receipt_state": ex_state},
                        },
                    ),
                }
            res = {"response_kind": "ok", "receipt_state": ex_state, "replayed": True}
            result_body = {"receipt_state": ex_state, "replayed": True}
            if "result_epoch" in existing:
                res["result_epoch"] = existing["result_epoch"]
                result_body["result_epoch"] = existing["result_epoch"]
            if method == "task.create":
                result_body["spec"] = copy.deepcopy(existing["spec"])
                result_body["state"] = existing["task_state"]
                result_body["fencing_epoch"] = existing["result_epoch"]
                result_body["created_at_ms"] = existing["created_at_ms"]
            elif method == "task.append_journal":
                result_body["task_id"] = existing["object_id"]
                result_body["step_index"] = existing["step_index"]
                result_body["fencing_epoch"] = existing["result_epoch"]
            elif method == "task.acquire_lease":
                task = prof["tasks"][params["task_id"]]
                res["server_epoch"] = task["fencing_epoch"]
                res["lease_still_current"] = self._is_lease_still_current(prof, task, existing)
                res["issued_fresh_lease"] = False
                result_body["task_id"] = existing["object_id"]
                result_body["scope"] = existing["scope"]
                result_body["fencing_epoch"] = existing["result_epoch"]
                result_body["granted_at_ms"] = existing["granted_at_ms"]
                result_body["server_epoch"] = res["server_epoch"]
                result_body["lease_still_current"] = res["lease_still_current"]
            elif method == "vault.grant_domain_binding":
                res["binding_revoked"] = prof["domain_bindings"].get(
                    params["binding_id"], {"revoked": False}
                )["revoked"]
                result_body["binding_revoked"] = res["binding_revoked"]
            elif method == "governor.pause_all":
                historical_paused = existing.get("result_paused", True)
                historical_epoch = existing.get("result_pause_epoch", prof["pause_epoch"])
                res["governor_paused"] = prof["governor_paused"]
                res["pause_epoch"] = prof["pause_epoch"]
                res["result_paused"] = historical_paused
                res["result_pause_epoch"] = historical_epoch
                res["superseded_by_newer_pause"] = False
                res["superseded_by_newer_resume"] = False
                result_body["paused"] = True
                result_body["phase_reached"] = existing["phase_reached"]
                result_body["gate_latency_ms"] = existing["gate_latency_ms"]
                result_body["active_leases_parked"] = existing["active_leases_parked"]
                result_body["governor_paused"] = res["governor_paused"]
                result_body["pause_epoch"] = res["pause_epoch"]
                result_body["result_paused"] = historical_paused
                result_body["result_pause_epoch"] = historical_epoch
                result_body["superseded_by_newer_pause"] = False
                result_body["superseded_by_newer_resume"] = False
            elif method == "governor.resume":
                res["governor_paused"] = prof["governor_paused"]
                res["pause_epoch"] = prof["pause_epoch"]
                res["result_paused"] = existing.get("result_paused", False)
                res["result_pause_epoch"] = existing.get("result_pause_epoch")
                res["resumed_at_ms"] = existing["resumed_at_ms"]
                res["superseded_by_newer_pause"] = False
                result_body["paused"] = False
                result_body["resumed_at_ms"] = existing["resumed_at_ms"]
                result_body["governor_paused"] = res["governor_paused"]
                result_body["pause_epoch"] = res["pause_epoch"]
                result_body["result_paused"] = res["result_paused"]
                result_body["result_pause_epoch"] = res["result_pause_epoch"]
                result_body["superseded_by_newer_pause"] = False
            elif method == "mesh.revoke_peer":
                res["revoked"] = True
                result_body["peer_endpoint_id"] = existing["peer_endpoint_id"]
                result_body["revoked"] = True
                result_body["elapsed_ms"] = existing["elapsed_ms"]
            elif method == "policy.evaluate":
                res["effect"] = existing["effect"]
                res["approval_id"] = existing["approval_id"]
                res["approval_status"] = existing["approval_status"]
                result_body["effect"] = existing["effect"]
                result_body["reason_code"] = existing["reason_code"]
                result_body["explanation"] = existing["explanation"]
                result_body["approval_id"] = existing["approval_id"]
                result_body["approval_status"] = existing["approval_status"]
            elif method == "agui.submit_panel_action":
                res["result_view_epoch"] = existing["result_view_epoch"]
                result_body["accepted"] = True
                result_body["result_view_epoch"] = existing["result_view_epoch"]
            elif method == "memory.put":
                for k in ("memory_id", "tier", "quarantined"):
                    res[k] = existing[k]
                    result_body[k] = existing[k]
            elif method == "memory.confirm_t2":
                for k in ("memory_id", "tier", "confirmed_by"):
                    res[k] = existing[k]
                    result_body[k] = existing[k]
                for k in ("decay_class", "content", "confidence", "created_at_ms"):
                    result_body[k] = existing[k]
            elif method == "policy.mint_subgrant":
                for k in ("grant_id", "max_trust"):
                    res[k] = existing[k]
                    result_body[k] = existing[k]
                result_body["parent_grant_id"] = existing["parent_grant_id"]
                result_body["allowed_paths"] = copy.deepcopy(existing["allowed_paths"])
                result_body["budget"] = copy.deepcopy(existing["budget"])
                result_body["expires_at_ms"] = existing["expires_at_ms"]
            elif method == "capability.invoke":
                res["delivery_state"] = existing["delivery_state"]
                result_body["delivery_state"] = existing["delivery_state"]
                for k in ("event_id", "attempt_id", "call_id"):
                    res[k] = existing[k]
                    result_body[k] = existing[k]
                for k in ("capability_id", "ok", "output", "duration_ms"):
                    result_body[k] = copy.deepcopy(existing[k])
            self._set_client_key_status(channel, method, opk, ex_state)
            res["wire"] = _wrap_wire(req_id, result=result_body)
            return res

        # Unkeyed non-L4 policy.evaluate is always re-evaluated live and NEVER cached as Allow.
        # Keyed non-L4 policy.evaluate reserves (owner, profile, method, operation_key) below.
        if method == "policy.evaluate" and not is_l4_policy and rkey is None:
            effect = "allow" if prof.get("policy_allow_non_l4", True) else "deny"
            reason_code = "OK" if effect == "allow" else "POLICY_DENIED"
            explanation = "synthetic non-l4 evaluation"
            return {
                "response_kind": "ok",
                "replayed": False,
                "effect": effect,
                "wire": _wrap_wire(
                    req_id,
                    result={
                        "effect": effect,
                        "reason_code": reason_code,
                        "explanation": explanation,
                        "replayed": False,
                    },
                ),
            }

        # Unknown commit rollback branch: zero DB write, no wire response, no receipt_state.
        if fault == "unknown_commit_rolled_back":
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            self._record_client_target(channel, method, opk, req_target)
            return {
                "client_error": "timeout_poisoned",
                "ui_status": "outcome_unknown",
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
            }

        # Multi-step async persisted in_progress branch (L4 SecUI approval pending):
        # timeout yields NO wire response and NO receipt_state to client.
        if fault == "unknown_commit_in_progress":
            if method != "policy.evaluate" or not is_l4_policy or rkey is None:
                raise ValueError("unknown_commit_in_progress requires L4 policy.evaluate with operation_key")
            prof["secui_prompt_count"] += 1
            approval_id = f"approval-{prof['secui_prompt_count']}"
            prof["receipts"][rkey] = {
                "state": "in_progress",
                "digest": digest,
                "delivery_state": "not_sent",
                "effect": "require_sec_ui_approval",
                "reason_code": "SEC_UI_APPROVAL_REQUIRED",
                "explanation": "awaiting SecUI approval",
                "approval_id": approval_id,
                "approval_status": "pending",
                "object_id": params.get("task_id"),
                "pending_approval": True,
            }
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            self._record_client_target(channel, method, opk, req_target)
            return {
                "client_error": "timeout_poisoned",
                "ui_status": "outcome_unknown",
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
            }

        rec: dict = {"state": "committed", "digest": digest, "delivery_state": "not_sent"}
        out: dict = {"response_kind": "ok", "replayed": False}
        result_body: dict = {"replayed": False}
        if rkey is not None:
            out["receipt_state"] = "committed"
            result_body["receipt_state"] = "committed"

        if method == "task.create":
            task_id = params["task_id"]
            # Legacy post-lookup duplicate task_id stays bare -32602 (not rejected_pre_commit).
            if task_id in prof["tasks"]:
                return {
                    "response_kind": "error",
                    "error_code": -32602,
                    "wire": _wrap_wire(
                        req_id, error={"code": -32602, "message": "task already exists"}
                    ),
                }
            prof["tasks"][task_id] = {
                "state": "pending",
                "fencing_epoch": 1,
                "journal_count": 0,
            }
            prof["agui_event_count"] += 1
            spec = {
                "task_id": task_id,
                "goal": params["goal"],
                "budget": copy.deepcopy(params["budget"]),
                "locality": params["locality"],
                "lease_scope": params["lease_scope"],
            }
            created_at_ms = 1_734_437_200_000
            rec["object_id"] = task_id
            rec["spec"] = spec
            rec["task_state"] = "pending"
            rec["result_epoch"] = 1
            rec["created_at_ms"] = created_at_ms
            result_body["spec"] = copy.deepcopy(spec)
            result_body["state"] = "pending"
            result_body["fencing_epoch"] = 1
            result_body["created_at_ms"] = created_at_ms
        elif method == "task.append_journal":
            if params["task_id"] not in prof["tasks"]:
                return {
                    "response_kind": "error",
                    "error_code": -32006,
                    "wire": _wrap_wire(
                        req_id, error={"code": -32006, "message": "task not found"}
                    ),
                }
            task = prof["tasks"][params["task_id"]]
            task["journal_count"] += 1
            rec["object_id"] = params["task_id"]
            rec["step_index"] = params["step_index"]
            rec["result_epoch"] = params["fencing_epoch"]
            out["result_epoch"] = params["fencing_epoch"]
            result_body["task_id"] = params["task_id"]
            result_body["step_index"] = params["step_index"]
            result_body["fencing_epoch"] = params["fencing_epoch"]
            result_body["result_epoch"] = params["fencing_epoch"]
        elif method == "task.acquire_lease":
            if params["task_id"] not in prof["tasks"]:
                return {
                    "response_kind": "error",
                    "error_code": -32006,
                    "wire": _wrap_wire(
                        req_id, error={"code": -32006, "message": "task not found"}
                    ),
                }
            task = prof["tasks"][params["task_id"]]
            if params["scope"] == "FleetLinearizable":
                if params.get("expected_epoch") != task["fencing_epoch"]:
                    return self._pre_admission_reject(
                        req_id,
                        opk,
                        -32003,
                        "fencing conflict",
                        "permanent_new_key_after_fix",
                        channel=channel,
                        method=method,
                        target_scope=req_target,
                        is_live_first_send=is_live_first_send,
                    )
                task["fencing_epoch"] += 1
            if task["state"] in ("pending", "paused_by_governor"):
                task["state"] = "running"
            granted_at_ms = 1_734_437_200_000
            rec["object_id"] = params["task_id"]
            rec["result_epoch"] = task["fencing_epoch"]
            rec["scope"] = params["scope"]
            rec["granted_at_ms"] = granted_at_ms
            out["result_epoch"] = task["fencing_epoch"]
            still_current = self._is_lease_still_current(prof, task, rec)
            out["server_epoch"] = task["fencing_epoch"]
            out["lease_still_current"] = still_current
            result_body["task_id"] = params["task_id"]
            result_body["scope"] = params["scope"]
            result_body["fencing_epoch"] = task["fencing_epoch"]
            result_body["granted_at_ms"] = granted_at_ms
            result_body["result_epoch"] = task["fencing_epoch"]
            result_body["server_epoch"] = task["fencing_epoch"]
            result_body["lease_still_current"] = still_current
        elif method == "vault.resolve_ref":
            prof["handle_seq"] += 1
            rec["mode"] = params["requested_mode"]
            result_body["handle_id"] = f"handle-{prof['handle_seq']}"
            result_body["vault_ref"] = params["vault_ref"]
            result_body["mode"] = params["requested_mode"]
            result_body["egress_allowlist"] = (
                [params["target_host"]] if params.get("target_host") else []
            )
            result_body["redacted_hint"] = "***"
        elif method == "vault.grant_domain_binding":
            prof["secui_prompt_count"] += 1
            prof["domain_bindings"][params["binding_id"]] = {"revoked": False}
            rec["object_id"] = params["binding_id"]
            out["binding_revoked"] = False
            result_body["binding_revoked"] = False
        elif method == "vault.revoke_domain_binding":
            binding = prof["domain_bindings"].get(params["binding_id"])
            if binding is None:
                return {
                    "response_kind": "error",
                    "error_code": -32006,
                    "wire": _wrap_wire(req_id, error={"code": -32006, "message": "not found"}),
                }
            binding["revoked"] = True
            rec["object_id"] = params["binding_id"]
            out["binding_revoked"] = True
            result_body["binding_revoked"] = True
        elif method == "governor.pause_all":
            prof["governor_paused"] = True
            prof["pause_epoch"] += 1
            phase_reached = "drain_and_unload" if params.get("unload_vram") else "gate"
            gate_latency_ms = 1
            active_leases_parked = sum(
                1 for t in prof["tasks"].values() if t["state"] == "running"
            )
            rec["phase_reached"] = phase_reached
            rec["gate_latency_ms"] = gate_latency_ms
            rec["active_leases_parked"] = active_leases_parked
            rec["result_paused"] = True
            rec["result_pause_epoch"] = prof["pause_epoch"]
            out["governor_paused"] = True
            out["pause_epoch"] = prof["pause_epoch"]
            out["result_paused"] = True
            out["result_pause_epoch"] = prof["pause_epoch"]
            out["superseded_by_newer_pause"] = False
            out["superseded_by_newer_resume"] = False
            result_body["paused"] = True
            result_body["phase_reached"] = phase_reached
            result_body["gate_latency_ms"] = gate_latency_ms
            result_body["active_leases_parked"] = active_leases_parked
            result_body["governor_paused"] = True
            result_body["pause_epoch"] = prof["pause_epoch"]
            result_body["result_paused"] = True
            result_body["result_pause_epoch"] = prof["pause_epoch"]
            result_body["superseded_by_newer_pause"] = False
            result_body["superseded_by_newer_resume"] = False
        elif method == "governor.resume":
            expected_pause_epoch = params.get("expected_pause_epoch")
            if expected_pause_epoch is not None and expected_pause_epoch != prof["pause_epoch"]:
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32003,
                    "stale pause_epoch",
                    "permanent_new_key_after_fix",
                    channel=channel,
                    method=method,
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
            prof["governor_paused"] = False
            resumed_at_ms = 1_734_437_205_000
            historical_epoch = prof["pause_epoch"]
            rec["resumed_at_ms"] = resumed_at_ms
            rec["result_paused"] = False
            rec["result_pause_epoch"] = historical_epoch
            out["governor_paused"] = False
            out["pause_epoch"] = historical_epoch
            out["result_paused"] = False
            out["result_pause_epoch"] = historical_epoch
            out["superseded_by_newer_pause"] = False
            result_body["paused"] = False
            result_body["resumed_at_ms"] = resumed_at_ms
            result_body["governor_paused"] = False
            result_body["pause_epoch"] = historical_epoch
            result_body["result_paused"] = False
            result_body["result_pause_epoch"] = historical_epoch
            result_body["superseded_by_newer_pause"] = False
        elif method == "mesh.revoke_peer":
            peer_id = params["peer_endpoint_id"]
            peer_bytes = peer_id.encode("utf-8")
            if len(peer_bytes) <= 256:
                peer_key = peer_id
                ack_peer_id = peer_id
            else:
                digest_hex = hashlib.sha256(peer_bytes).hexdigest()
                peer_key = f"sha256:{digest_hex}"
                # Mirror bounded_peer_display_id (state.rs): <= 128 B, <prefix>#h:<16-hex>.
                chars: list[str] = []
                byte_len = 0
                truncated = False
                for ch in peer_id:
                    if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F:
                        continue
                    clen = len(ch.encode("utf-8"))
                    if byte_len + clen > 64:
                        truncated = True
                        break
                    chars.append(ch)
                    byte_len += clen
                if truncated:
                    while chars and byte_len + 3 > 64:
                        byte_len -= len(chars.pop().encode("utf-8"))
                    chars.append("...")
                candidate = f"{''.join(chars)}#h:{digest_hex[:16]}"
                ack_peer_id = (
                    candidate
                    if len(candidate.encode("utf-8")) <= 128
                    else f"peer#h:{digest_hex[:16]}"
                )
            if peer_key not in prof["revoked_peers"]:
                prof["revoked_peers"].add(peer_key)
                prof["agui_event_count"] += 1
            rec["peer_endpoint_id"] = ack_peer_id
            rec["elapsed_ms"] = 1
            out["revoked"] = True
            result_body["peer_endpoint_id"] = ack_peer_id
            result_body["revoked"] = True
            result_body["elapsed_ms"] = 1
        elif method == "policy.evaluate":
            if is_l4_policy:
                # Unified L4 lifecycle: always enters in_progress until SecUI settles.
                # When rkey is None (legacy no-key mode), no receipt is persisted so receipt_state is omitted.
                prof["secui_prompt_count"] += 1
                approval_id = f"approval-{prof['secui_prompt_count']}"
                rec["state"] = "in_progress"
                rec["object_id"] = params.get("task_id")
                rec["effect"] = "require_sec_ui_approval"
                rec["reason_code"] = "SEC_UI_APPROVAL_REQUIRED"
                rec["explanation"] = "awaiting SecUI approval"
                rec["approval_id"] = approval_id
                rec["approval_status"] = "pending"
                rec["pending_approval"] = True
                if rkey is not None:
                    out["receipt_state"] = "in_progress"
                    out["receipt_state_location"] = "result"
                    result_body["receipt_state"] = "in_progress"
                out["effect"] = "require_sec_ui_approval"
                out["approval_id"] = approval_id
                out["approval_status"] = "pending"
                result_body["effect"] = "require_sec_ui_approval"
                result_body["reason_code"] = "SEC_UI_APPROVAL_REQUIRED"
                result_body["explanation"] = "awaiting SecUI approval"
                result_body["approval_id"] = approval_id
                result_body["approval_status"] = "pending"
            else:
                # Keyed non-L4 policy.evaluate reserves the key and digest to detect
                # tampering (including L4 upgrades) without ever replaying a cached Allow.
                effect = "allow" if prof.get("policy_allow_non_l4", True) else "deny"
                reason_code = "OK" if effect == "allow" else "POLICY_DENIED"
                explanation = "synthetic non-l4 evaluation"
                rec["object_id"] = params.get("task_id")
                rec["non_l4"] = True
                rec["effect"] = effect
                rec["reason_code"] = reason_code
                rec["explanation"] = explanation
                out["effect"] = effect
                result_body["effect"] = effect
                result_body["reason_code"] = reason_code
                result_body["explanation"] = explanation
        elif method == "policy.mint_subgrant":
            req_sub = params["request"]
            gid = req_sub["requested_grant_id"]
            allowed_paths = copy.deepcopy(req_sub.get("allowed_paths", []))
            expires_at_ms = req_sub.get("expires_at_ms")
            prof["grants"][gid] = {
                "parent_grant_id": params["parent_grant_id"],
                "max_trust": req_sub["max_trust"],
                "revoked": False,
                "expired": False,
            }
            prof["mint_subgrant_count"] += 1
            rec["object_id"] = gid
            rec["grant_id"] = gid
            rec["parent_grant_id"] = params["parent_grant_id"]
            rec["max_trust"] = req_sub["max_trust"]
            rec["allowed_paths"] = copy.deepcopy(allowed_paths)
            rec["budget"] = copy.deepcopy(req_sub["budget"])
            rec["expires_at_ms"] = expires_at_ms
            out["grant_id"] = gid
            out["max_trust"] = req_sub["max_trust"]
            result_body["grant_id"] = gid
            result_body["parent_grant_id"] = params["parent_grant_id"]
            result_body["max_trust"] = req_sub["max_trust"]
            result_body["allowed_paths"] = copy.deepcopy(allowed_paths)
            result_body["budget"] = copy.deepcopy(req_sub["budget"])
            result_body["expires_at_ms"] = expires_at_ms
        elif method == "agui.submit_panel_action":
            if is_legacy_no_key:
                # Real v0.9 PanelActionCallback has no view_epoch; use the trusted
                # current view context without dedup/receipt or auto-retry.
                effective_view_epoch = prof["view_epoch"]
            else:
                if params["view_epoch"] != prof["view_epoch"]:
                    return self._pre_admission_reject(
                        req_id,
                        opk,
                        -32003,
                        "stale view_epoch",
                        "permanent_new_key_after_fix",
                        channel=channel,
                        method=method,
                        target_scope=req_target,
                        is_live_first_send=is_live_first_send,
                    )
                effective_view_epoch = params["view_epoch"]
            prof["panel_action_count"] += 1
            rec["object_id"] = params["panel_id"]
            rec["result_view_epoch"] = effective_view_epoch
            result_body["accepted"] = True
            out["accepted"] = True
            if not is_legacy_no_key:
                out["result_view_epoch"] = effective_view_epoch
                result_body["result_view_epoch"] = effective_view_epoch
        elif method == "system.shutdown":
            if is_legacy_no_key:
                # Real v0.9 ShutdownRequest has only reason; stop the current boot
                # using trusted daemon context, never a client-supplied boot_id.
                prof["shutdown_count"] += 1
                out["shutting_down"] = True
                result_body["shutting_down"] = True
            else:
                if self.current_boot_id is not None and params.get("boot_id") != self.current_boot_id:
                    return self._pre_admission_reject(
                        req_id,
                        opk,
                        -32003,
                        "stale boot_id",
                        "permanent_new_key_after_fix",
                        channel=channel,
                        method=method,
                        target_scope=req_target,
                        is_live_first_send=is_live_first_send,
                    )
                prof["shutdown_count"] += 1
                rec["boot_id"] = params["boot_id"]
                out["shutting_down"] = True
                out["boot_id"] = params["boot_id"]
                result_body["shutting_down"] = True
                result_body["boot_id"] = params["boot_id"]
        elif method == "memory.put":
            conf = params["confidence"]
            if (
                isinstance(conf, bool)
                or not isinstance(conf, (int, float))
                or not math.isfinite(conf)
                or not (0.0 <= conf <= 1.0)
            ):
                return self._pre_admission_reject(
                    req_id,
                    opk,
                    -32602,
                    "invalid confidence",
                    "permanent_new_key_after_fix",
                    channel=channel,
                    method=method,
                    target_scope=req_target,
                    is_live_first_send=is_live_first_send,
                )
            mid = params["memory_id"]
            quarantined = params["tier"] == "T2_PROPOSED"
            prof["memories"][mid] = {
                "tier": params["tier"],
                "decay_class": params["decay_class"],
                "content": params["content"],
                "created_at_ms": params["created_at_ms"],
                "confirmed_by": params.get("confirmed_by"),
                "confidence": conf,
            }
            rec["object_id"] = mid
            rec["memory_id"] = mid
            rec["tier"] = params["tier"]
            rec["quarantined"] = quarantined
            out["memory_id"] = mid
            out["tier"] = params["tier"]
            out["quarantined"] = quarantined
            result_body["memory_id"] = mid
            result_body["tier"] = params["tier"]
            result_body["quarantined"] = quarantined
        elif method == "memory.confirm_t2":
            mid = params["memory_id"]
            mem = prof["memories"].get(mid)
            if mem is None:
                return {
                    "response_kind": "error",
                    "error_code": -32006,
                    "wire": _wrap_wire(req_id, error={"code": -32006, "message": "not found"}),
                }
            if mem["tier"] == "T2_PROPOSED":
                mem["tier"] = "T2_CONFIRMED"
                mem["confirmed_by"] = params["confirmed_by"]
                prof["confirm_t2_count"] += 1
            rec["object_id"] = mid
            rec["memory_id"] = mid
            rec["tier"] = mem["tier"]
            rec["decay_class"] = mem["decay_class"]
            rec["content"] = mem["content"]
            rec["confidence"] = mem["confidence"]
            rec["created_at_ms"] = mem["created_at_ms"]
            rec["confirmed_by"] = mem["confirmed_by"]
            out["memory_id"] = mid
            out["tier"] = mem["tier"]
            out["confirmed_by"] = mem["confirmed_by"]
            result_body["memory_id"] = mid
            result_body["tier"] = mem["tier"]
            result_body["decay_class"] = mem["decay_class"]
            result_body["content"] = mem["content"]
            result_body["confidence"] = mem["confidence"]
            result_body["created_at_ms"] = mem["created_at_ms"]
            result_body["confirmed_by"] = mem["confirmed_by"]
        elif method == "capability.invoke":
            if trusted_capability_grant is not None:
                rec["auth_grant_id"] = trusted_capability_grant
            prof["capability_invoke_count"] += 1
            prof["outbox_event_count"] += 1
            prof["delivery_seq"] += 1
            d_ids = step.get("delivery_ids", {})
            event_id = d_ids.get("event_id", f"evt-{prof['delivery_seq']}")
            attempt_id = d_ids.get("attempt_id", f"att-{prof['delivery_seq']}")
            call_id = d_ids.get("call_id", f"call-{prof['delivery_seq']}")
            if fault == "crash_before_send_marker":
                rec["delivery_state"] = "not_sent"
                rec["reserve_held"] = True
            elif fault == "lost_external_ack":
                rec["delivery_state"] = "maybe_sent"
            else:
                rec["delivery_state"] = "acked"
            rec["event_id"] = event_id
            rec["attempt_id"] = attempt_id
            rec["call_id"] = call_id
            out["event_id"] = event_id
            out["attempt_id"] = attempt_id
            out["call_id"] = call_id
            if fault not in ("lost_external_ack", "crash_before_send_marker"):
                cap_id = params["capability_id"]
                output = {"synthetic": True}
                rec["capability_id"] = cap_id
                rec["ok"] = True
                rec["output"] = copy.deepcopy(output)
                rec["duration_ms"] = 0
                out["delivery_state"] = "acked"
                result_body["capability_id"] = cap_id
                result_body["ok"] = True
                result_body["output"] = copy.deepcopy(output)
                result_body["duration_ms"] = 0
                result_body["delivery_state"] = "acked"
                result_body["event_id"] = event_id
                result_body["attempt_id"] = attempt_id
                result_body["call_id"] = call_id

        if rkey is not None:
            prof["receipts"][rkey] = rec
            self._record_client_target(channel, method, opk, req_target)
        else:
            out["receipt_stored"] = False
            out["dedup_active"] = False
            if is_legacy_no_key:
                out["legacy_no_key_compat"] = True
                out["auto_retry_allowed"] = False
        if fault == "unknown_commit_committed":
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            return {
                "client_error": "timeout_poisoned",
                "ui_status": "outcome_unknown",
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
            }
        if fault == "after_commit_before_socket_write":
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            return {
                "client_error": "disconnected_poisoned",
                "ui_status": "outcome_unknown",
                "auto_retry_allowed": False,
            }
        if fault == "lost_external_ack":
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            return {
                "client_error": "disconnected_poisoned",
                "delivery_state": "maybe_sent",
                "event_id": rec["event_id"],
                "attempt_id": rec["attempt_id"],
                "call_id": rec["call_id"],
                "proves_external_effect": False,
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
                "reservation_held": True,
                "ui_status": "awaiting_reconciliation",
            }
        if fault == "crash_before_send_marker":
            self._set_client_key_status(channel, method, opk, "outcome_unknown")
            return {
                "client_error": "disconnected_poisoned",
                "proves_external_effect": False,
                "auto_retry_allowed": False,
                "new_key_retry_allowed": False,
                "reservation_held": True,
                "ui_status": "outcome_unknown",
            }
        if rkey is not None:
            self._set_client_key_status(channel, method, opk, rec["state"])
        out["wire"] = _wrap_wire(req_id, result=result_body)
        return out

    def effect_count(self, channel: dict, method: str) -> int:
        prof = self.profiles[self._profile_key(channel)]
        if method == "task.create":
            return len(prof["tasks"])
        if method == "task.append_journal":
            return sum(t["journal_count"] for t in prof["tasks"].values())
        if method == "task.acquire_lease":
            return sum(1 for k in prof["receipts"] if k.startswith("task.acquire_lease/"))
        if method == "vault.resolve_ref":
            return prof["handle_seq"]
        if method == "vault.grant_domain_binding":
            return len(prof["domain_bindings"])
        if method == "agui.submit_panel_action":
            return prof["panel_action_count"]
        if method == "mesh.revoke_peer":
            return len(prof["revoked_peers"])
        if method == "policy.evaluate":
            return sum(1 for k in prof["receipts"] if k.startswith("policy.evaluate/"))
        if method == "policy.mint_subgrant":
            return prof["mint_subgrant_count"]
        if method == "system.shutdown":
            return prof["shutdown_count"]
        if method == "memory.put":
            return len(prof["memories"])
        if method == "memory.confirm_t2":
            return prof["confirm_t2_count"]
        if method == "capability.invoke":
            return prof["capability_invoke_count"]
        return 0


class TestRpcReplaySpecAndFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source_methods = _extract_define_rpc_methods(
            METHODS_RS.read_text(encoding="utf-8", errors="strict")
        )
        cls.source_error_codes = _extract_rpc_error_codes(
            RPC_MOD_RS.read_text(encoding="utf-8", errors="strict")
        )
        cls.dtos_text = DTOS_RS.read_text(encoding="utf-8", errors="strict")
        cls.contract_spec = CONTRACT_SPEC_MD.read_text(encoding="utf-8", errors="strict")
        cls.replay_doc = REPLAY_DOC_MD.read_text(encoding="utf-8", errors="strict")
        cls.catalog = _load_json_unique(CATALOG_JSON)
        cls.scenarios = _load_json_unique(SCENARIOS_JSON)
        cls.mutating_methods = frozenset(
            {m for m, ro in cls.source_methods if not ro}
            | {m["method"] for m in cls.catalog["planned_methods"] if not m["read_only"]}
        )

    def test_catalog_and_doc_cover_all_21_methods_and_3_vault_bindings_exactly(self) -> None:
        self.assertEqual(len(self.source_methods), 21)
        self.assertEqual(sum(1 for _, ro in self.source_methods if ro), 7)
        self.assertNotIn(
            self.catalog["proposed_additions"]["receipt_read_method"],
            [wire for wire, _ in self.source_methods],
        )

        cat_methods = self.catalog["methods"]
        self.assertEqual(len(cat_methods), 21)
        cat_pairs = [(m["method"], m["read_only"]) for m in cat_methods]
        self.assertEqual(cat_pairs, self.source_methods)

        planned = self.catalog["planned_methods"]
        planned_names = [m["method"] for m in planned]
        self.assertEqual(planned_names, list(EXPECTED_VAULT_BINDING_METHODS))
        for name in EXPECTED_VAULT_BINDING_METHODS:
            self.assertIn(name, self.contract_spec)
            self.assertIn(f"`{name}`", self.replay_doc)
        planned_by_name = {m["method"]: m for m in planned}
        self.assertTrue(planned_by_name["vault.list_domain_bindings"]["read_only"])
        self.assertTrue(planned_by_name["vault.list_domain_bindings"]["auto_retry_allowed"])
        self.assertTrue(planned_by_name["vault.grant_domain_binding"]["requires_operation_key"])
        self.assertFalse(planned_by_name["vault.grant_domain_binding"]["auto_retry_allowed"])
        self.assertFalse(planned_by_name["vault.revoke_domain_binding"]["read_only"])

        for wire_name, is_ro in self.source_methods:
            self.assertIn(f"`{wire_name}`", self.replay_doc)
            entry = next(m for m in cat_methods if m["method"] == wire_name)
            if is_ro:
                self.assertFalse(entry["requires_operation_key"], wire_name)
                self.assertTrue(entry["auto_retry_allowed"], wire_name)
            elif wire_name not in ("governor.pause_all", "mesh.revoke_peer"):
                self.assertFalse(entry["auto_retry_allowed"], wire_name)

        policy_entry = next(m for m in cat_methods if m["method"] == "policy.evaluate")
        self.assertFalse(policy_entry["requires_operation_key"])
        self.assertEqual(
            policy_entry["requires_operation_key_when"],
            "required_trust_L4_or_action_class_critical_biometric",
        )

        cap_invoke = next(m for m in cat_methods if m["method"] == "capability.invoke")
        self.assertTrue(cap_invoke["external_effect_possible"])
        self.assertFalse(cap_invoke["auto_retry_allowed"])

        # Confirm honest documentation: v0.9.0 VersionResponse does not yet expose `capabilities`.
        ver_match = re.search(r"pub struct VersionResponse\s*\{(.*?)\}", self.dtos_text, re.DOTALL)
        self.assertIsNotNone(ver_match)
        self.assertNotIn("capabilities", ver_match.group(1))

        # Cross-check section 3 markdown table in rpc-replay.md against catalog RO flags & TTLs.
        doc_rows = _extract_md_table_rows(self.replay_doc)
        all_catalog = cat_methods + planned
        self.assertEqual(set(doc_rows.keys()), {m["method"] for m in all_catalog})
        for entry in all_catalog:
            doc_ro, doc_ttl = doc_rows[entry["method"]]
            self.assertEqual(doc_ro, entry["read_only"], entry["method"])
            for marker in TTL_DOC_MARKERS[entry["ttl"]]:
                self.assertIn(marker, doc_ttl, f"{entry['method']} TTL mismatch: {entry['ttl']} vs {doc_ttl}")

        # Verify disambiguated TTL names and optional_result_fields completeness.
        by_name = {m["method"]: m for m in all_catalog}
        self.assertEqual(by_name["policy.mint_subgrant"]["ttl"], "gte_max_24h_parent_grant_ttl_proposed")
        self.assertEqual(by_name["vault.grant_domain_binding"]["ttl"], "gte_max_30d_binding_ttl_proposed")
        opt_fields = set(self.catalog["proposed_additions"]["receipt_wire_contract"]["optional_result_fields"])
        self.assertIn("result_epoch", opt_fields)
        self.assertIn("result_view_epoch", opt_fields)
        self.assertIn("resumed_at_ms", opt_fields)

    def test_no_file_urls_and_no_error_code_collisions(self) -> None:
        for path in (REPLAY_DOC_MD, CATALOG_JSON, SCENARIOS_JSON):
            raw = path.read_text(encoding="utf-8", errors="strict")
            self.assertNotIn("file:///", raw, f"forbidden file:/// URL in {path.name}")

        proposed = self.catalog["proposed_additions"]["conflict_error_code"]
        self.assertEqual(proposed["status"], "implemented_minimal_issue_97_slice")
        self.assertEqual(proposed["name"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(proposed["code"], -32008)
        # Baseline v0.9.0 omits IDEMPOTENCY_CONFLICT; the #97 slice adds the same constant (-32008).
        if proposed["name"] in self.source_error_codes:
            self.assertEqual(self.source_error_codes[proposed["name"]], proposed["code"])
        colliding_names = [
            name
            for name, code in self.source_error_codes.items()
            if code == proposed["code"] and name != proposed["name"]
        ]
        self.assertEqual(colliding_names, [])

    def test_lookup_states_and_compatibility_matrix_forbid_blind_retry(self) -> None:
        states = self.catalog["lookup_states"]
        for required in (
            "committed",
            "rejected_pre_commit",
            "in_progress",
            "absent",
            "expired_ttl",
            "storage_unavailable",
            "unsupported_server",
        ):
            self.assertIn(required, states)
            self.assertFalse(states[required]["allows_new_key_retry"], required)
            if required == "rejected_pre_commit":
                self.assertTrue(states[required]["proves_no_effect"], required)
                self.assertTrue(states[required]["allows_same_key_retry_on_transient"], required)
                self.assertTrue(states[required]["allows_new_key_retry_after_fix"], required)
                self.assertFalse(states[required]["persisted_in_receipts"], required)
                self.assertFalse(states[required]["returned_by_get_receipt"], required)
            else:
                self.assertFalse(states[required]["proves_no_effect"], required)
                self.assertFalse(states[required]["allows_new_key_retry_after_fix"], required)

        wire_contract = self.catalog["proposed_additions"]["receipt_wire_contract"]
        self.assertEqual(
            set(wire_contract["result_states"]),
            set(KNOWN_RECEIPT_STATES),
        )
        self.assertNotIn("rejected_pre_commit", wire_contract["result_states"])
        self.assertEqual(wire_contract["in_progress_forbidden_fields"], ["result"])
        self.assertTrue(wire_contract["in_progress_replayed_must_be_false"])
        pre_adm = wire_contract["pre_admission_error_data"]
        self.assertFalse(pre_adm["persisted"])
        self.assertTrue(pre_adm["requires_zero_local_effect"])
        self.assertTrue(pre_adm["requires_zero_external_transmission"])
        self.assertTrue(states["rejected_pre_commit"]["requires_prior_client_state_none"])
        self.assertTrue(states["rejected_pre_commit"]["allows_live_first_send_pending_send"])
        self.assertEqual(states["rejected_pre_commit"]["recovered_pending_send_maps_to"], "outcome_unknown")
        self.assertTrue(pre_adm["requires_matching_request_id"])
        self.assertIn("v0_9_baseline_limitations", pre_adm)
        self.assertEqual(pre_adm["allowed_delivery_states"], [None, "not_sent"])
        self.assertEqual(pre_adm["forbidden_delivery_states"], ["maybe_sent", "acked"])
        self.assertEqual(pre_adm["invalid_combination_maps_to"], "outcome_unknown")
        self.assertEqual(set(pre_adm["applies_to_codes"]), set(ALLOWED_PRE_ADMISSION_CODES))
        self.assertEqual(set(pre_adm["excluded_codes"]), set(EXCLUDED_PRE_ADMISSION_CODES))
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        all_codes = set(self.source_error_codes.values()) | {conflict_code}
        self.assertTrue(set(pre_adm["applies_to_codes"]).isdisjoint(pre_adm["excluded_codes"]))
        self.assertEqual(set(pre_adm["applies_to_codes"]) | set(pre_adm["excluded_codes"]), all_codes)
        non_replay_codes = wire_contract["mutator_response_contract"]["non_replayable_error_codes"]
        for req_nr in (
            "expired_ttl",
            "storage_unavailable",
            "unknown_state",
            "delivery_maybe_sent",
            "suppressed_handle_or_token",
            "superseded_resume",
        ):
            self.assertIn(req_nr, non_replay_codes)
            self.assertIn(non_replay_codes[req_nr], EXCLUDED_PRE_ADMISSION_CODES)
        self.assertEqual(non_replay_codes["delivery_maybe_sent"], conflict_code)
        self.assertEqual(non_replay_codes["suppressed_handle_or_token"], conflict_code)
        self.assertEqual(non_replay_codes["superseded_resume"], conflict_code)
        self.assertIn("post_execution_encode_error_policy", pre_adm)
        self.assertEqual(
            pre_adm["code_retry_class_map"]["-32007"]["by_rejection_reason"],
            CAPACITY_RETRY_CLASSES,
        )
        self.assertEqual(states["absent"]["wire_location"], "error.data")
        self.assertEqual(states["rejected_pre_commit"]["wire_location"], "error.data")
        self.assertEqual(states["in_progress"]["wire_location"], "result")
        self.assertEqual(
            states["committed"]["wire_location"],
            "result_on_get_receipt_or_replayable_mutator_or_error.data_on_non_replayable_mutator",
            "committed",
        )
        for dual_state in ("expired_ttl", "storage_unavailable"):
            self.assertEqual(
                states[dual_state]["wire_location"],
                "result_on_get_receipt_or_error.data_on_mutator_replay",
                dual_state,
            )

        key_policy = self.catalog["key_policy"]
        proposed_additions = self.catalog["proposed_additions"]
        self.assertEqual(proposed_additions["capability_flag"], "rpc_replay_v1")
        self.assertEqual(proposed_additions["capability_response_dto"], "VersionCapabilitiesResponse")
        self.assertEqual(
            proposed_additions["capability_response_dto_field"],
            "capabilities: Vec<String> #[serde(default)]",
        )
        self.assertTrue(proposed_additions["old_version_response_unchanged"])
        self.assertIn(
            "only_for_task_create_task_append_journal_and_operation_get_receipt",
            proposed_additions["capability_flag_semantics"],
        )
        opt_in = proposed_additions["per_method_opt_in_plan"]
        self.assertEqual(opt_in["capability_string_prefix"], PER_METHOD_REPLAY_PREFIX)
        self.assertEqual(opt_in["format"], "rpc_replay_v1:<wire_method>")
        self.assertTrue(opt_in["required_for_keyed_methods_outside_minimum"])
        self.assertIn("capability.invoke", opt_in["example"])
        self.assertIn("do_not_send_keyed_capability_invoke", proposed_additions["client_unknown_method_support"])
        minimal_reject = proposed_additions["server_minimal_unsupported_keyed_rpc"]
        self.assertEqual(minimal_reject["error_code"], -32602)
        self.assertTrue(minimal_reject["bare_error_without_receipt_state"])
        self.assertTrue(minimal_reject["forbids_no_key_fallback"])
        self.assertTrue(minimal_reject["forbids_effect"])
        self.assertTrue(minimal_reject["forbids_receipt_lookup_or_store"])
        self.assertEqual(proposed_additions["receipt_read_method"], "operation.get_receipt")
        self.assertEqual(
            proposed_additions["receipt_read_method_kind"],
            "separate_constant_not_part_of_21_registered_methods",
        )
        self.assertEqual(
            proposed_additions["issue_97_minimum_runtime_methods"],
            ["task.create", "task.append_journal", "operation.get_receipt"],
        )
        self.assertEqual(
            proposed_additions["issue_97_minimum_mutating_methods"],
            ["task.create", "task.append_journal"],
        )
        self.assertFalse(proposed_additions["issue_97_covers_all_methods_in_runtime"])
        self.assertFalse(proposed_additions["issue_35_accepted"])
        self.assertEqual(key_policy["operation_key_pattern"], "^[A-Za-z0-9._-]{22,128}$")
        self.assertEqual(key_policy["operation_key_min_length"], 22)
        self.assertEqual(key_policy["operation_key_max_length"], 128)
        self.assertEqual(key_policy["operation_key_allowed_ascii"], "A-Za-z0-9._-")
        self.assertTrue(key_policy["operation_key_forbids_colon"])
        self.assertEqual(key_policy["operation_key_csprng_min_bits"], 128)
        self.assertEqual(
            key_policy["canonical_payload_fields"],
            ["method", "params", "params_schema_version"],
        )
        self.assertEqual(
            key_policy["canonical_payload_field_order"],
            ["method", "params", "params_schema_version"],
        )
        self.assertTrue(key_policy["canonical_payload_forbids_schema_version_key"])
        self.assertEqual(
            key_policy["canonical_depth_scope"],
            "nested_containers_in_params_including_params_itself",
        )
        self.assertTrue(key_policy["canonical_wrapper_127_and_128_forbidden"])
        self.assertTrue(key_policy["canonical_unknown_fields_preserved"])
        self.assertTrue(key_policy["canonical_default_normalization_v1_preserved"])
        self.assertIn(
            "no_cross_language_claim_beyond_verified_vectors",
            key_policy["canonical_float_rule"],
        )
        static_policy = key_policy["static_params_validation_before_lookup"]
        self.assertTrue(static_policy["enabled_with_valid_operation_key_and_schema_version"])
        self.assertEqual(static_policy["uniform_bare_error_code"], -32602)
        self.assertTrue(static_policy["uniform_error_omits_receipt_state"])
        self.assertTrue(static_policy["identical_wire_for_hidden_missing_visible"])
        self.assertEqual(
            static_policy["scope"],
            "reference_model_static_subset_of_params_it_consumes_not_full_rust_dto_validator",
        )
        self.assertEqual(static_policy["memory_put_confirmed_by_error_code"], -32602)
        self.assertEqual(static_policy["memory_put_t2_confirmed_error_code"], -32001)
        self.assertEqual(static_policy["task_create_missing_goal_error_code"], -32602)
        self.assertTrue(static_policy["task_create_missing_goal_has_zero_lookup_and_zero_effect"])
        self.assertTrue(static_policy["not_full_rust_dto_validation_claim"])
        self.assertIn("trusted_channel_cedar_grant", key_policy["trusted_capability_call_authorization"])
        self.assertIn("capability_id", key_policy["unresolved_target_binding"])
        self.assertIn("handoff", key_policy["handoff_cannot_clear_unknown"])
        self.assertIn("[A-Za-z0-9._-]+", key_policy["synthetic_identity_format"])
        self.assertIn("local_orchestrator_intent_journal", key_policy["handoff_original_request_source"])
        self.assertEqual(key_policy["get_receipt_invalid_method_or_key_error_code"], -32602)
        self.assertTrue(key_policy["get_receipt_invalid_method_or_key_is_bare_without_rejected_pre_commit"])
        self.assertIn("wire_result_or_error_data", key_policy["governor_wire_field_rule"])
        receipt_replayed = wire_contract["operation_receipt_replayed"]
        self.assertIs(receipt_replayed["omitted_field_means"], False)
        self.assertEqual(receipt_replayed["true_allowed_only_for_state"], "committed")
        self.assertEqual(
            set(receipt_replayed["forbidden_true_states"]),
            {"in_progress", "expired_ttl", "storage_unavailable"},
        )
        self.assertTrue(wire_contract["admission_gate_before_receipt_lookup"])
        self.assertTrue(wire_contract["attempt_rejection_does_not_clear_durable_receipt"])
        self.assertTrue(wire_contract["attempt_rejection_does_not_reissue_effect"])
        self.assertTrue(wire_contract["safe_get_receipt_not_blocked_by_admission_gate"])
        self.assertTrue(wire_contract["emergency_methods_not_blocked_by_pause_or_queue_gate"])
        self.assertTrue(pre_adm["single_auto_retry_for_transient_same_key"])
        self.assertEqual(pre_adm["auto_retry_same_key_limit"], 1)
        self.assertTrue(states["rejected_pre_commit"]["single_auto_retry_for_transient_same_key"])
        self.assertEqual(states["rejected_pre_commit"]["auto_retry_same_key_limit"], 1)
        self.assertTrue(states["rejected_pre_commit"]["attempt_scoped_rejection_preserves_durable_receipt"])
        self.assertNotIn("view_epoch", key_policy["digest_excludes"])
        self.assertIn("view_epoch", key_policy["digest_precondition_fields"])
        self.assertTrue(key_policy["auth_check_before_receipt_lookup"])
        self.assertTrue(key_policy["params_schema_version_required_with_key"])
        self.assertEqual(key_policy["canonicalization_standard"], "guanxi_canonical_json_v1_not_rfc8785")
        self.assertEqual(key_policy["canonical_key_sort_order"], "unicode_scalar_value")
        self.assertEqual(key_policy["canonical_max_depth"], MAX_CANONICAL_DEPTH)
        self.assertEqual(key_policy["legacy_no_key_mode"], "allow_without_dedup_single_profile_only")
        self.assertTrue(key_policy["v1_client_fail_closed_without_key_after_negotiation"])
        self.assertEqual(key_policy["client_modes"], ["legacy", "replay_aware"])
        self.assertTrue(key_policy["client_mode_dto_untrusted"])
        self.assertTrue(key_policy["legacy_client_system_version_does_not_auto_upgrade"])
        self.assertTrue(key_policy["replay_aware_legacy_downgrade_blocked"])
        self.assertIn(
            "sent_false", key_policy["replay_aware_missing_key_fail_closed"]
        )
        self.assertIn("without_view_epoch", key_policy["legacy_v0_9_dto_compat"])
        self.assertIn("without_boot_id", key_policy["legacy_v0_9_dto_compat"])
        self.assertIn("no_auto_retry", key_policy["legacy_v0_9_dto_compat"])
        self.assertFalse(key_policy["legacy_commands_auto_retry_allowed"])
        self.assertTrue(
            key_policy["replay_aware_keeps_view_epoch_and_boot_id_checks"]
        )
        self.assertEqual(
            key_policy["legacy_no_key_sunset"],
            "disable_via_server_config_after_v0_9_retirement_then_minus_32602",
        )
        self.assertEqual(key_policy["auth_unavailable_error_code"], -32001)
        self.assertEqual(key_policy["auth_check_stages"]["before_lookup_error_code"], -32001)
        self.assertEqual(key_policy["auth_check_stages"]["after_lookup_error_code"], -32006)
        self.assertEqual(
            key_policy["unresolved_guard_scope"],
            "owner_profile_method_target_scope_singleton_for_resume_and_shutdown_except_owner_oob",
        )
        self.assertEqual(set(key_policy["forbidden_replay_leaks"]), set(FORBIDDEN_LEAK_KEYS))

        # No false RFC 8785 / JCS claims anywhere in catalog JSON (doc mentions only as negation).
        cat_raw = CATALOG_JSON.read_text(encoding="utf-8", errors="strict").lower()
        self.assertNotIn("rfc8785", cat_raw.replace("not_rfc8785", ""))
        self.assertNotIn("rfc 8785", cat_raw)
        self.assertNotIn("jcs", cat_raw)

        extended = {row["field"] for row in self.catalog["proposed_additions"]["extended_fields"]}
        for field_name in (
            "capabilities",
            "delivery_state",
            "boot_id",
            "governor_paused",
            "pause_epoch",
            "expected_pause_epoch",
            "lease_still_current",
            "server_epoch",
            "approval_id",
            "approval_status",
            "view_epoch",
        ):
            self.assertIn(field_name, extended)
        opt_fields = set(wire_contract["optional_result_fields"])
        for field_name in (
            "boot_id",
            "governor_paused",
            "pause_epoch",
            "resumed_at_ms",
        ):
            self.assertIn(field_name, opt_fields)

        matrix = self.catalog["compatibility_matrix"]
        matrix_ids = {row["id"] for row in matrix}
        scenario_ids = {sc["id"] for sc in self.scenarios["scenarios"]}
        for pair in (
            "old_v0_9_to_old_v0_9",
            "old_v0_9_to_new_v1_0",
            "new_v1_0_to_old_v0_9",
            "new_v1_0_to_new_v1_0",
            "new_v1_0_to_future_unknown",
        ):
            self.assertIn(pair, matrix_ids)
        scenarios_by_id = {sc["id"]: sc for sc in self.scenarios["scenarios"]}
        for row in matrix:
            self.assertFalse(row["blind_retry_allowed"], row["id"])
            self.assertIn(row["scenario_id"], scenario_ids, row["id"])
            linked = scenarios_by_id[row["scenario_id"]]
            for st in linked["steps"]:
                if (
                    st["action"] == "rpc"
                    and st.get("request", {}).get("method") == "system.version"
                    and "replay_capability_negotiated" in st.get("expect", {})
                ):
                    self.assertEqual(
                        row["capability_negotiated"],
                        st["expect"]["replay_capability_negotiated"],
                        row["id"],
                    )
            if row["id"] == "old_v0_9_to_new_v1_0":
                self.assertNotIn("v1_client_fail_closed_without_key_after_negotiation", row)
                self.assertNotIn("legacy_no_key_sunset", row)
                self.assertEqual(row["client_mode"], "legacy")
                self.assertTrue(
                    row["legacy_dto_compat_without_view_epoch_and_without_boot_id"]
                )
                self.assertTrue(row["legacy_dto_compat_no_dedup_no_receipt"])
                self.assertTrue(row["legacy_dto_compat_no_auto_retry"])
                self.assertTrue(row["legacy_system_version_does_not_upgrade_client_mode"])
            if row["id"] == "new_v1_0_replay_aware_to_new_v1_0_allow_legacy_no_key":
                self.assertEqual(row["client_mode"], "replay_aware")
                self.assertIn("sent_false", row["disconnect_behavior"])
                self.assertIn("does_not_clear_unresolved_target", row["disconnect_behavior"])

        self.assertTrue(key_policy["id_is_not_key"])
        self.assertTrue(key_policy["auth_check_before_digest"])
        self.assertFalse(key_policy["notifications_allowed_for_mutating_retry"])

    def test_all_scenarios_match_reference_replay_engine(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        known_codes = set(self.source_error_codes.values()) | {conflict_code}
        scenario_ids = set()

        for sc in self.scenarios["scenarios"]:
            sid = sc["id"]
            self.assertNotIn(sid, scenario_ids)
            scenario_ids.add(sid)
            for pkey, prof_raw in sc["initial"]["profiles"].items():
                for rkey in prof_raw.get("receipts", {}):
                    if "/" in rkey:
                        receipt_opk = rkey.split("/", 1)[1]
                        self.assertTrue(
                            _validate_operation_key(receipt_opk),
                            f"{sid}:{pkey}:{rkey}",
                        )

            engine = ReplayReferenceEngine(
                sc["initial"], conflict_code, valid_receipt_methods=self.mutating_methods
            )
            for idx, step in enumerate(sc["steps"]):
                with self.subTest(scenario=sid, step=idx):
                    if "request" in step and step["action"] in ("rpc", "get_receipt"):
                        req = step["request"]
                        self.assertEqual(req["jsonrpc"], "2.0")
                        self.assertIn("id", req)  # mutating/receipt ops never use notifications
                        req_id = req["id"]
                        self.assertIsInstance(req_id, (int, str))
                        self.assertNotIsInstance(req_id, bool)
                        _assert_js_safe_ints(req.get("params", {}), self)
                        wire_opk = (
                            req.get("operation_key")
                            if step["action"] == "rpc"
                            else req.get("params", {}).get("operation_key")
                        )
                        if wire_opk is not None:
                            self.assertTrue(
                                _validate_operation_key(wire_opk),
                                f"{sid} step {idx}: {wire_opk!r}",
                            )

                    before_read = None
                    target_method = None
                    if step["action"] == "get_receipt":
                        target_method = step["request"]["params"]["method"]
                        pk = engine._profile_key(step["channel"])
                        prof_before = engine.profiles[pk]
                        before_read = (
                            engine.effect_count(step["channel"], target_method),
                            prof_before["agui_event_count"],
                            prof_before["secui_prompt_count"],
                            prof_before["handle_seq"],
                            prof_before["panel_action_count"],
                            prof_before["shutdown_count"],
                            prof_before["confirm_t2_count"],
                            prof_before["mint_subgrant_count"],
                        )
                    elif "request" in step and step["action"] == "rpc":
                        target_method = step["request"]["method"]
                    elif "method" in step:
                        target_method = step["method"]

                    actual = engine.apply(step)

                    # Strict JSON-RPC 2.0 envelope XOR (result ^ error) and id echo on wire responses.
                    wire = actual.get("wire")
                    if wire is not None:
                        self.assertEqual(wire["jsonrpc"], "2.0")
                        if step["action"] in ("rpc", "get_receipt"):
                            self.assertEqual(wire["id"], step["request"]["id"])
                        self.assertTrue(("result" in wire) ^ ("error" in wire))
                        if "error" in wire:
                            self.assertNotIn("result", wire)
                        else:
                            self.assertNotIn("error", wire)
                            if step["action"] == "rpc":
                                _assert_wire_result_matches_dto_shape(
                                    step["request"]["method"], wire["result"], self
                                )

                    # Reading a receipt must never create a side effect.
                    if before_read is not None and target_method is not None:
                        pk = engine._profile_key(step["channel"])
                        prof_after = engine.profiles[pk]
                        after_read = (
                            engine.effect_count(step["channel"], target_method),
                            prof_after["agui_event_count"],
                            prof_after["secui_prompt_count"],
                            prof_after["handle_seq"],
                            prof_after["panel_action_count"],
                            prof_after["shutdown_count"],
                            prof_after["confirm_t2_count"],
                            prof_after["mint_subgrant_count"],
                        )
                        self.assertEqual(after_read, before_read)

                    exp = step.get("expect", {})
                    for key, expected_val in exp.items():
                        if key == "error_code":
                            self.assertIn(expected_val, known_codes)
                            self.assertEqual(actual.get("error_code"), expected_val)
                            self.assertIsNotNone(wire)
                            self.assertEqual(wire["error"]["code"], expected_val)
                            if expected_val == -32001:
                                err_data = wire["error"].get("data") or {}
                                self.assertNotIn("receipt_state", err_data)
                        elif key == "effect_count":
                            assert target_method is not None
                            self.assertEqual(
                                engine.effect_count(step["channel"], target_method),
                                expected_val,
                            )
                        elif key == "owner_effect_count":
                            owner_ch = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
                            self.assertEqual(engine.effect_count(owner_ch, "task.create"), expected_val)
                        elif key == "agui_event_count":
                            pk = engine._profile_key(step["channel"])
                            self.assertEqual(engine.profiles[pk]["agui_event_count"], expected_val)
                        elif key == "secui_prompt_count":
                            pk = engine._profile_key(step["channel"])
                            self.assertEqual(engine.profiles[pk]["secui_prompt_count"], expected_val)
                        elif key == "profile_governor_paused":
                            pk = engine._profile_key(step["channel"])
                            self.assertEqual(engine.profiles[pk]["governor_paused"], expected_val)
                        elif key == "profile_pause_epoch":
                            pk = engine._profile_key(step["channel"])
                            self.assertEqual(engine.profiles[pk]["pause_epoch"], expected_val)
                        elif key == "governor_paused":
                            self.assertIsNotNone(wire, key)
                            if "result" in wire:
                                self.assertEqual(
                                    wire["result"].get("governor_paused"), expected_val, key
                                )
                            else:
                                self.assertEqual(
                                    wire["error"].get("data", {}).get("governor_paused"),
                                    expected_val,
                                    key,
                                )
                        elif key == "pause_epoch":
                            self.assertIsNotNone(wire, key)
                            if "result" in wire:
                                self.assertEqual(
                                    wire["result"].get("pause_epoch"), expected_val, key
                                )
                            else:
                                self.assertEqual(
                                    wire["error"].get("data", {}).get("pause_epoch"),
                                    expected_val,
                                    key,
                                )
                        elif key == "view_epoch":
                            pk = engine._profile_key(step["channel"])
                            self.assertEqual(engine.profiles[pk]["view_epoch"], expected_val)
                        elif key == "replay_capability_negotiated":
                            self.assertIsNotNone(wire)
                            caps = wire["result"].get("capabilities", [])
                            self.assertEqual("rpc_replay_v1" in caps, expected_val)
                            if not expected_val:
                                self.assertNotIn("capabilities", wire["result"])
                        else:
                            self.assertEqual(actual.get(key), expected_val, key)
                            if wire is not None:
                                if "result" in wire and key in WIRE_RESULT_CHECK_KEYS:
                                    self.assertEqual(wire["result"].get(key), expected_val, f"wire.result.{key}")
                                elif "error" in wire and key in (
                                    "rejection_code",
                                    "retry_class",
                                    "rejection_reason",
                                    "delivery_state",
                                    "event_id",
                                    "attempt_id",
                                    "call_id",
                                ):
                                    self.assertEqual(
                                        wire["error"].get("data", {}).get(key),
                                        expected_val,
                                        f"wire.error.data.{key}",
                                    )
                                elif "error" in wire and key == "receipt_state" and expected_val not in ("unsupported_server", "outcome_unknown"):
                                    self.assertEqual(
                                        wire["error"].get("data", {}).get("receipt_state"),
                                        expected_val,
                                        "wire.error.data.receipt_state",
                                    )
                                elif "error" in wire and key == "receipt_state" and expected_val == "unsupported_server":
                                    self.assertNotIn("receipt_state", wire["error"].get("data") or {})

                    # Enforce in_progress and rejected_pre_commit wire invariants across all scenarios.
                    if wire is not None and "result" in wire and wire["result"].get("receipt_state") == "in_progress":
                        self.assertNotIn("result", wire["result"])
                        self.assertIs(wire["result"].get("replayed"), False)
                    if (
                        wire is not None
                        and step["action"] == "get_receipt"
                        and "result" in wire
                    ):
                        rstate = wire["result"].get("receipt_state")
                        if wire["result"].get("replayed", False) is True:
                            self.assertEqual(rstate, "committed")
                        if rstate in ("in_progress", "expired_ttl", "storage_unavailable"):
                            self.assertIsNot(wire["result"].get("replayed", False), True)
                    if wire is not None and "error" in wire:
                        err_data = wire["error"].get("data")
                        if isinstance(err_data, dict) and err_data.get("receipt_state") == "rejected_pre_commit":
                            self.assertIn(err_data.get("delivery_state"), (None, "not_sent"))

                    # Timeout/disconnect faults must never leak a fake wire receipt_state to the client.
                    if wire is None and step["action"] == "rpc" and step.get("fault", "").startswith("unknown_commit"):
                        self.assertNotIn("receipt_state", actual)
                    if (
                        sid == "old_v0_9_to_new_v1_0"
                        and step["action"] == "rpc"
                        and step["request"].get("method") == "policy.evaluate"
                        and "operation_key" not in step["request"]
                    ):
                        self.assertNotIn("receipt_state", actual)
                        self.assertEqual(wire["result"].get("effect"), "require_sec_ui_approval")
                        self.assertNotIn("receipt_state", wire["result"])
                        self.assertIs(actual.get("receipt_stored"), False)
                        self.assertIs(actual.get("dedup_active"), False)

                    # Pre-admission rejections must never persist a receipt row.
                    if (
                        step["action"] == "rpc"
                        and actual.get("receipt_state") == "rejected_pre_commit"
                        and step["request"].get("operation_key") is not None
                    ):
                        pk = engine._profile_key(step["channel"])
                        opk = step["request"]["operation_key"]
                        self.assertNotIn(
                            f"{step['request']['method']}/{opk}",
                            engine.profiles[pk]["receipts"],
                        )

                    # Distinct delivery correlation identifiers for capability.invoke.
                    if "event_id" in actual and step["action"] in ("rpc", "get_receipt"):
                        opk = step["request"].get("operation_key") or step["request"]["params"]["operation_key"]
                        self.assertEqual(
                            len({opk, actual["event_id"], actual["attempt_id"], actual["call_id"]}),
                            4,
                        )

                    # Recursively confirm zero forbidden secret/handle/stale-allow keys anywhere in actual or wire.
                    _assert_no_forbidden_keys(actual, self)

        expected_core_scenarios = {
            "concurrent_duplicate_task_create",
            "parameter_tampering_conflict",
            "cross_profile_isolation_no_oracle",
            "revoked_rights_on_replay",
            "task_append_journal_dedup_vs_replay",
            "task_acquire_lease_dedup_vs_replay",
            "restart_handoff_key_survival",
            "gap1_disconnect_before_admission",
            "gap1_permanent_new_key_after_fix",
            "reject_after_unknown_outcome_keeps_unknown",
            "gap2_unknown_commit",
            "gap2_unknown_commit_committed",
            "gap2_unknown_commit_in_progress",
            "gap3_after_commit_before_socket_write",
            "gap4_lost_external_ack",
            "late_absent_expired_storage_unavailable",
            "old_v0_9_to_old_v0_9",
            "old_v0_9_to_new_v1_0",
            "old_server_v0_9_no_blind_retry",
            "vault_domain_binding_grant_replay_and_revoke",
            "governor_pause_and_resume_ordering",
            "policy_evaluate_l4_approval_dedup",
            "agui_panel_action_view_epoch_conflict",
            "system_shutdown_boot_id_conflict",
            "mesh_revoke_peer_same_key_diff_peer_conflict",
            "memory_put_and_confirm_t2_replay",
            "policy_mint_subgrant_replay_and_conflict",
            "policy_mint_subgrant_revoked_and_expired_suppressed",
            "vault_resolve_ref_replay_no_new_handle",
            "capability_invoke_acked_replay",
            "capability_invoke_committed_before_send_marker",
            "transient_same_key_single_auto_retry",
            "capability_negotiation_and_future_unknown_state",
            "minimal_issue_97_capability_optin_no_send",
            "capability_lost_ack_target_binding_no_cross_target",
            "capability_invoke_two_grants_revoked_bound_grant_hidden",
            "replay_aware_no_key_downgrade_blocked_after_unknown_outcome",
        }
        self.assertTrue(expected_core_scenarios.issubset(scenario_ids))

    def test_admission_gate_precedes_lookup_preserves_receipt_and_never_proves_no_effect(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        task_params = {
            "task_id": "task-gate-1",
            "goal": "Gate precedence task",
            "budget": {"max_usd_micros": 1000, "max_tokens": 1000, "max_wall_time_ms": 1000, "max_steps": 2},
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode",
        }

        def _make_engine() -> ReplayReferenceEngine:
            eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {
                        "owner-a/prof-1": {"tasks": {}, "receipts": {}},
                    },
                },
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            return eng

        key = "opk-synthetic-000000-gate-regress-1"
        eng = _make_engine()
        first = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(task_params),
                },
            }
        )
        self.assertEqual(first["response_kind"], "ok")
        self.assertFalse(first["replayed"])
        prof = eng.profiles["owner-a/prof-1"]
        receipt_before = copy.deepcopy(prof["receipts"])
        self.assertEqual(eng.effect_count(ch_a, "task.create"), 1)
        self.assertEqual(prof["agui_event_count"], 1)

        # Real governor pause rejects BEFORE receipts lookup even for an accepted key;
        # the server wire refusal is attempt-scoped while the client keeps outcome_unknown.
        prof["governor_paused"] = True
        prof["pause_epoch"] = 2
        eng.receipt_lookup_count = 0
        paused_reject = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "task.create",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(task_params),
                },
            }
        )
        self.assertEqual(paused_reject["error_code"], -32002)
        self.assertEqual(eng.receipt_lookup_count, 0)
        self.assertEqual(prof["receipts"], receipt_before)
        self.assertEqual(eng.effect_count(ch_a, "task.create"), 1)
        self.assertEqual(prof["agui_event_count"], 1)
        self.assertEqual(paused_reject["receipt_state"], "outcome_unknown")
        self.assertFalse(paused_reject["proves_no_effect"])
        self.assertFalse(paused_reject["auto_retry_allowed"])
        self.assertFalse(paused_reject["new_key_retry_allowed"])
        self.assertEqual(
            paused_reject["wire"]["error"]["data"]["receipt_state"],
            "rejected_pre_commit",
        )
        self.assertEqual(paused_reject["wire"]["error"]["code"], -32002)

        # Recovered/restarted pending_send still maps refusal to outcome_unknown.
        key_tuple = ("owner-a", "prof-1", "task.create", key)
        eng.client_key_status[key_tuple] = "pending_send"
        eng.client_live_first_send.discard(key_tuple)
        eng.receipt_lookup_count = 0
        recovered_reject = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "task.create",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(task_params),
                },
            }
        )
        self.assertEqual(recovered_reject["receipt_state"], "outcome_unknown")
        self.assertFalse(recovered_reject["proves_no_effect"])
        self.assertFalse(recovered_reject["auto_retry_allowed"])
        self.assertFalse(recovered_reject["new_key_retry_allowed"])
        self.assertEqual(eng.receipt_lookup_count, 0)
        self.assertEqual(prof["receipts"], receipt_before)

        # Safe separate operation.get_receipt is not blocked by pause and reconciles committed.
        eng.receipt_lookup_count = 0
        reconciled = eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key},
                },
            }
        )
        self.assertEqual(reconciled["response_kind"], "ok")
        self.assertEqual(reconciled["receipt_state"], "committed")
        self.assertTrue(reconciled["replayed"])
        self.assertEqual(reconciled["ui_status"], "committed_local")
        self.assertEqual(eng.effect_count(ch_a, "task.create"), 1)
        self.assertGreaterEqual(eng.receipt_lookup_count, 1)
        self.assertIs(reconciled["wire"]["result"]["replayed"], True)
        self.assertEqual(prof["receipts"], receipt_before)

        # Emergency governor control remains available while paused.
        resume_ok = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "governor.resume",
                    "operation_key": "opk-synthetic-000000-gate-resume-1",
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 2},
                },
            }
        )
        self.assertEqual(resume_ok["response_kind"], "ok")
        self.assertFalse(prof["governor_paused"])

        # queue_full fault and explicit reject_before_admission also never lookup an accepted key.
        key2 = "opk-synthetic-000000-gate-regress-2"
        eng2 = _make_engine()
        eng2.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": key2,
                    "params_schema_version": 1,
                    "params": {**task_params, "task_id": "task-gate-2"},
                },
            }
        )
        prof2 = eng2.profiles["owner-a/prof-1"]
        receipt_before2 = copy.deepcopy(prof2["receipts"])
        for fault_name, req_id, err_code, reason in (
            ("reject_before_admission_capacity_transient", 2, -32007, "queue_full"),
            ("reject_before_admission", 3, -32002, None),
        ):
            eng2.receipt_lookup_count = 0
            rejected = eng2.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "fault": fault_name,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "task.create",
                        "operation_key": key2,
                        "params_schema_version": 1,
                        "params": {**task_params, "task_id": "task-gate-2"},
                    },
                }
            )
            self.assertEqual(rejected["error_code"], err_code, fault_name)
            self.assertEqual(eng2.receipt_lookup_count, 0, fault_name)
            self.assertEqual(prof2["receipts"], receipt_before2, fault_name)
            self.assertEqual(eng2.effect_count(ch_a, "task.create"), 1, fault_name)
            self.assertEqual(rejected["receipt_state"], "outcome_unknown", fault_name)
            self.assertFalse(rejected["proves_no_effect"], fault_name)
            self.assertFalse(rejected["auto_retry_allowed"], fault_name)
            self.assertFalse(rejected["new_key_retry_allowed"], fault_name)
            self.assertEqual(
                rejected["wire"]["error"]["data"]["receipt_state"],
                "rejected_pre_commit",
                fault_name,
            )
            if reason is not None:
                self.assertEqual(rejected["wire"]["error"]["data"]["rejection_reason"], reason)

        eng2.receipt_lookup_count = 0
        reconciled2 = eng2.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key2},
                },
            }
        )
        self.assertEqual(reconciled2["response_kind"], "ok")
        self.assertEqual(reconciled2["receipt_state"], "committed")
        self.assertTrue(reconciled2["replayed"])
        self.assertEqual(eng2.effect_count(ch_a, "task.create"), 1)
        self.assertGreaterEqual(eng2.receipt_lookup_count, 1)

        # Wire key boundaries 21/129 are rejected without padding/truncation; exact 22 works.
        boundary_eng = _make_engine()
        for bad_boundary_key in ("a" * 21, "a" * 129):
            boundary_eng.receipt_lookup_count = 0
            bad_res = boundary_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 40,
                        "method": "task.create",
                        "operation_key": bad_boundary_key,
                        "params_schema_version": 1,
                        "params": copy.deepcopy(task_params),
                    },
                }
            )
            self.assertEqual(bad_res["error_code"], -32602)
            self.assertEqual(bad_res["receipt_state"], "rejected_pre_commit")
            self.assertEqual(boundary_eng.receipt_lookup_count, 0)
            self.assertEqual(boundary_eng.effect_count(ch_a, "task.create"), 0)
            self.assertEqual(boundary_eng.profiles["owner-a/prof-1"]["receipts"], {})
        exact_22 = "a" * 22
        ok_22 = boundary_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "task.create",
                    "operation_key": exact_22,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(task_params),
                },
            }
        )
        self.assertEqual(ok_22["response_kind"], "ok")
        self.assertEqual(ok_22["receipt_state"], "committed")
        self.assertIn(
            f"task.create/{exact_22}",
            boundary_eng.profiles["owner-a/prof-1"]["receipts"],
        )
        self.assertEqual(boundary_eng.effect_count(ch_a, "task.create"), 1)

    def test_static_invalid_params_are_bare_no_oracle_before_lookup(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        key = "opk-synthetic-000000-static-bad-1"
        base_params = {
            "memory_id": "mem-static-1",
            "tier": "T1",
            "decay_class": "semantic",
            "content": "Synthetic note",
            "created_at_ms": 1,
        }

        def _engine_for_state(state: str) -> ReplayReferenceEngine:
            prof: dict = {"tasks": {}, "receipts": {}}
            if state == "visible":
                prof["receipts"][f"memory.put/{key}"] = {
                    "state": "committed",
                    "digest": "visible-digest",
                    "object_id": "mem-visible",
                }
            elif state == "hidden":
                prof["hidden_objects"] = ["mem-hidden"]
                prof["receipts"][f"memory.put/{key}"] = {
                    "state": "committed",
                    "digest": "hidden-digest",
                    "object_id": "mem-hidden",
                }
            eng = ReplayReferenceEngine(
                {"server_supports_replay": True, "profiles": {"owner-a/prof-1": prof}},
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            return eng

        invalid_variants: list[dict] = [
            {"confidence": 1.5},
            {"confidence": True},
            {"confidence": False},
            {"confidence": "0.5"},
            {"confidence": None},
            {},
        ]
        for extra in invalid_variants:
            wires = []
            for state in ("missing", "visible", "hidden"):
                eng = _engine_for_state(state)
                receipts_before = copy.deepcopy(eng.profiles["owner-a/prof-1"]["receipts"])
                eng.receipt_lookup_count = 0
                res = eng.apply(
                    {
                        "action": "rpc",
                        "channel": ch_a,
                        "request": {
                            "jsonrpc": "2.0",
                            "id": 7,
                            "method": "memory.put",
                            "operation_key": key,
                            "params_schema_version": 1,
                            "params": {**base_params, **extra},
                        },
                    }
                )
                self.assertEqual(res["response_kind"], "error", (state, extra))
                self.assertEqual(res["error_code"], -32602, (state, extra))
                self.assertEqual(res["receipt_state"], "outcome_unknown", (state, extra))
                self.assertFalse(res["proves_no_effect"], (state, extra))
                self.assertFalse(res["auto_retry_allowed"], (state, extra))
                self.assertFalse(res["new_key_retry_allowed"], (state, extra))
                self.assertEqual(eng.receipt_lookup_count, 0, (state, extra))
                self.assertEqual(
                    eng.profiles["owner-a/prof-1"]["receipts"],
                    receipts_before,
                    (state, extra),
                )
                self.assertEqual(res["wire"]["error"]["code"], -32602)
                self.assertNotIn("data", res["wire"]["error"])
                wires.append(res["wire"])
            self.assertEqual(wires[0], wires[1], extra)
            self.assertEqual(wires[0], wires[2], extra)

        # Non-finite confidence also stays bare -32602 without receipt_state.
        nan_eng = _engine_for_state("visible")
        nan_eng.receipt_lookup_count = 0
        nan_res = nan_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "memory.put",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": {**base_params, "confidence": float("nan")},
                },
            }
        )
        self.assertEqual(nan_res["error_code"], -32602)
        self.assertEqual(nan_res["receipt_state"], "outcome_unknown")
        self.assertFalse(nan_res["proves_no_effect"])
        self.assertEqual(nan_eng.receipt_lookup_count, 0)
        self.assertNotIn("data", nan_res["wire"]["error"])

        # Profile/method rights are still checked before static params validation.
        rights_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {"rights_revoked": True, "tasks": {}, "receipts": {}}
                },
            },
            conflict_code,
        )
        rights_res = rights_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "memory.put",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": {**base_params, "confidence": 1.5},
                },
            }
        )
        self.assertEqual(rights_res["error_code"], -32001)
        self.assertNotIn("receipt_state", rights_res)
        self.assertEqual(rights_eng.effect_count(ch_a, "memory.put"), 0)

        # Valid numeric confidence is accepted once; bool is not treated as numeric.
        valid_eng = _engine_for_state("missing")
        valid_res = valid_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "memory.put",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": {**base_params, "confidence": 1.0},
                },
            }
        )
        self.assertEqual(valid_res["response_kind"], "ok")
        self.assertEqual(valid_res["receipt_state"], "committed")
        self.assertEqual(valid_eng.effect_count(ch_a, "memory.put"), 1)

    def test_unknown_outcome_keeps_original_target_across_errors_handoff_and_retries(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}

        def _engine(initial_extra: dict | None = None) -> ReplayReferenceEngine:
            initial = {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a", "grant-b"],
                        "capability_grant_bindings": {
                            "cap-a": "grant-a",
                            "cap-b": "grant-b",
                        },
                        "tasks": {},
                        "receipts": {},
                    }
                },
            }
            if initial_extra:
                initial.update(initial_extra)
            eng = ReplayReferenceEngine(
                initial,
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            return eng

        cap_a = {"kind": "typed_invoke", "capability_id": "cap-a", "payload": {"n": 1}}
        cap_b = {"kind": "typed_invoke", "capability_id": "cap-b", "payload": {"n": 1}}
        k1 = "opk-synthetic-000000-target-1"
        k2 = "opk-synthetic-000000-target-2"
        k3 = "opk-synthetic-000000-target-3"

        def _req(k: str, cap_params: dict, ver: int = 1, req_id: int = 1) -> dict:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "capability.invoke",
                "operation_key": k,
                "params_schema_version": ver,
                "params": copy.deepcopy(cap_params),
            }

        for mode in ("invalid_version", "conflict"):
            eng = _engine()
            first = eng.apply(
                {"action": "rpc", "channel": ch_a, "fault": "lost_external_ack", "request": _req(k1, cap_a)}
            )
            self.assertEqual(first["delivery_state"], "maybe_sent")
            self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
            key = ("owner-a", "prof-1", "capability.invoke", k1)
            self.assertEqual(eng.client_key_target[key], "cap-a")
            if mode == "invalid_version":
                changed = eng.apply(
                    {"action": "rpc", "channel": ch_a, "request": _req(k1, cap_b, ver=0, req_id=2)}
                )
                self.assertEqual(changed["error_code"], -32602)
                self.assertEqual(changed["receipt_state"], "outcome_unknown")
            else:
                changed = eng.apply(
                    {"action": "rpc", "channel": ch_a, "request": _req(k1, cap_b, req_id=2)}
                )
                self.assertEqual(changed["error_code"], conflict_code)
            self.assertFalse(changed["proves_no_effect"])
            self.assertNotIn("proves_no_effect", changed["wire"])
            self.assertNotIn("proves_no_effect", changed["wire"]["error"])
            self.assertEqual(eng.client_key_target[key], "cap-a")
            blocked = eng.apply(
                {"action": "rpc", "channel": ch_a, "request": _req(k2, cap_a, req_id=3)}
            )
            self.assertEqual(blocked["client_error"], "blocked_unresolved_outcome_unknown")
            self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
            self.assertEqual(eng.client_key_target[key], "cap-a")

        independent = _engine()
        independent.apply(
            {"action": "rpc", "channel": ch_a, "fault": "lost_external_ack", "request": _req(k1, cap_a)}
        )
        blocked_b = independent.apply(
            {"action": "rpc", "channel": ch_a, "request": _req(k2, cap_a, req_id=2)}
        )
        self.assertEqual(blocked_b["client_error"], "blocked_unresolved_outcome_unknown")
        self.assertEqual(independent.effect_count(ch_a, "capability.invoke"), 1)
        other_target = independent.apply(
            {"action": "rpc", "channel": ch_a, "request": _req(k3, cap_b, req_id=3)}
        )
        self.assertEqual(other_target["response_kind"], "ok")
        self.assertEqual(independent.effect_count(ch_a, "capability.invoke"), 2)

        handoff_eng = _engine()
        intent_req = _req(k1, cap_a)
        handoff_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": k1,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "task-context-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": intent_req,
            }
        )
        key = ("owner-a", "prof-1", "capability.invoke", k1)
        self.assertEqual(handoff_eng.client_key_target[key], "cap-a")
        handoff_eng.apply(
            {"action": "rpc", "channel": ch_a, "fault": "lost_external_ack", "request": intent_req}
        )
        self.assertEqual(handoff_eng.client_key_status[key], "outcome_unknown")
        changed_invalid_intent = handoff_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": _req(k1, cap_b, ver=0, req_id=2),
            }
        )
        self.assertEqual(changed_invalid_intent["error_code"], -32602)
        self.assertEqual(handoff_eng.client_key_target[key], "cap-a")
        queue_full = handoff_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission_capacity_transient",
                "request": _req(k1, cap_b, req_id=3),
            }
        )
        self.assertEqual(queue_full["receipt_state"], "outcome_unknown")
        self.assertFalse(queue_full["proves_no_effect"])
        self.assertEqual(handoff_eng.client_key_target[key], "cap-a")
        handoff_step = {
            "action": "client_handoff",
            "channel": ch_a,
            "operation_key": k1,
            "method": "capability.invoke",
            "params_schema_version": 1,
            "request_digest_from": "request",
            "task_id": "task-context-1",
            "run_id": "run-2",
            "previous_run_id": "run-1",
            "status": "outcome_unknown",
            "request": intent_req,
        }
        kept = handoff_eng.apply(handoff_step)
        self.assertTrue(kept["intent_preserved"])
        self.assertEqual(handoff_eng.client_key_target[key], "cap-a")
        for forbidden_status in ("committed", "pending_send", "rejected_pre_commit"):
            with self.assertRaises(ValueError, msg=forbidden_status):
                handoff_eng.apply(
                    {
                        **handoff_step,
                        "run_id": "run-3",
                        "previous_run_id": "run-2",
                        "status": forbidden_status,
                    }
                )
        self.assertEqual(handoff_eng.client_key_status[key], "outcome_unknown")
        blocked_after_handoff = handoff_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": _req(k2, cap_a, req_id=3)}
        )
        self.assertEqual(
            blocked_after_handoff["client_error"], "blocked_unresolved_outcome_unknown"
        )
        self.assertEqual(handoff_eng.effect_count(ch_a, "capability.invoke"), 1)

        persist_eng = _engine()
        persist_eng.apply(
            {"action": "rpc", "channel": ch_a, "fault": "lost_external_ack", "request": _req(k1, cap_a)}
        )
        with self.assertRaises(ValueError):
            persist_eng.apply(
                {
                    "action": "persist_client_intent",
                    "channel": ch_a,
                    "operation_key": k1,
                    "method": "capability.invoke",
                    "params_schema_version": 1,
                    "request_digest_from": "request",
                    "task_id": None,
                    "run_id": "run-2",
                    "previous_run_id": None,
                    "status": "pending_send",
                    "request": _req(k1, cap_a),
                }
            )
        self.assertEqual(
            persist_eng.client_key_status[key], "outcome_unknown"
        )
        self.assertEqual(persist_eng.client_key_target[key], "cap-a")

        retarget_eng = _engine()
        retarget_key = ("owner-a", "prof-1", "capability.invoke", k1)
        retarget_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": k1,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "task-context-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": intent_req,
            }
        )
        retarget_digest = "sha256:" + _request_digest(intent_req)
        retarget_handoff = retarget_eng.apply(
            {
                "action": "client_handoff",
                "channel": ch_a,
                "operation_key": k1,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest": retarget_digest,
                "task_id": "task-context-1",
                "run_id": "run-2",
                "previous_run_id": "run-1",
                "status": "pending_send",
                "request": _req(k1, cap_b, req_id=9),
            }
        )
        self.assertTrue(retarget_handoff["intent_preserved"])
        self.assertEqual(retarget_eng.client_key_target[retarget_key], "cap-a")
        blocked_retarget = retarget_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": _req(k2, cap_a, req_id=10)}
        )
        self.assertEqual(
            blocked_retarget["client_error"], "blocked_unresolved_outcome_unknown"
        )
        self.assertEqual(retarget_eng.effect_count(ch_a, "capability.invoke"), 0)

    def test_synthetic_profile_identity_rejects_slash_ambiguity(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        with self.assertRaises(ValueError):
            ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {"a/b/c": {"receipts": {}}},
                },
                conflict_code,
            )
        eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "receipts": {
                            "task.create/opk-synthetic-000000-identity-1": {
                                "state": "committed",
                                "digest": "d",
                                "object_id": "task-id-1",
                            }
                        }
                    }
                },
            },
            conflict_code,
        )
        for bad_channel in (
            {"owner_user_id": "owner-a/prof-1", "profile_id": "x"},
            {"owner_user_id": "owner-a", "profile_id": "prof-1/x"},
            {"owner_user_id": "owner-a/prof-1", "profile_id": "x/y"},
        ):
            with self.assertRaises(ValueError):
                eng.apply(
                    {
                        "action": "get_receipt",
                        "channel": bad_channel,
                        "request": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "operation.get_receipt",
                            "params": {
                                "method": "task.create",
                                "operation_key": "opk-synthetic-000000-identity-1",
                            },
                        },
                    }
                )
        self.assertEqual(len(eng.profiles), 1)

    def test_get_receipt_invalid_method_or_key_is_bare_minus_32602(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        valid_key = "opk-synthetic-000000-valid-key-1"
        bad_param_sets = [
            {"method": "system.health", "operation_key": valid_key},
            {"method": "unknown.method", "operation_key": valid_key},
            {"method": "", "operation_key": valid_key},
            {"operation_key": valid_key},
            {"method": "task.create", "operation_key": "short"},
            {"method": "task.create", "operation_key": "a" * 11 + ":" + "a" * 10},
            {"method": "task.create", "operation_key": "a" * 129},
            {"method": "task.create"},
        ]
        for idx, params in enumerate(bad_param_sets, start=1):
            eng.receipt_lookup_count = 0
            res = eng.apply(
                {
                    "action": "get_receipt",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "operation.get_receipt",
                        "params": params,
                    },
                }
            )
            self.assertEqual(res["response_kind"], "error", params)
            self.assertEqual(res["error_code"], -32602, params)
            self.assertNotEqual(res.get("receipt_state"), "rejected_pre_commit", params)
            self.assertEqual(eng.receipt_lookup_count, 0, params)
            wire_error = res["wire"]["error"]
            self.assertEqual(wire_error["code"], -32602, params)
            self.assertNotIn("data", wire_error, params)
            self.assertEqual(res["wire"]["id"], idx, params)

    def test_static_params_task_create_memory_policy_before_lookup(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}

        def _engine_for_state(state: str, method_key: str) -> ReplayReferenceEngine:
            prof: dict = {"tasks": {}, "receipts": {}}
            if state == "visible":
                prof["receipts"][method_key] = {
                    "state": "committed",
                    "digest": "visible-digest",
                    "object_id": "obj-visible",
                }
            elif state == "hidden":
                prof["hidden_objects"] = ["obj-hidden"]
                prof["receipts"][method_key] = {
                    "state": "committed",
                    "digest": "hidden-digest",
                    "object_id": "obj-hidden",
                }
            eng = ReplayReferenceEngine(
                {"server_supports_replay": True, "profiles": {"owner-a/prof-1": prof}},
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            return eng

        key = "opk-synthetic-000000-static-task-1"
        missing_results = []
        for state in ("missing", "visible", "hidden"):
            eng = _engine_for_state(state, f"task.create/{key}")
            before_receipts = copy.deepcopy(eng.profiles["owner-a/prof-1"]["receipts"])
            eng.receipt_lookup_count = 0
            res = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "task.create",
                        "operation_key": key,
                        "params_schema_version": 1,
                        "params": {"task_id": "task-no-goal"},
                    },
                }
            )
            self.assertEqual(res["error_code"], -32602, state)
            self.assertEqual(res["receipt_state"], "outcome_unknown", state)
            self.assertFalse(res["proves_no_effect"], state)
            self.assertEqual(eng.receipt_lookup_count, 0, state)
            self.assertEqual(eng.effect_count(ch_a, "task.create"), 0, state)
            self.assertEqual(eng.profiles["owner-a/prof-1"]["tasks"], {}, state)
            self.assertEqual(eng.profiles["owner-a/prof-1"]["receipts"], before_receipts, state)
            self.assertEqual(res["wire"]["error"]["code"], -32602, state)
            self.assertNotIn("data", res["wire"]["error"], state)
            missing_results.append(res["wire"])
        self.assertEqual(len(set(map(lambda w: json.dumps(w, sort_keys=True), missing_results))), 1)

        representative_invalid = [
            ("task.create", {"task_id": "t", "budget": _task_create_params("t")["budget"], "locality": "local_bound", "lease_scope": "LocalSingleNode"}),
            ("task.create", {**_task_create_params("t"), "budget": {"max_steps": 1}}),
            ("task.append_journal", {"task_id": "t", "step_index": 1}),
            ("memory.put", {"memory_id": "m", "tier": "T1", "decay_class": "semantic", "content": "x", "confidence": 0.5, "created_at_ms": 1, "confirmed_by": "owner"}),
            ("memory.put", {"memory_id": "m", "tier": "T1", "decay_class": "semantic", "content": "x", "created_at_ms": 1}),
            ("memory.confirm_t2", {"memory_id": "m"}),
            ("capability.invoke", {"kind": "typed_invoke", "capability_id": "c"}),
            ("policy.mint_subgrant", {"parent_grant_id": "g"}),
            ("agui.submit_panel_action", {"panel_id": "p", "action_id": "a"}),
        ]
        for idx, (method, params) in enumerate(representative_invalid, start=1):
            bad_key = f"opk-synthetic-000000-static-rep-{idx}"
            eng = _engine_for_state("visible", f"{method}/{bad_key}")
            before_receipts = copy.deepcopy(eng.profiles["owner-a/prof-1"]["receipts"])
            eng.receipt_lookup_count = 0
            res = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": method,
                        "operation_key": bad_key,
                        "params_schema_version": 1,
                        "params": params,
                    },
                }
            )
            self.assertEqual(res["error_code"], -32602, (method, params))
            self.assertEqual(eng.receipt_lookup_count, 0, (method, params))
            self.assertNotIn("data", res["wire"]["error"], (method, params))
            self.assertEqual(eng.profiles["owner-a/prof-1"]["receipts"], before_receipts)
            self.assertEqual(eng.effect_count(ch_a, method), 0, method)

        t2_key = "opk-synthetic-000000-static-t2-1"
        t2_params = {
            "memory_id": "mem-t2",
            "tier": "T2_CONFIRMED",
            "decay_class": "semantic",
            "content": "Synthetic note",
            "confidence": 0.5,
            "created_at_ms": 1,
        }
        t2_results = []
        for state in ("missing", "visible", "hidden"):
            eng = _engine_for_state(state, f"memory.put/{t2_key}")
            eng.receipt_lookup_count = 0
            res = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "memory.put",
                        "operation_key": t2_key,
                        "params_schema_version": 1,
                        "params": copy.deepcopy(t2_params),
                    },
                }
            )
            self.assertEqual(res["error_code"], -32001, state)
            self.assertNotIn("receipt_state", res, state)
            self.assertEqual(res["wire"]["error"]["code"], -32001, state)
            self.assertNotIn("data", res["wire"]["error"], state)
            self.assertNotIn("result", res["wire"], state)
            self.assertEqual(eng.receipt_lookup_count, 0, state)
            self.assertEqual(eng.effect_count(ch_a, "memory.put"), 0, state)
            t2_results.append(res["wire"])
        self.assertEqual(len(set(map(lambda w: json.dumps(w, sort_keys=True), t2_results))), 1)

    def test_capability_invoke_per_call_grant_rights_and_no_oracle(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a", "grant-b"],
                        "grants": {
                            "grant-a": {"revoked": False, "expired": False},
                            "grant-b": {"revoked": False, "expired": False},
                        },
                        "capability_grant_bindings": {"cap-a": "grant-a", "cap-b": "grant-b"},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        key = "opk-synthetic-000000-grant-bound-1"
        req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "capability.invoke",
            "operation_key": key,
            "params_schema_version": 1,
            "params": {
                "kind": "typed_invoke",
                "capability_id": "cap-a",
                "grant_id": "grant-b",
                "payload": {"ping": 1},
            },
        }
        first = eng.apply({"action": "rpc", "channel": ch_a, "request": req})
        self.assertEqual(first["response_kind"], "ok")
        self.assertEqual(first["delivery_state"], "acked")
        rec = eng.profiles["owner-a/prof-1"]["receipts"][f"capability.invoke/{key}"]
        self.assertEqual(rec["auth_grant_id"], "grant-a")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        eng.apply({"action": "revoke_grant", "channel": ch_a, "grant_id": "grant-a"})
        # Even if the capability binding map is repointed to another active grant,
        # the stored trusted binding for the old call must not be forgiven.
        eng.profiles["owner-a/prof-1"]["capability_grant_bindings"]["cap-a"] = "grant-b"
        replay = eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**req, "id": 2}}
        )
        self.assertEqual(replay["error_code"], -32006)
        self.assertEqual(replay["receipt_state"], "absent")
        self.assertFalse(replay["proves_no_effect"])
        self.assertNotIn("output", replay)
        self.assertNotIn("output", replay["wire"].get("result", {}))
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        denied_get = eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 50,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": key},
                },
            }
        )
        missing_get = eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 50,
                    "method": "operation.get_receipt",
                    "params": {
                        "method": "capability.invoke",
                        "operation_key": "opk-synthetic-000000-grant-missing",
                    },
                },
            }
        )
        self.assertEqual(denied_get["error_code"], -32006)
        self.assertEqual(denied_get["receipt_state"], "absent")
        self.assertNotIn("output", denied_get)
        self.assertEqual(denied_get["wire"], missing_get["wire"])
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        other_req = {
            **req,
            "id": 3,
            "operation_key": "opk-synthetic-000000-grant-bound-2",
            "params": {
                "kind": "typed_invoke",
                "capability_id": "cap-b",
                "grant_id": "grant-a",
                "payload": {"ping": 2},
            },
        }
        other = eng.apply({"action": "rpc", "channel": ch_a, "request": other_req})
        self.assertEqual(other["response_kind"], "ok")
        self.assertEqual(other["delivery_state"], "acked")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 2)

        # Empty/incomplete trusted binding map must fail closed before lookup/effect:
        # no fallback to another active grant and no result/output.
        for bad_bindings in ({}, {"other-cap": "grant-a"}):
            no_bind_eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {
                        "owner-a/prof-1": {
                            "active_grants": ["grant-a", "grant-b"],
                            "grants": {
                                "grant-a": {"revoked": False, "expired": False},
                                "grant-b": {"revoked": False, "expired": False},
                            },
                            "capability_grant_bindings": bad_bindings,
                            "receipts": {},
                        }
                    },
                },
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            no_bind_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            no_bind_eng.receipt_lookup_count = 0
            denied = no_bind_eng.apply({"action": "rpc", "channel": ch_a, "request": req})
            self.assertEqual(denied["response_kind"], "error")
            self.assertEqual(denied["error_code"], -32001)
            self.assertNotIn("receipt_state", denied)
            self.assertNotIn("result", denied["wire"])
            self.assertNotIn("output", denied)
            self.assertEqual(no_bind_eng.receipt_lookup_count, 0)
            self.assertEqual(no_bind_eng.effect_count(ch_a, "capability.invoke"), 0)
            self.assertEqual(no_bind_eng.profiles["owner-a/prof-1"]["receipts"], {})

        # A pre-existing receipt without trusted auth_grant_id binding is absent
        # for both replay and get_receipt, never leaking output.
        legacy_rec_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a"],
                        "capability_grant_bindings": {"cap-a": "grant-a"},
                        "receipts": {
                            f"capability.invoke/{key}": {
                                "state": "committed",
                                "digest": "legacy-no-binding",
                                "delivery_state": "acked",
                                "capability_id": "cap-a",
                                "ok": True,
                                "output": {"synthetic": True},
                                "duration_ms": 0,
                            }
                        },
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        legacy_rec_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        legacy_get = legacy_rec_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": key},
                },
            }
        )
        legacy_replay = legacy_rec_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**req, "id": 9}}
        )
        for legacy_res in (legacy_get, legacy_replay):
            self.assertEqual(legacy_res["error_code"], -32006)
            self.assertEqual(legacy_res["receipt_state"], "absent")
            self.assertNotIn("output", legacy_res)
            self.assertNotIn("result", legacy_res["wire"])
        self.assertEqual(legacy_rec_eng.effect_count(ch_a, "capability.invoke"), 0)

    def test_replay_capability_scope_full_minimal_and_unknown_support(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        cap_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "capability.invoke",
            "operation_key": "opk-synthetic-000000-mode-cap-1",
            "params_schema_version": 1,
            "params": {
                "kind": "typed_invoke",
                "capability_id": "mock.echo",
                "payload": {"ping": 1},
            },
        }
        full = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        full_ver = full.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        full_caps = full_ver["wire"]["result"]["capabilities"]
        self.assertIn("rpc_replay_v1", full_caps)
        for method in sorted(FULL_REPLAY_METHODS - MINIMAL_ISSUE97_REPLAY_METHODS):
            self.assertIn(f"{PER_METHOD_REPLAY_PREFIX}{method}", full_caps)

        minimal = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "replay_mode": "minimal_issue_97",
                "require_capability_negotiation": True,
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
        )
        min_ver = minimal.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        self.assertEqual(min_ver["wire"]["result"]["capabilities"], ["rpc_replay_v1"])
        minimal.receipt_lookup_count = 0
        no_send = minimal.apply({"action": "rpc", "channel": ch_a, "request": cap_req})
        self.assertEqual(no_send["client_error"], "keyed_method_not_advertised_no_send")
        self.assertIs(no_send["sent"], False)
        self.assertNotIn("wire", no_send)
        self.assertEqual(minimal.receipt_lookup_count, 0)
        self.assertEqual(minimal.effect_count(ch_a, "capability.invoke"), 0)
        task_ok = minimal.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-mode-task-1",
                    "params_schema_version": 1,
                    "params": _task_create_params("task-mode-1"),
                },
            }
        )
        self.assertEqual(task_ok["response_kind"], "ok")
        self.assertEqual(minimal.effect_count(ch_a, "task.create"), 1)

        direct_minimal = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "replay_mode": "minimal_issue_97",
                "require_capability_negotiation": False,
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        direct_minimal.receipt_lookup_count = 0
        rejected = direct_minimal.apply(
            {"action": "rpc", "channel": ch_a, "request": cap_req}
        )
        self.assertEqual(rejected["response_kind"], "error")
        self.assertEqual(rejected["error_code"], -32602)
        self.assertIs(rejected["unsupported_keyed_method"], True)
        self.assertNotIn("data", rejected["wire"]["error"])
        self.assertEqual(direct_minimal.receipt_lookup_count, 0)
        self.assertEqual(direct_minimal.effect_count(ch_a, "capability.invoke"), 0)
        self.assertEqual(
            direct_minimal.profiles["owner-a/prof-1"]["receipts"], {}
        )
        self.assertFalse(rejected["proves_no_effect"])
        self.assertFalse(rejected["auto_retry_allowed"])
        self.assertFalse(rejected["new_key_retry_allowed"])

        unknown = ReplayReferenceEngine(
            {
                "server_supports_replay": False,
                "require_capability_negotiation": True,
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
        )
        unknown_res = unknown.apply(
            {"action": "rpc", "channel": ch_a, "request": cap_req}
        )
        self.assertEqual(
            unknown_res["client_error"], "keyed_method_not_advertised_no_send"
        )
        self.assertEqual(unknown.effect_count(ch_a, "capability.invoke"), 0)

    def test_operation_receipt_replayed_and_governor_resume_actual_vs_historical_wire(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        task_params = {
            "task_id": "task-receipt-1",
            "goal": "Receipt semantics",
            "budget": {"max_usd_micros": 1000, "max_tokens": 1000, "max_wall_time_ms": 1000, "max_steps": 2},
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode",
        }
        receipt_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"tasks": {}, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        receipt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        key = "opk-synthetic-000000-receipt-replay-1"
        receipt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": key,
                    "params_schema_version": 1,
                    "params": task_params,
                },
            }
        )
        prof = receipt_eng.profiles["owner-a/prof-1"]
        commit_get = receipt_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key},
                },
            }
        )
        self.assertEqual(commit_get["receipt_state"], "committed")
        self.assertIs(commit_get["wire"]["result"]["replayed"], True)
        rec = prof["receipts"][f"task.create/{key}"]
        rec["state"] = "expired_ttl"
        expired_get = receipt_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key},
                },
            }
        )
        self.assertEqual(expired_get["receipt_state"], "expired_ttl")
        self.assertIs(expired_get["wire"]["result"].get("replayed", False), False)
        self.assertIsNot(expired_get["wire"]["result"].get("replayed"), True)
        rec["state"] = "in_progress"
        inprog_get = receipt_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key},
                },
            }
        )
        self.assertEqual(inprog_get["receipt_state"], "in_progress")
        self.assertIs(inprog_get["wire"]["result"].get("replayed", False), False)
        rec["state"] = "storage_unavailable"
        storage_get = receipt_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": key},
                },
            }
        )
        self.assertEqual(storage_get["receipt_state"], "storage_unavailable")
        self.assertIsNot(storage_get["wire"]["result"].get("replayed"), True)

        gov_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "governor_paused": True,
                        "pause_epoch": 1,
                        "tasks": {},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
        )
        gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        key_a = "opk-synthetic-000000-gov-resume-a"
        key_b = "opk-synthetic-000000-gov-pause-b"
        key_c = "opk-synthetic-000000-gov-resume-c"
        first_resume = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "governor.resume",
                    "operation_key": key_a,
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 1},
                },
            }
        )
        self.assertEqual(first_resume["response_kind"], "ok")
        self.assertIs(first_resume["wire"]["result"]["paused"], False)
        self.assertIs(first_resume["wire"]["result"]["result_paused"], False)
        self.assertEqual(first_resume["wire"]["result"]["result_pause_epoch"], 1)
        self.assertIs(first_resume["wire"]["result"]["superseded_by_newer_pause"], False)
        first_resume_wire = copy.deepcopy(first_resume["wire"])

        gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "governor.pause_all",
                    "operation_key": key_b,
                    "params_schema_version": 1,
                    "params": {"reason": "emergency", "requested_by": "owner", "issued_at_ms": 1734437200000},
                },
            }
        )
        gov_prof = gov_eng.profiles["owner-a/prof-1"]
        gov_receipt_before = copy.deepcopy(gov_prof["receipts"])
        old_replay = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "governor.resume",
                    "operation_key": key_a,
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 1},
                },
            }
        )
        self.assertEqual(old_replay["response_kind"], "error")
        self.assertEqual(old_replay["error_code"], conflict_code)
        self.assertEqual(old_replay["receipt_state"], "committed")
        self.assertFalse(old_replay["proves_no_effect"])
        self.assertEqual(old_replay["wire"]["error"]["data"]["receipt_state"], "committed")
        self.assertIs(old_replay["wire"]["error"]["data"]["result_paused"], False)
        self.assertEqual(old_replay["wire"]["error"]["data"]["result_pause_epoch"], 1)
        self.assertIs(old_replay["wire"]["error"]["data"]["governor_paused"], True)
        self.assertEqual(old_replay["wire"]["error"]["data"]["pause_epoch"], 2)
        self.assertIs(old_replay["wire"]["error"]["data"]["superseded_by_newer_pause"], True)
        self.assertEqual(
            old_replay["wire"]["error"]["data"]["resumed_at_ms"],
            first_resume_wire["result"]["resumed_at_ms"],
        )
        self.assertNotIn("result", old_replay["wire"])
        self.assertTrue(gov_prof["governor_paused"])
        self.assertEqual(gov_prof["pause_epoch"], 2)
        self.assertEqual(gov_prof["receipts"], gov_receipt_before)

        old_get = gov_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "operation.get_receipt",
                    "params": {"method": "governor.resume", "operation_key": key_a},
                },
            }
        )
        self.assertEqual(old_get["response_kind"], "ok")
        self.assertEqual(old_get["receipt_state"], "committed")
        self.assertIs(old_get["replayed"], True)
        self.assertIs(old_get["wire"]["result"]["replayed"], True)
        self.assertIs(old_get["wire"]["result"]["governor_paused"], True)
        self.assertEqual(old_get["wire"]["result"]["pause_epoch"], 2)
        self.assertIs(old_get["wire"]["result"]["result_paused"], False)
        self.assertEqual(old_get["wire"]["result"]["result_pause_epoch"], 1)
        self.assertIs(old_get["wire"]["result"]["superseded_by_newer_pause"], True)

        tampered_resume = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "governor.resume",
                    "operation_key": key_a,
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 2},
                },
            }
        )
        self.assertEqual(tampered_resume["error_code"], conflict_code)
        self.assertTrue(gov_prof["governor_paused"])
        self.assertEqual(gov_prof["pause_epoch"], 2)

        fresh_pause_replay = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 55,
                    "method": "governor.pause_all",
                    "operation_key": key_b,
                    "params_schema_version": 1,
                    "params": {"reason": "emergency", "requested_by": "owner", "issued_at_ms": 1734437200000},
                },
            }
        )
        self.assertEqual(fresh_pause_replay["response_kind"], "ok")
        self.assertIs(fresh_pause_replay["replayed"], True)
        self.assertIs(fresh_pause_replay["wire"]["result"]["paused"], True)
        self.assertIs(fresh_pause_replay["wire"]["result"]["governor_paused"], True)
        self.assertEqual(fresh_pause_replay["wire"]["result"]["pause_epoch"], 2)
        self.assertIs(fresh_pause_replay["wire"]["result"]["result_paused"], True)
        self.assertEqual(
            fresh_pause_replay["wire"]["result"]["result_pause_epoch"], 2
        )
        self.assertIs(
            fresh_pause_replay["wire"]["result"]["superseded_by_newer_resume"],
            False,
        )
        self.assertTrue(gov_prof["governor_paused"])
        self.assertEqual(gov_prof["pause_epoch"], 2)

        fresh_resume = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "governor.resume",
                    "operation_key": key_c,
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 2},
                },
            }
        )
        self.assertEqual(fresh_resume["response_kind"], "ok")
        self.assertIs(fresh_resume["wire"]["result"]["paused"], False)
        self.assertIs(fresh_resume["wire"]["result"]["governor_paused"], False)
        self.assertEqual(fresh_resume["wire"]["result"]["pause_epoch"], 2)
        self.assertEqual(fresh_resume["wire"]["result"]["result_pause_epoch"], 2)
        self.assertIs(fresh_resume["wire"]["result"]["superseded_by_newer_pause"], False)

        # Symmetry: replaying the old pause_all after a newer resume never returns
        # contradictory paused=true with current governor_paused=false and never
        # pauses again; replay error and get_receipt expose historical vs actual state.
        receipts_before_pause_replay = copy.deepcopy(gov_prof["receipts"])
        old_pause_replay = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "governor.pause_all",
                    "operation_key": key_b,
                    "params_schema_version": 1,
                    "params": {"reason": "emergency", "requested_by": "owner", "issued_at_ms": 1734437200000},
                },
            }
        )
        self.assertEqual(old_pause_replay["response_kind"], "error")
        self.assertEqual(old_pause_replay["error_code"], conflict_code)
        self.assertEqual(old_pause_replay["receipt_state"], "committed")
        self.assertEqual(old_pause_replay["receipt_state_location"], "error.data")
        self.assertFalse(old_pause_replay["proves_no_effect"])
        pause_err_data = old_pause_replay["wire"]["error"]["data"]
        self.assertEqual(pause_err_data["receipt_state"], "committed")
        self.assertIs(pause_err_data["governor_paused"], False)
        self.assertEqual(pause_err_data["pause_epoch"], 2)
        self.assertIs(pause_err_data["result_paused"], True)
        self.assertEqual(pause_err_data["result_pause_epoch"], 2)
        self.assertIs(pause_err_data["superseded_by_newer_pause"], False)
        self.assertIs(pause_err_data["superseded_by_newer_resume"], True)
        self.assertNotIn("result", old_pause_replay["wire"])
        self.assertNotIn("paused", pause_err_data)
        self.assertFalse(gov_prof["governor_paused"])
        self.assertEqual(gov_prof["pause_epoch"], 2)
        self.assertEqual(gov_prof["receipts"], receipts_before_pause_replay)
        old_pause_get = gov_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "operation.get_receipt",
                    "params": {"method": "governor.pause_all", "operation_key": key_b},
                },
            }
        )
        self.assertEqual(old_pause_get["response_kind"], "ok")
        self.assertEqual(old_pause_get["receipt_state"], "committed")
        self.assertIs(old_pause_get["replayed"], True)
        pause_get_result = old_pause_get["wire"]["result"]
        self.assertEqual(pause_get_result["receipt_state"], "committed")
        self.assertIs(pause_get_result["governor_paused"], False)
        self.assertEqual(pause_get_result["pause_epoch"], 2)
        self.assertIs(pause_get_result["result_paused"], True)
        self.assertEqual(pause_get_result["result_pause_epoch"], 2)
        self.assertIs(pause_get_result["superseded_by_newer_pause"], False)
        self.assertIs(pause_get_result["superseded_by_newer_resume"], True)

    def test_transient_same_key_single_auto_retry_and_ambiguity_fail_closed(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        task_params = {
            "task_id": "task-transient-auto-1",
            "goal": "Transient single auto retry",
            "budget": {"max_usd_micros": 1000, "max_tokens": 1000, "max_wall_time_ms": 1000, "max_steps": 2},
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode",
        }
        sequences = [
            ("reject_before_admission", -32002, None, "reject_before_admission", -32002, None),
            (
                "reject_before_admission",
                -32002,
                None,
                "reject_before_admission_capacity_transient",
                -32007,
                "queue_full",
            ),
            (
                "reject_before_admission_capacity_transient",
                -32007,
                "queue_full",
                "reject_before_admission",
                -32002,
                None,
            ),
            (
                "reject_before_admission_capacity_transient",
                -32007,
                "queue_full",
                "reject_before_admission_capacity_transient",
                -32007,
                "queue_full",
            ),
        ]
        for idx, (f1, c1, r1, f2, c2, r2) in enumerate(sequences):
            key = f"opk-synthetic-000000-transient-auto-{idx}"
            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "task.create",
                "operation_key": key,
                "params_schema_version": 1,
                "params": task_params,
            }
            eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {"owner-a/prof-1": {"tasks": {}, "receipts": {}}},
                },
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            eng.apply(
                {
                    "action": "persist_client_intent",
                    "channel": ch_a,
                    "operation_key": key,
                    "method": "task.create",
                    "params_schema_version": 1,
                    "request_digest_from": "request",
                    "task_id": task_params["task_id"],
                    "run_id": "run-1",
                    "previous_run_id": None,
                    "status": "pending_send",
                    "request": req,
                }
            )
            first = eng.apply({"action": "rpc", "channel": ch_a, "fault": f1, "request": req})
            self.assertEqual(first["receipt_state"], "rejected_pre_commit", idx)
            self.assertEqual(first["error_code"], c1, idx)
            self.assertTrue(first["proves_no_effect"], idx)
            self.assertTrue(first["auto_retry_allowed"], idx)
            self.assertFalse(first["single_auto_retry_consumed"], idx)
            if r1 is not None:
                self.assertEqual(first["rejection_reason"], r1)
            second = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "fault": f2,
                    "request": {**req, "id": 2},
                }
            )
            self.assertEqual(second["receipt_state"], "rejected_pre_commit", idx)
            self.assertEqual(second["error_code"], c2, idx)
            self.assertTrue(second["proves_no_effect"], idx)
            self.assertFalse(second["auto_retry_allowed"], idx)
            self.assertTrue(second["single_auto_retry_consumed"], idx)
            if r2 is not None:
                self.assertEqual(second["rejection_reason"], r2)
            self.assertEqual(eng.effect_count(ch_a, "task.create"), 0, idx)
            third = eng.apply(
                {"action": "rpc", "channel": ch_a, "request": {**req, "id": 3}}
            )
            self.assertEqual(third["response_kind"], "ok", idx)
            self.assertEqual(third["receipt_state"], "committed", idx)
            self.assertFalse(third["replayed"], idx)
            self.assertEqual(eng.effect_count(ch_a, "task.create"), 1, idx)

        # Recovered pending_send / prior ambiguity always fails closed even for transient rejects.
        key_amb = "opk-synthetic-000000-transient-amb-1"
        req_amb = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "operation_key": key_amb,
            "params_schema_version": 1,
            "params": task_params,
        }
        amb_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"tasks": {}, "receipts": {}}},
            },
            conflict_code,
        )
        amb_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        amb_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": key_amb,
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": task_params["task_id"],
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": req_amb,
            }
        )
        amb_eng.client_live_first_send.discard(("owner-a", "prof-1", "task.create", key_amb))
        amb_reject = amb_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission_capacity_transient",
                "request": req_amb,
            }
        )
        self.assertEqual(amb_reject["receipt_state"], "outcome_unknown")
        self.assertFalse(amb_reject["proves_no_effect"])
        self.assertFalse(amb_reject["auto_retry_allowed"])
        self.assertFalse(amb_reject["new_key_retry_allowed"])
        self.assertEqual(
            amb_eng.client_key_status[("owner-a", "prof-1", "task.create", key_amb)],
            "outcome_unknown",
        )
        after_amb = amb_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission",
                "request": {**req_amb, "id": 2},
            }
        )
        self.assertEqual(after_amb["receipt_state"], "outcome_unknown")
        self.assertFalse(after_amb["proves_no_effect"])
        self.assertFalse(after_amb["auto_retry_allowed"])
        self.assertFalse(after_amb["new_key_retry_allowed"])

    def test_negative_invariants_digest_and_duplicate_keys(self) -> None:
        base = {"task_id": "t1", "goal": "g", "budget": {"max_steps": 4, "max_tokens": 100}}
        reordered = {"budget": {"max_tokens": 100, "max_steps": 4}, "goal": "g", "task_id": "t1"}
        self.assertEqual(
            _canonical_digest("task.create", 1, base),
            _canonical_digest("task.create", 1, reordered),
        )
        self.assertNotEqual(
            _canonical_digest("task.create", 1, base),
            _canonical_digest("task.create", 2, base),
        )
        self.assertNotEqual(
            _canonical_digest("task.create", 1, base),
            _canonical_digest("task.create", 1, {**base, "goal": "tampered"}),
        )

        # Exact canonical #97 bytes: exactly {"method","params","params_schema_version"} in order,
        # nested keys sorted by Unicode scalar value, unknown fields preserved, v1 defaults kept.
        task_bytes_params = {
            "task_id": "task-bytes-1",
            "goal": "Exact bytes",
            "budget": {
                "max_usd_micros": 100000,
                "max_tokens": 10000,
                "max_wall_time_ms": 60000,
                "max_steps": 8,
            },
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode",
            "z_unknown": {"b": 2, "a": 1},
        }
        expected_task_bytes = (
            '{"method":"task.create","params":{"acceptance_criteria":[],'
            '"budget":{"max_steps":8,"max_tokens":10000,"max_usd_micros":100000,'
            '"max_wall_time_ms":60000},"constraints":[],"goal":"Exact bytes",'
            '"lease_scope":"LocalSingleNode","locality":"local_bound",'
            '"parent_task_id":null,"task_id":"task-bytes-1",'
            '"z_unknown":{"a":1,"b":2}},"params_schema_version":1}'
        ).encode("utf-8")
        self.assertEqual(
            _canonical_json_bytes("task.create", 1, task_bytes_params),
            expected_task_bytes,
        )
        self.assertNotIn(b'"schema_version"', expected_task_bytes)

        journal_bytes_params = {
            "entry_id": "entry-bytes-1",
            "task_id": "task-bytes-1",
            "step_index": 1,
            "fencing_epoch": 1,
            "actor_role": "executor",
            "summary": "Checked bytes",
            "timestamp_ms": 1734437200000,
            "verdict": {"outcome": "pass", "reason": "ok", "z_check": {"b": 2, "a": 1}},
            "z_unknown": "keep",
        }
        expected_journal_bytes = (
            '{"method":"task.append_journal","params":{"actor_role":"executor",'
            '"artifacts":[],"entry_id":"entry-bytes-1","fencing_epoch":1,'
            '"step_index":1,"summary":"Checked bytes","task_id":"task-bytes-1",'
            '"timestamp_ms":1734437200000,"verdict":{"checks_failed":[],'
            '"checks_passed":[],"evidence_refs":[],"outcome":"pass","reason":"ok",'
            '"z_check":{"a":1,"b":2}},"z_unknown":"keep"},'
            '"params_schema_version":1}'
        ).encode("utf-8")
        self.assertEqual(
            _canonical_json_bytes("task.append_journal", 1, journal_bytes_params),
            expected_journal_bytes,
        )

        # method/params_schema_version come from the request envelope, not from params.
        req_sub = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "operation_key": "opk-synthetic-000000-k1",
            "params_schema_version": 1,
            "params": {
                "task_id": "task-mv-1",
                "goal": "Envelope wins",
                "method": "task.append_journal",
                "params_schema_version": 99,
            },
        }
        req_sub_bytes = _canonical_json_bytes("task.create", 1, req_sub["params"])
        self.assertTrue(req_sub_bytes.startswith(b'{"method":"task.create","params":{'))
        self.assertTrue(req_sub_bytes.endswith(b',"params_schema_version":1}'))
        self.assertIn(b'"method":"task.append_journal"', req_sub_bytes)
        self.assertIn(b'"params_schema_version":99', req_sub_bytes)
        self.assertNotEqual(
            _request_digest(req_sub),
            _request_digest({**req_sub, "method": "task.append_journal"}),
        )
        self.assertNotEqual(
            _request_digest(req_sub),
            _request_digest({**req_sub, "params_schema_version": 2}),
        )

        # Typed DTO float field (memory.put.confidence: f64): 1 == 1.0, -0.0 == 0.0, NaN/Inf rejected.
        self.assertEqual(
            _canonical_digest("memory.put", 1, {"confidence": 1}),
            _canonical_digest("memory.put", 1, {"confidence": 1.0}),
        )
        self.assertEqual(
            _canonical_digest("memory.put", 1, {"confidence": -0.0}),
            _canonical_digest("memory.put", 1, {"confidence": 0.0}),
        )
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                _canonical_digest("memory.put", 1, {"confidence": bad_float})

        # Untyped JSON payload (capability.invoke.payload: serde_json::Value):
        # preserves int vs float distinction (1 != 1.0, 0 != 0.0) while normalizing -0.0 == 0.0.
        self.assertNotEqual(
            _canonical_digest("capability.invoke", 1, {"payload": {"x": 1}}),
            _canonical_digest("capability.invoke", 1, {"payload": {"x": 1.0}}),
        )
        self.assertNotEqual(
            _canonical_digest("capability.invoke", 1, {"payload": {"x": 0}}),
            _canonical_digest("capability.invoke", 1, {"payload": {"x": 0.0}}),
        )
        self.assertEqual(
            _canonical_digest("capability.invoke", 1, {"payload": {"x": -0.0}}),
            _canonical_digest("capability.invoke", 1, {"payload": {"x": 0.0}}),
        )

        # Unicode scalar value key ordering (NOT UTF-16 code units: U+E000 < U+10000).
        scalar_bytes = _canonical_json_bytes(
            "capability.invoke", 1, {"\U00010000": 1, "\uE000": 2}
        )
        scalar_text = scalar_bytes.decode("utf-8")
        self.assertLess(scalar_text.index("\uE000"), scalar_text.index("\U00010000"))

        # Explicitly pin Python json.dumps float notation as verified vectors only;
        # no cross-language float compatibility is claimed beyond such verified vectors.
        float_vec = _canonical_json_bytes(
            "capability.invoke", 1, {"a": 1e-5, "b": 1e20}
        ).decode("utf-8")
        self.assertIn('"a":1e-05', float_vec)
        self.assertIn('"b":1e+20', float_vec)

        # Signed/unsigned integer bounds (+/-MAX_SAFE_JS_INT) and max params container depth 126
        # including the params object itself; 127 and 128 wrappers are forbidden.
        # Note: this checks the Python canonicalizer only; v0.9.0 parse_json_unique preserves
        # serde_json's recursion limit 128, so params with 128 containers (total depth 129 with
        # the root request object) is rejected earlier as -32700 with id: null (outcome_unknown).
        _canonical_json_bytes(
            "capability.invoke", 1, {"neg": -MAX_SAFE_JS_INT, "pos": MAX_SAFE_JS_INT}
        )
        for bad_int in (-MAX_SAFE_JS_INT - 1, MAX_SAFE_JS_INT + 1):
            with self.assertRaises(ValueError):
                _canonical_json_bytes("capability.invoke", 1, {"x": bad_int})

        def _params_with_containers(count: int) -> dict[str, object]:
            value: object = {"leaf": 1}
            for _ in range(count - 1):
                value = {"n": value}
            assert isinstance(value, dict)
            return value

        ok_deep = _params_with_containers(MAX_CANONICAL_DEPTH)
        _canonical_json_bytes("capability.invoke", 1, ok_deep)
        wrapper_127 = _params_with_containers(127)
        wrapper_128 = _params_with_containers(128)
        for too_deep in (wrapper_127, wrapper_128):
            with self.assertRaises(ValueError):
                _canonical_json_bytes("capability.invoke", 1, too_deep)

        # _normalize_params handles params=None cleanly (no AttributeError).
        self.assertEqual(_normalize_params("system.shutdown", 1, None), {"reason": None})
        with self.assertRaises(ValueError):
            _normalize_params("task.create", 1, ["positional"])  # type: ignore[arg-type]

        # Fail-closed rejected_pre_commit classifier: acked/maybe_sent/unknown delivery_state,
        # excluded codes, missing/unknown rejection_reason, or prior uncertain outcome -> outcome_unknown.
        valid_transient = {
            "code": -32002,
            "data": {
                "receipt_state": "rejected_pre_commit",
                "rejection_code": -32002,
                "retry_class": "transient_same_key",
                "delivery_state": "not_sent",
            },
        }
        self.assertEqual(
            _classify_pre_admission_error(valid_transient)["mapped_state"],
            "rejected_pre_commit",
        )
        self.assertTrue(_classify_pre_admission_error(valid_transient)["allows_same_key_retry"])
        for bad_delivery in ("acked", "maybe_sent", "future_delivery"):
            bad = {
                "code": -32002,
                "data": {**valid_transient["data"], "delivery_state": bad_delivery},
            }
            res_bad = _classify_pre_admission_error(bad)
            self.assertEqual(res_bad["mapped_state"], "outcome_unknown", bad_delivery)
            self.assertFalse(res_bad["proves_no_effect"])
            self.assertFalse(res_bad["allows_same_key_retry"])
            self.assertFalse(res_bad["allows_new_key_retry_after_fix"])
        for prior in (
            "outcome_unknown",
            "in_progress",
            "committed",
            "absent",
            "expired_ttl",
            "storage_unavailable",
            "unsupported_server",
            "pending_future_settlement",
            "rejected_pre_commit",
            "",
        ):
            res_prior = _classify_pre_admission_error(valid_transient, prior_state=prior)
            self.assertEqual(res_prior["mapped_state"], "outcome_unknown", repr(prior))
            self.assertFalse(res_prior["proves_no_effect"], repr(prior))
            self.assertFalse(res_prior["allows_same_key_retry"], repr(prior))
            self.assertFalse(res_prior["allows_new_key_retry_after_fix"], repr(prior))
        for pre_code, expected_retry in PRE_ADMISSION_RETRY_CLASS_BY_CODE.items():
            res_pre = _classify_pre_admission_error(
                {
                    "code": pre_code,
                    "data": {
                        "receipt_state": "rejected_pre_commit",
                        "rejection_code": pre_code,
                        "retry_class": expected_retry,
                        "delivery_state": "not_sent",
                    },
                }
            )
            self.assertEqual(res_pre["mapped_state"], "rejected_pre_commit", pre_code)
            self.assertTrue(res_pre["proves_no_effect"], pre_code)
            self.assertEqual(
                res_pre["allows_same_key_retry"],
                expected_retry == "transient_same_key",
                pre_code,
            )
        for excl_code in EXCLUDED_PRE_ADMISSION_CODES:
            res_excl = _classify_pre_admission_error(
                {
                    "code": excl_code,
                    "data": {
                        "receipt_state": "rejected_pre_commit",
                        "rejection_code": excl_code,
                        "retry_class": "permanent_new_key_after_fix",
                    },
                }
            )
            self.assertEqual(res_excl["mapped_state"], "outcome_unknown", excl_code)
        cap_q = _classify_pre_admission_error(
            {
                "code": -32007,
                "data": {
                    "receipt_state": "rejected_pre_commit",
                    "rejection_code": -32007,
                    "retry_class": "transient_same_key",
                    "rejection_reason": "queue_full",
                },
            }
        )
        self.assertTrue(cap_q["allows_same_key_retry"])
        cap_f = _classify_pre_admission_error(
            {
                "code": -32007,
                "data": {
                    "receipt_state": "rejected_pre_commit",
                    "rejection_code": -32007,
                    "retry_class": "permanent_new_key_after_fix",
                    "rejection_reason": "frame_size_exceeded",
                },
            }
        )
        self.assertTrue(cap_f["allows_new_key_retry_after_fix"])
        for bad_reason in (None, "unknown_capacity_reason"):
            cap_bad = _classify_pre_admission_error(
                {
                    "code": -32007,
                    "data": {
                        "receipt_state": "rejected_pre_commit",
                        "rejection_code": -32007,
                        "retry_class": "transient_same_key",
                        "rejection_reason": bad_reason,
                    },
                }
            )
            self.assertEqual(cap_bad["mapped_state"], "outcome_unknown")
            self.assertFalse(cap_bad["allows_same_key_retry"])
        bad_retry = _classify_pre_admission_error(
            {
                "code": -32002,
                "data": {
                    "receipt_state": "rejected_pre_commit",
                    "rejection_code": -32002,
                    "retry_class": "unknown_retry_class",
                },
            }
        )
        self.assertEqual(bad_retry["mapped_state"], "outcome_unknown")

        # Default normalization across all mutating methods with #[serde(default)] fields.
        default_pairs = [
            ("system.shutdown", {"boot_id": "b1"}, {"boot_id": "b1", "reason": None}),
            (
                "policy.evaluate",
                {"action_id": "a", "context": {"egress_zone": "zero_egress"}},
                {
                    "action_id": "a",
                    "vault_refs": [],
                    "context": {
                        "egress_zone": "zero_egress",
                        "grant_id": None,
                        "web_tainted": False,
                        "taint_level": "clean_user_intent",
                        "worktree_path": None,
                        "canonical_target_path": None,
                        "peer_id": None,
                        "target_origin": None,
                        "sensitivity_class": None,
                        "input_field_hint": None,
                        "input_text_preview": None,
                    },
                },
            ),
            (
                "policy.mint_subgrant",
                {"parent_grant_id": "p", "request": {"requested_grant_id": "c"}},
                {
                    "parent_grant_id": "p",
                    "request": {
                        "requested_grant_id": "c",
                        "allowed_paths": [],
                        "expires_at_ms": None,
                    },
                },
            ),
            (
                "vault.resolve_ref",
                {"vault_ref": "vault://a/b", "requested_mode": "reverse_proxy_oauth2"},
                {
                    "vault_ref": "vault://a/b",
                    "requested_mode": "reverse_proxy_oauth2",
                    "target_host": None,
                    "target_origin": None,
                    "sensitivity_class": None,
                },
            ),
            (
                "task.create",
                {"task_id": "t1", "goal": "g"},
                {
                    "task_id": "t1",
                    "goal": "g",
                    "parent_task_id": None,
                    "acceptance_criteria": [],
                    "constraints": [],
                },
            ),
            (
                "task.append_journal",
                {"entry_id": "e1", "verdict": {"outcome": "pass", "reason": "ok"}},
                {
                    "entry_id": "e1",
                    "artifacts": [],
                    "verdict": {
                        "outcome": "pass",
                        "reason": "ok",
                        "checks_passed": [],
                        "checks_failed": [],
                        "evidence_refs": [],
                    },
                },
            ),
            (
                "task.acquire_lease",
                {"task_id": "t1", "scope": "LocalSingleNode"},
                {"task_id": "t1", "scope": "LocalSingleNode", "expected_epoch": None},
            ),
            (
                "memory.put",
                {"memory_id": "m1", "confidence": 0.5},
                {
                    "memory_id": "m1",
                    "confidence": 0.5,
                    "source_task_id": None,
                    "confirmed_by": None,
                },
            ),
            (
                "governor.pause_all",
                {"reason": "stop"},
                {"reason": "stop", "unload_vram": False},
            ),
            ("governor.resume", {}, {"expected_pause_epoch": None}),
            (
                "mesh.revoke_peer",
                {"peer_endpoint_id": "peer-1"},
                {"peer_endpoint_id": "peer-1", "sla_ms": 500},
            ),
            (
                "agui.submit_panel_action",
                {"panel_id": "p", "action_id": "a", "submitted_at_ms": 1, "view_epoch": 1},
                {
                    "panel_id": "p",
                    "action_id": "a",
                    "form_values": {},
                    "submitted_at_ms": 1,
                    "view_epoch": 1,
                },
            ),
            (
                "vault.grant_domain_binding",
                {"binding_id": "b1", "origin": "https://api.example.com"},
                {
                    "binding_id": "b1",
                    "origin": "https://api.example.com",
                    "peer_scope": "owner_local_only",
                    "allowed_classes": [],
                    "allowed_methods": [],
                    "path_prefixes": [],
                    "max_budget": None,
                    "expires_at_ms": None,
                    "policy_sha256": None,
                    "revoked": False,
                },
            ),
        ]
        for method_name, omitted, explicit in default_pairs:
            with self.subTest(default_norm=method_name):
                self.assertEqual(
                    _canonical_digest(method_name, 1, omitted),
                    _canonical_digest(method_name, 1, explicit),
                )

        # Array order is preserved and affects digest.
        self.assertNotEqual(
            _canonical_digest("vault.grant_domain_binding", 1, {"path_prefixes": ["/api", "/v2"]}),
            _canonical_digest("vault.grant_domain_binding", 1, {"path_prefixes": ["/v2", "/api"]}),
        )
        # Missing params_schema_version with operation_key MUST fail closed (never default to 1).
        with self.assertRaises(ValueError):
            _request_digest(
                {
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-k1",
                    "params": {},
                }
            )
        # Transport envelope fields are excluded from digest; view_epoch is included.
        req_base = {
            "jsonrpc": "2.0",
            "id": 1,
            "connection_id": "c1",
            "attempt_number": 1,
            "operation_key": "opk-synthetic-000000-k1",
            "method": "agui.submit_panel_action",
            "params_schema_version": 1,
            "params": {"panel_id": "p", "action_id": "a", "submitted_at_ms": 1, "view_epoch": 1},
        }
        req_transport_changed = {
            **req_base,
            "id": 99,
            "connection_id": "c2",
            "attempt_number": 3,
            "operation_key": "opk-synthetic-000000-k2",
        }
        req_view_epoch_changed = {
            **req_base,
            "params": {**req_base["params"], "view_epoch": 2},
        }
        self.assertEqual(_request_digest(req_base), _request_digest(req_transport_changed))
        self.assertNotEqual(_request_digest(req_base), _request_digest(req_view_epoch_changed))

        with self.assertRaises(ValueError):
            _parse_json_unique(
                '{"operation_key":"opk-synthetic-000000-dup-a","operation_key":"opk-synthetic-000000-dup-b"}',
                "dup-test",
            )

        # Recursive forbidden key detector catches nested leaks including new_vault_handle/stale_allow.
        for bad_key in ("new_vault_handle", "stale_allow"):
            with self.assertRaises(AssertionError):
                _assert_no_forbidden_keys({"wire": {"result": {"nested": [{bad_key: "x"}]}}}, self)

        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "tasks": {"t1": {"state": "pending", "fencing_epoch": 1, "journal_count": 0}},
                        "receipts": {},
                    },
                    "owner-b/prof-2": {"tasks": {}, "receipts": {}},
                },
            },
            conflict_code,
        )
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        ch_b = {"owner_user_id": "owner-b", "profile_id": "prof-2"}
        eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )

        # Invalid operation_key and missing params_schema_version fail with -32602.
        bad_opk = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": "bad key with space",
                    "params_schema_version": 1,
                    "params": {},
                },
            }
        )
        self.assertEqual(bad_opk["error_code"], -32602)
        self.assertEqual(bad_opk["receipt_state"], "rejected_pre_commit")
        self.assertEqual(bad_opk["rejection_code"], -32602)
        self.assertEqual(bad_opk["retry_class"], "permanent_new_key_after_fix")
        # Trailing newline must be rejected by fullmatch on operation_key and request_digest.
        self.assertTrue(_validate_operation_key("opk-synthetic-000000-valid-1"))
        for bad_key in ("opk-synthetic-000000-valid-1\n", "\nopk-synthetic-000000-valid-1", "opk-synthetic-000000-valid-1\r\n"):
            self.assertFalse(_validate_operation_key(bad_key), repr(bad_key))
        # Strict #97 key boundaries 21/22/128/129 and allowed ASCII symbols/no colon.
        self.assertFalse(_validate_operation_key("a" * 21))
        self.assertTrue(_validate_operation_key("a" * 22))
        self.assertTrue(_validate_operation_key("a" * 128))
        self.assertFalse(_validate_operation_key("a" * 129))
        self.assertTrue(_validate_operation_key(("aB0._-" * 4)[:22]))
        for bad_char_key in (
            "a" * 11 + ":" + "a" * 10,
            "a" * 11 + " " + "a" * 10,
            "a" * 11 + "/" + "a" * 10,
            "a" * 11 + "é" + "a" * 10,
            "",
            "a" * 22 + "\n",
            None,
            123,
        ):
            self.assertFalse(_validate_operation_key(bad_char_key), repr(bad_char_key))
        bad_opk_nl = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-valid-1\n",
                    "params_schema_version": 1,
                    "params": {},
                },
            }
        )
        self.assertEqual(bad_opk_nl["error_code"], -32602)
        self.assertEqual(bad_opk_nl["receipt_state"], "rejected_pre_commit")
        missing_ver = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-valid-1",
                    "params": {},
                },
            }
        )
        self.assertEqual(missing_ver["error_code"], -32602)
        self.assertEqual(missing_ver["receipt_state"], "outcome_unknown")
        self.assertFalse(missing_ver["proves_no_effect"])
        self.assertFalse(missing_ver["auto_retry_allowed"])
        self.assertFalse(missing_ver["new_key_retry_allowed"])
        self.assertNotIn("receipt_state", missing_ver["wire"]["error"].get("data") or {})
        # Pre-write -32003 / -32602 branches emit rejected_pre_commit error.data.
        stale_lease_req = {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "task.acquire_lease",
            "operation_key": "opk-synthetic-000000-stale-lease",
            "params_schema_version": 1,
            "params": {"task_id": "t1", "scope": "FleetLinearizable", "expected_epoch": 99},
        }
        eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": stale_lease_req["operation_key"],
                "method": "task.acquire_lease",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": stale_lease_req,
            }
        )
        stale_lease = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": stale_lease_req,
            }
        )
        stale_panel_req = {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "agui.submit_panel_action",
            "operation_key": "opk-synthetic-000000-stale-panel",
            "params_schema_version": 1,
            "params": {"panel_id": "p", "action_id": "a", "submitted_at_ms": 1, "view_epoch": 99},
        }
        eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": stale_panel_req["operation_key"],
                "method": "agui.submit_panel_action",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": stale_panel_req,
            }
        )
        stale_panel = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": stale_panel_req,
            }
        )
        for stale_res in (stale_lease, stale_panel):
            self.assertEqual(stale_res["error_code"], -32003)
            self.assertEqual(stale_res["receipt_state"], "rejected_pre_commit")
            self.assertEqual(stale_res["rejection_code"], -32003)
            self.assertEqual(stale_res["retry_class"], "permanent_new_key_after_fix")
            self.assertTrue(stale_res["proves_no_effect"])
            self.assertEqual(
                stale_res["wire"]["error"]["data"]["receipt_state"],
                "rejected_pre_commit",
            )
        bad_conf = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "memory.put",
                    "operation_key": "opk-synthetic-000000-bad-conf",
                    "params_schema_version": 1,
                    "params": {"memory_id": "m-bad", "confidence": 1.5},
                },
            }
        )
        self.assertEqual(bad_conf["error_code"], -32602)
        self.assertEqual(bad_conf["receipt_state"], "outcome_unknown")
        self.assertFalse(bad_conf["proves_no_effect"])
        self.assertFalse(bad_conf["auto_retry_allowed"])
        self.assertFalse(bad_conf["new_key_retry_allowed"])
        self.assertEqual(bad_conf["wire"]["error"]["code"], -32602)
        self.assertNotIn("data", bad_conf["wire"]["error"])
        self.assertEqual(eng.effect_count(ch_a, "memory.put"), 0)

        # Persisted client intent with mismatched request_digest fails verification.
        intent_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        intent_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        with self.assertRaises(ValueError):
            intent_eng.apply(
                {
                    "action": "persist_client_intent",
                    "channel": ch_a,
                    "operation_key": "opk-synthetic-000000-digest-nl",
                    "method": "task.create",
                    "params_schema_version": 1,
                    "request_digest": "sha256:" + "0" * 64 + "\n",
                    "task_id": "t-nl",
                    "run_id": "run-1",
                    "previous_run_id": None,
                    "status": "pending_send",
                }
            )
        intent_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-mismatch-1",
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest": "sha256:" + "0" * 64,
                "task_id": "t-mm",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
            }
        )
        with self.assertRaises(ValueError):
            intent_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "task.create",
                        "operation_key": "opk-synthetic-000000-mismatch-1",
                        "params_schema_version": 1,
                        "params": _task_create_params("t-mm", "real"),
                    },
                }
            )

        # LocalSingleNode acquire_lease replay must not wake a task paused after initial grant,
        # and lease_still_current must be false for non-running task, governor pause, or expired TTL.
        lease_step = {
            "action": "rpc",
            "channel": ch_a,
            "request": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "task.acquire_lease",
                "operation_key": "opk-synthetic-000000-local-1",
                "params_schema_version": 1,
                "params": {"task_id": "t1", "scope": "LocalSingleNode"},
            },
        }
        lease_get = {
            "action": "get_receipt",
            "channel": ch_a,
            "request": {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "operation.get_receipt",
                "params": {"method": "task.acquire_lease", "operation_key": "opk-synthetic-000000-local-1"},
            },
        }
        first = eng.apply(lease_step)
        self.assertFalse(first["replayed"])
        self.assertTrue(first["lease_still_current"])
        self.assertEqual(eng.profiles["owner-a/prof-1"]["tasks"]["t1"]["state"], "running")
        prof_a = eng.profiles["owner-a/prof-1"]
        for inactive_state in (
            "paused_by_governor",
            "paused_on_sleep",
            "cancelled",
            "completed",
            "failed",
            "pending",
            "verifying",
        ):
            prof_a["tasks"]["t1"]["state"] = inactive_state
            replay = eng.apply({**lease_step, "request": {**lease_step["request"], "id": 99}})
            get_rec = eng.apply(lease_get)
            self.assertTrue(replay["replayed"], inactive_state)
            self.assertFalse(replay["issued_fresh_lease"], inactive_state)
            self.assertFalse(replay["lease_still_current"], inactive_state)
            self.assertFalse(replay["wire"]["result"]["lease_still_current"], inactive_state)
            self.assertFalse(get_rec["lease_still_current"], inactive_state)
            self.assertFalse(get_rec["wire"]["result"]["lease_still_current"], inactive_state)
            self.assertEqual(prof_a["tasks"]["t1"]["state"], inactive_state)
        prof_a["tasks"]["t1"]["state"] = "running"
        prof_a["governor_paused"] = True
        paused_rep = eng.apply({**lease_step, "request": {**lease_step["request"], "id": 101}})
        paused_get = eng.apply(lease_get)
        # Promotion gate precedes lookup even for an accepted key; safe get_receipt still works.
        self.assertEqual(paused_rep["error_code"], -32002)
        self.assertEqual(paused_rep["receipt_state"], "outcome_unknown")
        self.assertFalse(paused_rep["proves_no_effect"])
        self.assertFalse(paused_rep["auto_retry_allowed"])
        self.assertFalse(paused_rep["new_key_retry_allowed"])
        self.assertNotIn("lease_still_current", paused_rep)
        self.assertFalse(paused_get["lease_still_current"])
        self.assertFalse(paused_get["wire"]["result"]["lease_still_current"])
        self.assertIn(
            "task.acquire_lease/opk-synthetic-000000-local-1",
            prof_a["receipts"],
        )
        prof_a["governor_paused"] = False
        lease_rec = prof_a["receipts"]["task.acquire_lease/opk-synthetic-000000-local-1"]
        lease_rec["lease_expired"] = True
        self.assertFalse(eng.apply({**lease_step, "request": {**lease_step["request"], "id": 102}})["lease_still_current"])
        self.assertFalse(eng.apply(lease_get)["lease_still_current"])
        lease_rec.pop("lease_expired", None)
        lease_rec["lease_expires_at_ms"] = 1_000
        prof_a["now_ms"] = 999
        self.assertTrue(eng.apply({**lease_step, "request": {**lease_step["request"], "id": 103}})["lease_still_current"])
        self.assertTrue(eng.apply(lease_get)["lease_still_current"])
        prof_a["now_ms"] = 1_000
        self.assertFalse(eng.apply({**lease_step, "request": {**lease_step["request"], "id": 104}})["lease_still_current"])
        self.assertFalse(eng.apply(lease_get)["lease_still_current"])
        lease_rec.pop("lease_expires_at_ms", None)
        prof_a.pop("now_ms", None)

        # Profile B reusing Profile A's operation_key on task.create executes in its own scope only.
        for ch, tid, jid in ((ch_a, "ta", 1), (ch_b, "tb", 2)):
            res = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": jid,
                        "method": "task.create",
                        "operation_key": "opk-synthetic-000000-same-key-different-profile",
                        "params_schema_version": 1,
                        "params": {
                            "task_id": tid,
                            "goal": "isolated",
                            "budget": {
                                "max_usd_micros": 1,
                                "max_tokens": 1,
                                "max_wall_time_ms": 1,
                                "max_steps": 1,
                            },
                            "locality": "local_bound",
                            "lease_scope": "LocalSingleNode",
                        },
                    },
                }
            )
            self.assertEqual(res["response_kind"], "ok")
            self.assertFalse(res["replayed"])
        self.assertEqual(eng.effect_count(ch_a, "task.create"), 2)
        self.assertEqual(eng.effect_count(ch_b, "task.create"), 1)

        # Tampered duplicate while multi-step L4 is in_progress returns conflict without altering state.
        ip_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        ip_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        ip_res = ip_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "unknown_commit_in_progress",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-ip",
                    "params_schema_version": 1,
                    "params": {"task_id": "tip", "action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertNotIn("receipt_state", ip_res)
        self.assertEqual(ip_res["client_error"], "timeout_poisoned")
        tampered_ip = ip_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-ip",
                    "params_schema_version": 1,
                    "params": {"task_id": "tip-tampered", "action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(tampered_ip["error_code"], conflict_code)
        self.assertEqual(
            ip_eng.profiles["owner-a/prof-1"]["receipts"]["policy.evaluate/opk-synthetic-000000-ip"]["state"],
            "in_progress",
        )

        # Non-L4 policy.evaluate works without operation_key and never caches Allow; L4 requires key.
        pol_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        non_l4_step = {
            "action": "rpc",
            "channel": ch_a,
            "request": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "policy.evaluate",
                "params": {"action_class": "read_only", "required_trust": "L1"},
            },
        }
        p1 = pol_eng.apply(non_l4_step)
        self.assertEqual(p1["effect"], "allow")
        self.assertFalse(p1["replayed"])
        pol_eng.profiles["owner-a/prof-1"]["policy_allow_non_l4"] = False
        p2 = pol_eng.apply({**non_l4_step, "request": {**non_l4_step["request"], "id": 2}})
        self.assertEqual(p2["effect"], "deny")
        self.assertFalse(p2["replayed"])
        l4_no_key = pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "policy.evaluate",
                    "params": {"action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(
            l4_no_key["client_error"], "replay_aware_missing_key_no_send"
        )
        self.assertIs(l4_no_key["sent"], False)
        self.assertNotIn("wire", l4_no_key)
        self.assertFalse(l4_no_key["proves_no_effect"])
        self.assertEqual(pol_eng.effect_count(ch_a, "policy.evaluate"), 0)
        l4_res = pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-pol-l4",
                    "params_schema_version": 1,
                    "params": {"action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(l4_res["receipt_state"], "in_progress")
        self.assertIs(l4_res["replayed"], False)
        self.assertEqual(l4_res["approval_id"], "approval-1")
        self.assertNotIn("result", l4_res["wire"]["result"])
        self.assertEqual(
            pol_eng.client_key_status[("owner-a", "prof-1", "policy.evaluate", "opk-synthetic-000000-pol-l4")],
            "in_progress",
        )
        ip_after_rej = pol_eng._pre_admission_reject(
            6,
            "opk-synthetic-000000-pol-l4",
            -32002,
            "edge queue full",
            "transient_same_key",
            channel=ch_a,
            method="policy.evaluate",
        )
        self.assertEqual(ip_after_rej["receipt_state"], "outcome_unknown")
        self.assertFalse(ip_after_rej["proves_no_effect"])
        reuse_l4 = pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-pol-l4",
                    "params_schema_version": 1,
                    "params": {"action_class": "read_only", "required_trust": "L1"},
                },
            }
        )
        self.assertEqual(reuse_l4["error_code"], conflict_code)

        # Governor pause gate precedes receipt lookup; after unpausing, mutator replay on
        # expired_ttl / storage_unavailable works without KeyError.
        gov_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "governor_paused": True,
                        "pause_epoch": 1,
                        "receipts": {
                            "policy.evaluate/opk-synthetic-000000-exp-pol": {"state": "expired_ttl", "digest": _request_digest({"method": "policy.evaluate", "operation_key": "opk-synthetic-000000-exp-pol", "params_schema_version": 1, "params": {"action_class": "critical_biometric", "required_trust": "L4"}})},
                            "task.create/opk-synthetic-000000-io-task": {"state": "storage_unavailable", "digest": _request_digest({"method": "task.create", "operation_key": "opk-synthetic-000000-io-task", "params_schema_version": 1, "params": _task_create_params("t-io")})},
                        },
                    }
                },
            },
            conflict_code,
        )
        gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        paused_task = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-paused-task",
                    "params_schema_version": 1,
                    "params": _task_create_params("t-paused"),
                },
            }
        )
        self.assertEqual(paused_task["error_code"], -32002)
        self.assertEqual(paused_task["retry_class"], "transient_same_key")
        paused_l2_pol = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-paused-l2",
                    "params_schema_version": 1,
                    "params": {"action_class": "read_only", "required_trust": "L2"},
                },
            }
        )
        self.assertEqual(paused_l2_pol["error_code"], -32002)
        paused_l1_pol = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "policy.evaluate",
                    "params": {"action_class": "read_only", "required_trust": "L1"},
                },
            }
        )
        self.assertEqual(paused_l1_pol["response_kind"], "ok")
        gov_prof = gov_eng.profiles["owner-a/prof-1"]
        gov_eng.receipt_lookup_count = 0
        paused_existing = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-exp-pol",
                    "params_schema_version": 1,
                    "params": {"action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(paused_existing["error_code"], -32002)
        self.assertEqual(gov_eng.receipt_lookup_count, 0)
        self.assertEqual(
            gov_prof["receipts"]["policy.evaluate/opk-synthetic-000000-exp-pol"]["state"],
            "expired_ttl",
        )
        gov_prof["governor_paused"] = False
        exp_replay = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-exp-pol",
                    "params_schema_version": 1,
                    "params": {"action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(exp_replay["response_kind"], "error")
        self.assertEqual(exp_replay["error_code"], conflict_code)
        self.assertEqual(exp_replay["receipt_state"], "expired_ttl")
        self.assertEqual(exp_replay["wire"]["error"]["data"]["receipt_state"], "expired_ttl")
        self.assertNotIn("result", exp_replay["wire"])
        self.assertFalse(exp_replay["proves_no_effect"])
        self.assertFalse(exp_replay["new_key_retry_allowed"])
        io_replay = gov_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-io-task",
                    "params_schema_version": 1,
                    "params": _task_create_params("t-io"),
                },
            }
        )
        self.assertEqual(io_replay["response_kind"], "error")
        self.assertEqual(io_replay["error_code"], -32603)
        self.assertEqual(io_replay["receipt_state"], "storage_unavailable")
        self.assertEqual(io_replay["wire"]["error"]["data"]["receipt_state"], "storage_unavailable")
        self.assertNotIn("result", io_replay["wire"])
        self.assertFalse(io_replay["proves_no_effect"])
        self.assertFalse(io_replay["new_key_retry_allowed"])

        # Stage 1: revoked rights or unavailable auth metadata return identical -32001 across all states.
        for flag in ("rights_revoked", "auth_metadata_unavailable"):
            oracle_eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {
                        "owner-a/prof-1": {
                            flag: True,
                            "receipts": {
                                "task.create/opk-synthetic-000000-committed": {"state": "committed", "digest": "d1"},
                                "task.create/opk-synthetic-000000-inprog": {"state": "in_progress", "digest": "d2"},
                                "task.create/opk-synthetic-000000-exp": {"state": "expired_ttl", "digest": "d3"},
                                "task.create/opk-synthetic-000000-io": {"state": "storage_unavailable", "digest": "d4"},
                            },
                        }
                    },
                },
                conflict_code,
            )
            responses = []
            for idx, key_name in enumerate(
                ("opk-synthetic-000000-absent", "opk-synthetic-000000-committed", "opk-synthetic-000000-inprog", "opk-synthetic-000000-exp", "opk-synthetic-000000-io"), start=1
            ):
                r = oracle_eng.apply(
                    {
                        "action": "get_receipt",
                        "channel": ch_a,
                        "request": {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "operation.get_receipt",
                            "params": {"method": "task.create", "operation_key": key_name},
                        },
                    }
                )
                self.assertEqual(r["error_code"], -32001)
                self.assertNotIn("receipt_state", r)
                self.assertNotIn("result", r["wire"])
                responses.append(
                    (
                        r["response_kind"],
                        r["error_code"],
                        r["wire"]["error"]["code"],
                        r["wire"]["error"].get("data"),
                    )
                )
            self.assertEqual(len(set(responses)), 1)

        # Stage 2: hidden object returns byte-identical -32006 absent across get_receipt and
        # mutating RPC replay (both identical and tampered params — zero existence/digest oracle).
        vis_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "hidden_objects": ["task-hidden"],
                        "receipts": {
                            "task.create/opk-synthetic-000000-hidden": {
                                "state": "committed",
                                "digest": "d1",
                                "object_id": "task-hidden",
                            }
                        },
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        vis_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        r_hidden = vis_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": "opk-synthetic-000000-hidden"},
                },
            }
        )
        r_missing = vis_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": "opk-synthetic-000000-missing"},
                },
            }
        )
        r_mut_same = vis_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-hidden",
                    "params_schema_version": 1,
                    "params": _task_create_params("task-hidden", "orig"),
                },
            }
        )
        r_mut_tampered = vis_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-hidden",
                    "params_schema_version": 1,
                    "params": _task_create_params("task-hidden", "tampered"),
                },
            }
        )
        self.assertEqual(r_hidden["wire"], r_missing["wire"])
        self.assertEqual(r_hidden["wire"], r_mut_same["wire"])
        self.assertEqual(r_hidden["wire"], r_mut_tampered["wire"])

        # Unknown or read-only params.method in get_receipt returns -32602.
        for bad_method in ("system.health", "unknown.method"):
            r_bad_m = vis_eng.apply(
                {
                    "action": "get_receipt",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "operation.get_receipt",
                        "params": {"method": bad_method, "operation_key": "opk-synthetic-000000-any"},
                    },
                }
            )
            self.assertEqual(r_bad_m["error_code"], -32602, bad_method)

        # Fresh key on system.shutdown with stale boot_id fails with -32003 (no stop).
        shut_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "current_boot_id": "boot-syn-2",
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        shut_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        stale_shut_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "system.shutdown",
            "operation_key": "opk-synthetic-000000-shut-new-stale",
            "params_schema_version": 1,
            "params": {"boot_id": "boot-syn-1"},
        }
        shut_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": stale_shut_req["operation_key"],
                "method": "system.shutdown",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": stale_shut_req,
            }
        )
        stale_shut = shut_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": stale_shut_req,
            }
        )
        self.assertEqual(stale_shut["error_code"], -32003)
        self.assertEqual(stale_shut["receipt_state"], "rejected_pre_commit")
        self.assertEqual(stale_shut["rejection_code"], -32003)
        self.assertEqual(stale_shut["retry_class"], "permanent_new_key_after_fix")
        self.assertTrue(stale_shut["proves_no_effect"])
        self.assertEqual(stale_shut["wire"]["error"]["data"]["receipt_state"], "rejected_pre_commit")
        self.assertEqual(shut_eng.effect_count(ch_a, "system.shutdown"), 0)

        # B1 -> B2: only the first fresh shutdown is a live signal; exact replay of K+B1
        # after restart is historical non-executable (-32008 committed), get_receipt is
        # historical only, K+B2 still conflicts, and the effect count stays 1.
        live_shut = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "current_boot_id": "boot-syn-1",
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        live_shut.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        shut_key = "opk-synthetic-000000-shut-boot-ab"
        shut_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "system.shutdown",
            "operation_key": shut_key,
            "params_schema_version": 1,
            "params": {"boot_id": "boot-syn-1"},
        }
        shut_first = live_shut.apply(
            {"action": "rpc", "channel": ch_a, "request": shut_req}
        )
        self.assertEqual(shut_first["response_kind"], "ok")
        self.assertIs(shut_first["shutting_down"], True)
        self.assertEqual(shut_first["boot_id"], "boot-syn-1")
        self.assertEqual(live_shut.effect_count(ch_a, "system.shutdown"), 1)
        live_shut.apply(
            {
                "action": "restart_daemon",
                "channel": ch_a,
                "new_boot_id": "boot-syn-2",
            }
        )
        shut_replay = live_shut.apply(
            {"action": "rpc", "channel": ch_a, "request": {**shut_req, "id": 2}}
        )
        self.assertEqual(shut_replay["response_kind"], "error")
        self.assertEqual(shut_replay["error_code"], conflict_code)
        self.assertEqual(shut_replay["receipt_state"], "committed")
        self.assertEqual(shut_replay["receipt_state_location"], "error.data")
        self.assertIs(shut_replay["shutting_down"], False)
        self.assertFalse(shut_replay["proves_no_effect"])
        self.assertEqual(shut_replay["wire"]["error"]["data"]["receipt_state"], "committed")
        self.assertNotIn("result", shut_replay["wire"])
        self.assertEqual(live_shut.effect_count(ch_a, "system.shutdown"), 1)
        shut_get = live_shut.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {"method": "system.shutdown", "operation_key": shut_key},
                },
            }
        )
        self.assertEqual(shut_get["response_kind"], "ok")
        self.assertEqual(shut_get["receipt_state"], "committed")
        self.assertIs(shut_get["replayed"], True)
        self.assertEqual(shut_get["boot_id"], "boot-syn-1")
        self.assertNotIn("shutting_down", shut_get)
        self.assertNotIn("shutting_down", shut_get["wire"]["result"])
        self.assertEqual(live_shut.effect_count(ch_a, "system.shutdown"), 1)
        shut_conflict = live_shut.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    **shut_req,
                    "id": 4,
                    "params": {"boot_id": "boot-syn-2"},
                },
            }
        )
        self.assertEqual(shut_conflict["error_code"], conflict_code)
        self.assertEqual(live_shut.effect_count(ch_a, "system.shutdown"), 1)

        # Ambiguous profile blocks even OWNER_OUT_OF_BAND_METHODS (ADR-0008).
        amb_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"ambiguous_profile": True, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        for oob_method, oob_params in (
            ("vault.revoke_domain_binding", {"binding_id": "b1"}),
            ("governor.pause_all", {}),
            ("mesh.revoke_peer", {"peer_endpoint_id": "p1"}),
        ):
            r_amb = amb_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": oob_method,
                        "params": oob_params,
                    },
                }
            )
            self.assertEqual(r_amb["error_code"], -32001, oob_method)

        # Missing binding_id on vault.revoke_domain_binding returns -32006 (no KeyError).
        # Optional operation_key works for governor.pause_all and mesh.revoke_peer even when rights_revoked.
        oob_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"rights_revoked": True, "receipts": {}}},
            },
            conflict_code,
        )
        miss_rev = oob_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "vault.revoke_domain_binding",
                    "params": {"binding_id": "missing-binding"},
                },
            }
        )
        self.assertEqual(miss_rev["error_code"], -32006)
        pause_oob = oob_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 2, "method": "governor.pause_all", "params": {}},
            }
        )
        self.assertEqual(pause_oob["response_kind"], "ok")
        self.assertTrue(oob_eng.profiles["owner-a/prof-1"]["governor_paused"])
        self.assertEqual(oob_eng.profiles["owner-a/prof-1"]["pause_epoch"], 1)
        peer_oob_1 = oob_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "mesh.revoke_peer",
                    "params": {"peer_endpoint_id": "peer-syn-1"},
                },
            }
        )
        peer_oob_2 = oob_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "mesh.revoke_peer",
                    "params": {"peer_endpoint_id": "peer-syn-1"},
                },
            }
        )
        self.assertTrue(peer_oob_1["revoked"])
        self.assertTrue(peer_oob_2["revoked"])
        self.assertEqual(oob_eng.effect_count(ch_a, "mesh.revoke_peer"), 1)
        self.assertEqual(oob_eng.profiles["owner-a/prof-1"]["agui_event_count"], 1)
        long_peer = "p" * 300
        long_peer_digest = hashlib.sha256(long_peer.encode("utf-8")).hexdigest()
        long_rev = oob_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "mesh.revoke_peer",
                    "params": {"peer_endpoint_id": long_peer},
                },
            }
        )
        long_ack_id = long_rev["wire"]["result"]["peer_endpoint_id"]
        self.assertLessEqual(len(long_ack_id.encode("utf-8")), 128)
        self.assertTrue(long_ack_id.endswith(f"#h:{long_peer_digest[:16]}"))
        self.assertFalse(long_ack_id.startswith("sha256:"))
        self.assertIn(
            f"sha256:{long_peer_digest}",
            oob_eng.profiles["owner-a/prof-1"]["revoked_peers"],
        )

        # Regression: receipt-only ok object must fail DTO validation across mutators.
        receipt_only = {"receipt_state": "committed", "replayed": True}
        for strict_method in (
            "system.shutdown",
            "policy.evaluate",
            "policy.mint_subgrant",
            "vault.resolve_ref",
            "task.create",
            "task.append_journal",
            "task.acquire_lease",
            "memory.put",
            "memory.confirm_t2",
            "governor.pause_all",
            "governor.resume",
            "capability.invoke",
            "mesh.revoke_peer",
            "agui.submit_panel_action",
        ):
            with self.assertRaises(AssertionError, msg=strict_method):
                _assert_wire_result_matches_dto_shape(strict_method, receipt_only, self)

        # Regression: capability.invoke acked replay returns full CapabilityInvocationResult;
        # maybe_sent replay returns -32008 error without fabricating a result.
        cap_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-root"],
                        "capability_grant_bindings": {"mock.echo": "grant-root"},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        cap_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        cap_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "capability.invoke",
            "operation_key": "opk-synthetic-000000-cap-ack-1",
            "params_schema_version": 1,
            "params": {
                "kind": "typed_invoke",
                "capability_id": "mock.echo",
                "payload": {"ping": 1},
            },
        }
        c1 = cap_eng.apply({"action": "rpc", "channel": ch_a, "request": cap_req})
        _assert_wire_result_matches_dto_shape("capability.invoke", c1["wire"]["result"], self)
        c2 = cap_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**cap_req, "id": 2}}
        )
        self.assertTrue(c2["replayed"])
        self.assertEqual(c2["delivery_state"], "acked")
        self.assertEqual(c2["event_id"], c1["event_id"])
        self.assertEqual(c2["attempt_id"], c1["attempt_id"])
        self.assertEqual(c2["call_id"], c1["call_id"])
        self.assertEqual(cap_eng.effect_count(ch_a, "capability.invoke"), 1)
        _assert_wire_result_matches_dto_shape("capability.invoke", c2["wire"]["result"], self)
        c_get = cap_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": cap_req["operation_key"]},
                },
            }
        )
        self.assertEqual(c_get["receipt_state"], "committed")
        self.assertTrue(c_get["replayed"])
        self.assertEqual(c_get["delivery_state"], "acked")
        self.assertEqual(c_get["event_id"], c1["event_id"])
        self.assertEqual(c_get["attempt_id"], c1["attempt_id"])
        self.assertEqual(c_get["call_id"], c1["call_id"])
        self.assertEqual(cap_eng.effect_count(ch_a, "capability.invoke"), 1)

        # Regression: vault.resolve_ref replay suppresses handle reissue (-32008);
        # policy.mint_subgrant replay suppresses revoked/expired token reissue (-32008).
        sup_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        sup_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        v_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "vault.resolve_ref",
            "operation_key": "opk-synthetic-000000-v-sup-1",
            "params_schema_version": 1,
            "params": {
                "vault_ref": "vault://demo/svc",
                "requested_mode": "reverse_proxy_oauth2",
                "target_host": "api.example.com",
            },
        }
        v1 = sup_eng.apply({"action": "rpc", "channel": ch_a, "request": v_req})
        _assert_wire_result_matches_dto_shape("vault.resolve_ref", v1["wire"]["result"], self)
        v2 = sup_eng.apply({"action": "rpc", "channel": ch_a, "request": {**v_req, "id": 2}})
        self.assertEqual(v2["error_code"], conflict_code)
        self.assertEqual(v2["wire"]["error"]["data"], {"receipt_state": "committed"})
        self.assertNotIn("result", v2["wire"])
        self.assertIs(v2["issued_new_handle"], False)
        self.assertEqual(sup_eng.effect_count(ch_a, "vault.resolve_ref"), 1)
        v_get = sup_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "operation.get_receipt",
                    "params": {"method": "vault.resolve_ref", "operation_key": v_req["operation_key"]},
                },
            }
        )
        self.assertEqual(v_get["receipt_state"], "committed")
        self.assertTrue(v_get["replayed"])
        self.assertNotIn("handle_id", v_get["wire"]["result"])
        self.assertNotIn("handle_id", v_get)
        self.assertEqual(sup_eng.effect_count(ch_a, "vault.resolve_ref"), 1)

        m_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "policy.mint_subgrant",
            "operation_key": "opk-synthetic-000000-m-sup-1",
            "params_schema_version": 1,
            "params": {
                "parent_grant_id": "grant-root",
                "request": {
                    "requested_grant_id": "grant-sup-1",
                    "max_trust": "L2",
                    "budget": {
                        "max_usd_micros": 100,
                        "max_tokens": 100,
                        "max_wall_time_ms": 1000,
                        "max_steps": 1,
                    },
                },
            },
        }
        m1 = sup_eng.apply({"action": "rpc", "channel": ch_a, "request": m_req})
        _assert_wire_result_matches_dto_shape("policy.mint_subgrant", m1["wire"]["result"], self)
        sup_eng.profiles["owner-a/prof-1"]["grants"]["grant-sup-1"]["revoked"] = True
        m2 = sup_eng.apply({"action": "rpc", "channel": ch_a, "request": {**m_req, "id": 4}})
        self.assertEqual(m2["error_code"], conflict_code)
        self.assertEqual(m2["wire"]["error"]["data"], {"receipt_state": "committed"})
        self.assertNotIn("result", m2["wire"])
        self.assertIs(m2["revived_token"], False)
        m_get = sup_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "operation.get_receipt",
                    "params": {"method": "policy.mint_subgrant", "operation_key": m_req["operation_key"]},
                },
            }
        )
        self.assertEqual(m_get["receipt_state"], "committed")
        self.assertTrue(m_get["replayed"])
        self.assertNotIn("grant_id", m_get["wire"]["result"])
        m_exp_req = {
            **m_req,
            "id": 6,
            "operation_key": "opk-synthetic-000000-m-sup-exp-1",
            "params": {
                **m_req["params"],
                "request": {
                    **m_req["params"]["request"],
                    "requested_grant_id": "grant-sup-exp-1",
                },
            },
        }
        m3 = sup_eng.apply({"action": "rpc", "channel": ch_a, "request": m_exp_req})
        _assert_wire_result_matches_dto_shape("policy.mint_subgrant", m3["wire"]["result"], self)
        sup_eng.profiles["owner-a/prof-1"]["grants"]["grant-sup-exp-1"]["expired"] = True
        m4 = sup_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**m_exp_req, "id": 7}}
        )
        self.assertEqual(m4["error_code"], conflict_code)
        self.assertEqual(m4["wire"]["error"]["data"], {"receipt_state": "committed"})
        self.assertNotIn("result", m4["wire"])
        self.assertIs(m4["revived_token"], False)
        self.assertIs(m4["grant_expired"], True)
        self.assertEqual(sup_eng.effect_count(ch_a, "policy.mint_subgrant"), 2)

        # Minted G1 stays active while parent/ancestor G0 is revoked, expired, missing,
        # or cyclic: replay must fail closed without GrantToken fields and get_receipt
        # must not reveal result/authority; a valid chain still replays its metadata.
        chain_key = "opk-synthetic-000000-chain-1"
        chain_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "policy.mint_subgrant",
            "operation_key": chain_key,
            "params_schema_version": 1,
            "params": {
                "parent_grant_id": "grant-g0",
                "request": {
                    "requested_grant_id": "grant-g1",
                    "max_trust": "L2",
                    "budget": {
                        "max_usd_micros": 100,
                        "max_tokens": 100,
                        "max_wall_time_ms": 1000,
                        "max_steps": 1,
                    },
                },
            },
        }

        def _issued_chain_engine() -> ReplayReferenceEngine:
            eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {
                        "owner-a/prof-1": {
                            "active_grants": ["grant-g0"],
                            "grants": {
                                "grant-g0": {"revoked": False, "expired": False}
                            },
                            "receipts": {},
                        }
                    },
                },
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            issued = eng.apply({"action": "rpc", "channel": ch_a, "request": chain_req})
            self.assertEqual(issued["response_kind"], "ok")
            self.assertEqual(issued["grant_id"], "grant-g1")
            return eng

        valid_chain_eng = _issued_chain_engine()
        valid_chain_replay = valid_chain_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**chain_req, "id": 2}}
        )
        self.assertEqual(valid_chain_replay["response_kind"], "ok")
        self.assertIs(valid_chain_replay["replayed"], True)
        self.assertEqual(valid_chain_replay["grant_id"], "grant-g1")
        self.assertEqual(valid_chain_eng.effect_count(ch_a, "policy.mint_subgrant"), 1)

        for chain_fault in ("revoked", "expired", "missing", "cycle"):
            chain_eng = _issued_chain_engine()
            prof_chain = chain_eng.profiles["owner-a/prof-1"]
            if chain_fault == "revoked":
                chain_eng.apply(
                    {"action": "revoke_grant", "channel": ch_a, "grant_id": "grant-g0"}
                )
            elif chain_fault == "expired":
                chain_eng.apply(
                    {"action": "expire_grant", "channel": ch_a, "grant_id": "grant-g0"}
                )
            elif chain_fault == "missing":
                prof_chain["grants"].pop("grant-g0")
                prof_chain["active_grants"] = [
                    g for g in prof_chain["active_grants"] if g != "grant-g0"
                ]
            else:
                prof_chain["grants"]["grant-g0"]["parent_grant_id"] = "grant-g1"
            chain_replay = chain_eng.apply(
                {"action": "rpc", "channel": ch_a, "request": {**chain_req, "id": 2}}
            )
            self.assertEqual(chain_replay["error_code"], conflict_code, chain_fault)
            self.assertEqual(chain_replay["receipt_state"], "committed", chain_fault)
            self.assertEqual(
                chain_replay["wire"]["error"]["data"]["receipt_state"],
                "committed",
                chain_fault,
            )
            self.assertNotIn("result", chain_replay["wire"], chain_fault)
            self.assertIs(chain_replay["revived_token"], False, chain_fault)
            self.assertIs(chain_replay["grant_chain_active"], False, chain_fault)
            for token_field in (
                "grant_id",
                "max_trust",
                "budget",
                "parent_grant_id",
                "allowed_paths",
                "expires_at_ms",
            ):
                self.assertNotIn(token_field, chain_replay, chain_fault)
            chain_get = chain_eng.apply(
                {
                    "action": "get_receipt",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "operation.get_receipt",
                        "params": {
                            "method": "policy.mint_subgrant",
                            "operation_key": chain_key,
                        },
                    },
                }
            )
            self.assertEqual(chain_get["response_kind"], "ok", chain_fault)
            self.assertEqual(chain_get["receipt_state"], "committed", chain_fault)
            # Historical receipt read is a successful JSON-RPC envelope (outer result),
            # never a nested OperationReceipt.result or GrantToken authority.
            self.assertIn("result", chain_get["wire"], chain_fault)
            self.assertNotIn("error", chain_get["wire"], chain_fault)
            self.assertEqual(
                chain_get["wire"]["result"]["receipt_state"], "committed", chain_fault
            )
            self.assertIs(chain_get["wire"]["result"]["replayed"], True, chain_fault)
            self.assertNotIn("result", chain_get["wire"]["result"], chain_fault)
            for token_field in (
                "grant_id",
                "max_trust",
                "budget",
                "parent_grant_id",
                "allowed_paths",
                "expires_at_ms",
            ):
                self.assertNotIn(token_field, chain_get, chain_fault)
                self.assertNotIn(
                    token_field, chain_get["wire"]["result"], chain_fault
                )
            self.assertEqual(chain_eng.effect_count(ch_a, "policy.mint_subgrant"), 1)

        # finish_in_progress denied branch + client_handoff without task_id + client_key_status scoping.
        denied_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        denied_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        den_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "policy.evaluate",
            "operation_key": "opk-synthetic-000000-den-1",
            "params_schema_version": 1,
            "params": {"task_id": "t-den", "action_class": "critical_biometric", "required_trust": "L4"},
        }
        denied_eng.apply({"action": "rpc", "channel": ch_a, "request": den_req})
        den_fin = denied_eng.apply(
            {
                "action": "finish_in_progress",
                "channel": ch_a,
                "method": "policy.evaluate",
                "operation_key": "opk-synthetic-000000-den-1",
                "approval_status": "denied",
            }
        )
        self.assertEqual(den_fin["approval_status"], "denied")
        den_rep = denied_eng.apply({"action": "rpc", "channel": ch_a, "request": {**den_req, "id": 2}})
        self.assertEqual(den_rep["effect"], "deny")
        self.assertEqual(den_rep["approval_status"], "denied")
        self.assertIs(den_rep["replayed"], True)
        _assert_wire_result_matches_dto_shape("policy.evaluate", den_rep["wire"]["result"], self)
        self.assertEqual(
            denied_eng.client_key_status[("owner-a", "prof-1", "policy.evaluate", "opk-synthetic-000000-den-1")],
            "committed",
        )
        cm_after_rej = denied_eng._pre_admission_reject(
            3,
            "opk-synthetic-000000-den-1",
            -32002,
            "edge queue full",
            "transient_same_key",
            channel=ch_a,
            method="policy.evaluate",
        )
        self.assertEqual(cm_after_rej["receipt_state"], "outcome_unknown")
        self.assertFalse(cm_after_rej["proves_no_effect"])

        res_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "governor.resume",
            "operation_key": "opk-synthetic-000000-ho-notask",
            "params_schema_version": 1,
            "params": {"expected_pause_epoch": 1},
        }
        denied_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-ho-notask",
                "method": "governor.resume",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": res_req,
            }
        )
        ho_notask = denied_eng.apply(
            {
                "action": "client_handoff",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-ho-notask",
                "method": "governor.resume",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-2",
                "previous_run_id": "run-1",
                "status": "outcome_unknown",
                "request": {**res_req, "id": 2},
            }
        )
        self.assertTrue(ho_notask["intent_preserved"])
        with self.assertRaises(ValueError):
            denied_eng.apply(
                {
                    "action": "client_handoff",
                    "channel": ch_a,
                    "operation_key": "opk-synthetic-000000-ho-notask",
                    "method": "governor.resume",
                    "params_schema_version": 1,
                    "request_digest_from": "request",
                    "task_id": None,
                    "run_id": "run-3",
                    "previous_run_id": "run-2",
                    "status": "pending_send",
                    "request": {**res_req, "id": 3},
                }
            )

        # client_key_status is scoped by (owner, profile, method, operation_key).
        scope_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {"tasks": {"t1": {"state": "pending", "fencing_epoch": 1, "journal_count": 0}}, "receipts": {}},
                    "owner-b/prof-2": {"tasks": {}, "receipts": {}},
                },
            },
            conflict_code,
        )
        scope_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        initial_task_count = scope_eng.effect_count(ch_a, "task.create")
        scope_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "unknown_commit_rolled_back",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-scope-1",
                    "params_schema_version": 1,
                    "params": _task_create_params("ts1"),
                },
            }
        )
        other_method_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "task.acquire_lease",
            "operation_key": "opk-synthetic-000000-scope-1",
            "params_schema_version": 1,
            "params": {"task_id": "t1", "scope": "LocalSingleNode"},
        }
        scope_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": other_method_req["operation_key"],
                "method": "task.acquire_lease",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": other_method_req,
            }
        )
        other_method = scope_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission",
                "request": other_method_req,
            }
        )
        other_profile_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "task.create",
            "operation_key": "opk-synthetic-000000-scope-1",
            "params_schema_version": 1,
            "params": _task_create_params("ts2"),
        }
        scope_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_b,
                "operation_key": other_profile_req["operation_key"],
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "ts2",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": other_profile_req,
            }
        )
        other_profile = scope_eng.apply(
            {
                "action": "rpc",
                "channel": ch_b,
                "fault": "reject_before_admission",
                "request": other_profile_req,
            }
        )
        self.assertEqual(other_method["receipt_state"], "rejected_pre_commit")
        self.assertEqual(other_profile["receipt_state"], "rejected_pre_commit")

        # P1 #1 regression: absent after unknown_commit forbids a new key for the same task,
        # including when the new delivery would hit an immediate pre-admission reject.
        scope_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": "opk-synthetic-000000-scope-1"},
                },
            }
        )
        for new_idx, new_opk, new_fault in (
            (5, "opk-synthetic-000000-scope-new-1", None),
            (6, "opk-synthetic-000000-scope-new-2", "reject_before_admission"),
        ):
            step_new: dict = {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": new_idx,
                    "method": "task.create",
                    "operation_key": new_opk,
                    "params_schema_version": 1,
                    "params": _task_create_params("ts1"),
                },
            }
            if new_fault is not None:
                step_new["fault"] = new_fault
            blocked_new = scope_eng.apply(step_new)
            self.assertEqual(blocked_new["client_error"], "blocked_unresolved_outcome_unknown")
            self.assertEqual(blocked_new["receipt_state"], "outcome_unknown")
            self.assertFalse(blocked_new["proves_no_effect"])
            self.assertFalse(blocked_new["auto_retry_allowed"])
            self.assertFalse(blocked_new["new_key_retry_allowed"])
        self.assertEqual(scope_eng.effect_count(ch_a, "task.create"), initial_task_count)
        self.assertNotIn("ts1", scope_eng.profiles["owner-a/prof-1"]["tasks"])

        # P1 #2 regression: client_intents is scoped by (owner, profile, method, operation_key)
        # and persists pending_send; invalid params_schema_version or non-canonical params after
        # persist_client_intent -> commit -> restart (or with empty client state against an existing
        # visible/hidden receipt) must stay outcome_unknown (never rejected_pre_commit).
        p12_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "tasks": {"t-lease": {"state": "pending", "fencing_epoch": 1, "journal_count": 0}},
                        "receipts": {},
                    },
                    "owner-b/prof-2": {"tasks": {}, "receipts": {}},
                },
            },
            conflict_code,
        )
        p12_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        p12_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "operation_key": "opk-synthetic-000000-p12-1",
            "params_schema_version": 1,
            "params": {
                "task_id": "task-p12-1",
                "goal": "Committed before restart",
                "budget": {"max_usd_micros": 100, "max_tokens": 100, "max_wall_time_ms": 1000, "max_steps": 2},
                "locality": "local_bound",
                "lease_scope": "LocalSingleNode",
            },
        }
        p12_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-p12-1",
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "task-p12-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": p12_req,
            }
        )
        self.assertEqual(
            p12_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-p12-1")],
            "pending_send",
        )
        # Same operation_key in another profile or method does not collide with owner-a/prof-1/task.create.
        p12_other_prof_req = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "task.create",
            "operation_key": "opk-synthetic-000000-p12-1",
            "params_schema_version": 1,
            "params": _task_create_params("task-other-prof"),
        }
        p12_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_b,
                "operation_key": p12_other_prof_req["operation_key"],
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "task-other-prof",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": p12_other_prof_req,
            }
        )
        p12_other_prof = p12_eng.apply(
            {
                "action": "rpc",
                "channel": ch_b,
                "fault": "reject_before_admission",
                "request": p12_other_prof_req,
            }
        )
        p12_other_meth_req = {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "task.acquire_lease",
            "operation_key": "opk-synthetic-000000-p12-1",
            "params_schema_version": 1,
            "params": {"task_id": "t-lease", "scope": "LocalSingleNode"},
        }
        p12_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": p12_other_meth_req["operation_key"],
                "method": "task.acquire_lease",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t-lease",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": p12_other_meth_req,
            }
        )
        p12_other_meth = p12_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission",
                "request": p12_other_meth_req,
            }
        )
        self.assertEqual(p12_other_prof["receipt_state"], "rejected_pre_commit")
        self.assertEqual(p12_other_meth["receipt_state"], "rejected_pre_commit")
        # Commit, then simulate restart retaining only pending_send in client_key_status.
        p12_commit = p12_eng.apply({"action": "rpc", "channel": ch_a, "request": p12_req})
        self.assertEqual(p12_commit["response_kind"], "ok")
        self.assertEqual(p12_commit["receipt_state"], "committed")
        p12_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-p12-1")] = "pending_send"
        for bad_idx, bad_req in (
            (
                2,
                {**p12_req, "id": 2, "params_schema_version": 0},
            ),
            (
                3,
                {k: v for k, v in p12_req.items() if k != "params_schema_version"} | {"id": 3},
            ),
            (
                4,
                {**p12_req, "id": 4, "params": {**p12_req["params"], "bad_int": MAX_SAFE_JS_INT + 1}},
            ),
        ):
            bad_res = p12_eng.apply({"action": "rpc", "channel": ch_a, "request": bad_req})
            self.assertEqual(bad_res["error_code"], -32602, bad_idx)
            self.assertEqual(bad_res["receipt_state"], "outcome_unknown", bad_idx)
            self.assertFalse(bad_res["proves_no_effect"], bad_idx)
            self.assertFalse(bad_res["auto_retry_allowed"], bad_idx)
            self.assertFalse(bad_res["new_key_retry_allowed"], bad_idx)
            self.assertNotIn("receipt_state", bad_res["wire"]["error"].get("data") or {}, bad_idx)
            self.assertEqual(
                p12_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-p12-1")],
                "outcome_unknown",
                bad_idx,
            )
        # Even with empty client_key_status (lost client journal), server lookup prevents false
        # rejected_pre_commit on both visible and hidden existing receipts.
        for hide in (False, True):
            p12_eng.client_key_status.clear()
            if hide:
                p12_eng.profiles["owner-a/prof-1"]["hidden_objects"].add("task-p12-1")
            lost_state_res = p12_eng.apply(
                {"action": "rpc", "channel": ch_a, "request": {**p12_req, "id": 5, "params_schema_version": 0}}
            )
            self.assertEqual(lost_state_res["error_code"], -32602, hide)
            self.assertEqual(lost_state_res["receipt_state"], "outcome_unknown", hide)
            self.assertFalse(lost_state_res["proves_no_effect"], hide)
            self.assertNotIn("receipt_state", lost_state_res["wire"]["error"].get("data") or {}, hide)
        # Even with empty server receipts, missing vs hidden existing receipts return identical
        # bare -32602 (zero existence oracle); recovered pending_send stays outcome_unknown.
        bad_ver_req = {**p12_req, "id": 6, "params_schema_version": 0}
        p12_eng.client_key_status.clear()
        p12_eng.profiles["owner-a/prof-1"]["hidden_objects"].add("task-p12-1")
        hidden_bad_res = p12_eng.apply({"action": "rpc", "channel": ch_a, "request": bad_ver_req})
        p12_eng.client_key_status.clear()
        p12_eng.profiles["owner-a/prof-1"]["receipts"].clear()
        missing_bad_res = p12_eng.apply({"action": "rpc", "channel": ch_a, "request": bad_ver_req})
        self.assertEqual(hidden_bad_res["wire"], missing_bad_res["wire"])
        self.assertNotIn("receipt_state", missing_bad_res["wire"]["error"].get("data") or {})
        self.assertFalse(missing_bad_res["proves_no_effect"])

        p12_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-p12-1")] = "pending_send"
        pending_only_res = p12_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": bad_ver_req}
        )
        self.assertEqual(pending_only_res["error_code"], -32602)
        self.assertEqual(pending_only_res["receipt_state"], "outcome_unknown")
        self.assertFalse(pending_only_res["proves_no_effect"])
        self.assertFalse(pending_only_res["auto_retry_allowed"])
        self.assertFalse(pending_only_res["new_key_retry_allowed"])

        # Round 9 P1 #1 regression: live first-send pending_send allows synchronous
        # rejected_pre_commit, while recovered pending_send (after handoff/crash) maps to outcome_unknown.
        live_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        live_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        live_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "operation_key": "opk-synthetic-000000-live-1",
            "params_schema_version": 1,
            "params": _task_create_params("t-live-1"),
        }
        live_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-live-1",
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t-live-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": live_req,
            }
        )
        live_rej = live_eng.apply(
            {"action": "rpc", "channel": ch_a, "fault": "reject_before_admission", "request": live_req}
        )
        self.assertEqual(live_rej["receipt_state"], "rejected_pre_commit")
        self.assertTrue(live_rej["proves_no_effect"])

        rec_req = {**live_req, "id": 2, "operation_key": "opk-synthetic-000000-rec-1", "params": _task_create_params("t-rec-1")}
        live_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-rec-1",
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t-rec-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": rec_req,
            }
        )
        live_eng.apply(
            {
                "action": "client_handoff",
                "channel": ch_a,
                "operation_key": "opk-synthetic-000000-rec-1",
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "t-rec-1",
                "run_id": "run-2",
                "previous_run_id": "run-1",
                "status": "pending_send",
                "request": rec_req,
            }
        )
        rec_rej = live_eng.apply(
            {"action": "rpc", "channel": ch_a, "fault": "reject_before_admission", "request": rec_req}
        )
        self.assertEqual(rec_rej["receipt_state"], "outcome_unknown")
        self.assertFalse(rec_rej["proves_no_effect"])

        # Round 9 P1 #2 regression: new-key blocking works for non-task_id mutators
        # (capability.invoke, memory.put, singleton governor.resume) and exempts OOB revocations.
        nt_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-root"],
                        "capability_grant_bindings": {"mock.echo": "grant-root"},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "lost_external_ack",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "capability.invoke",
                    "operation_key": "opk-synthetic-000000-cap-nt-1",
                    "params_schema_version": 1,
                    "params": {"kind": "typed_invoke", "capability_id": "mock.echo", "payload": {}},
                },
            }
        )
        cap_blocked = nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "capability.invoke",
                    "operation_key": "opk-synthetic-000000-cap-nt-2",
                    "params_schema_version": 1,
                    "params": {"kind": "typed_invoke", "capability_id": "mock.echo", "payload": {}},
                },
            }
        )
        self.assertEqual(cap_blocked["client_error"], "blocked_unresolved_outcome_unknown")
        self.assertEqual(nt_eng.effect_count(ch_a, "capability.invoke"), 1)
        nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "unknown_commit_rolled_back",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "memory.put",
                    "operation_key": "opk-synthetic-000000-mem-nt-1",
                    "params_schema_version": 1,
                    "params": {"memory_id": "mem-nt-1", "tier": "T1", "decay_class": "semantic", "content": "x", "confidence": 0.5, "created_at_ms": 1},
                },
            }
        )
        mem_blocked = nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "memory.put",
                    "operation_key": "opk-synthetic-000000-mem-nt-2",
                    "params_schema_version": 1,
                    "params": {"memory_id": "mem-nt-1", "tier": "T1", "decay_class": "semantic", "content": "x", "confidence": 0.5, "created_at_ms": 1},
                },
            }
        )
        self.assertEqual(mem_blocked["client_error"], "blocked_unresolved_outcome_unknown")
        self.assertEqual(nt_eng.effect_count(ch_a, "memory.put"), 0)
        nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "unknown_commit_rolled_back",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "governor.resume",
                    "operation_key": "opk-synthetic-000000-res-nt-1",
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 0},
                },
            }
        )
        res_blocked = nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "governor.resume",
                    "operation_key": "opk-synthetic-000000-res-nt-2",
                    "params_schema_version": 1,
                    "params": {"expected_pause_epoch": 0},
                },
            }
        )
        self.assertEqual(res_blocked["client_error"], "blocked_unresolved_outcome_unknown")
        nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "unknown_commit_rolled_back",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "mesh.revoke_peer",
                    "operation_key": "opk-synthetic-000000-rev-nt-1",
                    "params_schema_version": 1,
                    "params": {"peer_endpoint_id": "peer-nt-1", "reason": "r", "issued_at_ms": 1},
                },
            }
        )
        rev_oob = nt_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "mesh.revoke_peer",
                    "operation_key": "opk-synthetic-000000-rev-nt-2",
                    "params_schema_version": 1,
                    "params": {"peer_endpoint_id": "peer-nt-1", "reason": "r", "issued_at_ms": 1},
                },
            }
        )
        self.assertEqual(rev_oob["response_kind"], "ok")
        self.assertTrue(rev_oob["revoked"])

        # Negative P1 regression: late pre-admission reject after unsupported_server (-32601),
        # lookup failure (-32001 / absent), expired_ttl, storage_unavailable, or unknown
        # receipt_state (via get_receipt or mutating replay) must stay outcome_unknown.
        old_srv_eng = ReplayReferenceEngine(
            {"server_supports_replay": False, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
        )
        unsup_get = old_srv_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": "opk-synthetic-000000-k-unsup"},
                },
            }
        )
        self.assertEqual(unsup_get["error_code"], -32601)
        self.assertEqual(unsup_get["receipt_state"], "unsupported_server")
        self.assertFalse(unsup_get["proves_no_effect"])
        self.assertEqual(
            old_srv_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-k-unsup")],
            "unsupported_server",
        )
        late_rej_unsup = old_srv_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission_capacity_permanent",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-k-unsup",
                    "params_schema_version": 1,
                    "params": _task_create_params("t-unsup"),
                },
            }
        )
        self.assertEqual(late_rej_unsup["receipt_state"], "outcome_unknown")
        self.assertEqual(late_rej_unsup["ui_status"], "outcome_unknown")
        self.assertFalse(late_rej_unsup["proves_no_effect"])
        self.assertFalse(late_rej_unsup["auto_retry_allowed"])
        self.assertFalse(late_rej_unsup["new_key_retry_allowed"])

        fail_closed_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "receipts": {
                            "task.create/opk-synthetic-000000-k-exp": {
                                "state": "expired_ttl",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-k-exp",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("t-exp"),
                                    }
                                ),
                            },
                            "task.create/opk-synthetic-000000-k-io": {
                                "state": "storage_unavailable",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-k-io",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("t-io"),
                                    }
                                ),
                            },
                            "task.create/opk-synthetic-000000-k-fut": {
                                "state": "pending_future_settlement",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-k-fut",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("t-fut"),
                                    }
                                ),
                            },
                        }
                    }
                },
            },
            conflict_code,
        )
        fail_closed_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        for key_name, expected_status in (
            ("opk-synthetic-000000-k-exp", "expired_ttl"),
            ("opk-synthetic-000000-k-io", "storage_unavailable"),
            ("opk-synthetic-000000-k-fut", "outcome_unknown"),
            ("opk-synthetic-000000-k-abs", "outcome_unknown"),
        ):
            fail_closed_eng.apply(
                {
                    "action": "get_receipt",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "operation.get_receipt",
                        "params": {"method": "task.create", "operation_key": key_name},
                    },
                }
            )
            self.assertEqual(
                fail_closed_eng.client_key_status[("owner-a", "prof-1", "task.create", key_name)],
                expected_status,
                key_name,
            )
            after_get_rej = fail_closed_eng._pre_admission_reject(
                2,
                key_name,
                -32007,
                "response exceeds MAX_FRAME_BYTES",
                "permanent_new_key_after_fix",
                channel=ch_a,
                method="task.create",
                rejection_reason="frame_size_exceeded",
            )
            self.assertEqual(after_get_rej["receipt_state"], "outcome_unknown", key_name)
            self.assertFalse(after_get_rej["proves_no_effect"], key_name)
            self.assertFalse(after_get_rej["auto_retry_allowed"], key_name)
            self.assertFalse(after_get_rej["new_key_retry_allowed"], key_name)

        after_abs_rpc = fail_closed_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission_capacity_permanent",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-k-abs",
                    "params_schema_version": 1,
                    "params": _task_create_params("t-abs"),
                },
            }
        )
        self.assertEqual(after_abs_rpc["receipt_state"], "outcome_unknown")
        self.assertFalse(after_abs_rpc["proves_no_effect"])

        mut_fc_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "receipts": {
                            "task.create/opk-synthetic-000000-mk-exp": {
                                "state": "expired_ttl",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-mk-exp",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("mt-exp"),
                                    }
                                ),
                            },
                            "task.create/opk-synthetic-000000-mk-io": {
                                "state": "storage_unavailable",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-mk-io",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("mt-io"),
                                    }
                                ),
                            },
                            "task.create/opk-synthetic-000000-mk-fut": {
                                "state": "pending_future_settlement",
                                "digest": _request_digest(
                                    {
                                        "method": "task.create",
                                        "operation_key": "opk-synthetic-000000-mk-fut",
                                        "params_schema_version": 1,
                                        "params": _task_create_params("mt-fut"),
                                    }
                                ),
                            },
                        }
                    }
                },
            },
            conflict_code,
        )
        mut_fc_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        for key_name, task_id, expected_status in (
            ("opk-synthetic-000000-mk-exp", "mt-exp", "expired_ttl"),
            ("opk-synthetic-000000-mk-io", "mt-io", "storage_unavailable"),
            ("opk-synthetic-000000-mk-fut", "mt-fut", "outcome_unknown"),
        ):
            mut_fc_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "task.create",
                        "operation_key": key_name,
                        "params_schema_version": 1,
                        "params": _task_create_params(task_id),
                    },
                }
            )
            self.assertEqual(
                mut_fc_eng.client_key_status[("owner-a", "prof-1", "task.create", key_name)],
                expected_status,
                key_name,
            )
            after_mut_rej = mut_fc_eng._pre_admission_reject(
                2,
                key_name,
                -32007,
                "response exceeds MAX_FRAME_BYTES",
                "permanent_new_key_after_fix",
                channel=ch_a,
                method="task.create",
                rejection_reason="frame_size_exceeded",
            )
            self.assertEqual(after_mut_rej["receipt_state"], "outcome_unknown", key_name)
            self.assertFalse(after_mut_rej["proves_no_effect"], key_name)
            self.assertFalse(after_mut_rej["auto_retry_allowed"], key_name)
            self.assertFalse(after_mut_rej["new_key_retry_allowed"], key_name)

        denied_lk_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"rights_revoked": True, "receipts": {}}},
            },
            conflict_code,
        )
        denied_lk = denied_lk_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": "opk-synthetic-000000-k-denied-lk"},
                },
            }
        )
        self.assertEqual(denied_lk["error_code"], -32001)
        self.assertEqual(
            denied_lk_eng.client_key_status[("owner-a", "prof-1", "task.create", "opk-synthetic-000000-k-denied-lk")],
            "outcome_unknown",
        )
        after_denied_rej = denied_lk_eng._pre_admission_reject(
            2,
            "opk-synthetic-000000-k-denied-lk",
            -32007,
            "response exceeds MAX_FRAME_BYTES",
            "permanent_new_key_after_fix",
            channel=ch_a,
            method="task.create",
            rejection_reason="frame_size_exceeded",
        )
        self.assertEqual(after_denied_rej["receipt_state"], "outcome_unknown")
        self.assertFalse(after_denied_rej["proves_no_effect"])
        self.assertFalse(after_denied_rej["auto_retry_allowed"])
        self.assertFalse(after_denied_rej["new_key_retry_allowed"])

        # Legacy v0.9.0 -> v1.0+ L4 policy.evaluate without operation_key omits receipt_state.
        leg_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "legacy",
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
        )
        leg_l4 = leg_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "policy.evaluate",
                    "params": {"action_class": "critical_biometric", "required_trust": "L4"},
                },
            }
        )
        self.assertEqual(leg_l4["response_kind"], "ok")
        self.assertNotIn("receipt_state", leg_l4)
        self.assertNotIn("receipt_state", leg_l4["wire"]["result"])
        self.assertIs(leg_l4["receipt_stored"], False)
        self.assertIs(leg_l4["dedup_active"], False)
        _assert_wire_result_matches_dto_shape("policy.evaluate", leg_l4["wire"]["result"], self)

        # Verify docs mention all 4 gaps, lookup states, wire details, and the 3 key dedup/replay methods.
        for marker in (
            "1. До приёма",
            "2. Неизвестный `COMMIT`",
            "3. После `COMMIT` до сокета",
            "4. Потерянный ACK получателя",
            "task.create",
            "task.append_journal",
            "task.acquire_lease",
            "expired_ttl",
            "storage_unavailable",
            "unsupported_server",
            "rejected_pre_commit",
            "transient_same_key",
            "permanent_new_key_after_fix",
            "rejection_reason",
            "queue_full",
            "frame_size_exceeded",
            "Unicode scalar value",
            "не RFC 8785",
            "allow_without_dedup_single_profile_only",
            "old_v0_9_to_new_v1_0",
            "old_v0_9_to_old_v0_9",
            "gap1_permanent_new_key_after_fix",
            "reject_after_unknown_outcome_keeps_unknown",
            "transient_same_key_single_auto_retry",
            "vault_resolve_ref_replay_no_new_handle",
            "policy_mint_subgrant_revoked_and_expired_suppressed",
            "capability_invoke_acked_replay",
            "22..128",
            "126",
            "OperationReceipt",
            "result_paused",
            "result_pause_epoch",
            "confidence",
            "IDEMPOTENCY_CONFLICT",
            "acked",
            "rpc_replay_v1",
            "operation.get_receipt",
            "отдельной константой",
            "send_stdio_frame",
            "STDIO_WRITE_TIMEOUT",
            "validate_no_params_shape",
            "PanelActionCallback",
            "expected_pause_epoch",
            "view_epoch",
            "boot_id",
            "lease_still_current",
            "approval_id",
            "event_id",
            "attempt_id",
            "call_id",
            "server_epoch",
            "encode_ok_frame_with",
            "delivery_maybe_sent",
            "suppressed_handle_or_token",
            "CapabilityInvocationResult",
            "VaultResolveResult",
            "TaskRecord",
            "AppendJournalAck",
            "LeaseGrant",
            "PauseAck",
            "ResumeAck",
            "PanelActionAck",
            "PolicyDecision",
            "PeerRevokeAck",
            "ShutdownAck",
            "MemoryEntry",
            "MemoryPutAck",
            "VersionCapabilitiesResponse",
            "rpc_replay_v1:",
            "minimal_issue_97",
            "per-method",
            "profile_governor_paused",
            "profile_pause_epoch",
            "confirmed_by",
            "T2_CONFIRMED",
            "синтетические",
            "локального долговечного журнала намерений",
            "не могут",
            "минимальном срезе",
            "голый",
        ):
            self.assertIn(marker, self.replay_doc)

    def test_capability_invoke_committed_before_send_marker_not_sent(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        key = "opk-synthetic-000000-outbox-k-1"
        key2 = "opk-synthetic-000000-outbox-k-2"
        key2b = "opk-synthetic-000000-outbox-k-2b"
        key3 = "opk-synthetic-000000-outbox-k-3"

        def _engine() -> ReplayReferenceEngine:
            eng = ReplayReferenceEngine(
                {
                    "server_supports_replay": True,
                    "profiles": {
                        "owner-a/prof-1": {
                            "active_grants": ["grant-a", "grant-b"],
                            "grants": {
                                "grant-a": {"revoked": False, "expired": False},
                                "grant-b": {"revoked": False, "expired": False},
                            },
                            "capability_grant_bindings": {
                                "cap-a": "grant-a",
                                "cap-b": "grant-b",
                            },
                            "receipts": {},
                        }
                    },
                },
                conflict_code,
                valid_receipt_methods=self.mutating_methods,
            )
            eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
                }
            )
            return eng

        def _cap_req(req_id: int, opk: str, cap_id: str) -> dict:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "capability.invoke",
                "operation_key": opk,
                "params_schema_version": 1,
                "params": {
                    "kind": "typed_invoke",
                    "capability_id": cap_id,
                    "payload": {"synthetic": True},
                },
            }

        # Before admission: explicit rejection proves zero effect/outbox event and stores no
        # receipt; the same key may be retried after admission and creates exactly one event.
        before_eng = _engine()
        before_prof = before_eng.profiles["owner-a/prof-1"]
        before_req = _cap_req(1, key, "cap-a")
        before_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": key,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": before_req,
            }
        )
        before_rej = before_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "reject_before_admission",
                "request": before_req,
            }
        )
        self.assertEqual(before_rej["response_kind"], "error")
        self.assertEqual(before_rej["error_code"], -32002)
        self.assertEqual(before_rej["receipt_state"], "rejected_pre_commit")
        self.assertTrue(before_rej["proves_no_effect"])
        self.assertEqual(before_eng.effect_count(ch_a, "capability.invoke"), 0)
        self.assertEqual(before_prof["outbox_event_count"], 0)
        self.assertEqual(before_prof["receipts"], {})
        before_ok = before_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": _cap_req(2, key, "cap-a")}
        )
        self.assertEqual(before_ok["response_kind"], "ok")
        self.assertEqual(before_ok["delivery_state"], "acked")
        self.assertEqual(before_eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(before_prof["outbox_event_count"], 1)

        # ADR-0007: local short tx commits receipt + single Outbox event before maybe_sent marker.
        eng = _engine()
        prof = eng.profiles["owner-a/prof-1"]
        req = _cap_req(1, key, "cap-a")
        crash = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "crash_before_send_marker",
                "delivery_ids": {
                    "event_id": "evt-outbox-1",
                    "attempt_id": "att-outbox-1",
                    "call_id": "call-outbox-1",
                },
                "request": req,
            }
        )
        self.assertEqual(crash["client_error"], "disconnected_poisoned")
        self.assertEqual(crash["ui_status"], "outcome_unknown")
        self.assertFalse(crash["auto_retry_allowed"])
        self.assertFalse(crash["new_key_retry_allowed"])
        self.assertTrue(crash["reservation_held"])
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(prof["outbox_event_count"], 1)
        rec = prof["receipts"][f"capability.invoke/{key}"]
        self.assertEqual(rec["state"], "committed")
        self.assertEqual(rec["delivery_state"], "not_sent")
        self.assertTrue(rec["reserve_held"])
        self.assertEqual(rec["event_id"], "evt-outbox-1")
        self.assertEqual(rec["attempt_id"], "att-outbox-1")
        self.assertEqual(rec["call_id"], "call-outbox-1")
        for absent_field in ("capability_id", "ok", "output", "duration_ms"):
            self.assertNotIn(absent_field, rec)
        key_tuple = ("owner-a", "prof-1", "capability.invoke", key)
        self.assertEqual(eng.client_key_status[key_tuple], "outcome_unknown")
        self.assertEqual(eng.client_key_target[key_tuple], "cap-a")

        got = eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": key},
                },
            }
        )
        self.assertEqual(got["response_kind"], "ok")
        self.assertEqual(got["receipt_state"], "committed")
        self.assertEqual(got["delivery_state"], "not_sent")
        self.assertNotEqual(got["delivery_state"], "acked")
        self.assertIs(got["replayed"], True)
        self.assertEqual(got["ui_status"], "pending_delivery")
        self.assertFalse(got["auto_retry_allowed"])
        self.assertFalse(got["new_key_retry_allowed"])
        self.assertIn("result", got["wire"])
        self.assertNotIn("error", got["wire"])
        self.assertEqual(got["wire"]["result"]["receipt_state"], "committed")
        self.assertEqual(got["wire"]["result"]["delivery_state"], "not_sent")
        self.assertNotIn("result", got["wire"]["result"])
        for absent_field in ("output", "capability_id", "ok", "duration_ms"):
            self.assertNotIn(absent_field, got)
            self.assertNotIn(absent_field, got["wire"]["result"])
        self.assertEqual(got["event_id"], "evt-outbox-1")
        self.assertEqual(got["attempt_id"], "att-outbox-1")
        self.assertEqual(got["call_id"], "call-outbox-1")
        self.assertEqual(eng.client_key_status[key_tuple], "pending_delivery")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(prof["outbox_event_count"], 1)

        # Repeating K after reconciliation keeps the original event, creates no duplicate,
        # never reads missing output fields and never fabricates acked.
        replay = eng.apply({"action": "rpc", "channel": ch_a, "request": {**req, "id": 3}})
        self.assertEqual(replay["response_kind"], "error")
        self.assertEqual(replay["error_code"], conflict_code)
        self.assertEqual(replay["receipt_state"], "committed")
        self.assertEqual(replay["receipt_state_location"], "error.data")
        self.assertEqual(replay["delivery_state"], "not_sent")
        self.assertFalse(replay["proves_no_effect"])
        self.assertFalse(replay["proves_external_effect"])
        self.assertFalse(replay["auto_retry_allowed"])
        self.assertFalse(replay["new_key_retry_allowed"])
        self.assertEqual(replay["ui_status"], "pending_delivery")
        self.assertEqual(replay["event_id"], "evt-outbox-1")
        self.assertEqual(replay["attempt_id"], "att-outbox-1")
        self.assertEqual(replay["call_id"], "call-outbox-1")
        self.assertNotIn("result", replay["wire"])
        err_data = replay["wire"]["error"]["data"]
        self.assertEqual(err_data["receipt_state"], "committed")
        self.assertEqual(err_data["delivery_state"], "not_sent")
        self.assertEqual(err_data["event_id"], "evt-outbox-1")
        self.assertEqual(err_data["attempt_id"], "att-outbox-1")
        self.assertEqual(err_data["call_id"], "call-outbox-1")
        for absent_field in ("output", "capability_id", "ok", "duration_ms"):
            self.assertNotIn(absent_field, replay)
            self.assertNotIn(absent_field, err_data)
            self.assertNotIn(absent_field, replay["wire"])
        self.assertEqual(eng.client_key_status[key_tuple], "pending_delivery")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(prof["outbox_event_count"], 1)
        self.assertEqual(prof["receipts"][f"capability.invoke/{key}"]["event_id"], "evt-outbox-1")

        # Incomplete external state blocks a new key for the same capability target even
        # after reconciliation and even when the new delivery would be rejected pre-admission.
        for idx, extra_key, extra in (
            (4, key2, {}),
            (5, key2b, {"fault": "reject_before_admission"}),
        ):
            step: dict = {
                "action": "rpc",
                "channel": ch_a,
                "request": _cap_req(idx, extra_key, "cap-a"),
            }
            step.update(extra)
            blocked = eng.apply(step)
            self.assertEqual(blocked["client_error"], "blocked_unresolved_outcome_unknown")
            self.assertEqual(blocked["receipt_state"], "outcome_unknown")
            self.assertFalse(blocked["proves_no_effect"])
            self.assertFalse(blocked["auto_retry_allowed"])
            self.assertFalse(blocked["new_key_retry_allowed"])
            self.assertNotIn("wire", blocked)
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(prof["outbox_event_count"], 1)

        # Independent target remains allowed and gets its own single event.
        other = eng.apply(
            {"action": "rpc", "channel": ch_a, "request": _cap_req(6, key3, "cap-b")}
        )
        self.assertEqual(other["response_kind"], "ok")
        self.assertEqual(other["delivery_state"], "acked")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 2)
        self.assertEqual(prof["outbox_event_count"], 2)

        # Conditional server-side revalidation: revoking the bound grant hides the existing
        # event/receipt on both get_receipt and replay, without creating a second event.
        rev_eng = _engine()
        rev_prof = rev_eng.profiles["owner-a/prof-1"]
        rev_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "crash_before_send_marker",
                "delivery_ids": {
                    "event_id": "evt-outbox-rev-1",
                    "attempt_id": "att-outbox-rev-1",
                    "call_id": "call-outbox-rev-1",
                },
                "request": _cap_req(1, key, "cap-a"),
            }
        )
        rev_eng.apply({"action": "revoke_grant", "channel": ch_a, "grant_id": "grant-a"})
        rev_get = rev_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": key},
                },
            }
        )
        self.assertEqual(rev_get["response_kind"], "error")
        self.assertEqual(rev_get["error_code"], -32006)
        self.assertEqual(rev_get["receipt_state"], "absent")
        for absent_field in ("output", "event_id", "attempt_id", "call_id", "delivery_state"):
            self.assertNotIn(absent_field, rev_get)
        self.assertNotIn("result", rev_get["wire"])
        rev_replay = rev_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": {**_cap_req(3, key, "cap-a")}}
        )
        self.assertEqual(rev_replay["error_code"], -32006)
        self.assertEqual(rev_replay["receipt_state"], "absent")
        for absent_field in ("output", "event_id", "attempt_id", "call_id"):
            self.assertNotIn(absent_field, rev_replay)
        self.assertNotIn("result", rev_replay["wire"])
        self.assertEqual(rev_eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(rev_prof["outbox_event_count"], 1)

        # Undefined delivery_state for an external operation is fail-closed: no output,
        # no fabricated acked, and no new key for the same target.
        undef_key = "opk-synthetic-000000-outbox-undef-1"
        undef_req = _cap_req(1, undef_key, "cap-a")
        undef_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a"],
                        "grants": {"grant-a": {"revoked": False, "expired": False}},
                        "capability_grant_bindings": {"cap-a": "grant-a"},
                        "receipts": {
                            f"capability.invoke/{undef_key}": {
                                "state": "committed",
                                "digest": _request_digest(undef_req),
                                "auth_grant_id": "grant-a",
                            }
                        },
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        undef_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        undef_replay = undef_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": undef_req}
        )
        self.assertEqual(undef_replay["response_kind"], "error")
        self.assertEqual(undef_replay["error_code"], conflict_code)
        self.assertEqual(undef_replay["ui_status"], "outcome_unknown")
        self.assertFalse(undef_replay["proves_external_effect"])
        self.assertFalse(undef_replay["new_key_retry_allowed"])
        self.assertNotIn("output", undef_replay)
        self.assertNotIn("result", undef_replay["wire"])
        undef_tuple = ("owner-a", "prof-1", "capability.invoke", undef_key)
        self.assertEqual(undef_eng.client_key_status[undef_tuple], "outcome_unknown")
        undef_get = undef_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": undef_key},
                },
            }
        )
        self.assertEqual(undef_get["response_kind"], "ok")
        self.assertEqual(undef_get["receipt_state"], "committed")
        self.assertEqual(undef_get["ui_status"], "outcome_unknown")
        self.assertFalse(undef_get["new_key_retry_allowed"])
        self.assertNotIn("delivery_state", undef_get)
        self.assertNotIn("delivery_state", undef_get["wire"]["result"])
        self.assertNotIn("result", undef_get["wire"]["result"])
        self.assertNotIn("output", undef_get["wire"]["result"])
        self.assertEqual(undef_eng.client_key_status[undef_tuple], "outcome_unknown")
        undef_blocked = undef_eng.apply(
            {"action": "rpc", "channel": ch_a, "request": _cap_req(3, key2, "cap-a")}
        )
        self.assertEqual(undef_blocked["client_error"], "blocked_unresolved_outcome_unknown")
        self.assertEqual(undef_eng.effect_count(ch_a, "capability.invoke"), 0)

        # Local methods without external effect have no Outbox event: delivery_state=not_sent
        # is their normal completed committed state, not pending_delivery.
        local_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {"owner-a/prof-1": {"tasks": {}, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        local_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        local_key = "opk-synthetic-000000-local-normal-1"
        local_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "task.create",
                    "operation_key": local_key,
                    "params_schema_version": 1,
                    "params": _task_create_params("task-local-1"),
                },
            }
        )
        local_get = local_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "operation.get_receipt",
                    "params": {"method": "task.create", "operation_key": local_key},
                },
            }
        )
        self.assertEqual(local_get["receipt_state"], "committed")
        self.assertEqual(local_get["delivery_state"], "not_sent")
        self.assertEqual(local_get["ui_status"], "committed_local")
        self.assertEqual(
            local_eng.client_key_status[("owner-a", "prof-1", "task.create", local_key)],
            "committed",
        )
        self.assertEqual(local_eng.profiles["owner-a/prof-1"]["outbox_event_count"], 0)

        # Document/catalog closure for the ADR-0007 before-send-marker scenario, N-1 L4
        # without key, no dedup guarantee without support, and -32700 id:null fail-closed.
        ext = self.catalog["proposed_additions"]["external_delivery_before_send_marker"]
        self.assertEqual(
            ext["scenario_id"], "capability_invoke_committed_before_send_marker"
        )
        self.assertTrue(ext["pre_marker_state"]["single_outbox_event_preserved"])
        self.assertFalse(ext["pre_marker_state"]["ready_external_result"])
        self.assertFalse(ext["pre_marker_state"]["depicts_acked"])
        self.assertTrue(ext["pre_marker_state"]["blocks_new_key_same_target_after_reconciliation"])
        self.assertFalse(ext["pre_marker_state"]["allows_new_key_same_target"])
        self.assertEqual(ext["before_first_external_byte_must_persist"], "maybe_sent")
        self.assertTrue(ext["undefined_external_delivery_state_blocks_new_key"])
        self.assertTrue(
            ext["conditional_event_assignment"][
                "failure_forbids_external_send_and_must_not_create_second_event"
            ]
        )
        self.assertIn(
            "no_outbox_event",
            ext["local_methods_without_external_effect"],
        )
        compat = next(
            row
            for row in self.catalog["compatibility_matrix"]
            if row["id"] == "old_v0_9_to_new_v1_0"
        )
        self.assertEqual(
            compat["dedup_guarantee_without_support"],
            "none_no_duplicate_suppression_without_operation_key_rpc_replay_v1_or_client_key_support_old_client_must_not_blindly_retry_mutators",
        )
        self.assertIn(
            "minus_32700_with_id_null_is_uncorrelated_unproven_no_retry",
            compat["parse_error_id_null_rule"],
        )
        for marker in (
            "capability_invoke_committed_before_send_marker",
            "pending_delivery",
            "не является готовым внешним результатом",
            "до маркера отправки",
            "исходного резерва",
            "условной записью",
            "Неопределённое",
            "-32700",
            "id: null",
            "недоказанный",
            "подавления дублей",
        ):
            self.assertIn(marker, self.replay_doc)


    def test_r4_legacy_dto_compat_replay_aware_no_downgrade_and_pause_symmetry(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}

        # Explicit legacy v0.9 client on a new server with allow_legacy_no_key=true.
        legacy = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "legacy",
                "current_boot_id": "boot-syn-legacy-1",
                "profiles": {"owner-a/prof-1": {"view_epoch": 1, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        ver = legacy.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        self.assertEqual(ver["response_kind"], "ok")
        self.assertIs(ver["replay_capability_negotiated"], False)
        self.assertEqual(legacy.client_mode, "legacy")
        self.assertIsNone(legacy.client_negotiated_caps)

        leg_task_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "task.create",
            "params": _task_create_params("task-legacy-r4"),
        }
        leg_task = legacy.apply(
            {"action": "rpc", "channel": ch_a, "connection": "conn-1", "request": leg_task_req}
        )
        self.assertEqual(leg_task["response_kind"], "ok")
        self.assertIs(leg_task["receipt_stored"], False)
        self.assertIs(leg_task["dedup_active"], False)
        self.assertIs(leg_task["legacy_no_key_compat"], True)
        self.assertIs(leg_task["auto_retry_allowed"], False)
        self.assertNotIn("receipt_state", leg_task["wire"]["result"])
        self.assertEqual(legacy.effect_count(ch_a, "task.create"), 1)

        # Real v0.9 PanelActionCallback without view_epoch: legacy compatible path,
        # trusted current view context, no dedup/receipt/replay capability.
        panel_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "agui.submit_panel_action",
            "params": {
                "panel_id": "panel-legacy-1",
                "action_id": "approve-legacy-1",
                "form_values": {"note": "synthetic"},
                "submitted_at_ms": 1734437220000,
            },
        }
        p1 = legacy.apply(
            {"action": "rpc", "channel": ch_a, "connection": "conn-2", "request": panel_req}
        )
        self.assertEqual(p1["response_kind"], "ok")
        self.assertIs(p1["wire"]["result"]["accepted"], True)
        self.assertNotIn("result_view_epoch", p1["wire"]["result"])
        self.assertNotIn("receipt_state", p1["wire"]["result"])
        self.assertIs(p1["receipt_stored"], False)
        self.assertIs(p1["dedup_active"], False)
        self.assertIs(p1["auto_retry_allowed"], False)
        self.assertEqual(legacy.effect_count(ch_a, "agui.submit_panel_action"), 1)
        p2 = legacy.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "connection": "conn-3",
                "request": {**panel_req, "id": 4},
            }
        )
        self.assertEqual(p2["response_kind"], "ok")
        self.assertEqual(legacy.effect_count(ch_a, "agui.submit_panel_action"), 2)

        # Real v0.9 ShutdownRequest {reason:null} without boot_id: trusted current
        # daemon boot context, no receipt/dedup/auto-retry, DTO unchanged.
        shut_req = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "system.shutdown",
            "params": {"reason": None},
        }
        s1 = legacy.apply(
            {"action": "rpc", "channel": ch_a, "connection": "conn-4", "request": shut_req}
        )
        self.assertEqual(s1["response_kind"], "ok")
        self.assertIs(s1["wire"]["result"]["shutting_down"], True)
        self.assertNotIn("boot_id", s1["wire"]["result"])
        self.assertNotIn("receipt_state", s1["wire"]["result"])
        self.assertIs(s1["receipt_stored"], False)
        self.assertIs(s1["dedup_active"], False)
        self.assertIs(s1["legacy_no_key_compat"], True)
        self.assertIs(s1["auto_retry_allowed"], False)
        self.assertEqual(legacy.effect_count(ch_a, "system.shutdown"), 1)

        # Legacy mode still requires an unambiguous profile and current rights.
        legacy.profiles["owner-a/prof-1"]["ambiguous_profile"] = True
        amb_panel = legacy.apply(
            {"action": "rpc", "channel": ch_a, "request": {**panel_req, "id": 6}}
        )
        self.assertEqual(amb_panel["error_code"], -32001)
        self.assertEqual(legacy.effect_count(ch_a, "agui.submit_panel_action"), 2)
        legacy.profiles["owner-a/prof-1"]["ambiguous_profile"] = False
        legacy.apply(
            {
                "action": "revoke_profile_rights",
                "channel": ch_a,
                "new_permission_revision": 2,
            }
        )
        rev_shut = legacy.apply(
            {"action": "rpc", "channel": ch_a, "request": {**shut_req, "id": 7}}
        )
        self.assertEqual(rev_shut["error_code"], -32001)
        self.assertEqual(legacy.effect_count(ch_a, "system.shutdown"), 1)

        # Replay-aware client on the same server config (allow_legacy_no_key=true)
        # keeps strict view_epoch/boot_id checks and cannot silently downgrade.
        ra = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "replay_aware",
                "current_boot_id": "boot-syn-ra-1",
                "profiles": {"owner-a/prof-1": {"view_epoch": 1, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        ra_ver = ra.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        self.assertIs(ra_ver["replay_capability_negotiated"], True)
        self.assertEqual(ra.client_mode, "replay_aware")
        missing_view = ra.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "agui.submit_panel_action",
                    "operation_key": "opk-synthetic-000000-ra-panel-1",
                    "params_schema_version": 1,
                    "params": {
                        "panel_id": "panel-ra-1",
                        "action_id": "approve-ra-1",
                        "form_values": {},
                        "submitted_at_ms": 1,
                    },
                },
            }
        )
        self.assertEqual(missing_view["error_code"], -32602)
        self.assertEqual(missing_view["receipt_state"], "outcome_unknown")
        self.assertNotIn("data", missing_view["wire"]["error"])
        self.assertEqual(ra.receipt_lookup_count, 0)
        self.assertEqual(ra.effect_count(ch_a, "agui.submit_panel_action"), 0)
        stale_view_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "agui.submit_panel_action",
            "operation_key": "opk-synthetic-000000-ra-panel-2",
            "params_schema_version": 1,
            "params": {
                "panel_id": "panel-ra-2",
                "action_id": "approve-ra-2",
                "form_values": {},
                "submitted_at_ms": 1,
                "view_epoch": 99,
            },
        }
        ra.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": stale_view_req["operation_key"],
                "method": "agui.submit_panel_action",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": stale_view_req,
            }
        )
        stale_view = ra.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": stale_view_req,
            }
        )
        self.assertEqual(stale_view["error_code"], -32003)
        self.assertEqual(stale_view["receipt_state"], "rejected_pre_commit")
        self.assertEqual(ra.effect_count(ch_a, "agui.submit_panel_action"), 0)
        missing_boot = ra.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "system.shutdown",
                    "operation_key": "opk-synthetic-000000-ra-shut-1",
                    "params_schema_version": 1,
                    "params": {"reason": None},
                },
            }
        )
        self.assertEqual(missing_boot["error_code"], -32602)
        self.assertEqual(missing_boot["receipt_state"], "outcome_unknown")
        self.assertNotIn("data", missing_boot["wire"]["error"])
        self.assertEqual(ra.effect_count(ch_a, "system.shutdown"), 0)
        stale_boot_req = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "system.shutdown",
            "operation_key": "opk-synthetic-000000-ra-shut-2",
            "params_schema_version": 1,
            "params": {"reason": None, "boot_id": "boot-syn-ra-old"},
        }
        # missing_boot left system.shutdown's singleton target outcome_unknown on ra.
        stale_boot_blocked = ra.apply(
            {"action": "rpc", "channel": ch_a, "request": stale_boot_req}
        )
        self.assertEqual(
            stale_boot_blocked["client_error"], "blocked_unresolved_outcome_unknown"
        )
        self.assertIs(stale_boot_blocked["sent"], False)
        self.assertNotIn("wire", stale_boot_blocked)
        self.assertEqual(ra.effect_count(ch_a, "system.shutdown"), 0)

        stale_boot_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "replay_aware",
                "current_boot_id": "boot-syn-ra-1",
                "profiles": {"owner-a/prof-1": {"view_epoch": 1, "receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        stale_boot_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        stale_boot_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": stale_boot_req["operation_key"],
                "method": "system.shutdown",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": None,
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": stale_boot_req,
            }
        )
        stale_boot = stale_boot_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": stale_boot_req,
            }
        )
        self.assertEqual(stale_boot["error_code"], -32003)
        self.assertEqual(stale_boot["receipt_state"], "rejected_pre_commit")
        self.assertEqual(stale_boot_eng.effect_count(ch_a, "system.shutdown"), 0)

        # Replay-aware no-key mutation fails closed locally with sent=false even
        # though the server config allows legacy no-key clients; a forged request
        # DTO field does not change the explicit trusted client mode.
        no_key_panel = ra.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "agui.submit_panel_action",
                    "client_mode": "legacy",
                    "params": {
                        "panel_id": "panel-ra-fresh",
                        "action_id": "approve-ra-fresh",
                        "form_values": {},
                        "submitted_at_ms": 1,
                    },
                },
            }
        )
        self.assertEqual(
            no_key_panel["client_error"], "replay_aware_missing_key_no_send"
        )
        self.assertIs(no_key_panel["sent"], False)
        self.assertNotIn("wire", no_key_panel)
        self.assertEqual(no_key_panel["receipt_state"], "outcome_unknown")
        self.assertEqual(ra.effect_count(ch_a, "agui.submit_panel_action"), 0)
        missing_key_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "replay_aware",
                "current_boot_id": "boot-syn-ra-2",
                "profiles": {"owner-a/prof-1": {"receipts": {}}},
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        no_key_shut = missing_key_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "system.shutdown",
                    "params": {"reason": None},
                },
            }
        )
        self.assertEqual(
            no_key_shut["client_error"], "replay_aware_missing_key_no_send"
        )
        self.assertIs(no_key_shut["sent"], False)
        self.assertNotIn("wire", no_key_shut)
        self.assertEqual(missing_key_eng.effect_count(ch_a, "system.shutdown"), 0)

        # capability.invoke after lost external ACK remains unresolved across
        # reconciliation and connection change; no-key mutation is blocked with
        # sent=false and exactly one effect, while an independent target still
        # requires a key for an explicitly replay-aware client.
        downgrade = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "replay_aware",
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a", "grant-b"],
                        "grants": {
                            "grant-a": {"revoked": False, "expired": False},
                            "grant-b": {"revoked": False, "expired": False},
                        },
                        "capability_grant_bindings": {
                            "cap-a": "grant-a",
                            "cap-b": "grant-b",
                        },
                        "view_epoch": 1,
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        downgrade.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        cap_key = "opk-synthetic-000000-downgrade-cap-1"
        cap_params = {
            "kind": "typed_invoke",
            "capability_id": "cap-a",
            "payload": {"synthetic": True},
        }
        first_cap = downgrade.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "lost_external_ack",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "capability.invoke",
                    "operation_key": cap_key,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(cap_params),
                },
            }
        )
        self.assertEqual(first_cap["delivery_state"], "maybe_sent")
        self.assertEqual(downgrade.effect_count(ch_a, "capability.invoke"), 1)
        reconciled = downgrade.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {
                        "method": "capability.invoke",
                        "operation_key": cap_key,
                    },
                },
            }
        )
        self.assertEqual(reconciled["receipt_state"], "committed")
        self.assertEqual(reconciled["delivery_state"], "maybe_sent")
        no_key_cap = downgrade.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "connection": "conn-new",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "capability.invoke",
                    "client_mode": "legacy",
                    "params": copy.deepcopy(cap_params),
                },
            }
        )
        self.assertEqual(
            no_key_cap["client_error"], "blocked_unresolved_outcome_unknown"
        )
        self.assertIs(no_key_cap["sent"], False)
        self.assertNotIn("wire", no_key_cap)
        self.assertFalse(no_key_cap["proves_no_effect"])
        self.assertEqual(downgrade.effect_count(ch_a, "capability.invoke"), 1)
        no_key_other = downgrade.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "connection": "conn-new-2",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "capability.invoke",
                    "params": {
                        "kind": "typed_invoke",
                        "capability_id": "cap-b",
                        "payload": {"synthetic": True},
                    },
                },
            }
        )
        self.assertEqual(
            no_key_other["client_error"], "replay_aware_missing_key_no_send"
        )
        self.assertIs(no_key_other["sent"], False)
        self.assertEqual(downgrade.effect_count(ch_a, "capability.invoke"), 1)

    def test_critic_p1_and_p2_regressions(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}

        # P1 #1: keyed non-L4 policy.evaluate reserves key/digest, suppresses cached Allow,
        # and rejects parameter/L4 tampering with -32008 and zero SecUI prompts.
        pol_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        pol_key = "opk-synthetic-000000-pol-nonl4-1"
        pol_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "policy.evaluate",
            "operation_key": pol_key,
            "params_schema_version": 1,
            "params": {"action_id": "act-pol-1", "action_class": "read_only", "required_trust": "L1"},
        }
        p1 = pol_eng.apply({"action": "rpc", "channel": ch_a, "request": pol_req})
        self.assertEqual(p1["response_kind"], "ok")
        self.assertEqual(p1["receipt_state"], "committed")
        self.assertEqual(p1["effect"], "allow")
        self.assertIs(p1["replayed"], False)
        self.assertEqual(pol_eng.effect_count(ch_a, "policy.evaluate"), 1)
        self.assertEqual(pol_eng.profiles["owner-a/prof-1"]["secui_prompt_count"], 0)
        pol_eng.profiles["owner-a/prof-1"]["policy_allow_non_l4"] = False
        p_same = pol_eng.apply({"action": "rpc", "channel": ch_a, "request": {**pol_req, "id": 2}})
        self.assertEqual(p_same["response_kind"], "error")
        self.assertEqual(p_same["error_code"], conflict_code)
        self.assertEqual(p_same["receipt_state"], "committed")
        self.assertEqual(p_same["wire"]["error"]["data"], {"receipt_state": "committed"})
        self.assertIs(p_same["replayed_allow"], False)
        self.assertNotIn("result", p_same["wire"])
        self.assertNotIn("effect", p_same)
        self.assertEqual(pol_eng.effect_count(ch_a, "policy.evaluate"), 1)
        p_get = pol_eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {"method": "policy.evaluate", "operation_key": pol_key},
                },
            }
        )
        self.assertEqual(p_get["response_kind"], "ok")
        self.assertEqual(p_get["receipt_state"], "committed")
        self.assertIs(p_get["replayed"], True)
        self.assertNotIn("effect", p_get["wire"]["result"])
        p_tamper = pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    **pol_req,
                    "id": 4,
                    "params": {
                        "action_id": "act-pol-1",
                        "action_class": "critical_biometric",
                        "required_trust": "L4",
                    },
                },
            }
        )
        self.assertEqual(p_tamper["response_kind"], "error")
        self.assertEqual(p_tamper["error_code"], conflict_code)
        self.assertFalse(p_tamper["proves_no_effect"])
        self.assertEqual(pol_eng.profiles["owner-a/prof-1"]["secui_prompt_count"], 0)
        self.assertEqual(pol_eng.effect_count(ch_a, "policy.evaluate"), 1)
        self.assertEqual(
            pol_eng.profiles["owner-a/prof-1"]["receipts"][f"policy.evaluate/{pol_key}"]["state"],
            "committed",
        )

        # P1 #2: missing local client status (lost journal/new run without live first-send
        # pending_send) maps pre-admission pause refusal to outcome_unknown and blocks new keys.
        lost_key = "opk-synthetic-000000-lost-journal-1"
        lost_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "task.create",
            "operation_key": lost_key,
            "params_schema_version": 1,
            "params": _task_create_params("task-lost-1"),
        }
        lost_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "governor_paused": True,
                        "pause_epoch": 1,
                        "tasks": {"task-lost-1": {"state": "pending", "fencing_epoch": 1, "journal_count": 0}},
                        "receipts": {
                            f"task.create/{lost_key}": {
                                "state": "committed",
                                "digest": _request_digest(lost_req),
                                "object_id": "task-lost-1",
                                "spec": _task_create_params("task-lost-1"),
                                "task_state": "pending",
                                "result_epoch": 1,
                                "created_at_ms": 1_734_437_200_000,
                            }
                        },
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        lost_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        lost_eng.receipt_lookup_count = 0
        lost_rej = lost_eng.apply({"action": "rpc", "channel": ch_a, "request": lost_req})
        self.assertEqual(lost_rej["error_code"], -32002)
        self.assertEqual(lost_rej["receipt_state"], "outcome_unknown")
        self.assertFalse(lost_rej["proves_no_effect"])
        self.assertFalse(lost_rej["auto_retry_allowed"])
        self.assertFalse(lost_rej["new_key_retry_allowed"])
        self.assertEqual(lost_eng.receipt_lookup_count, 0)
        lost_eng.profiles["owner-a/prof-1"]["governor_paused"] = False
        lost_blocked = lost_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    **lost_req,
                    "id": 2,
                    "operation_key": "opk-synthetic-000000-lost-journal-2",
                },
            }
        )
        self.assertEqual(lost_blocked["client_error"], "blocked_unresolved_outcome_unknown")
        self.assertIs(lost_blocked["sent"], False)
        self.assertFalse(lost_blocked["proves_no_effect"])
        self.assertEqual(lost_eng.effect_count(ch_a, "task.create"), 1)

        # P1 #3: require_capability_negotiation defaults to True (fail-closed before system.version).
        unneg_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-root"],
                        "capability_grant_bindings": {"mock.echo": "grant-root"},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        for unneg_id, unneg_method, unneg_params in (
            (
                1,
                "capability.invoke",
                {"kind": "typed_invoke", "capability_id": "mock.echo", "payload": {"ping": 1}},
            ),
            (2, "task.create", _task_create_params("task-unneg-1")),
        ):
            unneg_res = unneg_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": unneg_id,
                        "method": unneg_method,
                        "operation_key": f"opk-synthetic-000000-unneg-{unneg_id}",
                        "params_schema_version": 1,
                        "params": unneg_params,
                    },
                }
            )
            self.assertEqual(unneg_res["client_error"], "keyed_method_not_advertised_no_send")
            self.assertIs(unneg_res["sent"], False)
            self.assertEqual(unneg_res["receipt_state"], "outcome_unknown")
            self.assertFalse(unneg_res["proves_no_effect"])
            self.assertNotIn("wire", unneg_res)
            self.assertEqual(unneg_eng.effect_count(ch_a, unneg_method), 0)

        # P2 #3: client_handoff keeps metadata-only client_intents while preserving the exact
        # original request in client_original_requests for resume_from_intent; missing snapshot fails closed.
        ho_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a", "grant-b"],
                        "capability_grant_bindings": {"cap-a": "grant-a", "cap-b": "grant-b"},
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        ho_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 0, "method": "system.version"},
            }
        )
        ho_key = "opk-synthetic-000000-ho-resume-1"
        ho_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "capability.invoke",
            "operation_key": ho_key,
            "params_schema_version": 1,
            "params": {"kind": "typed_invoke", "capability_id": "cap-a", "payload": {"n": 1}},
        }
        ho_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": ho_key,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest_from": "request",
                "task_id": "task-ctx-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
                "request": ho_req,
            }
        )
        ho_eng.apply(
            {
                "action": "client_handoff",
                "channel": ch_a,
                "operation_key": ho_key,
                "method": "capability.invoke",
                "params_schema_version": 1,
                "request_digest": f"sha256:{_request_digest(ho_req)}",
                "task_id": "task-ctx-1",
                "run_id": "run-2",
                "previous_run_id": "run-1",
                "status": "outcome_unknown",
                "request": {
                    **ho_req,
                    "params": {"kind": "typed_invoke", "capability_id": "cap-b", "payload": {"n": 2}},
                },
            }
        )
        ho_tuple = ("owner-a", "prof-1", "capability.invoke", ho_key)
        self.assertNotIn("request", ho_eng.client_intents[ho_tuple])
        self.assertEqual(
            ho_eng.client_original_requests[ho_tuple]["params"]["capability_id"], "cap-a"
        )
        resumed = ho_eng.apply(
            {
                "action": "resume_from_intent",
                "channel": ch_a,
                "method": "capability.invoke",
                "operation_key": ho_key,
                "new_id": 9,
            }
        )
        self.assertEqual(resumed["response_kind"], "ok")
        self.assertEqual(resumed["wire"]["id"], 9)
        self.assertEqual(resumed["wire"]["result"]["capability_id"], "cap-a")
        self.assertEqual(ho_eng.effect_count(ch_a, "capability.invoke"), 1)

        ho_miss_key = "opk-synthetic-000000-ho-miss-1"
        ho_eng.apply(
            {
                "action": "persist_client_intent",
                "channel": ch_a,
                "operation_key": ho_miss_key,
                "method": "task.create",
                "params_schema_version": 1,
                "request_digest": "sha256:" + "a" * 64,
                "task_id": "task-miss-1",
                "run_id": "run-1",
                "previous_run_id": None,
                "status": "pending_send",
            }
        )
        miss_resumed = ho_eng.apply(
            {
                "action": "resume_from_intent",
                "channel": ch_a,
                "method": "task.create",
                "operation_key": ho_miss_key,
                "new_id": 10,
            }
        )
        self.assertEqual(miss_resumed["client_error"], "missing_original_request_no_send")
        self.assertIs(miss_resumed["sent"], False)
        self.assertEqual(miss_resumed["receipt_state"], "outcome_unknown")
        self.assertFalse(miss_resumed["proves_no_effect"])

    def test_replay_aware_partial_or_invalid_key_and_policy_target_regressions(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}

        # P1: partial pair (no operation_key, params_schema_version=1) and invalid
        # operation_key on a target with unresolved outcome_unknown fail closed locally.
        eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "allow_legacy_no_key": True,
                "client_mode": "replay_aware",
                "profiles": {
                    "owner-a/prof-1": {
                        "active_grants": ["grant-a", "grant-b"],
                        "grants": {
                            "grant-a": {"revoked": False, "expired": False},
                            "grant-b": {"revoked": False, "expired": False},
                        },
                        "capability_grant_bindings": {
                            "cap-a": "grant-a",
                            "cap-b": "grant-b",
                        },
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        k1 = "opk-synthetic-000000-p1-cap-1"
        cap_a_params = {
            "kind": "typed_invoke",
            "capability_id": "cap-a",
            "payload": {"synthetic": True},
        }
        first = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "fault": "lost_external_ack",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "capability.invoke",
                    "operation_key": k1,
                    "params_schema_version": 1,
                    "params": copy.deepcopy(cap_a_params),
                },
            }
        )
        self.assertEqual(first["delivery_state"], "maybe_sent")
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        got = eng.apply(
            {
                "action": "get_receipt",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "operation.get_receipt",
                    "params": {"method": "capability.invoke", "operation_key": k1},
                },
            }
        )
        self.assertEqual(got["receipt_state"], "committed")
        self.assertEqual(got["delivery_state"], "maybe_sent")

        for req_id, extra in (
            (4, {"params_schema_version": 1}),
            (5, {"operation_key": "short", "params_schema_version": 1}),
        ):
            blocked = eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "connection": "conn-3",
                    "request": {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "capability.invoke",
                        "params": copy.deepcopy(cap_a_params),
                        **extra,
                    },
                }
            )
            self.assertEqual(
                blocked["client_error"], "blocked_unresolved_outcome_unknown"
            )
            self.assertIs(blocked["sent"], False)
            self.assertNotIn("wire", blocked)
            self.assertEqual(blocked["receipt_state"], "outcome_unknown")
            self.assertIs(blocked["proves_no_effect"], False)
            self.assertIs(blocked["allows_new_key_retry_after_fix"], False)
            self.assertIs(blocked["new_key_retry_allowed"], False)

        # Partial pair on an independent target still fails closed locally for replay_aware.
        partial_other = eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "connection": "conn-3",
                "request": {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "capability.invoke",
                    "params_schema_version": 1,
                    "params": {
                        "kind": "typed_invoke",
                        "capability_id": "cap-b",
                        "payload": {"synthetic": True},
                    },
                },
            }
        )
        self.assertEqual(
            partial_other["client_error"], "replay_aware_missing_key_no_send"
        )
        self.assertIs(partial_other["sent"], False)
        self.assertNotIn("wire", partial_other)
        self.assertEqual(partial_other["receipt_state"], "outcome_unknown")
        self.assertIs(partial_other["proves_no_effect"], False)
        self.assertIs(partial_other["allows_new_key_retry_after_fix"], False)
        self.assertEqual(eng.effect_count(ch_a, "capability.invoke"), 1)
        self.assertEqual(
            eng.profiles["owner-a/prof-1"]["receipts"][f"capability.invoke/{k1}"][
                "delivery_state"
            ],
            "maybe_sent",
        )

        # P2 #1: catalog entry does not claim no_second_secui without a key.
        compat_row = next(
            row
            for row in self.catalog["compatibility_matrix"]
            if row["id"] == "old_v0_9_to_new_v1_0"
        )
        self.assertNotIn("no_second_secui", compat_row["l4_policy_evaluate_without_key"])

        # P2 #2: omitting task_id with the same action_id on policy.evaluate does not
        # bypass unresolved target blocking; disjoint task_id and action_id stay allowed.
        pol_eng = ReplayReferenceEngine(
            {"server_supports_replay": True, "profiles": {"owner-a/prof-1": {"receipts": {}}}},
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-pol-t-1",
                    "params_schema_version": 1,
                    "params": {
                        "task_id": "task-pol-1",
                        "action_id": "act-pol-1",
                        "action_class": "critical_biometric",
                        "required_trust": "L4",
                    },
                },
            }
        )
        for req_id, opk, extra_ids in (
            (3, "opk-synthetic-000000-pol-t-2", {"action_id": "act-pol-1"}),
            (4, "opk-synthetic-000000-pol-t-3", {"task_id": "task-pol-1"}),
        ):
            pol_blocked = pol_eng.apply(
                {
                    "action": "rpc",
                    "channel": ch_a,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "policy.evaluate",
                        "operation_key": opk,
                        "params_schema_version": 1,
                        "params": {
                            **extra_ids,
                            "action_class": "critical_biometric",
                            "required_trust": "L4",
                        },
                    },
                }
            )
            self.assertEqual(
                pol_blocked["client_error"], "blocked_unresolved_outcome_unknown"
            )
            self.assertIs(pol_blocked["sent"], False)
            self.assertNotIn("wire", pol_blocked)
            self.assertIs(pol_blocked["allows_new_key_retry_after_fix"], False)
        pol_other = pol_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "policy.evaluate",
                    "operation_key": "opk-synthetic-000000-pol-t-4",
                    "params_schema_version": 1,
                    "params": {
                        "task_id": "task-pol-2",
                        "action_id": "act-pol-2",
                        "action_class": "critical_biometric",
                        "required_trust": "L4",
                    },
                },
            }
        )
        self.assertEqual(pol_other["response_kind"], "ok")
        self.assertEqual(pol_other["receipt_state"], "in_progress")
        self.assertEqual(pol_eng.effect_count(ch_a, "policy.evaluate"), 2)

    def test_stage1_policy_denied_records_target_and_blocks_new_key(self) -> None:
        conflict_code = self.catalog["proposed_additions"]["conflict_error_code"]["code"]
        ch_a = {"owner_user_id": "owner-a", "profile_id": "prof-1"}
        k1 = "opk-synthetic-000000-s1-k1"
        k2 = "opk-synthetic-000000-s1-k2"
        cap_params = {
            "kind": "typed_invoke",
            "capability_id": "cap-a",
            "payload": {"synthetic": True},
        }
        k1_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "capability.invoke",
            "operation_key": k1,
            "params_schema_version": 1,
            "params": copy.deepcopy(cap_params),
        }

        for flag in ("auth_metadata_unavailable", "rights_revoked", "ambiguous_profile"):
            for precommitted in (False, True):
                with self.subTest(flag=flag, precommitted=precommitted):
                    prof_init: dict[str, object] = {
                        flag: True,
                        "active_grants": ["grant-a"],
                        "capability_grant_bindings": {"cap-a": "grant-a"},
                        "receipts": {},
                    }
                    expected_effects = 0
                    if precommitted:
                        prof_init["capability_invoke_count"] = 1
                        prof_init["receipts"] = {
                            f"capability.invoke/{k1}": {
                                "state": "committed",
                                "digest": _request_digest(k1_req),
                                "delivery_state": "acked",
                                "auth_grant_id": "grant-a",
                                "capability_id": "cap-a",
                                "ok": True,
                                "output": {"synthetic": True},
                                "duration_ms": 0,
                                "event_id": "evt-s1-1",
                                "attempt_id": "att-s1-1",
                                "call_id": "call-s1-1",
                            }
                        }
                        expected_effects = 1

                    eng = ReplayReferenceEngine(
                        {
                            "server_supports_replay": True,
                            "profiles": {"owner-a/prof-1": prof_init},
                        },
                        conflict_code,
                        valid_receipt_methods=self.mutating_methods,
                    )
                    eng.apply(
                        {
                            "action": "rpc",
                            "channel": ch_a,
                            "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
                        }
                    )
                    eng.receipt_lookup_count = 0
                    denied = eng.apply(
                        {"action": "rpc", "channel": ch_a, "request": copy.deepcopy(k1_req)}
                    )
                    self.assertEqual(denied["response_kind"], "error")
                    self.assertEqual(denied["error_code"], -32001)
                    self.assertNotIn("receipt_state", denied)
                    self.assertNotIn("data", denied["wire"]["error"])
                    self.assertNotIn("result", denied["wire"])
                    self.assertIs(denied["proves_no_effect"], False)
                    self.assertIs(denied["auto_retry_allowed"], False)
                    self.assertIs(denied["new_key_retry_allowed"], False)
                    self.assertEqual(denied["ui_status"], "outcome_unknown")
                    self.assertEqual(eng.receipt_lookup_count, 0)
                    key_tuple = ("owner-a", "prof-1", "capability.invoke", k1)
                    self.assertEqual(eng.client_key_status[key_tuple], "outcome_unknown")
                    self.assertEqual(eng.client_key_target[key_tuple], "cap-a")

                    get_denied = eng.apply(
                        {
                            "action": "get_receipt",
                            "channel": ch_a,
                            "request": {
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "operation.get_receipt",
                                "params": {
                                    "method": "capability.invoke",
                                    "operation_key": k1,
                                },
                            },
                        }
                    )
                    self.assertEqual(get_denied["response_kind"], "error")
                    self.assertEqual(get_denied["error_code"], -32001)
                    self.assertNotIn("receipt_state", get_denied)
                    self.assertNotIn("data", get_denied["wire"]["error"])
                    self.assertNotIn("result", get_denied["wire"])
                    self.assertIs(get_denied["proves_no_effect"], False)
                    self.assertIs(get_denied["auto_retry_allowed"], False)
                    self.assertIs(get_denied["new_key_retry_allowed"], False)
                    self.assertEqual(get_denied["ui_status"], "outcome_unknown")
                    self.assertEqual(eng.receipt_lookup_count, 0)
                    self.assertEqual(eng.client_key_status[key_tuple], "outcome_unknown")
                    self.assertEqual(eng.client_key_target[key_tuple], "cap-a")

                    eng.profiles["owner-a/prof-1"][flag] = False
                    blocked = eng.apply(
                        {
                            "action": "rpc",
                            "channel": ch_a,
                            "request": {
                                "jsonrpc": "2.0",
                                "id": 4,
                                "method": "capability.invoke",
                                "operation_key": k2,
                                "params_schema_version": 1,
                                "params": copy.deepcopy(cap_params),
                            },
                        }
                    )
                    self.assertEqual(
                        blocked["client_error"], "blocked_unresolved_outcome_unknown"
                    )
                    self.assertIs(blocked["sent"], False)
                    self.assertNotIn("wire", blocked)
                    self.assertEqual(blocked["receipt_state"], "outcome_unknown")
                    self.assertIs(blocked["proves_no_effect"], False)
                    self.assertIs(blocked["auto_retry_allowed"], False)
                    self.assertIs(blocked["new_key_retry_allowed"], False)
                    self.assertEqual(blocked["ui_status"], "outcome_unknown")
                    self.assertEqual(
                        eng.effect_count(ch_a, "capability.invoke"), expected_effects
                    )

        # Also cover task.create under transient auth_metadata_unavailable.
        task_eng = ReplayReferenceEngine(
            {
                "server_supports_replay": True,
                "profiles": {
                    "owner-a/prof-1": {
                        "auth_metadata_unavailable": True,
                        "receipts": {},
                    }
                },
            },
            conflict_code,
            valid_receipt_methods=self.mutating_methods,
        )
        task_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {"jsonrpc": "2.0", "id": 1, "method": "system.version"},
            }
        )
        task_denied = task_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-s1-t1",
                    "params_schema_version": 1,
                    "params": _task_create_params("task-stage1-1"),
                },
            }
        )
        self.assertEqual(task_denied["error_code"], -32001)
        self.assertNotIn("receipt_state", task_denied)
        self.assertIs(task_denied["proves_no_effect"], False)
        self.assertIs(task_denied["auto_retry_allowed"], False)
        self.assertIs(task_denied["new_key_retry_allowed"], False)
        self.assertEqual(task_denied["ui_status"], "outcome_unknown")
        self.assertEqual(
            task_eng.client_key_target[
                ("owner-a", "prof-1", "task.create", "opk-synthetic-000000-s1-t1")
            ],
            "task-stage1-1",
        )
        task_eng.profiles["owner-a/prof-1"]["auth_metadata_unavailable"] = False
        task_blocked = task_eng.apply(
            {
                "action": "rpc",
                "channel": ch_a,
                "request": {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "task.create",
                    "operation_key": "opk-synthetic-000000-s1-t2",
                    "params_schema_version": 1,
                    "params": _task_create_params("task-stage1-1"),
                },
            }
        )
        self.assertEqual(
            task_blocked["client_error"], "blocked_unresolved_outcome_unknown"
        )
        self.assertIs(task_blocked["sent"], False)
        self.assertNotIn("wire", task_blocked)
        self.assertEqual(task_eng.effect_count(ch_a, "task.create"), 0)


if __name__ == "__main__":
    unittest.main()
