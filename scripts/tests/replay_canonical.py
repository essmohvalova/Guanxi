"""Canonical JSON for the S1 replay model. Future defaults require explicit opt-in in session tests."""
from __future__ import annotations

import copy
import json
import math
import re

MAX_SAFE_JS_INT = 9_007_199_254_740_991
MAX_CANONICAL_DEPTH = 126
RPC_METHOD_RE = re.compile(r"^[\x21-\x7e]{1,128}$")


IMPLEMENTED_ISSUE97_PARAM_DEFAULTS: dict[tuple[str, int], dict[str, object]] = {
    ("task.create", 1): {
        "parent_task_id": None,
        "acceptance_criteria": [],
        "constraints": [],
    },
    ("task.append_journal", 1): {
        "artifacts": [],
        "verdict": None,
    },
}
FUTURE_ONLY_PARAM_DEFAULTS: dict[tuple[str, int], dict[str, object]] = {
    ("system.shutdown", 1): {"reason": None},
    ("policy.evaluate", 1): {"vault_refs": []},
    ("policy.mint_subgrant", 1): {},
    ("vault.resolve_ref", 1): {
        "target_host": None,
        "target_origin": None,
        "sensitivity_class": None,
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
PARAM_DEFAULTS: dict[tuple[str, int], dict[str, object]] = {
    **IMPLEMENTED_ISSUE97_PARAM_DEFAULTS,
    **FUTURE_ONLY_PARAM_DEFAULTS,
}
IMPLEMENTED_ISSUE97_NESTED_PARAM_DEFAULTS: dict[tuple[str, int, str], dict[str, object]] = {
    ("task.append_journal", 1, "verdict"): {
        "checks_passed": [],
        "checks_failed": [],
        "evidence_refs": [],
    },
}
FUTURE_ONLY_NESTED_PARAM_DEFAULTS: dict[tuple[str, int, str], dict[str, object]] = {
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
}
NESTED_PARAM_DEFAULTS: dict[tuple[str, int, str], dict[str, object]] = {
    **IMPLEMENTED_ISSUE97_NESTED_PARAM_DEFAULTS,
    **FUTURE_ONLY_NESTED_PARAM_DEFAULTS,
}


def _validate_schema_version(ver: object) -> bool:
    return isinstance(ver, int) and not isinstance(ver, bool) and 1 <= ver <= 0xFFFF_FFFF


def _canonicalize_value(
    val: object,
    *,
    method: str | None = None,
    path: tuple[str, ...] = (),
    depth: int = 0,
) -> object:
    del method, path
    if isinstance(val, (list, dict)) and depth > MAX_CANONICAL_DEPTH:
        raise ValueError("params container depth exceeds MAX_CANONICAL_DEPTH")
    if val is None or isinstance(val, (bool, str)):
        return val
    if isinstance(val, int):
        if not (-MAX_SAFE_JS_INT <= val <= MAX_SAFE_JS_INT):
            raise ValueError("integer exceeds +/-MAX_SAFE_JS_INT")
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non-finite float is forbidden in canonical digest")
        if val.is_integer():
            if abs(val) > MAX_SAFE_JS_INT:
                raise ValueError("integer exceeds +/-MAX_SAFE_JS_INT")
            return 0 if val == 0.0 else int(val)
        return val
    if isinstance(val, list):
        return [_canonicalize_value(item, depth=depth + 1) for item in val]
    if isinstance(val, dict):
        return {
            k: _canonicalize_value(v, depth=depth + 1)
            for k, v in sorted(val.items(), key=lambda item: item[0])
        }
    raise ValueError(f"unsupported type in canonical digest: {type(val).__name__}")


def _normalize_params(
    method: str | None,
    params_schema_version: int,
    params: dict | None,
    *,
    include_future_defaults: bool = True,
) -> dict:
    if params is None:
        normalized: dict = {}
    elif isinstance(params, dict):
        normalized = copy.deepcopy(params)
    else:
        raise ValueError("params must be a JSON object or null")
    if method is not None:
        param_defs = PARAM_DEFAULTS if include_future_defaults else IMPLEMENTED_ISSUE97_PARAM_DEFAULTS
        nested_defs = (
            NESTED_PARAM_DEFAULTS
            if include_future_defaults
            else IMPLEMENTED_ISSUE97_NESTED_PARAM_DEFAULTS
        )
        defaults = param_defs.get((method, params_schema_version), {})
        for key, val in defaults.items():
            normalized.setdefault(key, copy.deepcopy(val))
        for (m_name, s_ver, field_name), ndefs in nested_defs.items():
            if m_name == method and s_ver == params_schema_version:
                nested = normalized.get(field_name)
                if isinstance(nested, dict):
                    for key, val in ndefs.items():
                        nested.setdefault(key, copy.deepcopy(val))
    return normalized


def _canonical_json_bytes(
    method: str,
    params_schema_version: int,
    params: dict | None,
    *,
    include_future_defaults: bool = True,
) -> bytes:
    if not isinstance(method, str) or not RPC_METHOD_RE.fullmatch(method):
        raise ValueError("canonical payload requires valid printable ASCII method")
    if not _validate_schema_version(params_schema_version):
        raise ValueError("invalid params_schema_version")
    normalized = _normalize_params(
        method,
        params_schema_version,
        params,
        include_future_defaults=include_future_defaults,
    )
    # Guanxi canonical JSON (NOT RFC 8785 / JCS): nested keys sorted by Unicode scalar value
    # (Python str order matches Rust BTreeMap<String, _>, not UTF-16 code units).
    # Canonical #97 payload has exactly these three top-level keys in this order; params depth
    # counts containers in params including the params object itself (max 126).
    # Mirrors crates/guanxi-contract/src/rpc/replay.rs::canonicalize_replay_request_payload:
    # finite integral floats within +/-MAX_SAFE_JS_INT emit integer tokens everywhere (1.0->1,
    # -0.0/0.0->0); unsafe integral floats (>=2^53) are rejected.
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
