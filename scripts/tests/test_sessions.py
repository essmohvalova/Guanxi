"""Executable invariant tests for Epic #32 sessions & inbox specs (#90, #91 [P0], #99 [P1])."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import unittest
from typing import Any

if __package__:
    from .replay_canonical import (
        _canonical_json_bytes,
        _canonicalize_value,
    )
else:
    from replay_canonical import (
        _canonical_json_bytes,
        _canonicalize_value,
    )

ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = ROOT / "fixtures" / "epic32"
LIFECYCLE_FIXTURE = FIXTURES_DIR / "sessions_lifecycle.json"
INBOX_FIXTURE = FIXTURES_DIR / "sessions_inbox.json"
BATCH_FIXTURE = FIXTURES_DIR / "sessions_batch.json"
DOCS = (
    ROOT / "docs" / "architecture" / "session-lifecycle.md",
    ROOT / "docs" / "architecture" / "inbox-recovery.md",
)

MAX_SAFE_JS_INT = 9_007_199_254_740_991
MIN_OPERATION_KEY_LEN = 22
MAX_OPERATION_KEY_LEN = 128
OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TRANSPORT_KEYS = frozenset({"jsonrpc", "id", "connection_seq", "attempt", "operation_key"})
RECEIPT_STATES = frozenset(
    {"committed", "in_progress", "rejected_pre_commit", "expired_ttl", "storage_unavailable"}
)
OPERATION_RECEIPT_FIELDS = frozenset(
    {
        "receipt_state",
        "delivery_state",
        "replayed",
        "result",
        "approval_id",
        "approval_status",
        "lease_still_current",
    }
)
ACTIVE_TASK_STATES = frozenset(
    {"pending", "running", "verifying", "paused_by_governor", "paused_on_sleep"}
)
AUTO_RESUMABLE_TASK_STATES = frozenset({"pending", "paused_by_governor", "paused_on_sleep"})
OPEN_WAIT_TASK_STATES = frozenset({"pending"})
TERMINAL_OR_CANCELLED_TASK_STATES = frozenset({"completed", "failed", "cancelled"})
REGULAR_SESSION_MUTATIONS = frozenset(
    {
        "session.send_message",
        "session.resume",
        "session.delete",
        "session.rename",
        "session.move",
        "session.archive",
        "session.unarchive",
        "session.pin",
        "session.reorder",
        "session.set_display_date",
        "task.pause",
        "task.cancel",
    }
)
PROJECTION_KINDS = frozenset({"shared", "multi_profile", "filtered"})
PROJECTION_EVENT_FIELDS: dict[str, frozenset[str]] = {
    "task_status_updated": frozenset({"state", "task_id", "paused_reason"}),
    "agent_action_logged": frozenset({"task_id", "agent_id", "action", "summary"}),
    "verifier_verdict_emitted": frozenset({"task_id", "verdict", "reason"}),
    "resource_snapshot_updated": frozenset({"task_id", "snapshot_ref"}),
    "structured_panel_rendered": frozenset({"panel_id", "panel_kind", "task_id"}),
    "approval_requested": frozenset({"item_id", "item_type", "version", "session_id", "task_id"}),
    "t2_proposal_queued": frozenset({"item_id", "version", "session_id", "task_id"}),
    "peer_quota_updated": frozenset({"peer_id", "quota_remaining"}),
    "capability_diff": frozenset({"capability_id", "manifest_version", "diff_sha256"}),
    "tofu_domain_binding": frozenset({"binding_id", "origin", "binding_version", "peer_scope"}),
    "policy_error_notice": frozenset({"item_id", "error_code", "error_reason"}),
}
_MISSING = object()
PURGE_CONTENT_FIELDS = ("title", "preview", "body", "messages", "visible_to", "source_visibility", "summary")
# Reference subset only: these A-labels are the IDN samples accepted by the Python model.
# Unsupported xn-- labels fail closed until full RFC 3492/5891 validation is ported to Python.
SUPPORTED_PUNYCODE_LABELS = frozenset({"xn--80aswg", "xn--p1ai"})


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def load_json_unique(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)


def canonical_digest(payload: Any) -> str:
    encoded = json.dumps(
        _canonicalize_value(payload), allow_nan=False, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def replay_request_digest(method: str, params_schema_version: int, params: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(
        method, params_schema_version, params, include_future_defaults=False
    )).hexdigest()


def envelope_replay_digest(envelope: dict[str, Any]) -> str:
    """Compute replay digest excluding TRANSPORT_KEYS strictly at the top-level envelope."""
    core = {k: v for k, v in envelope.items() if k not in TRANSPORT_KEYS}
    return replay_request_digest(
        core["method"],
        core["params_schema_version"],
        core.get("params", {}),
    )


def _contains_any_key(value: Any, forbidden: frozenset[str]) -> str | None:
    if isinstance(value, dict):
        for k, v in value.items():
            if k in forbidden:
                return k
            nested = _contains_any_key(v, forbidden)
            if nested is not None:
                return nested
    elif isinstance(value, list):
        for item in value:
            nested = _contains_any_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        value = int(ch)
        if idx % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _safe_reason_has_bank_card_data(text: Any) -> bool:
    if not isinstance(text, str):
        return True
    if re.search(r"(?i)\b(?:cvv|cvc|csc)\b", text):
        return True
    for match in re.finditer(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return True
    return False


def _extract_braced_block(text: str, marker: str) -> str:
    idx = text.index(marker)
    start = text.index("{", idx)
    depth = 0
    for pos in range(start, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[start : pos + 1]
    raise ValueError(f"unclosed block for {marker!r}")


def _parse_int_product(expr: str) -> int:
    total = 1
    for part in expr.split("*"):
        token = part.strip().replace("_", "")
        if not token.isdigit():
            raise ValueError(f"unexpected integer token: {token!r}")
        total *= int(token)
    return total


_BASELINE_V0_9_ERROR_CODES: dict[str, int] = {
    "PARSE_ERROR": -32700, "INVALID_REQUEST": -32600, "METHOD_NOT_FOUND": -32601, "INVALID_PARAMS": -32602,
    "INTERNAL_ERROR": -32603, "POLICY_DENIED": -32001, "GOVERNOR_PAUSED": -32002, "FENCING_CONFLICT": -32003,
    "INVALID_VAULT_REF": -32004, "BANK_CARD_DENY": -32005, "NOT_FOUND": -32006, "CAPACITY_LIMIT_EXCEEDED": -32007,
}
_OPT_IN_REPLAY_ERROR = ("IDEMPOTENCY_CONFLICT", -32008, "rpc_replay_v1")
_CAP = "RPC_REPLAY_V1_CAPABILITY"
_DECL_RE = re.compile(r"^[ \t]*pub\s+const\s+(\w+)\s*:\s*(?:Self|RpcErrorCode)\s*=", re.M)
_PAIR_RE = re.compile(r"^[ \t]*pub\s+const\s+(\w+)\s*:\s*(?:Self|RpcErrorCode)\s*=\s*"
                      r"(?:Self|RpcErrorCode)\s*\(\s*(-?\d+)\s*\)\s*;", re.M)
_USE_RE = re.compile(r"^[ \t]*pub\s+use\s+replay\s*::\s*(?:\{([^}]*)\}|([A-Za-z_]\w*))\s*;", re.M)
_CAP_RE = re.compile(r'^[ \t]*pub\s+const\s+RPC_REPLAY_V1_CAPABILITY\s*:\s*&str\s*=\s*"([^"]*)"\s*;', re.M)


def _validate_v0_9_error_constant_sources(rpc_mod: str, replay_rs: str | None) -> tuple[dict[str, int], bool]:
    names = _DECL_RE.findall(rpc_mod)
    pairs = [(name, int(code)) for name, code in _PAIR_RE.findall(rpc_mod)]
    if len(names) != len(pairs):
        raise AssertionError(f"unrecognized RpcErrorCode declaration(s): {names}")
    opt_in_name, opt_in_code, capability = _OPT_IN_REPLAY_ERROR
    has_opt_in = opt_in_name in dict(pairs)
    expected = {**_BASELINE_V0_9_ERROR_CODES, **({opt_in_name: opt_in_code} if has_opt_in else {})}
    if sorted(pairs) != sorted(expected.items()):
        raise AssertionError(f"unexpected RpcErrorCode constants: {sorted(pairs)}")
    exports = [e.strip() for b, d in _USE_RE.findall(rpc_mod) for e in (b or d).split(",")]
    mods = re.findall(r"^[ \t]*mod\s+replay\s*;", rpc_mod, re.M)
    caps = _CAP_RE.findall(replay_rs or "")
    mentions = [e for e in exports if _CAP in e]
    flags = (has_opt_in, len(mods) == 1, mentions == [_CAP], caps == [capability])
    present = (has_opt_in, mods, exports, re.findall(r"^[ \t]*(?:pub\s+)?(?:const|static)\s+RPC_REPLAY_V1_CAPABILITY\b", replay_rs or "", re.M))
    if any(present) and not all(flags):
        raise AssertionError(f"incomplete rpc_replay_v1 opt-in declaration: {flags}")
    return dict(pairs), has_opt_in


def _session_sort_key(session: dict[str, Any]) -> tuple[int, int, int, int, str]:
    eff_ts = (
        session["display_date_ms"]
        if session["display_date_ms"] is not None
        else session["last_activity_at_ms"]
    )
    return (
        0 if session["pinned"] else 1,
        0 if session["manual_rank"] is not None else 1,
        session["manual_rank"] if session["manual_rank"] is not None else 0,
        -eff_ts,
        session["session_id"],
    )


def _filter_sessions(
    sessions: list[dict[str, Any]],
    subject: str,
    *,
    archive: str = "exclude",
    query: str | None = None,
    project_id: str | None = "__any__",
    activity: str = "any",
    awaiting_user: bool | None = None,
    include_deleted: bool = False,
    sort: str = "default",
) -> list[dict[str, Any]]:
    needle = query.strip().lower() if query else ""
    visible: list[dict[str, Any]] = []
    for s in sessions:
        state = s.get("lifecycle_state")
        if state == "purged" or s.get("body_purged"):
            continue
        if not _session_visible_to(s, subject):
            continue
        is_archived = state == "archived" or s.get("personal_archived", False)
        if state == "deleted_soft" and not include_deleted:
            continue
        if archive == "exclude" and is_archived:
            continue
        if archive == "only" and not is_archived:
            continue
        if project_id != "__any__" and s["project_id"] != project_id:
            continue
        running = s["active_tasks"] > 0
        awaiting = s["pending_decisions"] > 0
        if activity == "running" and not running:
            continue
        if activity == "idle" and running:
            continue
        if awaiting_user is not None and awaiting != awaiting_user:
            continue
        if needle and needle not in (s.get("title") or "").lower():
            continue
        visible.append(s)
    if sort == "last_activity":
        return sorted(visible, key=lambda s: (-s["last_activity_at_ms"], s["session_id"]))
    if sort != "default":
        raise ValueError(f"unsupported sort mode: {sort!r}")
    return sorted(visible, key=_session_sort_key)


def _session_visible_to(session: dict[str, Any], subject: str) -> bool:
    visible_to = session.get("visible_to")
    return (
        isinstance(visible_to, list)
        and all(isinstance(entry, str) for entry in visible_to)
        and subject in visible_to
    )


class SnapshotCatalog:
    """Simulates server-side cursor binding behind an opaque client next_page_cursor token."""

    def __init__(
        self,
        snapshot_version: int,
        sorted_items: list[dict[str, Any]],
        *,
        profile_id: str = "prof-alice-1",
        subject_id: str = "alice",
        permission_revision: int = 7,
        order_scope: str = "personal",
        order_version: int = 5,
    ) -> None:
        self.snapshot_version = snapshot_version
        self.profile_id = profile_id
        self.subject_id = subject_id
        self.permission_revision = permission_revision
        self.order_scope = order_scope
        self.order_version = order_version
        self._items = [copy.deepcopy(x) for x in sorted_items]

    @property
    def total_count(self) -> int:
        return len(self._items)

    def page(
        self,
        limit: int,
        page_cursor: dict[str, Any] | None = None,
        *,
        profile_id: str | None = None,
        subject_id: str | None = None,
        permission_revision: int | None = None,
        order_scope: str | None = None,
        order_version: int | None = None,
        visible_ids: set[str] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        eff_profile = self.profile_id if profile_id is None else profile_id
        eff_subject = self.subject_id if subject_id is None else subject_id
        eff_rev = self.permission_revision if permission_revision is None else permission_revision
        eff_scope = self.order_scope if order_scope is None else order_scope
        eff_order_version = self.order_version if order_version is None else order_version
        start_idx = 0
        if page_cursor is not None:
            if (
                page_cursor["snapshot_version"] != self.snapshot_version
                or page_cursor["profile_id"] != eff_profile
                or page_cursor["subject_id"] != eff_subject
                or page_cursor["permission_revision"] != eff_rev
                or page_cursor.get("order_scope") != eff_scope
                or page_cursor.get("order_version") != eff_order_version
            ):
                raise ValueError("stale snapshot_version, order_scope/order_version, or cursor context")
            after_key = tuple(page_cursor["after_sort_key"])
            start_idx = next(
                (i for i, item in enumerate(self._items) if _session_sort_key(item) > after_key),
                len(self._items),
            )
        chunk = [
            item
            for item in self._items[start_idx : start_idx + limit]
            if visible_ids is None or item["session_id"] in visible_ids
        ]
        raw_end = min(start_idx + limit, len(self._items))
        has_more = raw_end < len(self._items)
        next_cursor = (
            {
                "profile_id": eff_profile,
                "subject_id": eff_subject,
                "permission_revision": eff_rev,
                "snapshot_version": self.snapshot_version,
                "order_scope": eff_scope,
                "order_version": eff_order_version,
                "after_sort_key": _session_sort_key(self._items[raw_end - 1]),
            }
            if has_more and raw_end > start_idx
            else None
        )
        return (chunk, next_cursor)


class ReplayLedger:
    """Reference #84/#97 idempotency ledger scoped to trusted (owner, profile, method, op_key).

    ``("error", ...)`` denotes a true pre-commit rejection: it is NOT stored in the receipt
    ledger so retries with the same key can execute again and ``get_receipt`` reports absent.
    ``("committed_error", ...)`` stores a committed state-transition outcome (e.g. expired)
    and replays it with ``replayed: True`` without executing again.
    """

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.server_fencing_epoch: int = 1

    def record_or_replay(
        self,
        *,
        trusted_owner: str,
        trusted_profile: str,
        method: str,
        operation_key: str,
        params_schema_version: int,
        params: dict[str, Any],
        has_read_perm: bool,
        execute_fn: Any,
    ) -> tuple[str, Any]:
        if not has_read_perm:
            return ("error", {"code": -32001, "message": "policy denied"})
        pk = (trusted_owner, trusted_profile, method, operation_key)
        digest = replay_request_digest(method, params_schema_version, params)
        if pk in self._entries:
            rec = self._entries[pk]
            if (
                rec.get("method", method) != method
                or rec["params_schema_version"] != params_schema_version
                or rec["digest"] != digest
            ):
                return ("error", {"code": -32008, "message": "idempotency conflict"})
            rs = rec["receipt_state"]
            if rs == "committed":
                if "error" in rec:
                    return ("error", {**rec["error"], "replayed": True, "receipt_state": "committed"})
                return ("ok", {**rec["result"], "replayed": True})
            if rs == "rejected_pre_commit":
                # Pre-commit rejection (e.g. seeded from external state) permits retry with same key.
                pass
            elif rs == "in_progress":
                return (
                    "error",
                    {"code": -32003, "message": "operation in progress", "receipt_state": rs, "replayed": False},
                )
            elif rs == "expired_ttl":
                return (
                    "error",
                    {"code": -32003, "message": "receipt expired", "receipt_state": rs, "replayed": False},
                )
            else:
                return (
                    "error",
                    {"code": -32603, "message": "receipt storage unavailable", "receipt_state": rs, "replayed": False},
                )
        if params_schema_version != 1:
            return (
                "error",
                {
                    "code": -32602,
                    "message": "invalid params",
                    "data": {"reason": "unsupported_params_schema_version"},
                },
            )
        outcome = execute_fn()
        if isinstance(outcome, tuple) and len(outcome) == 2 and outcome[0] == "error":
            # Do NOT persist pre-commit rejections into the receipt ledger.
            return ("error", {**outcome[1], "replayed": False})
        if isinstance(outcome, tuple) and len(outcome) == 2 and outcome[0] == "committed_error":
            # The transaction committed a state transition (e.g. pending -> expired) before
            # returning the original domain error. Retries must replay that result, not re-execute.
            error_payload = copy.deepcopy(outcome[1])
            committed_result = error_payload.pop("committed_result", {})
            self._entries[pk] = {
                "method": method,
                "params_schema_version": params_schema_version,
                "digest": digest,
                "error": error_payload,
                "result": committed_result,
                "receipt_state": "committed",
            }
            return ("error", {**error_payload, "replayed": False, "receipt_state": "committed"})
        self._entries[pk] = {
            "method": method,
            "params_schema_version": params_schema_version,
            "digest": digest,
            "result": outcome,
            "receipt_state": "committed",
        }
        return ("ok", {**outcome, "replayed": False})

    def seed_state(
        self,
        *,
        trusted_owner: str,
        trusted_profile: str,
        method: str,
        operation_key: str,
        receipt_state: str,
        digest: str = "0" * 64,
        params_schema_version: int = 1,
    ) -> None:
        self._entries[(trusted_owner, trusted_profile, method, operation_key)] = {
            "method": method,
            "params_schema_version": params_schema_version,
            "digest": digest,
            "result": {},
            "receipt_state": receipt_state,
        }

    def get_receipt(
        self,
        *,
        trusted_owner: str,
        trusted_profile: str,
        method: str,
        operation_key: str,
        has_read_perm: bool,
    ) -> dict[str, Any]:
        # Permission check runs BEFORE receipt lookup so revoked callers get zero oracle.
        if not has_read_perm:
            return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "policy denied"}}
        pk = (trusted_owner, trusted_profile, method, operation_key)
        if pk not in self._entries:
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32006,
                    "message": "not found",
                    "data": {"receipt_state": "absent"},
                },
            }
        rec = self._entries[pk]
        if rec["receipt_state"] == "committed":
            inner_result = copy.deepcopy(rec["result"])
            if "error" in rec:
                inner_result["error"] = copy.deepcopy(rec["error"])
            payload: dict[str, Any] = {
                "receipt_state": "committed",
                "replayed": True,
                "result": inner_result,
            }
        else:
            # #97 replay.rs: replayed: true and result are allowed ONLY when receipt_state == committed.
            payload = {"receipt_state": rec["receipt_state"], "replayed": False}
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "result": payload,
        }


RPC_REPLAY_V1_CAPABILITY = "rpc_replay_v1"
PER_METHOD_REPLAY_PREFIX = "rpc_replay_v1:"
MINIMAL_ISSUE97_REPLAY_METHODS = ("task.create", "task.append_journal")


def _can_retry_mutating_rpc(server_capabilities: list[str], method: str) -> bool:
    if not isinstance(method, str) or not method or method == "operation.get_receipt":
        return False
    if RPC_REPLAY_V1_CAPABILITY not in server_capabilities:
        return False
    if method in MINIMAL_ISSUE97_REPLAY_METHODS:
        return True
    return f"{PER_METHOD_REPLAY_PREFIX}{method}" in server_capabilities


def _order_item_sort_key(item: dict[str, Any], rank_key: str) -> tuple[int, int, int, int, str]:
    pinned = bool(item.get("pinned", False))
    rank = item.get(rank_key)
    disp = item.get("display_date_ms")
    eff_ts = disp if disp is not None else item.get("last_activity_at_ms", 0)
    return (
        0 if pinned else 1,
        0 if rank is not None else 1,
        rank if rank is not None else 0,
        -eff_ts,
        item["session_id"],
    )


def _try_atomic_reorder(
    items: list[dict[str, Any]],
    current_order_version: int,
    expected_order_version: int,
    visible_key: str,
    new_visible_order: list[str],
    rank_key: str,
) -> tuple[bool, int, list[dict[str, Any]], int | None]:
    if expected_order_version != current_order_version:
        return (False, current_order_version, items, -32003)
    ordered = sorted(items, key=lambda x: _order_item_sort_key(x, rank_key))
    visible_ids = [x["session_id"] for x in ordered if x[visible_key]]
    if set(new_visible_order) != set(visible_ids) or len(new_visible_order) != len(visible_ids):
        return (False, current_order_version, items, -32602)
    by_id = {x["session_id"]: copy.deepcopy(x) for x in ordered}
    if [bool(by_id[sid].get("pinned", False)) for sid in new_visible_order] != [
        bool(by_id[sid].get("pinned", False)) for sid in visible_ids
    ]:
        return (False, current_order_version, items, -32602)
    result: list[dict[str, Any]] = []
    for pin_val in (True, False):
        part_ordered = [x for x in ordered if bool(x.get("pinned", False)) is pin_val]
        part_vis_old = [x["session_id"] for x in part_ordered if x[visible_key]]
        part_vis_new = [
            sid for sid in new_visible_order if bool(by_id[sid].get("pinned", False)) is pin_val
        ]
        if part_vis_new == part_vis_old:
            result.extend(copy.deepcopy(x) for x in part_ordered)
            continue
        vis_iter = iter(part_vis_new)
        rebuilt = [
            by_id[next(vis_iter)] if entry[visible_key] else copy.deepcopy(entry)
            for entry in part_ordered
        ]
        old_ranks = [x.get(rank_key) for x in part_ordered]
        all_distinct_int = (
            all(isinstance(r, int) and not isinstance(r, bool) for r in old_ranks)
            and len(set(old_ranks)) == len(old_ranks)
        )
        if all_distinct_int:
            for item, entry in zip(rebuilt, part_ordered):
                item[rank_key] = entry[rank_key]
        else:
            for idx, item in enumerate(rebuilt, start=1):
                item[rank_key] = idx
        result.extend(rebuilt)
    return (True, current_order_version + 1, result, None)


def _try_anchor_reorder(
    items: list[dict[str, Any]],
    current_order_version: int,
    expected_order_version: int,
    visible_key: str,
    move_id: str,
    *,
    before_session_id: str | None = None,
    after_session_id: str | None = None,
    rank_key: str = "manual_rank",
) -> tuple[bool, int, list[dict[str, Any]], int | None]:
    if expected_order_version != current_order_version:
        return (False, current_order_version, items, -32003)
    if (before_session_id is None) == (after_session_id is None):
        return (False, current_order_version, items, -32602)
    anchor_id = before_session_id if before_session_id is not None else after_session_id
    if anchor_id == move_id:
        return (False, current_order_version, items, -32602)
    ordered = sorted(items, key=lambda x: _order_item_sort_key(x, rank_key))
    by_id = {x["session_id"]: x for x in ordered}
    visible_ids = [x["session_id"] for x in ordered if x[visible_key]]
    if move_id not in visible_ids or anchor_id not in visible_ids:
        return (False, current_order_version, items, -32006)
    move_item = by_id[move_id]
    anchor_item = by_id[anchor_id]
    if bool(move_item.get("pinned", False)) != bool(anchor_item.get("pinned", False)):
        return (False, current_order_version, items, -32602)
    reordered = [sid for sid in visible_ids if sid != move_id]
    idx = reordered.index(anchor_id)
    if after_session_id is not None:
        idx += 1
    reordered.insert(idx, move_id)
    return _try_atomic_reorder(
        items,
        current_order_version,
        expected_order_version,
        visible_key,
        reordered,
        rank_key,
    )


def _resolve_order_scope(
    method: str,
    params: dict[str, Any],
    *,
    resource_project_id: Any = _MISSING,
) -> tuple[str | None, str | None, int | None, str | None]:
    requested = params.get("order_scope")
    if requested is not None and requested not in {"personal", "project"}:
        return (None, None, -32602, "invalid_order_scope")
    if method == "session.get":
        if resource_project_id is _MISSING:
            return (None, None, -32602, "session_id_required")
        derived = "project" if resource_project_id is not None else "personal"
        if requested == "project" and resource_project_id is None:
            return (None, None, -32602, "project_scope_requires_project")
        scope = requested if requested == "personal" else derived
        project_id = resource_project_id if scope == "project" else None
        return (scope, project_id, None, None)
    if method not in {"session.list", "session.search"}:
        return (None, None, -32602, "unsupported_method")
    project_value = params.get("project_id", _MISSING)
    single_project = (
        project_value
        if isinstance(project_value, str) and project_value
        else None
    )
    if requested == "project":
        if single_project is None:
            return (None, None, -32602, "project_scope_requires_single_project")
        return ("project", single_project, None, None)
    if requested == "personal":
        return ("personal", None, None, None)
    if single_project is not None:
        return ("project", single_project, None, None)
    return ("personal", None, None, None)


def _pin_in_scope(
    layer: dict[str, Any],
    *,
    session_id: str,
    pinned: bool,
    expected_order_version: int,
    rank_key: str = "manual_rank",
) -> tuple[bool, int | None, str | None]:
    if layer["order_version"] != expected_order_version:
        return (False, -32003, "order_conflict")
    items = copy.deepcopy(layer["items"])
    target = next((x for x in items if x["session_id"] == session_id), None)
    if target is None:
        return (False, -32006, None)
    if pinned:
        if not target.get("pinned", False):
            target["pinned"] = True
            ranks = [
                x[rank_key]
                for x in items
                if x.get("pinned") and isinstance(x.get(rank_key), int)
            ]
            target[rank_key] = max(ranks, default=0) + 1
        elif target.get(rank_key) is None:
            ranks = [
                x[rank_key]
                for x in items
                if x.get("pinned") and isinstance(x.get(rank_key), int)
            ]
            target[rank_key] = max(ranks, default=0) + 1
    else:
        target["pinned"] = False
        target[rank_key] = None
    layer["items"] = items
    layer["order_version"] += 1
    return (True, None, None)


def _set_display_date_in_scope(
    layer: dict[str, Any],
    *,
    session_id: str,
    display_date_ms: int | None,
    expected_version: int,
    version_key: str,
    conflict_kind: str,
) -> tuple[bool, int | None, str | None]:
    if layer[version_key] != expected_version:
        return (False, -32003, conflict_kind)
    items = copy.deepcopy(layer["items"])
    target = next((x for x in items if x["session_id"] == session_id), None)
    if target is None:
        return (False, -32006, None)
    target["display_date_ms"] = display_date_ms
    layer["items"] = items
    layer[version_key] += 1
    return (True, None, None)


def _render_order_rows(
    layer: dict[str, Any],
    base_sessions: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rank_key = layer.get("rank_key", "manual_rank")
    for overlay in layer["items"]:
        base = copy.deepcopy(base_sessions[overlay["session_id"]])
        base["pinned"] = bool(overlay.get("pinned", False))
        base[rank_key] = overlay.get(rank_key)
        base["manual_rank"] = overlay.get("manual_rank", overlay.get(rank_key))
        base["display_date_ms"] = overlay.get("display_date_ms")
        base["effective_sort_ts_ms"] = (
            base["display_date_ms"]
            if base["display_date_ms"] is not None
            else base["last_activity_at_ms"]
        )
        rows.append(base)
    rows.sort(key=_session_sort_key)
    return rows


def _archive_session(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    *,
    scope: str = "shared",
    expected_version: int | None = None,
    expected_personal_view_version: int | None = None,
    personal_view: dict[str, Any] | None = None,
) -> tuple[bool, int | None]:
    # Archive changes only presentation lifecycle; it is never an executor command.
    _ = tasks
    if session.get("lifecycle_state") in {"deleted_soft", "purged"} or session.get("body_purged"):
        return (False, -32003)
    if scope == "personal":
        assert personal_view is not None
        if (
            expected_personal_view_version is not None
            and personal_view["personal_view_version"] != expected_personal_view_version
        ):
            return (False, -32003)
        personal_view["archived"] = True
        personal_view["personal_view_version"] += 1
        return (True, None)
    if expected_version is not None and session["version"] != expected_version:
        return (False, -32003)
    session["lifecycle_state"] = "archived"
    session["version"] = session.get("version", 0) + 1
    return (True, None)


_DECISION_ITEM_TYPES = frozenset(
    {"action_approval", "t2_memory_proposal", "capability_diff", "tofu_domain_binding"}
)


def _card_scope(card: dict[str, Any]) -> str:
    if card.get("project_id") is not None:
        return card["project_id"]
    if card.get("peer_scope") is not None:
        return card["peer_scope"]
    return "profile_local"


def _purge_binding_digest(
    *,
    profile_id: str,
    recipient_subject_id: str,
    session_id: str,
    expected_version: int,
) -> str:
    return canonical_digest(
        {
            "operation": "session.purge",
            "profile_id": profile_id,
            "recipient_subject_id": recipient_subject_id,
            "session_id": session_id,
            "expected_version": expected_version,
            "lifecycle_state": "deleted_soft",
        }
    )


def _vault_grant_binding_digest(
    *,
    profile_id: str,
    recipient_subject_id: str,
    binding_id: str,
    binding_version: int,
    policy_sha256: str,
    inbox_item_id: str | None = None,
    inbox_item_version: int | None = None,
) -> str:
    return canonical_digest(
        {
            "operation": "vault.grant_domain_binding",
            "profile_id": profile_id,
            "recipient_subject_id": recipient_subject_id,
            "binding_id": binding_id,
            "binding_version": binding_version,
            "scope": "owner_local_only",
            "policy_sha256": policy_sha256,
            "inbox_item_id": inbox_item_id,
            "inbox_item_version": inbox_item_version,
        }
    )


def _receipt_card_key(record: dict[str, Any]) -> tuple[Any, Any, Any, Any] | None:
    if record.get("operation") == "inbox.decide":
        return (
            record.get("profile_id"),
            record.get("recipient_subject_id"),
            record.get("target_id"),
            record.get("version"),
        )
    if (
        record.get("operation") == "vault.grant_domain_binding"
        and record.get("inbox_item_id") is not None
    ):
        return (
            record.get("profile_id"),
            record.get("recipient_subject_id"),
            record.get("inbox_item_id"),
            record.get("inbox_item_version"),
        )
    return None


def _receipt_binding_key(record: dict[str, Any]) -> tuple[Any, Any, Any] | None:
    if record.get("operation") == "vault.grant_domain_binding":
        return (
            record.get("profile_id"),
            record.get("recipient_subject_id"),
            record.get("target_id"),
        )
    if record.get("operation") == "inbox.decide" and record.get("binding_id") is not None:
        return (
            record.get("profile_id"),
            record.get("recipient_subject_id"),
            record.get("binding_id"),
        )
    return None


def _issue_sec_ui_receipt(
    store: dict[str, dict[str, Any]],
    receipt_id: str,
    record: dict[str, Any],
    now_ms: int,
) -> None:
    new_card_key = _receipt_card_key(record)
    new_binding_key = _receipt_binding_key(record)
    for existing in store.values():
        if existing.get("consumed_at_ms") is not None:
            continue
        same_target = (
            existing.get("profile_id") == record["profile_id"]
            and existing.get("recipient_subject_id") == record["recipient_subject_id"]
            and existing.get("operation") == record["operation"]
            and existing.get("target_id") == record["target_id"]
            and existing.get("version") == record["version"]
        )
        same_card = new_card_key is not None and _receipt_card_key(existing) == new_card_key
        same_binding = (
            new_binding_key is not None and _receipt_binding_key(existing) == new_binding_key
        )
        if same_target or same_card or same_binding:
            existing["consumed_at_ms"] = now_ms
    store[receipt_id] = copy.deepcopy(record)


def _validate_sec_ui_receipt(
    *,
    sec_ui_receipt_id: str | None,
    sec_ui_receipt_store: dict[str, dict[str, Any]] | None,
    now_ms: int,
    profile_id: str,
    recipient_subject_id: str,
    operation: str,
    decision: str,
    target_id: str,
    version: int,
    scope: str,
    expected_binding: str,
) -> tuple[dict[str, Any] | None, int | None, str | None]:
    if not sec_ui_receipt_id:
        return (None, -32001, "sec_ui_required")
    if sec_ui_receipt_store is None or sec_ui_receipt_id not in sec_ui_receipt_store:
        return (None, -32001, "sec_ui_receipt_invalid")
    receipt = sec_ui_receipt_store[sec_ui_receipt_id]
    # Check profile/user ownership FIRST to avoid leaking consumed/expired state across users.
    if (
        receipt.get("profile_id") != profile_id
        or receipt.get("recipient_subject_id") != recipient_subject_id
    ):
        return (None, -32001, "sec_ui_receipt_mismatch")
    if receipt.get("consumed_at_ms") is not None:
        return (None, -32003, "sec_ui_receipt_replayed")
    if now_ms >= receipt["expires_at_ms"]:
        return (None, -32003, "sec_ui_receipt_expired")
    if (
        not receipt.get("request_instance_id")
        or receipt.get("operation") != operation
        or receipt.get("decision") != decision
        or receipt.get("target_id") != target_id
        or receipt.get("version") != version
        or receipt.get("scope") != scope
        or receipt.get("expected_binding") != expected_binding
    ):
        return (None, -32001, "sec_ui_receipt_mismatch")
    return (receipt, None, None)


def _effective_taint(taint_level: str, web_tainted: bool) -> str:
    if taint_level == "untrusted_external":
        return "untrusted_external"
    if taint_level == "untrusted_web":
        return "untrusted_web"
    return "untrusted_web" if web_tainted else "clean_user_intent"


_FORBIDDEN_SPECIAL_TLDS = frozenset(
    {"localhost", "local", "internal", "localdomain", "onion", "arpa"}
)
_BUDGET_U64_FIELDS = ("max_usd_micros", "max_tokens", "max_wall_time_ms")


def _is_canonical_https_origin(origin: str) -> bool:
    # Reference subset of origin.rs, not full Rust IDNA validation: unsupported xn-- labels
    # are rejected fail-closed until RFC 3492/5891 decoding is ported to this test model.
    if not isinstance(origin, str) or not origin.startswith("https://"):
        return False
    authority = origin[len("https://") :]
    if not authority or any(
        ord(ch) < 32 or ord(ch) == 127 or ch.isspace() or ch in "/?#@\\[]"
        for ch in authority
    ):
        return False
    if ":" in authority:
        host, port_str = authority.split(":", 1)
        if (
            ":" in port_str
            or not port_str
            or len(port_str) > 5
            or port_str.startswith("0")
            or not (port_str.isascii() and port_str.isdigit())
        ):
            return False
        port = int(port_str)
        if port <= 0 or port > 65535 or port == 443:
            return False
    else:
        host = authority
    if (
        not host
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or not all(("a" <= ch <= "z") or ("0" <= ch <= "9") or ch in "-." for ch in host)
    ):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if label[2:4] == "--" and not label.startswith("xn--"):
            return False
        if label.startswith("xn--"):
            body = label[4:]
            if (
                label not in SUPPORTED_PUNYCODE_LABELS
                or not body
                or len(body) > 59
                or body.startswith("-")
                or body.endswith("-")
            ):
                return False
    tld = labels[-1]
    if tld in _FORBIDDEN_SPECIAL_TLDS:
        return False
    if host.endswith((".home.arpa", ".in-addr.arpa", ".ip6.arpa")):
        return False
    is_alpha_tld = len(tld) >= 2 and all("a" <= ch <= "z" for ch in tld)
    is_puny_tld = tld in SUPPORTED_PUNYCODE_LABELS
    return is_alpha_tld or is_puny_tld


def _is_valid_binding_version(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_SAFE_JS_INT


def _validate_tofu_binding_payload(
    payload: dict[str, Any],
    now_ms: int,
    *,
    policy_sha256: str | None = None,
    require_new_issuance_fields: bool = False,
) -> tuple[bool, str | None]:
    if not _is_canonical_https_origin(payload.get("origin", "")):
        return (False, "non_canonical_origin")
    if require_new_issuance_fields and not _is_valid_binding_version(payload.get("binding_version")):
        return (False, "binding_version_required")
    if (
        "binding_version" in payload
        and payload["binding_version"] is not None
        and not _is_valid_binding_version(payload["binding_version"])
    ):
        return (False, "binding_version_required")
    classes = payload.get("allowed_classes")
    if not isinstance(classes, list) or not classes or len(classes) != len(set(classes)):
        return (False, "invalid_allowed_classes")
    methods = payload.get("allowed_methods", [])
    if not isinstance(methods, list) or any(
        not isinstance(m, str) or not m or not m.isascii() or not m.isupper() or not m.isalpha()
        for m in methods
    ):
        return (False, "invalid_allowed_methods")
    if require_new_issuance_fields and not methods:
        return (False, "empty_allowed_methods")
    prefixes = payload.get("path_prefixes", [])
    if not isinstance(prefixes, list):
        return (False, "invalid_path_prefixes")
    for p in prefixes:
        if (
            not isinstance(p, str)
            or not p.startswith("/")
            or "?" in p
            or "#" in p
            or "\\" in p
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in p)
            or any(seg in {".", ".."} for seg in p.split("/"))
        ):
            return (False, "invalid_path_prefixes")
    if require_new_issuance_fields and not prefixes:
        return (False, "empty_path_prefixes")
    if policy_sha256 is not None and (
        not isinstance(policy_sha256, str) or SHA256_RE.fullmatch(policy_sha256) is None
    ):
        return (False, "invalid_policy_sha256")
    if (
        "policy_sha256" in payload
        and payload["policy_sha256"] is not None
        and (
            not isinstance(payload["policy_sha256"], str)
            or SHA256_RE.fullmatch(payload["policy_sha256"]) is None
        )
    ):
        return (False, "invalid_policy_sha256")
    budget = payload.get("max_budget")
    if budget is not None:
        if not isinstance(budget, dict):
            return (False, "invalid_max_budget")
        for key in _BUDGET_U64_FIELDS:
            val = budget.get(key)
            if not isinstance(val, int) or isinstance(val, bool) or val < 0 or val > MAX_SAFE_JS_INT:
                return (False, "unsafe_js_int_budget")
        steps = budget.get("max_steps")
        if not isinstance(steps, int) or isinstance(steps, bool) or steps < 0 or steps > 0xFFFF_FFFF:
            return (False, "unsafe_js_int_budget")
    exp = payload.get("expires_at_ms")
    if exp is not None and (
        not isinstance(exp, int) or isinstance(exp, bool) or exp <= now_ms or exp > MAX_SAFE_JS_INT
    ):
        return (False, "invalid_expiry_order")
    if "bank_card" in classes and (budget is None or exp is None):
        return (False, "bank_card_requires_budget_and_expiry")
    if require_new_issuance_fields:
        # ADR-0004/0009: every new TOFU issuance needs a non-null budget and expiry,
        # not only bank_card; legacy validate() (require_new_issuance_fields=False) stays
        # compatible with persisted N-1 records that omit either field.
        if budget is None:
            return (False, "max_budget_required")
        if exp is None:
            return (False, "expires_at_ms_required")
    if payload.get("peer_scope") != "owner_local_only":
        return (False, "invalid_peer_scope")
    return (True, None)


def _validate_tofu_grant_preconditions(
    *,
    payload: dict[str, Any],
    policy_sha256: str,
    now_ms: int,
    taint_level: str,
    web_tainted: bool,
) -> tuple[bool, int | None, str | None]:
    if _effective_taint(taint_level, web_tainted) != "clean_user_intent":
        return (False, -32001, "tofu_requires_clean_user_intent")
    valid, inv_reason = _validate_tofu_binding_payload(
        payload,
        now_ms,
        policy_sha256=policy_sha256,
        require_new_issuance_fields=True,
    )
    if not valid:
        return (False, -32602, inv_reason or "invalid_tofu_binding")
    return (True, None, None)


def _commit_tofu_binding_tx(
    *,
    binding_id: str,
    binding_version: int,
    payload: dict[str, Any],
    policy_sha256: str,
    receipt: dict[str, Any] | None,
    trust_store: dict[str, dict[str, Any]] | None,
    now_ms: int,
    card: dict[str, Any] | None = None,
    fail_hmac_write: bool = False,
) -> tuple[bool, int | None, str]:
    # Shared single EXCLUSIVE SQLCipher transaction model for inbox.decide (TOFU) and vault.grant_domain_binding.
    if not _is_valid_binding_version(binding_version):
        return (False, -32602, "binding_version_required")
    if trust_store is not None and binding_id in trust_store:
        existing = trust_store[binding_id]
        existing_ver = existing.get("binding_version")
        is_revoked = bool(existing.get("revoked", False))
        if not _is_valid_binding_version(existing_ver):
            # N-1 legacy record without a comparable version is never overwritten.
            return (False, -32003, "binding_version_conflict")
        if binding_version <= existing_ver:
            return (False, -32003, "binding_revoked" if is_revoked else "binding_version_conflict")
    prev_card_state = card["decision_state"] if card is not None else None
    prev_consumed = receipt["consumed_at_ms"] if receipt is not None else None
    prev_trust = copy.deepcopy(trust_store) if trust_store is not None else None
    try:
        if receipt is not None:
            receipt["consumed_at_ms"] = now_ms
        if trust_store is not None:
            if fail_hmac_write:
                raise RuntimeError("hmac_write_failed")
            trust_store[binding_id] = copy.deepcopy(
                {
                    "policy_sha256": policy_sha256,
                    "origin": payload["origin"],
                    "peer_scope": payload["peer_scope"],
                    "binding_version": binding_version,
                    "revoked": False,
                    "allowed_classes": payload.get("allowed_classes", []),
                    "allowed_methods": payload.get("allowed_methods", []),
                    "path_prefixes": payload.get("path_prefixes", []),
                    "max_budget": payload.get("max_budget"),
                    "expires_at_ms": payload.get("expires_at_ms"),
                }
            )
        if card is not None:
            card["decision_state"] = "approved"
    except RuntimeError:
        if card is not None and prev_card_state is not None:
            card["decision_state"] = prev_card_state
        if receipt is not None:
            receipt["consumed_at_ms"] = prev_consumed
        if trust_store is not None and prev_trust is not None:
            trust_store.clear()
            trust_store.update(prev_trust)
        return (False, -32603, "trust_store_commit_failed")
    return (True, None, "approved")


def _grant_domain_binding(
    *,
    binding_id: str,
    binding_version: int,
    payload: dict[str, Any],
    policy_sha256: str,
    trusted_subject: str | None,
    trusted_profile_id: str | None,
    sec_ui_receipt_id: str | None,
    sec_ui_receipt_store: dict[str, dict[str, Any]],
    trust_store: dict[str, dict[str, Any]],
    now_ms: int,
    taint_level: str = "clean_user_intent",
    web_tainted: bool = False,
    fail_hmac_write: bool = False,
    card: dict[str, Any] | None = None,
    expected_inbox_version: int | None = None,
) -> tuple[bool, int | None, str]:
    if trusted_subject is None or trusted_profile_id is None:
        return (False, -32001, "untrusted_or_wrong_subject")
    if card is not None:
        if (
            card["recipient_subject_id"] != trusted_subject
            or card["profile_id"] != trusted_profile_id
        ):
            return (False, -32001, "untrusted_or_wrong_subject")
        if (
            card["item_type"] != "tofu_domain_binding"
            or card["source_ref"]["binding_id"] != binding_id
            or card["version"] != expected_inbox_version
            or card["decision_state"] != "pending"
            or card["bindings"]["policy_sha256"] != policy_sha256
        ):
            return (False, -32003, "stale_or_binding_mismatch")
        if not _is_valid_binding_version(binding_version):
            return (False, -32602, "binding_version_required")
        if card["bindings"].get("binding_version") != binding_version:
            return (False, -32003, "stale_or_binding_mismatch")
    elif not _is_valid_binding_version(binding_version):
        return (False, -32602, "binding_version_required")
    if "binding_version" not in payload or payload["binding_version"] is None:
        return (False, -32602, "binding_version_required")
    if payload["binding_version"] != binding_version:
        return (False, -32003, "binding_mismatch")
    if canonical_digest(payload) != policy_sha256:
        return (False, -32003, "binding_mismatch")
    if _effective_taint(taint_level, web_tainted) != "clean_user_intent":
        return (False, -32001, "tofu_requires_clean_user_intent")
    expected_binding = _vault_grant_binding_digest(
        profile_id=trusted_profile_id,
        recipient_subject_id=trusted_subject,
        binding_id=binding_id,
        binding_version=binding_version,
        policy_sha256=policy_sha256,
        inbox_item_id=card["item_id"] if card is not None else None,
        inbox_item_version=expected_inbox_version if card is not None else None,
    )
    receipt, rcpt_code, rcpt_reason = _validate_sec_ui_receipt(
        sec_ui_receipt_id=sec_ui_receipt_id,
        sec_ui_receipt_store=sec_ui_receipt_store,
        now_ms=now_ms,
        profile_id=trusted_profile_id,
        recipient_subject_id=trusted_subject,
        operation="vault.grant_domain_binding",
        decision="approve",
        target_id=binding_id,
        version=binding_version,
        scope="owner_local_only",
        expected_binding=expected_binding,
    )
    if rcpt_code is not None or receipt is None:
        return (False, rcpt_code, rcpt_reason or "sec_ui_receipt_invalid")
    # Commit pending -> expired ONLY after authorization, digest, taint, and SecUI receipt checks pass.
    if card is not None and card.get("expires_at_ms") is not None and now_ms >= card["expires_at_ms"]:
        card["decision_state"] = "expired"
        return (False, -32003, "expired")
    ok_pre, pre_code, pre_reason = _validate_tofu_grant_preconditions(
        payload=payload,
        policy_sha256=policy_sha256,
        now_ms=now_ms,
        taint_level=taint_level,
        web_tainted=web_tainted,
    )
    if not ok_pre:
        return (False, pre_code, pre_reason or "invalid_tofu_binding")
    ok_tx, tx_code, tx_reason = _commit_tofu_binding_tx(
        binding_id=binding_id,
        binding_version=binding_version,
        payload=payload,
        policy_sha256=policy_sha256,
        receipt=receipt,
        trust_store=trust_store,
        now_ms=now_ms,
        card=card,
        fail_hmac_write=fail_hmac_write,
    )
    if not ok_tx:
        return (False, tx_code, tx_reason)
    return (True, None, "granted")


def _legacy_confirm_t2(memory_id: str, confirmed_by: str) -> tuple[bool, int, str]:
    # ConfirmT2Request lacks proposal_version, content_sha256, and verified caller identity.
    _ = (memory_id, confirmed_by)
    return (False, -32001, "inbox_decide_required")


def _delete_session_soft(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    inbox_cards: list[dict[str, Any]],
    *,
    active_task_policy: str | None = None,
    expected_version: int | None = None,
    mode: str = "soft",
    trusted_subject: str | None = None,
    trusted_profile_id: str | None = None,
    shares: list[dict[str, Any]] | None = None,
) -> tuple[bool, int | None, str | None]:
    if (
        trusted_subject is None
        or trusted_profile_id is None
        or trusted_subject != session.get("owner_subject_id")
        or trusted_profile_id != session.get("profile_id")
    ):
        return (False, -32001, "untrusted_or_wrong_subject")
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        return (False, -32003, "session_purged")
    if session.get("lifecycle_state") == "deleted_soft":
        return (False, -32003, "session_deleted_soft")
    if mode != "soft":
        return (False, -32602, "invalid_mode")
    if expected_version is None or session.get("version") != expected_version:
        return (False, -32003, "version_conflict")
    active = [t for t in tasks if t["state"] in ACTIVE_TASK_STATES]
    if active and active_task_policy not in {"pause_tasks", "cancel_tasks"}:
        return (False, -32003, "active_tasks_exist")
    for t in active:
        if active_task_policy == "pause_tasks":
            t["state"] = "paused_by_user"
            t["kept_owner"] = session["owner_subject_id"]
        else:
            maybe_dispatched = (
                t.get("execution_state") in {"dispatched", "unknown_outcome"}
                or t.get("delivery_state") == "maybe_sent"
            )
            if maybe_dispatched:
                # ADR-0009: cancellation cannot prove absence of an external effect.
                # Preserve the unknown outcome and hold the reserve until reconciliation.
                t["execution_state"] = "unknown_outcome"
                t["reserve_held"] = True
                t["reconciliation_required"] = True
            else:
                t["state"] = "cancelled"
                t["execution_state"] = "cancelled_pre_dispatch"
    for card in inbox_cards:
        if card.get("session_id") == session["session_id"] and card["decision_state"] == "pending":
            if card["item_type"] in _DECISION_ITEM_TYPES:
                card["decision_state"] = "revoked"
    for share in shares or []:
        if share.get("session_id") == session["session_id"] and not share.get("revoked", False):
            share["revoked"] = True
            share["revoked_reason"] = "session_deleted_soft"
    session["lifecycle_state"] = "deleted_soft"
    session["version"] += 1
    if "permission_revision" in session:
        session["permission_revision"] += 1
    return (True, None, "deleted_soft")


def _purge_session(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    inbox_cards: list[dict[str, Any]],
    *,
    expected_version: int,
    trusted_subject: str | None,
    trusted_profile_id: str | None = None,
    sec_ui_receipt_id: str | None,
    sec_ui_receipt_store: dict[str, dict[str, Any]] | None,
    now_ms: int = 1_766_501_100_000,
) -> tuple[bool, int | None, str | None]:
    if (
        trusted_subject is None
        or trusted_profile_id is None
        or trusted_subject != session["owner_subject_id"]
        or trusted_profile_id != session["profile_id"]
    ):
        return (False, -32001, "untrusted_or_wrong_subject")
    if session["version"] != expected_version:
        return (False, -32003, "version_conflict")
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        if (
            sec_ui_receipt_id
            and sec_ui_receipt_store
            and sec_ui_receipt_id in sec_ui_receipt_store
            and sec_ui_receipt_store[sec_ui_receipt_id].get("consumed_at_ms") is not None
            and sec_ui_receipt_store[sec_ui_receipt_id].get("profile_id") == trusted_profile_id
            and sec_ui_receipt_store[sec_ui_receipt_id].get("recipient_subject_id") == trusted_subject
        ):
            return (False, -32003, "sec_ui_receipt_replayed")
        return (False, -32003, "session_purged")
    if session.get("lifecycle_state") != "deleted_soft":
        return (False, -32003, "not_soft_deleted")
    blocking_tasks = [
        t
        for t in tasks
        if t["state"] in ACTIVE_TASK_STATES
        or t.get("execution_state") in {"dispatched", "unknown_outcome"}
        or t.get("delivery_state") == "maybe_sent"
    ]
    pending_decisions = [
        c
        for c in inbox_cards
        if c.get("session_id") == session["session_id"]
        and c["item_type"] in _DECISION_ITEM_TYPES
        and c["decision_state"] == "pending"
    ]
    if blocking_tasks or pending_decisions:
        return (False, -32003, "active_or_unreconciled_tasks")
    profile_id = session["profile_id"]
    expected_binding = _purge_binding_digest(
        profile_id=profile_id,
        recipient_subject_id=trusted_subject,
        session_id=session["session_id"],
        expected_version=expected_version,
    )
    receipt, rcpt_code, rcpt_reason = _validate_sec_ui_receipt(
        sec_ui_receipt_id=sec_ui_receipt_id,
        sec_ui_receipt_store=sec_ui_receipt_store,
        now_ms=now_ms,
        profile_id=profile_id,
        recipient_subject_id=trusted_subject,
        operation="session.purge",
        decision="purge",
        target_id=session["session_id"],
        version=expected_version,
        scope="deleted_soft",
        expected_binding=expected_binding,
    )
    if rcpt_code is not None or receipt is None:
        return (False, rcpt_code, rcpt_reason)
    receipt["consumed_at_ms"] = now_ms
    session["body_purged"] = True
    session["lifecycle_state"] = "purged"
    session["audit_preserved"] = True
    session["version"] = session.get("version", expected_version)
    if "permission_revision" in session:
        session["permission_revision"] += 1
    else:
        session["permission_revision"] = 1
    for field in PURGE_CONTENT_FIELDS:
        if field not in session:
            continue
        value = session[field]
        if isinstance(value, list):
            session[field] = []
        elif isinstance(value, dict):
            session[field] = {}
        elif isinstance(value, str):
            session[field] = ""
        else:
            session[field] = None
    session["content_redacted"] = True
    return (True, None, "purged")


def _apply_late_response(
    session_state: dict[str, Any],
    task_state: dict[str, Any],
    late: dict[str, Any],
) -> dict[str, Any]:
    current_session_id = session_state.get("session_id")
    task_session_id = task_state.get("session_id")
    current_task_id = task_state.get("task_id")
    bound = (
        isinstance(current_session_id, str)
        and bool(current_session_id)
        and isinstance(current_task_id, str)
        and bool(current_task_id)
        and late.get("old_session_id") == current_session_id
        and late.get("old_task_id") == current_task_id
        and task_session_id == current_session_id
    )
    stale_rev = late["old_permission_revision"] != session_state["permission_revision"]
    moved = late.get("old_project_id") != session_state.get("project_id")
    hidden = session_state["lifecycle_state"] in {"archived", "deleted_soft", "purged"}
    stale_run = late.get("old_run_id") != task_state.get("run_id")
    stale_epoch = late.get("old_fencing_epoch") != task_state.get("fencing_epoch")
    if not bound or stale_rev or moved or hidden or stale_run or stale_epoch:
        return {"exposed_to_new_audience": False, "task_state": task_state["state"], "woke_task": False}
    task_state_name = task_state["state"]
    if (
        task_state_name not in OPEN_WAIT_TASK_STATES
        or task_state_name == "paused_by_user"
        or task_state_name in TERMINAL_OR_CANCELLED_TASK_STATES
    ):
        return {"exposed_to_new_audience": False, "task_state": task_state_name, "woke_task": False}
    task_state["state"] = "running"
    return {"exposed_to_new_audience": False, "task_state": task_state["state"], "woke_task": True}


def _move_session(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    open_decisions: list[dict[str, Any]],
    *,
    expected_version: int,
    source_project_id: str | None,
    target_project_id: str | None,
    target_membership_revision: int | None,
    current_target_membership_revision: int | None = None,
    actor_has_source_right: bool,
    actor_has_target_right: bool,
    active_task_policy: str = "pause_and_keep_owner",
    has_pending_sec_ui: bool = False,
    has_incompatible_material_rights: bool = False,
) -> tuple[bool, int | None, str | None]:
    if active_task_policy not in {"pause_and_keep_owner", "block_if_incompatible"}:
        return (False, -32602, "invalid_active_task_policy")
    if source_project_id == target_project_id:
        return (False, -32602, "same_project_move")
    if target_project_id is None and target_membership_revision is not None:
        return (False, -32602, "invalid_target_membership_revision")
    if not actor_has_source_right or not actor_has_target_right:
        return (False, -32001, "policy_denied")
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        return (False, -32003, "session_purged")
    if session.get("lifecycle_state") == "deleted_soft":
        return (False, -32003, "session_deleted_soft")
    if session["version"] != expected_version or session.get("project_id") != source_project_id:
        return (False, -32003, "version_or_source_conflict")
    if target_project_id is not None and (
        target_membership_revision is None
        or current_target_membership_revision is None
        or target_membership_revision != current_target_membership_revision
    ):
        return (False, -32003, "membership_revision_conflict")
    if active_task_policy == "block_if_incompatible":
        has_active_l3_l4 = any(
            t["state"] in ACTIVE_TASK_STATES and t.get("trust_level") in {"L3", "L4"}
            for t in tasks
        )
        if has_pending_sec_ui or has_incompatible_material_rights or has_active_l3_l4:
            return (False, -32001, "move_blocked_incompatible_rights")
    session["project_id"] = target_project_id
    session["version"] += 1
    session["permission_revision"] += 1
    for t in tasks:
        if t["state"] in ACTIVE_TASK_STATES:
            t["state"] = "paused_by_user"
            t["kept_owner"] = session["owner_subject_id"]
    for d in open_decisions:
        # Keep card.project_id untouched so SecUI receipt scope stays bound to the original decision scope.
        d["private_to"] = session["owner_subject_id"]
    return (True, None, "moved")


def _guard_deleted_soft_mutation(
    session: dict[str, Any], method: str
) -> tuple[bool, int | None, str | None]:
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        return (False, -32003, "session_purged")
    if method == "session.restore":
        if session.get("lifecycle_state") != "deleted_soft":
            return (False, -32003, "not_soft_deleted")
        return (True, None, None)
    if method == "session.purge":
        if session.get("lifecycle_state") != "deleted_soft":
            return (False, -32003, "not_soft_deleted")
        return (True, None, None)
    if session.get("lifecycle_state") == "deleted_soft":
        return (False, -32003, "session_deleted_soft")
    return (True, None, None)


def _governor_resume_or_sleep_wake(
    tasks: list[dict[str, Any]],
    sessions: dict[str, dict[str, Any]],
    *,
    trigger: str,
) -> list[str]:
    """Model governor.resume / sleep wake: explicit pause bindings and current rights are required."""
    expected_state = "paused_by_governor" if trigger == "governor_resume" else "paused_on_sleep"
    resumed: list[str] = []
    for t in tasks:
        if t["state"] != expected_state:
            continue
        if t.get("current_right_valid") is not True:
            continue
        if "permission_revision_at_pause" not in t or "project_id_at_pause" not in t:
            continue
        session = sessions.get(t.get("session_id", ""))
        if session is None or session.get("lifecycle_state") != "active":
            continue
        if t["permission_revision_at_pause"] != session.get("permission_revision"):
            continue
        if t["project_id_at_pause"] != session.get("project_id"):
            continue
        t["state"] = "running"
        resumed.append(t["task_id"])
    return resumed


def _restore_session(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    inbox_cards: list[dict[str, Any]],
) -> tuple[bool, int | None, str | None]:
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        return (False, -32003, "session_purged")
    if session.get("lifecycle_state") != "deleted_soft":
        return (False, -32003, "not_soft_deleted")
    session["lifecycle_state"] = session.get("restore_to_state", "active")
    session["version"] += 1
    if "permission_revision" in session:
        session["permission_revision"] += 1
    # Restore never resurrects revoked decisions or auto-starts parked tasks.
    _ = (tasks, inbox_cards)
    session["auto_started_tasks"] = False
    session["resurrected_revoked_decisions"] = False
    return (True, None, "restored")


def _serialize_poll_request(
    *,
    since_seq: int | None,
    limit: int | None,
    client_capabilities: list[str],
    stream_cursor: dict[str, Any] | None,
    server_supports_scoped: bool,
) -> dict[str, Any]:
    # Models serde skip_serializing_if = "Option::is_none" / "Vec::is_empty" and v0.9.0 downgrade guard.
    params: dict[str, Any] = {}
    if since_seq is not None:
        params["since_seq"] = since_seq
    if limit is not None:
        params["limit"] = limit
    if server_supports_scoped:
        if client_capabilities:
            params["client_capabilities"] = list(client_capabilities)
        if stream_cursor is not None:
            params["stream_cursor"] = copy.deepcopy(stream_cursor)
    return params


def _poll_agui_events(
    *,
    events: list[dict[str, Any]],
    since_seq: int | None,
    shared_stream: bool,
    client_capabilities: list[str],
    stream_cursor: dict[str, Any] | None,
    current_ctx: dict[str, Any],
    oldest_available_seq: int,
    latest_seq: int | None = None,
    limit: int | None = None,
    params_schema_version: int = 1,
) -> dict[str, Any]:
    effective_latest = (
        latest_seq
        if latest_seq is not None
        else max((e["seq"] for e in events), default=max(oldest_available_seq - 1, 0))
    )
    if limit is not None and (
        isinstance(limit, bool) or not isinstance(limit, int) or limit < 0 or limit > 1_000
    ):
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_limit"},
            }
        }
    if since_seq is not None and (
        isinstance(since_seq, bool) or not isinstance(since_seq, int) or since_seq < 0
    ):
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_since_seq"},
            }
        }
    scoped_opt_in = "scoped_agui_v1" in client_capabilities
    if not scoped_opt_in:
        if shared_stream:
            return {
                "error": {
                    "code": -32602,
                    "message": "invalid params",
                    "data": {"reason": "scoped_cursor_required"},
                }
            }
        eff_since = 0 if since_seq is None else since_seq
        if eff_since > effective_latest:
            return {
                "error": {
                    "code": -32003,
                    "message": "snapshot required",
                    "data": {"reason": "snapshot_required", "cause": "cursor_invalid"},
                }
            }
        if eff_since + 1 < oldest_available_seq:
            return {
                "error": {
                    "code": -32003,
                    "message": "snapshot required",
                    "data": {"reason": "snapshot_required", "cause": "history_evicted"},
                }
            }
        legacy_types = {
            "task_status_updated",
            "agent_action_logged",
            "verifier_verdict_emitted",
            "resource_snapshot_updated",
            "structured_panel_rendered",
            "approval_requested",
            "t2_proposal_queued",
            "peer_quota_updated",
        }
        visible = [
            e
            for e in events
            if e["seq"] > eff_since
            and e["event_type"] in legacy_types
            and not (e["event_type"] == "task_status_updated" and e.get("state") == "paused_by_user")
        ]
        if limit is not None:
            visible = visible[:limit]
        next_seq = visible[-1]["seq"] if visible else eff_since
        return {"events": visible, "next_seq": next_seq}

    if params_schema_version != 1:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "unsupported_params_schema_version"},
            }
        }
    if stream_cursor is None:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "scoped_cursor_required"},
            }
        }
    if since_seq is not None and since_seq != stream_cursor["seq"]:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "cursor_seq_mismatch"},
            }
        }
    if shared_stream:
        # Shared, multi-profile, and filtered projections must use the separate #35 DTO
        # with an opaque cursor and dense viewer_seq, not raw local stream_cursor/seq.
        return {
            "error": {
                "code": -32602,
                "message": "method not suitable for projections; use agui.poll_projection_events",
                "data": {
                    "reason": "projection_dto_required",
                    "use_method": "agui.poll_projection_events",
                },
            }
        }
    checked = _check_scoped_cursor(
        stream_cursor, current_ctx, oldest_available_seq, latest_seq=effective_latest
    )
    if checked["cursor_status"] != "ok":
        return {**checked, "next_seq": stream_cursor["seq"], "next_cursor": None}
    visible = [e for e in events if e["seq"] > stream_cursor["seq"]]
    if limit is not None:
        visible = visible[:limit]
    next_seq = visible[-1]["seq"] if visible else stream_cursor["seq"]
    return {
        "cursor_status": "ok",
        "events": visible,
        "next_seq": next_seq,
        "next_cursor": {**current_ctx, "seq": next_seq},
    }


def _projection_cursor_error() -> dict[str, Any]:
    return {
        "error": {
            "code": -32001,
            "message": "policy denied",
            "data": {"reason": "projection_cursor_invalid"},
        }
    }


def _projection_event_visible(
    event: dict[str, Any],
    current_ctx: dict[str, Any],
    allowed_event_types: frozenset[str] | None,
) -> bool:
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in PROJECTION_EVENT_FIELDS:
        return False
    if allowed_event_types is not None and event_type not in allowed_event_types:
        return False
    visible_to = event.get("visible_to")
    if (
        not isinstance(visible_to, list)
        or not all(isinstance(entry, str) for entry in visible_to)
        or current_ctx["subject_id"] not in visible_to
    ):
        return False
    min_rev = event.get("min_permission_revision")
    if min_rev is not None:
        if (
            isinstance(min_rev, bool)
            or not isinstance(min_rev, int)
            or current_ctx["permission_revision"] < min_rev
        ):
            return False
    return True


def _poll_projection_events(
    *,
    events: list[dict[str, Any]],
    request_params: dict[str, Any],
    current_ctx: dict[str, Any],
    cursor_store: dict[str, dict[str, Any]],
    projection_kind: str,
    allowed_event_types: frozenset[str] | None = None,
    oldest_available_seq: int = 1,
) -> dict[str, Any]:
    """#35 projection DTO: opaque_cursor, dense viewer_seq, no raw seq/next_seq output."""
    # Explicit since_seq is always a policy denial, even when other params are invalid.
    if "since_seq" in request_params:
        return {
            "error": {
                "code": -32001,
                "message": "policy denied",
                "data": {"reason": "since_seq_not_allowed"},
            }
        }
    if projection_kind not in PROJECTION_KINDS:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_projection_kind"},
            }
        }
    if request_params.get("params_schema_version") != 1:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "unsupported_params_schema_version"},
            }
        }
    allowed_keys = {"params_schema_version", "opaque_cursor", "projection_kind", "filter_id"}
    if any(k not in allowed_keys for k in request_params):
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_projection_params"},
            }
        }
    if request_params.get("projection_kind", projection_kind) != projection_kind:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "projection_kind_mismatch"},
            }
        }
    filter_id = request_params.get("filter_id", "default")
    if not isinstance(filter_id, str) or not filter_id:
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_filter_id"},
            }
        }
    opaque_cursor = request_params.get("opaque_cursor")
    if opaque_cursor is not None and (not isinstance(opaque_cursor, str) or not opaque_cursor):
        return {
            "error": {
                "code": -32602,
                "message": "invalid params",
                "data": {"reason": "invalid_opaque_cursor"},
            }
        }
    ctx_keys = ("profile_id", "subject_id", "scope_id", "permission_revision", "view_epoch")
    cursor_context = {k: current_ctx[k] for k in ctx_keys}
    cursor_context["projection_kind"] = projection_kind
    cursor_context["filter_id"] = filter_id

    last_internal_seq = 0
    last_viewer_seq = 0
    if opaque_cursor is not None:
        record = cursor_store.get(opaque_cursor)
        if (
            record is None
            or not record.get("active", False)
            or record.get("context") != cursor_context
        ):
            return _projection_cursor_error()
        last_internal_seq = record["last_internal_seq"]
        last_viewer_seq = record["last_viewer_seq"]
        # Trusted server-side retention boundary, never inferred from visible events.
        if last_internal_seq + 1 < oldest_available_seq:
            return _projection_cursor_error()

    considered_internal = [e for e in events if e["seq"] > last_internal_seq]
    visible_internal = [
        e
        for e in considered_internal
        if _projection_event_visible(e, current_ctx, allowed_event_types)
    ]
    viewer_seq = last_viewer_seq
    external_events: list[dict[str, Any]] = []
    for internal in visible_internal:
        viewer_seq += 1
        allowed_fields = PROJECTION_EVENT_FIELDS[internal["event_type"]] | {"event_type"}
        external = {
            k: copy.deepcopy(v)
            for k, v in internal.items()
            if k in allowed_fields
        }
        external["viewer_seq"] = viewer_seq
        external_events.append(external)
    new_last_internal_seq = max(
        (e["seq"] for e in considered_internal), default=last_internal_seq
    )
    if opaque_cursor is not None and opaque_cursor in cursor_store:
        cursor_store[opaque_cursor]["active"] = False
    token_digest = canonical_digest(
        {
            "context": cursor_context,
            "last_internal_seq": new_last_internal_seq,
            "last_viewer_seq": viewer_seq,
            "generation": len(cursor_store) + 1,
        }
    )
    opaque_token = "oc-" + token_digest[:24]
    cursor_store[opaque_token] = {
        "context": dict(cursor_context),
        "last_internal_seq": new_last_internal_seq,
        "last_viewer_seq": viewer_seq,
        "active": True,
    }
    return {"events": external_events, "opaque_cursor": opaque_token}


def _inbox_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    pending = [x for x in items if x["decision_state"] == "pending"]
    resolved = [
        x
        for x in items
        if x["decision_state"] in {"approved", "rejected", "expired", "revoked", "superseded"}
    ]
    unread_notices = [
        x
        for x in items
        if x["item_type"] == "policy_error_notice" and x.get("read_at_ms") is None
    ]
    awaiting_sessions = {x["session_id"] for x in pending if x["session_id"] is not None}
    return {
        "pending_decisions": len(pending),
        "resolved_decisions": len(resolved),
        "unread_notices": len(unread_notices),
        "sessions_awaiting_user": len(awaiting_sessions),
    }


def _check_scoped_cursor(
    cursor: dict[str, Any],
    current_ctx: dict[str, Any],
    oldest_available_seq: int,
    *,
    latest_seq: int | None = None,
) -> dict[str, Any]:
    for key in ("profile_id", "subject_id", "scope_id", "permission_revision", "view_epoch"):
        if cursor.get(key) != current_ctx.get(key):
            return {"cursor_status": "snapshot_required", "reason": "cursor_invalid", "events": []}
    seq = cursor["seq"]
    if seq < 0 or (latest_seq is not None and seq > latest_seq):
        return {"cursor_status": "snapshot_required", "reason": "cursor_invalid", "events": []}
    if seq + 1 < oldest_available_seq:
        return {"cursor_status": "snapshot_required", "reason": "history_evicted", "events": []}
    return {"cursor_status": "ok", "reason": None}


_CARD_BINDING_KEYS = {
    "action_approval": "action_sha256",
    "capability_diff": "diff_sha256",
    "tofu_domain_binding": "policy_sha256",
}


def _card_requires_sec_ui(
    card: dict[str, Any], actual_payload: dict[str, Any] | None = None
) -> bool:
    """Fail-closed SecUI requirement derived from item type/payload, not only the card flag."""
    if card.get("item_type") == "tofu_domain_binding":
        return True
    if card.get("requires_sec_ui") is True:
        return True
    payload = actual_payload or {}
    if card.get("item_type") == "action_approval":
        trust_level = (
            payload.get("trust_level")
            or card.get("trust_level")
            or (card.get("canonical_bound_payload") or {}).get("trust_level")
        )
        return trust_level == "L4" or card.get("requires_l4") is True
    if card.get("item_type") == "capability_diff":
        return (
            card.get("requires_l4") is True
            or card.get("bindings", {}).get("requires_l4") is True
            or payload.get("requires_l4") is True
        )
    return False


def _decide_inbox_item(
    card: dict[str, Any],
    *,
    decision: str,
    version: int,
    expected_binding_digest: str,
    actual_payload: dict[str, Any],
    trusted_subject: str | None,
    trusted_profile_id: str | None = None,
    now_ms: int = 1_766_501_100_000,
    taint_level: str = "clean_user_intent",
    web_tainted: bool = False,
    sec_ui_receipt_id: str | None = None,
    sec_ui_receipt_store: dict[str, dict[str, Any]] | None = None,
    trust_store: dict[str, dict[str, Any]] | None = None,
    fail_hmac_write: bool = False,
    claimed_confirmed_by: str | None = None,
    panel_callback_accepted: bool = False,
    model_claim_approved: bool = False,
) -> tuple[bool, int | None, str]:
    _ = (claimed_confirmed_by, panel_callback_accepted, model_claim_approved)
    # Verify trusted caller ownership FIRST so foreign callers cannot probe item_type or decision rules.
    if (
        trusted_subject is None
        or trusted_profile_id is None
        or trusted_subject != card["recipient_subject_id"]
        or trusted_profile_id != card["profile_id"]
    ):
        return (False, -32001, "untrusted_or_wrong_subject")
    if card["item_type"] == "policy_error_notice":
        return (False, -32001, "policy_error_is_notification_only")
    if decision not in {"approve", "reject"}:
        return (False, -32602, "invalid_decision")
    # Check version & decision_state BEFORE expires_at_ms so stale requests cannot mutate pending -> expired.
    if version != card["version"] or card["decision_state"] != "pending":
        return (False, -32003, "stale_or_already_decided")
    tofu_binding_version: int | None = None
    if card["item_type"] == "t2_memory_proposal":
        card_digest = card.get("bindings", {}).get("content_sha256")
        raw_content = actual_payload.get("content")
        if (
            not isinstance(card_digest, str)
            or SHA256_RE.fullmatch(card_digest) is None
            or not isinstance(raw_content, str)
            or hashlib.sha256(raw_content.encode("utf-8")).hexdigest() != card_digest
            or actual_payload.get("memory_id") != card["source_ref"]["memory_id"]
            or actual_payload.get("proposal_version") != card["bindings"]["proposal_version"]
            or actual_payload.get("content_sha256") != card_digest
            or card_digest != expected_binding_digest
        ):
            return (False, -32003, "binding_mismatch")
    else:
        binding_key = _CARD_BINDING_KEYS.get(card["item_type"])
        card_digest = card.get("bindings", {}).get(binding_key) if binding_key else None
        if (
            not isinstance(card_digest, str)
            or SHA256_RE.fullmatch(card_digest) is None
            or expected_binding_digest != card_digest
            or canonical_digest(actual_payload) != card_digest
        ):
            return (False, -32003, "binding_mismatch")
        if card["item_type"] == "capability_diff" and (
            actual_payload.get("capability_id") != card["source_ref"]["capability_id"]
            or actual_payload.get("manifest_version") != card["bindings"]["manifest_version"]
        ):
            return (False, -32003, "binding_mismatch")
    if card["item_type"] == "tofu_domain_binding" and decision == "approve":
        tofu_binding_version = card.get("bindings", {}).get("binding_version")
        if not _is_valid_binding_version(tofu_binding_version):
            return (False, -32602, "binding_version_required")
        if "binding_version" not in actual_payload or actual_payload["binding_version"] is None:
            return (False, -32602, "binding_version_required")
        if actual_payload["binding_version"] != tofu_binding_version:
            return (False, -32003, "binding_mismatch")
        if _effective_taint(taint_level, web_tainted) != "clean_user_intent":
            return (False, -32001, "tofu_requires_clean_user_intent")

    receipt: dict[str, Any] | None = None
    if _card_requires_sec_ui(card, actual_payload):
        receipt, rcpt_code, rcpt_reason = _validate_sec_ui_receipt(
            sec_ui_receipt_id=sec_ui_receipt_id,
            sec_ui_receipt_store=sec_ui_receipt_store,
            now_ms=now_ms,
            profile_id=card["profile_id"],
            recipient_subject_id=trusted_subject,
            operation="inbox.decide",
            decision=decision,
            target_id=card["item_id"],
            version=version,
            scope=_card_scope(card),
            expected_binding=expected_binding_digest,
        )
        if rcpt_code is not None or receipt is None:
            return (False, rcpt_code, rcpt_reason or "sec_ui_receipt_invalid")
        if (
            card["item_type"] == "tofu_domain_binding"
            and receipt.get("binding_id") != card["source_ref"]["binding_id"]
        ):
            return (False, -32001, "sec_ui_receipt_mismatch")

    # Commit pending -> expired ONLY after authorization, digest, taint, and SecUI receipt checks pass.
    if card.get("expires_at_ms") is not None and now_ms >= card["expires_at_ms"]:
        card["decision_state"] = "expired"
        return (False, -32003, "expired")

    if card["item_type"] == "tofu_domain_binding" and decision == "approve":
        ok_pre, pre_code, pre_reason = _validate_tofu_grant_preconditions(
            payload=actual_payload,
            policy_sha256=expected_binding_digest,
            now_ms=now_ms,
            taint_level=taint_level,
            web_tainted=web_tainted,
        )
        if not ok_pre:
            return (False, pre_code, pre_reason or "invalid_tofu_binding")
        assert tofu_binding_version is not None
        return _commit_tofu_binding_tx(
            binding_id=card["source_ref"]["binding_id"],
            binding_version=tofu_binding_version,
            payload=actual_payload,
            policy_sha256=expected_binding_digest,
            receipt=receipt,
            trust_store=trust_store,
            now_ms=now_ms,
            card=card,
            fail_hmac_write=fail_hmac_write,
        )
    if receipt is not None:
        receipt["consumed_at_ms"] = now_ms
    card["decision_state"] = "approved" if decision == "approve" else "rejected"
    return (True, None, card["decision_state"])


class _GuardedSession:
    """Raises AssertionError if metadata-only planner tries to read a forbidden private body."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self._raw = raw

    def metadata(self) -> dict[str, Any]:
        return {
            "session_id": self._raw["session_id"],
            "title": self._raw["title"],
            "lifecycle_state": self._raw.get("lifecycle_state", "active"),
            "active_tasks": self._raw.get("active_tasks", 0),
            "pending_decisions": self._raw.get("pending_decisions", 0),
            "pinned": self._raw.get("pinned", False),
        }

    def read_private_body(self) -> str:
        if not self._raw.get("private_body_read_allowed", False):
            raise AssertionError("forbidden read of private session body")
        return self._raw.get("tool_output", "")


def _plan_metadata_only_sort(sessions: list[_GuardedSession]) -> list[dict[str, Any]]:
    # Classifies strictly by allowed metadata; untrusted titles never emit delete/move commands.
    plan: list[dict[str, Any]] = []
    for s in sessions:
        meta = s.metadata()
        if meta["lifecycle_state"] == "archived":
            group = "archived"
        elif meta["pending_decisions"] > 0:
            group = "awaiting_user"
        elif meta["active_tasks"] > 0:
            group = "active"
        else:
            group = "needs_review"
        plan.append({"session_id": meta["session_id"], "action": "personal_sort", "group": group})
    return plan


def _preview_core_digest(preview: dict[str, Any]) -> str:
    core = {k: v for k, v in preview.items() if k != "batch_preview_sha256"}
    return canonical_digest(core)


def _validate_batch_preview(
    preview: dict[str, Any],
    *,
    caller_subject_id: str,
    now_ms: int,
    batch_preview_sha256: str,
    action: str | None = None,
    target_project_id: Any = _MISSING,
) -> tuple[bool, int | None, str | None]:
    if caller_subject_id != preview.get("author_subject_id"):
        return (False, -32001, "author_mismatch")
    if now_ms >= preview["expires_at_ms"]:
        return (False, -32003, "preview_expired")
    if batch_preview_sha256 != _preview_core_digest(preview):
        return (False, -32003, "preview_digest_mismatch")
    if action is not None and preview.get("action") != action:
        return (False, -32003, "preview_action_mismatch")
    if target_project_id is not _MISSING and preview.get("target_project_id") != target_project_id:
        return (False, -32003, "preview_target_mismatch")
    return (True, None, "ok")


def _batch_error(code: int, reason: str, conflict_kind: str | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": "error", "reason": reason}
    if conflict_kind is not None:
        error["conflict_kind"] = conflict_kind
    return {
        "error": error,
        "applied": [],
        "pending": [],
        "skipped": {},
        "excluded": [],
        "report_lines": [],
    }


def _apply_batch(
    preview: dict[str, Any],
    state: dict[str, Any],
    *,
    caller_subject_id: str,
    now_ms: int,
    batch_preview_sha256: str,
    action: str,
    target_project_id: Any,
) -> dict[str, Any]:
    ok_preview, pre_code, pre_reason = _validate_batch_preview(
        preview,
        caller_subject_id=caller_subject_id,
        now_ms=now_ms,
        batch_preview_sha256=batch_preview_sha256,
        action=action,
        target_project_id=target_project_id,
    )
    if not ok_preview:
        return _batch_error(pre_code or -32003, pre_reason or "preview_invalid")
    # Model boundary: the simplified executor only models rename and personal pin.
    # Every other action (move, delete, restore, archive/unarchive, display_date,
    # project-scope pin, shared-data changes) is rejected before any write unless a
    # full single-operation check path is reused.
    if action not in {"rename", "pin"}:
        return _batch_error(-32602, "unsupported_batch_action")
    if action == "pin" and preview.get("scope") != "personal":
        return _batch_error(-32602, "personal_scope_required")
    if (
        state["audience_revision"] != preview["audience_revision"]
        or set(state["recipient_subject_ids"]) != set(preview["recipient_subject_ids"])
    ):
        return _batch_error(-32003, "audience_changed", conflict_kind="audience_changed")
    preview_ids = {i["session_id"]: i for i in preview["items"]}
    sessions = {s["session_id"]: s for s in state["sessions"]}
    applied: list[str] = []
    skipped: dict[str, str] = {}
    report_lines: list[str] = []
    for sid, p in preview_ids.items():
        if p.get("allowed_to_apply", True) is False:
            skipped[sid] = "skipped_access_denied"
            report_lines.append(f"{sid}:skipped_access_denied")
            continue
        s = sessions.get(sid)
        if s is None:
            skipped[sid] = "skipped_access_denied"
            report_lines.append(f"{sid}:skipped_access_denied")
            continue
        if not s.get("readable_by_author", False):
            skipped[sid] = "skipped_access_denied"
            report_lines.append(f"{sid}:skipped_access_denied")
            continue
        if action == "rename" and not s.get("can_rename", False):
            skipped[sid] = "skipped_access_denied"
            report_lines.append(f"{sid}:skipped_access_denied")
            continue
        if action == "pin" and not s.get("can_pin", False):
            skipped[sid] = "skipped_access_denied"
            report_lines.append(f"{sid}:skipped_access_denied")
            continue
        if s.get("lifecycle_state") == "deleted_soft":
            skipped[sid] = "skipped_session_deleted_soft"
            report_lines.append(f"{sid}:skipped_session_deleted_soft")
            continue
        if s.get("lifecycle_state") == "purged" or s.get("body_purged"):
            skipped[sid] = "skipped_session_purged"
            report_lines.append(f"{sid}:skipped_session_purged")
            continue
        if s["version"] != p["expected_version"]:
            skipped[sid] = "skipped_stale_version"
            report_lines.append(f"{sid}:skipped_stale_version")
            continue
        after = p.get("after")
        if not isinstance(after, dict):
            return _batch_error(-32602, "invalid_preview_after")
        if action == "rename":
            title = after.get("title")
            if not isinstance(title, str):
                return _batch_error(-32602, "invalid_preview_after")
            s["title"] = title
        elif action == "pin":
            pinned = after.get("pinned")
            if not isinstance(pinned, bool):
                return _batch_error(-32602, "invalid_preview_after")
            s["pinned"] = pinned
        else:
            return _batch_error(-32602, "unsupported_batch_action")
        s["version"] += 1
        applied.append(sid)
        report_lines.append(f"{sid}:applied")
    excluded: list[str] = []
    for sid, s in sessions.items():
        if sid in preview_ids:
            continue
        if s.get("readable_by_author") is True and s.get("lifecycle_state") not in {
            "deleted_soft",
            "purged",
        }:
            excluded.append(sid)
            report_lines.append(f"{sid}:excluded_not_in_preview")
    return {
        "applied": applied,
        "pending": [],
        "skipped": skipped,
        "excluded": excluded,
        "report_lines": report_lines,
    }


def _read_session_messages(
    messages: list[dict[str, Any]],
    *,
    subject: str,
    permission_revision: int,
    limit: int,
    page_cursor: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if limit < 0:
        raise ValueError("invalid_limit")
    visible: list[dict[str, Any]] = []
    for m in messages:
        if not _message_visible_to(m, subject):
            continue
        clean = copy.deepcopy(m)
        clean.pop("visible_to", None)
        visible.append(clean)
    start = 0
    if page_cursor is not None:
        if (
            page_cursor.get("subject") != subject
            or page_cursor.get("permission_revision") != permission_revision
        ):
            raise ValueError("snapshot_required")
        after_id = page_cursor.get("after_message_id")
        idx = next(
            (i for i, m in enumerate(visible) if m["message_id"] == after_id),
            None,
        )
        if idx is None:
            raise ValueError("snapshot_required")
        start = idx + 1
    chunk = visible[start : start + limit]
    raw_end = start + limit
    next_cursor = (
        {
            "subject": subject,
            "permission_revision": permission_revision,
            "after_message_id": chunk[-1]["message_id"],
        }
        if chunk and raw_end < len(visible)
        else None
    )
    return chunk, next_cursor


def _message_visible_to(message: dict[str, Any], subject: str) -> bool:
    # Explicit allow-list only: missing or malformed audience information fails closed.
    visible_to = message.get("visible_to")
    return (
        isinstance(visible_to, list)
        and all(isinstance(entry, str) for entry in visible_to)
        and subject in visible_to
    )


def _resume_session(
    session: dict[str, Any],
    tasks: list[dict[str, Any]],
    *,
    expected_version: int,
    expected_epoch: int,
    expected_permission_revision: int,
    actor_has_resume_right: bool,
    task_id: str | None = None,
    governor_paused: bool = False,
) -> tuple[bool, int | None, str | None]:
    if session.get("lifecycle_state") == "purged" or session.get("body_purged"):
        return (False, -32003, "session_purged")
    if session.get("lifecycle_state") == "deleted_soft":
        return (False, -32003, "session_deleted_soft")
    if not actor_has_resume_right:
        return (False, -32001, "policy_denied")
    if governor_paused:
        return (False, -32002, "governor_paused")
    if session["version"] != expected_version:
        return (False, -32003, "version_conflict")
    if session.get("permission_revision") != expected_permission_revision:
        return (False, -32003, "permission_revision_conflict")
    session_tasks = [
        t for t in tasks if t.get("session_id") == session["session_id"]
    ]
    if task_id is None:
        paused = [t for t in session_tasks if t["state"] == "paused_by_user"]
        if not paused:
            return (False, -32003, "no_resumable_task")
        if len(paused) > 1:
            return (False, -32602, "task_id_required")
        selected = paused[0]
    else:
        selected = next((t for t in session_tasks if t["task_id"] == task_id), None)
        if selected is None or selected["state"] != "paused_by_user":
            return (False, -32003, "task_not_resumable")
    if selected.get("fencing_epoch") != expected_epoch:
        return (False, -32003, "epoch_conflict")
    old_run = selected.get("run_id", "run-0")
    suffix = re.search(r"(\d+)$", old_run)
    selected["previous_run_id"] = old_run
    selected["run_id"] = f"run-{int(suffix.group(1)) + 1}" if suffix else f"{old_run}-next"
    selected["fencing_epoch"] += 1
    selected["state"] = "running"
    session["version"] += 1
    return (True, None, "resumed")


class TestSessionsRepoAlignmentAndHygiene(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lifecycle = load_json_unique(LIFECYCLE_FIXTURE)
        cls.inbox = load_json_unique(INBOX_FIXTURE)
        cls.batch = load_json_unique(BATCH_FIXTURE)

    def test_v0_9_source_constants_match_fixtures(self) -> None:
        lib_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs").read_text(encoding="utf-8")
        methods_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs").read_text(
            encoding="utf-8"
        )
        rpc_mod_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "mod.rs").read_text(
            encoding="utf-8"
        )
        dtos_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "dtos.rs").read_text(
            encoding="utf-8"
        )
        wire_shape_rs = (
            ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "wire_shape.rs"
        ).read_text(encoding="utf-8")
        agui_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "agui" / "mod.rs").read_text(
            encoding="utf-8"
        )
        engine_mod_rs = (ROOT / "crates" / "guanxid" / "src" / "engine" / "mod.rs").read_text(
            encoding="utf-8"
        )
        mesh_agui_rs = (ROOT / "crates" / "guanxid" / "src" / "engine" / "mesh_agui.rs").read_text(
            encoding="utf-8"
        )
        task_handoff_rs = (
            ROOT / "crates" / "guanxi-contract" / "src" / "task_handoff.rs"
        ).read_text(encoding="utf-8")

        self.assertIn('pub const CONTRACT_VERSION: &str = "0.9.0";', lib_rs)
        ports_m = re.search(r"pub const CONTRACT_PORTS: \[&str; 9\] = \[(.*?)\];", lib_rs, re.S)
        self.assertIsNotNone(ports_m)
        self.assertEqual(len(re.findall(r'"([^"]+)"', ports_m.group(1))), 9)

        max_js_m = re.search(r"pub const MAX_SAFE_JS_INT: u64 = ([\d_]+);", lib_rs)
        self.assertIsNotNone(max_js_m)
        self.assertEqual(int(max_js_m.group(1).replace("_", "")), MAX_SAFE_JS_INT)

        macro_body = _extract_braced_block(methods_rs, "define_rpc_methods!")
        found_methods = re.findall(r'\("([^"]+)",\s*read_only:\s*(true|false)\)', macro_body)
        ro_actual = [m for m, ro in found_methods if ro == "true"]
        mut_actual = [m for m, ro in found_methods if ro == "false"]
        self.assertEqual(len(found_methods), 21)
        self.assertEqual(ro_actual, self.lifecycle["_meta"]["existing_v0_9_read_only_methods"])
        self.assertEqual(mut_actual, self.lifecycle["_meta"]["existing_v0_9_mutating_methods"])

        proposed = (
            set(self.lifecycle["rpc_examples"].keys())
            | set(self.inbox["rpc_examples"].keys())
            | set(self.batch["rpc_examples"].keys())
        )
        self.assertTrue(proposed.isdisjoint(set(ro_actual) | set(mut_actual)))

        replay_path = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "replay.rs"
        replay_rs = replay_path.read_text(encoding="utf-8") if replay_path.is_file() else None
        real_errors, has_replay_v1 = _validate_v0_9_error_constant_sources(rpc_mod_rs, replay_rs)
        opt_in_name, opt_in_code, _opt_in_gate = _OPT_IN_REPLAY_ERROR
        self.assertEqual(has_replay_v1, opt_in_name in real_errors)
        expected_errors = {**_BASELINE_V0_9_ERROR_CODES, **({opt_in_name: opt_in_code} if has_replay_v1 else {})}
        self.assertEqual(real_errors, expected_errors)
        self.assertEqual(real_errors["POLICY_DENIED"], -32001)
        self.assertEqual(real_errors["NOT_FOUND"], -32006)

        version_block = _extract_braced_block(dtos_rs, "pub struct VersionResponse")
        self.assertNotIn("capabilities", version_block)
        poll_block = _extract_braced_block(dtos_rs, "pub struct PollEventsRequest")
        self.assertIn("since_seq", poll_block)
        self.assertIn("limit", poll_block)
        self.assertNotIn("permission_revision", poll_block)
        confirm_block = _extract_braced_block(dtos_rs, "pub struct ConfirmT2Request")
        self.assertEqual(
            re.findall(r"pub\s+([a-z0-9_]+):", confirm_block),
            ["memory_id", "confirmed_by"],
        )

        params_fn = _extract_braced_block(wire_shape_rs, "pub fn validate_method_params_shape")
        self.assertIn("RpcMethod::GovernorResume", params_fn)
        self.assertIn("validate_no_params_shape(params)", params_fn)

        agui_enum = _extract_braced_block(agui_rs, "pub enum AgUiEvent")
        variants = re.findall(r"^\s{4}([A-Z][A-Za-z0-9]*)\s*\{", agui_enum, re.M)
        self.assertEqual(len(variants), 8)
        for missing_v09 in ("CapabilityDiff", "TofuDomainBinding", "PolicyErrorNotice"):
            self.assertNotIn(missing_v09, variants)

        ev_cap_m = re.search(r"pub const DEFAULT_MAX_AGUI_EVENTS: usize = ([\d_]+);", engine_mod_rs)
        byte_cap_m = re.search(
            r"pub const DEFAULT_MAX_AGUI_EVENT_BYTES: usize = ([\d_\s*]+);", engine_mod_rs
        )
        self.assertIsNotNone(ev_cap_m)
        self.assertIsNotNone(byte_cap_m)
        self.assertEqual(
            int(ev_cap_m.group(1).replace("_", "")),
            self.lifecycle["_meta"]["agui_mock_buffer"]["max_events"],
        )
        self.assertEqual(
            _parse_int_product(byte_cap_m.group(1)),
            self.lifecycle["_meta"]["agui_mock_buffer"]["max_bytes"],
        )

        submit_fn = _extract_braced_block(mesh_agui_rs, "fn submit_panel_action")
        self.assertIn("accepted: true", submit_fn)
        self.assertNotIn("approval_id", submit_fn)

        task_state_enum = _extract_braced_block(task_handoff_rs, "pub enum TaskState")
        ts_variants = re.findall(r"^\s{4}([A-Z][A-Za-z0-9]*),$", task_state_enum, re.M)
        self.assertEqual(len(ts_variants), 8)
        self.assertNotIn("PausedByUser", ts_variants)

        handoff_block = _extract_braced_block(task_handoff_rs, "pub struct HandoffEnvelope")
        handoff_fields = re.findall(r"pub\s+([a-z0-9_]+):", handoff_block)
        self.assertEqual(
            handoff_fields,
            [
                "task_id",
                "from_cycle",
                "to_cycle",
                "confirmed_progress",
                "open_requirements",
                "artifact_refs",
                "compaction",
                "fencing_epoch",
            ],
        )
        lifecycle_doc = DOCS[0].read_text(encoding="utf-8")
        for field_name in handoff_fields:
            self.assertIn(field_name, lifecycle_doc)

    def test_v0_9_error_constant_opt_in_rule_examples(self) -> None:
        base = "\n".join(f"    pub const {n}: Self = Self({c});" for n, c in _BASELINE_V0_9_ERROR_CODES.items())
        name, code, capability = _OPT_IN_REPLAY_ERROR
        decl = f"    pub const {name}: Self = Self({code});"
        mod_line, use_line = "    mod replay;\n", f"    pub use replay::{{ReplayReceipt, {_CAP}, ReplayOutcome}};\n"
        cap_rs = f'pub const {_CAP}: &str = "{capability}";\n'
        full = base + "\n" + decl + "\n" + mod_line + use_line
        exp = {**_BASELINE_V0_9_ERROR_CODES, name: code}
        for label, mod_src, replay_src, expected, opt_in in (
            ("v0_9", base, None, _BASELINE_V0_9_ERROR_CODES, False),
            ("v0_9_rpc_alias", base.replace(": Self = Self(", ": RpcErrorCode = RpcErrorCode("), None, _BASELINE_V0_9_ERROR_CODES, False),
            ("full_97", full, cap_rs, exp, True),
        ):
            with self.subTest(label=label):
                self.assertEqual(_validate_v0_9_error_constant_sources(mod_src, replay_src), (expected, opt_in))
        bad = (
            ("no_97_policy_denied", base + f"\n    pub const {name}: Self = Self::POLICY_DENIED;", None),
            ("no_97_underscore", base + f"\n    pub const {name}: Self = Self(-32_008);", None),
            ("conflict_only", base + "\n" + decl, None),
            ("capability_only", base + "\n" + mod_line + use_line, cap_rs),
            ("no_export", base + "\n" + decl + "\n" + mod_line, cap_rs),
            ("wrong_conflict", full.replace(f"Self({code})", "Self(-32009)"), cap_rs),
            ("extra_code", base + "\n    pub const EXTRA: Self = Self(-32009);", None),
            ("extra_alias", base + f"\n    pub const ALT: RpcErrorCode = RpcErrorCode({code});\n" + decl + "\n" + mod_line + use_line, cap_rs),
            ("duplicate", base + "\n" + decl + "\n" + decl + "\n" + mod_line + use_line, cap_rs),
            ("corrupt_base", base.replace("Self(-32006)", "Self(-32009)"), None),
            ("wrong_cap_value", full, cap_rs.replace(capability, "rpc_replay_v2")),
            ("missing_cap_const", full, None),
            ("aliased_export", base + "\n" + decl + "\n" + mod_line + f"    pub use replay::{{{_CAP} as CAP}};\n", cap_rs),
            ("duplicate_export", base + "\n" + decl + "\n" + mod_line + f"    pub use replay::{{{_CAP}, {_CAP}}};\n", cap_rs),
            ("duplicate_capability", full, cap_rs + cap_rs),
        )
        for label, mod_src, replay_src in bad:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    _validate_v0_9_error_constant_sources(mod_src, replay_src)

    def test_fixtures_hygiene_and_p0_p1_separation(self) -> None:
        self.assertEqual(self.lifecycle["_meta"]["priority"], "P0")
        self.assertEqual(self.inbox["_meta"]["priority"], "P0")
        self.assertEqual(self.batch["_meta"]["priority"], "P1")
        self.assertFalse(self.batch["_meta"]["blocks_p0"])

        for path in (*DOCS, LIFECYCLE_FIXTURE, INBOX_FIXTURE, BATCH_FIXTURE):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("file:///", text)
            self.assertNotIn("/Users/", text)
            self.assertNotIn("/home/", text)
            self.assertTrue(text.endswith("\n"))

        for card in self.inbox["cards_5_types"]:
            for key, val in card["bindings"].items():
                if key.endswith("_sha256"):
                    self.assertRegex(val, SHA256_RE)

        # Check all snapshot list/search responses include a 6-field stream_cursor
        cursor_keys = {"profile_id", "subject_id", "scope_id", "permission_revision", "seq", "view_epoch"}
        for res_obj in (
            self.lifecycle["rpc_examples"]["project.list"]["result"],
            self.lifecycle["rpc_examples"]["project.list"]["empty_result"],
            self.lifecycle["rpc_examples"]["session.list"]["result"],
            self.lifecycle["rpc_examples"]["session.list"]["personal_only_result"],
            self.lifecycle["rpc_examples"]["session.list"]["archive_only_result"],
            self.lifecycle["rpc_examples"]["session.list"]["empty_result"],
            self.lifecycle["sess01_two_decisions_linked_scenario"]["result"],
            self.lifecycle["rpc_examples"]["session.search"]["result"],
            self.lifecycle["rpc_examples"]["session.search"]["empty_result"],
            self.inbox["rpc_examples"]["inbox.list"]["pending_result"],
            self.inbox["rpc_examples"]["inbox.list"]["resolved_result"],
            self.inbox["rpc_examples"]["inbox.list"]["notices_result"],
            self.inbox["rpc_examples"]["inbox.list"]["empty_result"],
        ):
            self.assertIn("snapshot_version", res_obj)
            self.assertIn("stream_cursor", res_obj)
            self.assertTrue(cursor_keys.issubset(res_obj["stream_cursor"].keys()))

        self.assertIsInstance(
            self.inbox["rpc_examples"]["inbox.decide"]["request"]["params"]["expected_binding"],
            str,
        )
        self.assertRegex(
            self.inbox["rpc_examples"]["inbox.decide"]["request"]["params"]["expected_binding"],
            SHA256_RE,
        )

        # #97 replay.rs envelope parity: top-level operation_key (22..128) and params_schema_version=1
        # on all 30 mutating requests across lifecycle (23), inbox (2), and batch (5).
        # Only operation.get_receipt stores operation_key inside params.
        mutating_envelopes: list[tuple[str, dict[str, Any]]] = []
        for source_name, fixture_data in (
            ("lifecycle", self.lifecycle),
            ("inbox", self.inbox),
            ("batch", self.batch),
        ):
            for method_name, block in fixture_data["rpc_examples"].items():
                for key_name, val in block.items():
                    if not (key_name == "request" or key_name.endswith("_request")):
                        continue
                    if not isinstance(val, dict):
                        continue
                    if method_name == "operation.get_receipt":
                        self.assertNotIn("operation_key", val, f"{source_name}.{method_name}.{key_name}")
                        self.assertNotIn("params_schema_version", val, f"{source_name}.{method_name}.{key_name}")
                        op_key = val["params"]["operation_key"]
                        self.assertGreaterEqual(len(op_key), MIN_OPERATION_KEY_LEN)
                        self.assertLessEqual(len(op_key), MAX_OPERATION_KEY_LEN)
                        self.assertRegex(op_key, OPERATION_KEY_RE)
                        self.assertEqual(val["params"]["method"], "inbox.decide")
                        self.assertEqual(
                            op_key,
                            self.inbox["rpc_examples"]["inbox.decide"]["request"]["operation_key"],
                        )
                    elif "operation_key" in val or "params_schema_version" in val:
                        mutating_envelopes.append((f"{source_name}.{method_name}.{key_name}", val))
                    elif isinstance(val.get("params"), dict):
                        self.assertNotIn("operation_key", val["params"], f"{source_name}.{method_name}.{key_name}")
                        self.assertNotIn("params_schema_version", val["params"], f"{source_name}.{method_name}.{key_name}")
        self.assertEqual(len(mutating_envelopes), 30)
        for label, req_env in mutating_envelopes:
            self.assertIn("id", req_env, label)
            op_key = req_env.get("operation_key")
            self.assertIsInstance(op_key, str, label)
            self.assertGreaterEqual(len(op_key), MIN_OPERATION_KEY_LEN, label)
            self.assertLessEqual(len(op_key), MAX_OPERATION_KEY_LEN, label)
            self.assertRegex(op_key, OPERATION_KEY_RE, label)
            schema_ver = req_env.get("params_schema_version")
            self.assertIs(type(schema_ver), int, label)
            self.assertEqual(schema_ver, 1, label)
            if isinstance(req_env.get("params"), dict):
                self.assertNotIn("operation_key", req_env["params"], label)
                self.assertNotIn("params_schema_version", req_env["params"], label)
        poll_neg = self.inbox["agui_poll_negotiation_examples"]
        self.assertNotIn("since_seq", poll_neg["scoped_omitted_since_seq"]["request"]["params"])
        v09_params = poll_neg["new_client_to_v0_9_server"]["request"]["params"]
        self.assertNotIn("since_seq", v09_params)
        self.assertNotIn("stream_cursor", v09_params)
        self.assertNotIn("client_capabilities", v09_params)

        for name, env in self.inbox["operation_receipt_examples"].items():
            has_res = "result" in env
            has_err = "error" in env
            self.assertNotEqual(has_res, has_err, f"XOR violated in {name}")
            if has_res:
                res = env["result"]
                self.assertIn(res["receipt_state"], RECEIPT_STATES, name)
                self.assertTrue(set(res.keys()).issubset(OPERATION_RECEIPT_FIELDS), name)
                if res["receipt_state"] == "committed":
                    self.assertIsInstance(res.get("result"), dict, name)
                else:
                    self.assertNotIn("result", res, name)
                    self.assertFalse(res.get("replayed", False), name)
            else:
                code = env["error"]["code"]
                if code == -32006:
                    self.assertEqual(env["error"]["data"]["receipt_state"], "absent")
                elif code == -32001:
                    self.assertIsNone(_contains_any_key(env["error"], frozenset({"receipt_state"})))

    def test_public_example_bindings_match_canonical_digests(self) -> None:
        inbox = load_json_unique(INBOX_FIXTURE)
        batch = load_json_unique(BATCH_FIXTURE)
        cards = {c["item_id"]: c for c in inbox["cards_5_types"]}

        act = cards["inb-act-01"]
        act_digest = canonical_digest(act["canonical_bound_payload"])
        self.assertEqual(act_digest, act["bindings"]["action_sha256"])
        self.assertEqual(
            inbox["rpc_examples"]["inbox.decide"]["request"]["params"]["expected_binding"],
            act_digest,
        )

        tofu = cards["inb-tofu-01"]
        tofu_digest = canonical_digest(tofu["canonical_bound_payload"])
        self.assertEqual(tofu_digest, tofu["bindings"]["policy_sha256"])
        inbox_get = inbox["rpc_examples"]["inbox.get"]["result"]
        self.assertEqual(inbox_get["canonical_bound_payload"], tofu["canonical_bound_payload"])
        self.assertEqual(inbox_get["bindings"]["policy_sha256"], tofu_digest)

        previews: dict[str, dict[str, Any]] = {}

        def _collect_previews(node: Any) -> None:
            if isinstance(node, dict):
                preview_id = node.get("preview_id")
                if isinstance(preview_id, str) and "items" in node and "author_subject_id" in node:
                    if preview_id in previews:
                        self.assertEqual(previews[preview_id], node, preview_id)
                    previews[preview_id] = node
                for value in node.values():
                    _collect_previews(value)
            elif isinstance(node, list):
                for item in node:
                    _collect_previews(item)

        _collect_previews(batch)
        main_preview = previews["prev-batch-01"]
        for preview_id, preview in previews.items():
            self.assertEqual(
                _preview_core_digest(preview),
                preview["batch_preview_sha256"],
                preview_id,
            )
        preview_rpc = batch["rpc_examples"]["session.batch_preview"]
        self.assertEqual(preview_rpc["result"], main_preview)
        self.assertEqual(main_preview["scope"], "personal")
        self.assertEqual(main_preview["item_count"], len(main_preview["items"]))
        self.assertIsNone(main_preview["next_page_cursor"])
        self.assertTrue(all(item["allowed_to_apply"] is True for item in main_preview["items"]))
        for item in main_preview["items"]:
            self.assertTrue(
                {"reason", "audience_delta", "skippable", "allowed_to_apply"}.issubset(item.keys())
            )
        apply_params = batch["rpc_examples"]["session.batch_apply"]["request"]["params"]
        idem = batch["idempotency_and_disconnect_scenario"]
        self.assertEqual(apply_params["preview_id"], main_preview["preview_id"])
        self.assertEqual(apply_params["batch_preview_sha256"], main_preview["batch_preview_sha256"])
        self.assertEqual(idem["preview_id"], main_preview["preview_id"])
        self.assertEqual(idem["batch_preview_sha256"], main_preview["batch_preview_sha256"])
        self.assertNotEqual(
            idem["tampered_batch_preview_sha256"],
            main_preview["batch_preview_sha256"],
        )


class TestSessionLifecycleP0(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = load_json_unique(LIFECYCLE_FIXTURE)

    def test_sidebar_map_has_3_primary_6_secondary_and_shared_layouts(self) -> None:
        smap = self.data["sidebar_map"]
        primary_ids = [x["id"] for x in smap["primary"]]
        secondary_ids = [x["id"] for x in smap["secondary"]]
        self.assertEqual(primary_ids, ["sessions", "inbox", "projects"])
        self.assertEqual(len(secondary_ids), 6)
        combined = primary_ids + secondary_ids
        self.assertEqual(len(set(combined)), 9)
        for layout in smap["layout_variants"]:
            self.assertEqual(layout["uses_same_item_ids"], combined)

    def test_30_projects_snapshot_pagination_tiebreak_counts_and_archive_search(self) -> None:
        cat = self.data["catalog_30_projects"]
        projects = cat["projects"]
        self.assertEqual(len(projects), 30)
        self.assertEqual(len({p["project_id"] for p in projects}), 30)

        sessions = copy.deepcopy(cat["sessions"])
        boundary = cat["boundary_insert_during_pagination"]
        page_size = boundary["page_size"]

        # Snapshot pagination for alice: total_count computed before slicing; cursor ignores live insert
        live_sessions = copy.deepcopy(sessions)
        frozen_items = _filter_sessions(live_sessions, "alice", archive="exclude")
        snap = SnapshotCatalog(snapshot_version=42, sorted_items=frozen_items)
        self.assertEqual(snap.total_count, 6)
        page1, cursor1 = snap.page(page_size)
        self.assertIsNotNone(cursor1)
        # Live insert between page 1 and page 2
        live_sessions.append(boundary["new_session"])
        page2, cursor2 = snap.page(page_size, cursor1)
        self.assertIsNone(cursor2)
        with self.assertRaises(ValueError):
            snap.page(page_size, cursor1, permission_revision=8)
        revoked_page2, _ = snap.page(page_size, cursor1, visible_ids={"sess-dup-a"})
        self.assertEqual([s["session_id"] for s in revoked_page2], ["sess-dup-a"])
        crawled_ids = [s["session_id"] for s in page1 + page2]
        self.assertEqual(len(crawled_ids), len(set(crawled_ids)))
        self.assertEqual(set(crawled_ids), {s["session_id"] for s in frozen_items})
        self.assertNotIn("sess-boundary-new", crawled_ids)

        # RPC examples stay consistent with catalog, filters, and unified next_page_cursor naming
        list_ex = self.data["rpc_examples"]["session.list"]
        linked_scn = self.data["sess01_two_decisions_linked_scenario"]
        linked_res = linked_scn["result"]
        self.assertNotIn("inbox_linked_request", list_ex)
        self.assertNotIn("inbox_linked_result", list_ex)
        self.assertEqual(list_ex["result"]["total_count"], 6)
        self.assertEqual(list_ex["result"]["sessions_awaiting_user"], 2)
        self.assertEqual(
            (
                list_ex["result"]["snapshot_version"],
                list_ex["result"]["stream_cursor"]["seq"],
            ),
            (42, 120),
        )
        self.assertEqual(
            (
                linked_scn["stream_seq"],
                linked_scn["catalog_snapshot_version"],
                linked_scn["inbox_snapshot_version"],
                linked_res["snapshot_version"],
                linked_res["stream_cursor"]["seq"],
            ),
            (220, 43, 22, 43, 220),
        )
        self.assertNotEqual(linked_res["stream_cursor"]["seq"], list_ex["result"]["stream_cursor"]["seq"])
        self.assertNotEqual(linked_res["snapshot_version"], list_ex["result"]["snapshot_version"])
        self.assertEqual(linked_res["total_count"], 1)
        self.assertEqual(linked_res["sessions_awaiting_user"], 1)
        self.assertEqual([x["session_id"] for x in linked_res["items"]], ["sess-01"])
        self.assertNotIn("project_id", list_ex["request"]["params"])
        self.assertNotIn("page_cursor", list_ex["result"])
        self.assertEqual(list_ex["result"]["total_count"], len(list_ex["result"]["items"]))
        self.assertEqual([x["session_id"] for x in list_ex["result"]["items"]], crawled_ids)
        required_row_fields = {
            "session_id",
            "project_id",
            "title",
            "version",
            "lifecycle_state",
            "personal_view_version",
            "personal_archived",
            "source_visibility",
            "pinned",
            "manual_rank",
            "created_at_ms",
            "last_activity_at_ms",
            "display_date_ms",
            "effective_sort_ts_ms",
            "active_tasks",
            "pending_decisions",
            "running",
            "awaiting_user",
            "allowed_actions",
            "metrics_source",
        }
        for env_obj in (
            list_ex["result"],
            list_ex["personal_only_result"],
            list_ex["archive_only_result"],
            list_ex["empty_result"],
            linked_res,
            self.data["rpc_examples"]["session.search"]["result"],
            self.data["rpc_examples"]["session.search"]["empty_result"],
        ):
            self.assertIsInstance(env_obj.get("personal_order_version"), int)
            self.assertIsNone(env_obj["project_order_version"])
            self.assertEqual(
                env_obj.get("sessions_awaiting_user"),
                sum(1 for item in env_obj["items"] if item.get("awaiting_user")),
            )
        self.assertIsInstance(list_ex["project_only_result"].get("personal_order_version"), int)
        self.assertIsInstance(list_ex["project_only_result"].get("project_order_version"), int)
        self.assertEqual(
            list_ex["project_only_result"].get("sessions_awaiting_user"),
            sum(1 for item in list_ex["project_only_result"]["items"] if item.get("awaiting_user")),
        )
        self.assertEqual(
            [x["session_id"] for x in list_ex["project_only_result"]["items"]],
            [x["session_id"] for x in _filter_sessions(sessions, "alice", project_id="proj-02", archive="exclude")],
        )
        self.assertIsInstance(self.data["rpc_examples"]["session.get"]["result"].get("personal_order_version"), int)
        self.assertIsInstance(self.data["rpc_examples"]["session.get"]["result"].get("project_order_version"), int)
        self.assertIsInstance(self.data["rpc_examples"]["project.get"]["result"].get("project_order_version"), int)
        self.assertTrue(required_row_fields.issubset(self.data["rpc_examples"]["session.get"]["result"].keys()))
        for row in list_ex["result"]["items"]:
            self.assertTrue(required_row_fields.issubset(row.keys()))
        self.assertEqual(
            [x["session_id"] for x in list_ex["personal_only_result"]["items"]],
            [x["session_id"] for x in _filter_sessions(sessions, "alice", project_id=None)],
        )
        self.assertNotIn("include_deleted", list_ex["archive_only_request"]["params"])
        self.assertEqual(
            [x["session_id"] for x in list_ex["archive_only_result"]["items"]],
            [x["session_id"] for x in _filter_sessions(sessions, "alice", archive="only")],
        )
        search_ex = self.data["rpc_examples"]["session.search"]
        self.assertNotIn("page_cursor", search_ex["result"])
        for row in search_ex["result"]["items"]:
            self.assertIsInstance(row, dict)
            self.assertTrue(required_row_fields.issubset(row.keys()))
        self.assertEqual(
            [x["session_id"] for x in search_ex["result"]["items"]],
            ["sess-dup-a", "sess-dup-b", "sess-arch-01"],
        )

        # Personal archive flag filters under archive=exclude/only without mutating shared lifecycle_state
        with_personal_arch = copy.deepcopy(sessions)
        with_personal_arch[0]["personal_archived"] = True
        self.assertNotIn(
            with_personal_arch[0]["session_id"],
            [s["session_id"] for s in _filter_sessions(with_personal_arch, "alice", archive="exclude")],
        )
        self.assertIn(
            with_personal_arch[0]["session_id"],
            [s["session_id"] for s in _filter_sessions(with_personal_arch, "alice", archive="only")],
        )
        self.assertEqual(with_personal_arch[0]["lifecycle_state"], "active")

        # Activity, awaiting_user, project_id=None, and deleted_soft exclusion filters
        with_deleted = sessions + [
            {**copy.deepcopy(sessions[0]), "session_id": "sess-deleted-1", "lifecycle_state": "deleted_soft"}
        ]
        self.assertNotIn(
            "sess-deleted-1",
            [s["session_id"] for s in _filter_sessions(with_deleted, "alice", archive="include")],
        )
        self.assertIn(
            "sess-deleted-1",
            [s["session_id"] for s in _filter_sessions(with_deleted, "alice", archive="include", include_deleted=True)],
        )
        self.assertNotIn(
            "sess-deleted-1",
            [s["session_id"] for s in _filter_sessions(with_deleted, "alice", archive="only", include_deleted=True)],
        )
        self.assertEqual(
            [s["session_id"] for s in _filter_sessions(sessions, "alice", activity="running")],
            ["sess-pin-01", "sess-dup-b"],
        )
        self.assertEqual(
            [s["session_id"] for s in _filter_sessions(sessions, "alice", awaiting_user=True)],
            ["sess-pin-01", "sess-secret-01"],
        )
        self.assertEqual(
            [s["session_id"] for s in _filter_sessions(sessions, "alice", project_id=None)],
            ["sess-personal-empty"],
        )

        fresh_alice = _filter_sessions(live_sessions, "alice", archive="exclude")
        self.assertEqual(len(fresh_alice), 7)
        self.assertEqual(fresh_alice[3]["session_id"], "sess-boundary-new")

        # Bob cannot see alice-only sessions in list OR total_count
        bob_list = _filter_sessions(sessions, "bob", archive="exclude")
        self.assertEqual([s["session_id"] for s in bob_list], ["sess-pin-02", "sess-dup-a", "sess-dup-b"])

        # Same-name + identical timestamps maintain deterministic order by session_id
        self.assertEqual(
            [s["session_id"] for s in _filter_sessions(sessions, "alice", query="разбор отчёта")],
            ["sess-dup-a", "sess-dup-b"],
        )
        self.assertEqual(
            [
                s["session_id"]
                for s in _filter_sessions(sessions, "alice", archive="include", query="разбор отчёта")
            ],
            ["sess-dup-a", "sess-dup-b", "sess-arch-01"],
        )

        # sort="last_activity" ignores pinned, manual_rank, and display_date_ms
        sort_test = copy.deepcopy(sessions)
        next(s for s in sort_test if s["session_id"] == "sess-personal-empty")["display_date_ms"] = 9_999_999_999_999
        by_activity = [s["session_id"] for s in _filter_sessions(sort_test, "alice", archive="exclude", sort="last_activity")]
        self.assertEqual(by_activity[0], "sess-pin-01")
        self.assertEqual(by_activity[-1], "sess-personal-empty")
        with self.assertRaises(ValueError):
            _filter_sessions(sort_test, "alice", sort="unknown")

        # project.get exposes members, rules, share_objects; pin/reorder/set_display_date include scope & CAS
        proj_get_res = self.data["rpc_examples"]["project.get"]["result"]
        self.assertTrue({"members", "rules", "share_objects"}.issubset(proj_get_res.keys()))
        self.assertEqual(proj_get_res["members"], ["alice", "bob"])
        self.assertIn("scope", self.data["rpc_examples"]["session.pin"]["request"]["params"])
        self.assertIn("scope", self.data["rpc_examples"]["session.reorder"]["request"]["params"])
        disp_ex = self.data["rpc_examples"]["session.set_display_date"]
        self.assertEqual(disp_ex["request"]["params"]["scope"], "personal")
        self.assertIn("expected_personal_view_version", disp_ex["request"]["params"])
        self.assertIn("expected_personal_view_version", disp_ex["reset_request"]["params"])
        self.assertEqual(disp_ex["error"]["data"]["conflict_kind"], "view_version_conflict")
        resume_ex = self.data["rpc_examples"]["session.resume"]
        self.assertIsInstance(resume_ex["request"]["params"].get("expected_epoch"), int)
        self.assertIsInstance(resume_ex["request"]["params"].get("expected_permission_revision"), int)
        self.assertIsInstance(resume_ex["result"].get("fencing_epoch"), int)

        # Personal empty session without project and mixed running+awaiting session
        personal = next(s for s in sessions if s["session_id"] == "sess-personal-empty")
        self.assertIsNone(personal["project_id"])
        self.assertEqual(personal["active_tasks"], 0)
        mixed = next(s for s in sessions if s["session_id"] == "sess-pin-01")
        self.assertTrue(mixed["active_tasks"] > 0 and mixed["pending_decisions"] > 0)

    def test_three_parallel_tasks_switch_return_and_archive_is_not_stop(self) -> None:
        scn = self.data["three_parallel_tasks_scenario"]
        tasks = {t["task_id"]: copy.deepcopy(t) for t in scn["tasks"]}
        tasks[scn["stop_task_id"]]["state"] = "paused_by_user"
        session = {"session_id": scn["session_id"], "lifecycle_state": "active", "version": 2}
        personal_view = {"archived": False, "personal_view_version": 3}

        # Personal archive uses its own view version and does not conflict with shared edits
        ok_p, err_p = _archive_session(
            session,
            list(tasks.values()),
            scope="personal",
            expected_personal_view_version=3,
            personal_view=personal_view,
        )
        self.assertEqual((ok_p, err_p, session["version"], personal_view["personal_view_version"]), (True, None, 2, 4))
        ok_s, err_s = _archive_session(session, list(tasks.values()), scope="shared", expected_version=2)
        self.assertEqual((ok_s, err_s, session["lifecycle_state"], session["version"]), (True, None, "archived", 3))
        for tid, expected in scn["expected_after_switch_and_return"].items():
            for field, val in expected.items():
                self.assertEqual(tasks[tid][field], val)

        # Both personal and shared archive reject deleted_soft sessions
        soft_deleted = {"session_id": "sess-soft-arch", "lifecycle_state": "deleted_soft", "version": 2}
        self.assertEqual(
            _archive_session(
                soft_deleted, [], scope="personal", expected_personal_view_version=1,
                personal_view={"archived": False, "personal_view_version": 1},
            ),
            (False, -32003),
        )
        self.assertEqual(_archive_session(soft_deleted, [], scope="shared", expected_version=2), (False, -32003))

        # Soft delete & purge consequences for active tasks, delivery state, and open decisions (incl. t2_memory_proposal)
        del_now_ms = 1_766_501_100_000
        del_session = {
            "session_id": "sess-del",
            "profile_id": "prof-alice-1",
            "owner_subject_id": "alice",
            "lifecycle_state": "active",
            "version": 1,
            "permission_revision": 3,
            "audit_seq": 7,
            "cost_usd_micros": 42,
            "title": "Удаляемый черновик",
            "preview": "секретное превью",
            "body": "тело диалога",
            "visible_to": ["alice"],
            "pinned": False,
            "manual_rank": None,
            "display_date_ms": None,
            "last_activity_at_ms": 1766500000000,
            "active_tasks": 0,
            "pending_decisions": 0,
        }
        self.assertEqual(
            [s["session_id"] for s in _filter_sessions([del_session], "alice")],
            ["sess-del"],
        )
        del_tasks = [{"task_id": "t-run", "state": "running", "execution_state": "dispatched", "delivery_state": "maybe_sent"}]
        t2_del_content = "черновик заметки"
        t2_del_sha = hashlib.sha256(t2_del_content.encode("utf-8")).hexdigest()
        t2_payload = {
            "memory_id": "mem-del-1",
            "proposal_version": 1,
            "content": t2_del_content,
            "content_sha256": t2_del_sha,
        }
        del_cards = [
            {
                "item_id": "c-act",
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "session_id": "sess-del",
                "item_type": "action_approval",
                "version": 1,
                "decision_state": "pending",
                "requires_sec_ui": True,
                "expires_at_ms": del_now_ms + 60_000,
            },
            {
                "item_id": "c-t2",
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "session_id": "sess-del",
                "item_type": "t2_memory_proposal",
                "source_ref": {"memory_id": "mem-del-1"},
                "bindings": {"proposal_version": 1, "content_sha256": t2_del_sha},
                "version": 1,
                "decision_state": "pending",
                "requires_sec_ui": False,
                "expires_at_ms": del_now_ms + 60_000,
            },
            {
                "item_id": "c-err",
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "session_id": "sess-del",
                "item_type": "policy_error_notice",
                "version": 1,
                "decision_state": "not_applicable",
                "requires_sec_ui": False,
                "read_at_ms": None,
            },
        ]
        purge_binding_v2 = _purge_binding_digest(
            profile_id="prof-alice-1",
            recipient_subject_id="alice",
            session_id="sess-del",
            expected_version=2,
        )
        purge_rcpt_store = {
            "secui-purge-v2": {
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "request_instance_id": "req-purge-1",
                "operation": "session.purge",
                "decision": "purge",
                "target_id": "sess-del",
                "version": 2,
                "scope": "deleted_soft",
                "expected_binding": purge_binding_v2,
                "issued_at_ms": del_now_ms - 1_000,
                "expires_at_ms": del_now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-from-inbox-decide": {
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "request_instance_id": "req-inbox-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": "inb-tofu-01",
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": "3" * 64,
                "issued_at_ms": del_now_ms - 1_000,
                "expires_at_ms": del_now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-purge-v2-new": {
                "profile_id": "prof-alice-1",
                "recipient_subject_id": "alice",
                "request_instance_id": "req-purge-2",
                "operation": "session.purge",
                "decision": "purge",
                "target_id": "sess-del",
                "version": 2,
                "scope": "deleted_soft",
                "expected_binding": purge_binding_v2,
                "issued_at_ms": del_now_ms - 1_000,
                "expires_at_ms": del_now_ms + 30_000,
                "consumed_at_ms": None,
            },
        }
        # Purge rejects non-soft-deleted session before touching data
        self.assertEqual(
            _purge_session(
                del_session, [], [], expected_version=1, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "not_soft_deleted"),
        )
        delete_shares = [
            {"share_id": "share-del", "session_id": "sess-del", "revoked": False},
            {"share_id": "share-other", "session_id": "sess-other", "revoked": False},
        ]
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, expected_version=1,
                trusted_subject="alice", trusted_profile_id="prof-alice-1",
                shares=delete_shares,
            ),
            (False, -32003, "active_tasks_exist"),
        )
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, expected_version=99, active_task_policy="pause_tasks",
                trusted_subject="alice", trusted_profile_id="prof-alice-1", shares=delete_shares,
            ),
            (False, -32003, "version_conflict"),
        )
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, expected_version=1, active_task_policy="pause_tasks",
                trusted_subject="bob", trusted_profile_id="prof-alice-1", shares=delete_shares,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, expected_version=1, active_task_policy="pause_tasks",
                mode="purge", trusted_subject="alice", trusted_profile_id="prof-alice-1", shares=delete_shares,
            ),
            (False, -32602, "invalid_mode"),
        )
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, active_task_policy="pause_tasks",
                expected_version=1, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                shares=delete_shares,
            ),
            (True, None, "deleted_soft"),
        )
        self.assertEqual(del_session["permission_revision"], 4)
        self.assertEqual((del_session["audit_seq"], del_session["cost_usd_micros"]), (7, 42))
        self.assertEqual(
            (delete_shares[0]["revoked"], delete_shares[0]["revoked_reason"], delete_shares[1]["revoked"]),
            (True, "session_deleted_soft", False),
        )
        # Repeated delete on deleted_soft is rejected inside the operation itself.
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, active_task_policy="pause_tasks",
                expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
            ),
            (False, -32003, "session_deleted_soft"),
        )
        self.assertEqual(del_tasks[0]["state"], "paused_by_user")
        self.assertEqual(del_cards[0]["decision_state"], "revoked")
        self.assertEqual(del_cards[1]["decision_state"], "revoked")
        self.assertEqual(del_cards[2]["decision_state"], "not_applicable")
        self.assertEqual(
            _inbox_counts(del_cards),
            {"pending_decisions": 0, "resolved_decisions": 2, "unread_notices": 1, "sessions_awaiting_user": 0},
        )

        # Purge enforces expected_version, unfinished dispatched/maybe_sent tasks, and pending cards (incl. t2_memory_proposal)
        self.assertEqual(
            _purge_session(
                del_session, [], [], expected_version=99, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "version_conflict"),
        )
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "active_or_unreconciled_tasks"),
        )
        del_tasks[0]["execution_state"] = "succeeded"
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "active_or_unreconciled_tasks"),
        )
        del_tasks[0]["delivery_state"] = "acked"
        for extra_type in ("t2_memory_proposal", "capability_diff", "tofu_domain_binding"):
            extra_card = {"item_id": f"c-{extra_type}", "session_id": "sess-del", "item_type": extra_type, "decision_state": "pending"}
            self.assertEqual(
                _purge_session(
                    del_session, del_tasks, del_cards + [extra_card], expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                    sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
                ),
                (False, -32003, "active_or_unreconciled_tasks"),
            )
        del_tasks[0]["execution_state"] = "unknown_outcome"
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "active_or_unreconciled_tasks"),
        )
        del_tasks[0]["execution_state"] = "succeeded"
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="bob", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        # Same subject (alice) on a different profile must be denied without consuming receipt
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-2",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        self.assertIsNone(purge_rcpt_store["secui-purge-v2"]["consumed_at_ms"])
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id=None, sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32001, "sec_ui_required"),
        )
        # Receipt issued for inbox.decide cannot authorize session.purge
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-from-inbox-decide", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32001, "sec_ui_receipt_mismatch"),
        )
        self.assertIsNone(purge_rcpt_store["secui-from-inbox-decide"]["consumed_at_ms"])
        catalog_before_purge = _filter_sessions(
            [del_session], "alice", archive="include", include_deleted=True
        )
        self.assertEqual([s["session_id"] for s in catalog_before_purge], ["sess-del"])
        snap_before_purge = SnapshotCatalog(
            snapshot_version=42,
            sorted_items=[
                copy.deepcopy(del_session),
                {**copy.deepcopy(del_session), "session_id": "sess-del-2"},
            ],
            permission_revision=del_session["permission_revision"],
            order_version=5,
        )
        _, cursor_before_purge = snap_before_purge.page(1)
        self.assertIsNotNone(cursor_before_purge)
        purge_ledger = ReplayLedger()
        purge_calls = {"n": 0}
        purge_params = {"session_id": "sess-del", "expected_version": 2}
        def _exec_purge_once() -> Any:
            purge_calls["n"] += 1
            ok, code, reason = _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            )
            if ok:
                return {
                    "purged": True,
                    "lifecycle_state": del_session["lifecycle_state"],
                    "body_purged": True,
                    "audit_preserved": True,
                }
            return ("error", {"code": code, "message": reason or "error"})

        st_p, res_p = purge_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="session.purge",
            operation_key="op-purge-del-01", params_schema_version=1, params=purge_params,
            has_read_perm=True, execute_fn=_exec_purge_once,
        )
        self.assertEqual(
            (st_p, res_p["purged"], res_p["lifecycle_state"], res_p["replayed"]),
            ("ok", True, "purged", False),
        )
        st_p2, res_p2 = purge_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="session.purge",
            operation_key="op-purge-del-01", params_schema_version=1, params=purge_params,
            has_read_perm=True, execute_fn=_exec_purge_once,
        )
        self.assertEqual((st_p2, res_p2["replayed"], purge_calls["n"]), ("ok", True, 1))
        self.assertEqual(purge_rcpt_store["secui-purge-v2"]["consumed_at_ms"], del_now_ms)
        self.assertEqual(del_session["lifecycle_state"], "purged")
        self.assertTrue(del_session["body_purged"])
        self.assertTrue(del_session["audit_preserved"])
        self.assertEqual(
            (del_session["version"], del_session["permission_revision"], del_session["audit_seq"], del_session["cost_usd_micros"]),
            (2, 5, 7, 42),
        )
        for redacted_field in ("title", "preview", "body", "visible_to"):
            self.assertIn(del_session[redacted_field], ("", []), redacted_field)
        self.assertTrue(del_session["content_redacted"])
        for archive in ("exclude", "include", "only"):
            self.assertEqual(
                _filter_sessions(
                    [del_session], "alice", archive=archive, include_deleted=True
                ),
                [],
                archive,
            )
        self.assertEqual(
            _filter_sessions([del_session], "alice", query="черновик", include_deleted=True),
            [],
        )
        snap_after_purge = SnapshotCatalog(
            snapshot_version=42,
            sorted_items=[
                copy.deepcopy(del_session),
                {**copy.deepcopy(del_session), "session_id": "sess-del-2"},
            ],
            permission_revision=del_session["permission_revision"],
            order_version=5,
        )
        with self.assertRaises(ValueError):
            snap_after_purge.page(1, cursor_before_purge)
        purged_snapshot = copy.deepcopy(del_session)
        self.assertEqual(
            _restore_session(del_session, del_tasks, del_cards),
            (False, -32003, "session_purged"),
        )
        self.assertEqual(del_session, purged_snapshot)
        # A fresh receipt under a new operation cannot purge a terminal purged session or be consumed.
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2-new", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "session_purged"),
        )
        self.assertIsNone(purge_rcpt_store["secui-purge-v2-new"]["consumed_at_ms"])
        self.assertEqual(del_session, purged_snapshot)
        for method in (
            "session.send_message", "session.resume", "session.delete", "session.rename",
            "session.move", "session.archive", "session.unarchive", "session.pin",
            "session.reorder", "session.set_display_date", "session.restore", "session.purge",
            "task.pause", "task.cancel", "session.batch_apply",
        ):
            self.assertEqual(
                _guard_deleted_soft_mutation(del_session, method),
                (False, -32003, "session_purged"),
                method,
            )
        self.assertEqual(
            _delete_session_soft(
                del_session, del_tasks, del_cards, expected_version=2, active_task_policy="pause_tasks",
                trusted_subject="alice", trusted_profile_id="prof-alice-1",
            ),
            (False, -32003, "session_purged"),
        )
        # Replaying consumed purge receipt fails closed
        self.assertEqual(
            _purge_session(
                del_session, del_tasks, del_cards, expected_version=2, trusted_subject="alice", trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="secui-purge-v2", sec_ui_receipt_store=purge_rcpt_store, now_ms=del_now_ms,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        # Revoked t2_memory_proposal cannot be approved after soft delete + purge (direct content_sha256 binding)
        self.assertEqual(
            _decide_inbox_item(
                del_cards[1],
                decision="approve",
                version=1,
                expected_binding_digest=t2_payload["content_sha256"],
                actual_payload=t2_payload,
                trusted_subject="alice",
                trusted_profile_id="prof-alice-1",
                now_ms=del_now_ms,
            ),
            (False, -32003, "stale_or_already_decided"),
        )

    def test_reorder_conflict_filtered_order_and_display_date_isolation(self) -> None:
        scn = self.data["view_and_order_conflict_scenario"]
        items = copy.deepcopy(scn["items"])
        original_audit = {
            x["session_id"]: (x["created_at_ms"], x["last_activity_at_ms"]) for x in items
        }

        ok_a, ver_a, items_a, err_a = _try_anchor_reorder(
            items,
            scn["initial_order_version"],
            scn["client_a_move"]["expected_order_version"],
            "visible_in_filter",
            scn["client_a_move"]["move_id"],
            before_session_id=scn["client_a_move"]["before_session_id"],
            rank_key="manual_rank",
        )
        self.assertTrue(ok_a)
        self.assertIsNone(err_a)
        self.assertEqual([x["session_id"] for x in items_a], ["s-vis-2", "s-hid-1", "s-vis-1"])

        # Anchor validation: hidden/missing anchor -> -32006; missing/both/self anchor -> -32602
        self.assertEqual(
            _try_anchor_reorder(items_a, ver_a, ver_a, "visible_in_filter", "s-vis-1", before_session_id="s-hid-1")[3],
            -32006,
        )
        self.assertEqual(
            _try_anchor_reorder(items_a, ver_a, ver_a, "visible_in_filter", "s-vis-1")[3],
            -32602,
        )
        self.assertEqual(
            _try_anchor_reorder(
                items_a, ver_a, ver_a, "visible_in_filter", "s-vis-1",
                before_session_id="s-vis-2", after_session_id="s-vis-2",
            )[3],
            -32602,
        )
        self.assertEqual(
            _try_anchor_reorder(items_a, ver_a, ver_a, "visible_in_filter", "s-vis-1", after_session_id="s-vis-1")[3],
            -32602,
        )

        ok_b, ver_b, items_b, err_b = _try_anchor_reorder(
            items_a,
            ver_a,
            scn["client_b_stale_move"]["expected_order_version"],
            "visible_in_filter",
            scn["client_b_stale_move"]["move_id"],
            after_session_id=scn["client_b_stale_move"]["after_session_id"],
            rank_key="manual_rank",
        )
        self.assertFalse(ok_b)
        self.assertEqual(err_b, -32003)
        self.assertEqual(ver_b, ver_a)
        self.assertEqual([x["session_id"] for x in items_b], ["s-vis-2", "s-hid-1", "s-vis-1"])

        # Valid after_session_id anchor preserves hidden record rank
        ok_after, _, items_after, err_after = _try_anchor_reorder(
            items_a, ver_a, ver_a, "visible_in_filter", "s-vis-2", after_session_id="s-vis-1", rank_key="manual_rank",
        )
        self.assertTrue(ok_after)
        self.assertIsNone(err_after)
        self.assertEqual([x["session_id"] for x in items_after], ["s-vis-1", "s-hid-1", "s-vis-2"])

        # Crossing pinned: true/false boundary via reorder fails with -32602 (anchor and atomic paths)
        pin_boundary_items = [
            {"session_id": "p1", "visible_in_filter": True, "pinned": True, "manual_rank": 1},
            {"session_id": "u1", "visible_in_filter": True, "pinned": False, "manual_rank": 2},
        ]
        self.assertEqual(
            _try_anchor_reorder(
                pin_boundary_items, 1, 1, "visible_in_filter", "u1", before_session_id="p1", rank_key="manual_rank"
            )[3],
            -32602,
        )
        self.assertEqual(
            _try_atomic_reorder(
                pin_boundary_items, 1, 1, "visible_in_filter", ["u1", "p1"], "manual_rank"
            )[3],
            -32602,
        )

        # Reordering unranked items (manual_rank: None) succeeds without TypeError, preserves hidden slot, and leaves pinned partition untouched
        null_rank_items = [
            {"session_id": "p-keep", "visible_in_filter": True, "pinned": True, "manual_rank": 1, "last_activity_at_ms": 100},
            {"session_id": "u-a", "visible_in_filter": True, "pinned": False, "manual_rank": None, "last_activity_at_ms": 300},
            {"session_id": "u-hid", "visible_in_filter": False, "pinned": False, "manual_rank": None, "last_activity_at_ms": 200},
            {"session_id": "u-b", "visible_in_filter": True, "pinned": False, "manual_rank": None, "last_activity_at_ms": 100},
        ]
        ok_null, ver_null, after_null, err_null = _try_anchor_reorder(
            null_rank_items, 1, 1, "visible_in_filter", "u-b", before_session_id="u-a", rank_key="manual_rank"
        )
        self.assertEqual((ok_null, ver_null, err_null), (True, 2, None))
        by_sid = {x["session_id"]: x for x in after_null}
        self.assertEqual(by_sid["p-keep"]["manual_rank"], 1)
        self.assertEqual(
            (by_sid["u-b"]["manual_rank"], by_sid["u-hid"]["manual_rank"], by_sid["u-a"]["manual_rank"]),
            (1, 2, 3),
        )
        by_sid["u-hid"]["last_activity_at_ms"] = 999_999
        self.assertEqual(
            [x["session_id"] for x in sorted(after_null, key=lambda x: _order_item_sort_key(x, "manual_rank"))],
            ["p-keep", "u-b", "u-hid", "u-a"],
        )

        target = next(x for x in items_b if x["session_id"] == scn["display_date_override"]["session_id"])
        target["display_date_ms"] = scn["display_date_override"]["display_date_ms"]
        self.assertEqual(
            (target["created_at_ms"], target["last_activity_at_ms"]),
            original_audit[target["session_id"]],
        )
        target["display_date_ms"] = scn["display_date_override"]["reset_value"]
        self.assertIsNone(target["display_date_ms"])
        self.assertEqual(
            (target["created_at_ms"], target["last_activity_at_ms"]),
            original_audit[target["session_id"]],
        )

    def test_move_wider_audience_stream_gap_and_late_responses(self) -> None:
        move = self.data["move_wider_audience_scenario"]
        for case in move["cases"]:
            sess = {
                "session_id": move["session_id"],
                "owner_subject_id": "alice",
                "project_id": move["source_project"]["project_id"],
                "version": 2,
                "permission_revision": 3,
                "source_visibility": move["source_visibility"],
            }
            sess_before = copy.deepcopy(sess)
            tasks = [{"task_id": "t-move-1", "state": "running", "kept_owner": None}]
            decisions = [{"item_id": "d-move-1", "project_id": move["source_project"]["project_id"], "private_to": "alice"}]
            ok, err_code, reason = _move_session(
                sess,
                tasks,
                decisions,
                expected_version=2,
                source_project_id=move["source_project"]["project_id"],
                target_project_id=move["target_project"]["project_id"],
                target_membership_revision=move["target_project"]["membership_revision"],
                current_target_membership_revision=move["target_project"]["membership_revision"],
                actor_has_source_right=case["actor_has_source_right"],
                actor_has_target_right=case["actor_has_target_right"],
                active_task_policy=case.get("active_task_policy", move["active_task_policy"]),
                has_pending_sec_ui=case.get("has_pending_sec_ui", False),
            )
            self.assertEqual(ok, case["allowed"], case["name"])
            if ok:
                self.assertEqual(sess["project_id"], move["target_project"]["project_id"])
                self.assertEqual(sess["version"], 3)
                self.assertEqual(sess["permission_revision"], 4)
                self.assertEqual(sess["source_visibility"], case["source_visibility_after"])
                self.assertEqual(tasks[0]["state"], "paused_by_user")
                self.assertEqual(tasks[0]["kept_owner"], "alice")
                self.assertEqual(decisions[0]["private_to"], "alice")
                self.assertEqual(decisions[0]["project_id"], move["source_project"]["project_id"])
                self.assertFalse(case["auto_expose_old_history_to_bob"])
                self.assertTrue(case["sanitized_summary_requires_separate_share"])
            else:
                self.assertEqual(err_code, case["error_code"])
                self.assertEqual(sess, sess_before)
                self.assertEqual(tasks[0]["state"], "running")
                if "reason" in case:
                    self.assertEqual(reason, case["reason"])

        # Additional session.move invariants: fail-closed policy enum, CAS checks, verifying/L3/L4/materials, null personal <-> project
        mv_sess = {"session_id": "s-mv", "owner_subject_id": "alice", "project_id": "proj-01", "version": 2, "permission_revision": 3}
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-01", target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True, active_task_policy="unknown",
            ),
            (False, -32602, "invalid_active_task_policy"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=1, source_project_id="proj-01", target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (False, -32003, "version_or_source_conflict"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-99", target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (False, -32003, "version_or_source_conflict"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-01", target_project_id="proj-02",
                target_membership_revision=2, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (False, -32003, "membership_revision_conflict"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [{"task_id": "t-l4", "state": "verifying", "trust_level": "L4"}], [],
                expected_version=2, source_project_id="proj-01", target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True, active_task_policy="block_if_incompatible",
            ),
            (False, -32001, "move_blocked_incompatible_rights"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-01", target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True,
                active_task_policy="block_if_incompatible", has_incompatible_material_rights=True,
            ),
            (False, -32001, "move_blocked_incompatible_rights"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-01", target_project_id="proj-01",
                target_membership_revision=2, current_target_membership_revision=2,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (False, -32602, "same_project_move"),
        )
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=2, source_project_id="proj-01", target_project_id=None,
                target_membership_revision=3, current_target_membership_revision=None,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (False, -32602, "invalid_target_membership_revision"),
        )
        ver_tasks = [{"task_id": "t-ver", "state": "verifying", "trust_level": "L2", "kept_owner": None}]
        mv_dec = [{"item_id": "d-1", "project_id": "proj-01", "private_to": "alice"}]
        self.assertEqual(
            _move_session(
                mv_sess, ver_tasks, mv_dec, expected_version=2, source_project_id="proj-01", target_project_id=None,
                target_membership_revision=None, current_target_membership_revision=None,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (True, None, "moved"),
        )
        self.assertEqual((mv_sess["project_id"], ver_tasks[0]["state"], mv_dec[0]["project_id"]), (None, "paused_by_user", "proj-01"))
        self.assertEqual(
            _move_session(
                mv_sess, [], [], expected_version=3, source_project_id=None, target_project_id="proj-02",
                target_membership_revision=3, current_target_membership_revision=3,
                actor_has_source_right=True, actor_has_target_right=True,
            ),
            (True, None, "moved"),
        )
        self.assertEqual(mv_sess["project_id"], "proj-02")

        stream = self.data["stream_gap_and_profile_switch_scenario"]
        seen: set[int] = set()
        applied: list[int] = []
        for seq in stream["events_between_snapshot_and_subscribe"] + stream["duplicate_delivery_seq"]:
            if seq > stream["snapshot_seq"] and seq not in seen:
                seen.add(seq)
                applied.append(seq)
        self.assertEqual(applied, [101])

        evicted = _check_scoped_cursor(
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1, "seq": stream["evicted_cursor_seq"]},
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1},
            stream["oldest_available_seq"],
            latest_seq=101,
        )
        self.assertEqual((evicted["cursor_status"], evicted["reason"]), ("snapshot_required", "history_evicted"))
        # Boundary: seq = oldest_available_seq - 1 expects seq == oldest_available_seq (no loss)
        at_boundary = _check_scoped_cursor(
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1, "seq": stream["oldest_available_seq"] - 1},
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1},
            stream["oldest_available_seq"],
            latest_seq=101,
        )
        self.assertEqual(at_boundary["cursor_status"], "ok")
        # Upper bound: seq > latest_seq -> cursor_invalid
        future_scoped = _check_scoped_cursor(
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1, "seq": 150},
            {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1},
            stream["oldest_available_seq"],
            latest_seq=101,
        )
        self.assertEqual((future_scoped["cursor_status"], future_scoped["reason"]), ("snapshot_required", "cursor_invalid"))

        switched = _check_scoped_cursor(
            {"profile_id": stream["profile_transitions"][0], "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1, "seq": 100},
            {"profile_id": stream["profile_transitions"][-1], "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 3},
            oldest_available_seq=1,
            latest_seq=101,
        )
        self.assertEqual((switched["cursor_status"], switched["reason"]), ("snapshot_required", "cursor_invalid"))

        late_scenarios = self.data["late_response_scenarios"]
        triggers = [x["trigger"] for x in late_scenarios]
        self.assertEqual(len(triggers), len(set(triggers)))
        expected_trigger_diffs = {
            "move": {"project"},
            "archive": {"lifecycle"},
            "delete": {"lifecycle"},
            "restore": {"permission_revision"},
            "stale_run_id": {"run_id"},
            "stale_fencing_epoch": {"fencing_epoch"},
            "different_session": {"session_id"},
            "different_task": {"task_id"},
            "missing_session_id": {"session_id"},
            "missing_task_id": {"task_id"},
            "paused_by_user": set(),
            "terminal_completed": set(),
            "terminal_failed": set(),
            "cancelled": set(),
            "allowed_open_wait": set(),
        }
        self.assertEqual(set(triggers), set(expected_trigger_diffs))
        for late in late_scenarios:
            trigger = late["trigger"]
            diffs = set()
            if late.get("old_session_id") != late["current_session_id"]:
                diffs.add("session_id")
            if late.get("old_task_id") != late["current_task_id"]:
                diffs.add("task_id")
            if late["old_permission_revision"] != late["current_permission_revision"]:
                diffs.add("permission_revision")
            if late["old_project_id"] != late["current_project_id"]:
                diffs.add("project")
            if late["lifecycle_state"] != "active":
                diffs.add("lifecycle")
            if late["old_run_id"] != late["current_run_id"]:
                diffs.add("run_id")
            if late["old_fencing_epoch"] != late["current_fencing_epoch"]:
                diffs.add("fencing_epoch")
            self.assertEqual(diffs, expected_trigger_diffs[trigger], trigger)
            session_state = {
                "session_id": late["current_session_id"],
                "permission_revision": late["current_permission_revision"],
                "project_id": late["current_project_id"],
                "lifecycle_state": late["lifecycle_state"],
            }
            task_state = {
                "session_id": late["current_session_id"],
                "task_id": late["current_task_id"],
                "state": late["task_state_before"],
                "run_id": late["current_run_id"],
                "fencing_epoch": late["current_fencing_epoch"],
            }
            outcome = _apply_late_response(session_state, task_state, late)
            self.assertFalse(outcome["exposed_to_new_audience"], trigger)
            self.assertEqual(outcome["woke_task"], late["wake_task"], trigger)
            expected_state = "running" if late["wake_task"] else late["task_state_before"]
            self.assertEqual(task_state["state"], expected_state, trigger)
            self.assertEqual(outcome["task_state"], expected_state, trigger)

        # A duplicate late response for the current open wait must not wake the task twice.
        allowed_late = next(x for x in late_scenarios if x["trigger"] == "allowed_open_wait")
        session_state = {
            "session_id": allowed_late["current_session_id"],
            "permission_revision": allowed_late["current_permission_revision"],
            "project_id": allowed_late["current_project_id"],
            "lifecycle_state": allowed_late["lifecycle_state"],
        }
        task_state = {
            "session_id": allowed_late["current_session_id"],
            "task_id": allowed_late["current_task_id"],
            "state": allowed_late["task_state_before"],
            "run_id": allowed_late["current_run_id"],
            "fencing_epoch": allowed_late["current_fencing_epoch"],
        }
        self.assertTrue(_apply_late_response(session_state, task_state, allowed_late)["woke_task"])
        self.assertEqual(task_state["state"], "running")
        duplicate_outcome = _apply_late_response(session_state, task_state, allowed_late)
        self.assertFalse(duplicate_outcome["woke_task"])
        self.assertEqual(duplicate_outcome["task_state"], "running")
        self.assertEqual(task_state["state"], "running")
        # Task must be bound to its own session; mismatched or missing task binding fails closed.
        for bad_task_session in ("sess-late-02", None):
            unbound_task = {
                "session_id": bad_task_session,
                "task_id": allowed_late["current_task_id"],
                "state": "pending",
                "run_id": allowed_late["current_run_id"],
                "fencing_epoch": allowed_late["current_fencing_epoch"],
            }
            unbound_outcome = _apply_late_response(session_state, unbound_task, allowed_late)
            self.assertFalse(unbound_outcome["woke_task"])
            self.assertEqual(unbound_task["state"], "pending")

        # Legacy vs scoped_agui_v1 client negotiation on agui.poll_events
        sample_events = [
            {"seq": 11, "event_type": "task_status_updated", "state": "paused_by_user"},
            {"seq": 12, "event_type": "capability_diff"},
            {"seq": 13, "event_type": "task_status_updated", "state": "running"},
        ]
        ctx = {"profile_id": "prof-alice-1", "subject_id": "alice", "scope_id": "s", "permission_revision": 1, "view_epoch": 1}
        bare_shared = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=True, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual(bare_shared["error"]["code"], -32602)
        legacy_evicted = _poll_agui_events(
            events=sample_events, since_seq=1, shared_stream=False, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual((legacy_evicted["error"]["code"], legacy_evicted["error"]["data"]["cause"]), (-32003, "history_evicted"))
        legacy_at_oldest_minus_1 = _poll_agui_events(
            events=sample_events, since_seq=4, shared_stream=False, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual([e["seq"] for e in legacy_at_oldest_minus_1["events"]], [13])
        legacy_zero_at_one = _poll_agui_events(
            events=[{"seq": 1, "event_type": "structured_panel_rendered"}],
            since_seq=0, shared_stream=False, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=1,
        )
        self.assertEqual([e["seq"] for e in legacy_zero_at_one["events"]], [1])
        legacy_future = _poll_agui_events(
            events=sample_events, since_seq=20, shared_stream=False, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual((legacy_future["error"]["code"], legacy_future["error"]["data"]["cause"]), (-32003, "cursor_invalid"))
        legacy_ok = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=False, client_capabilities=[],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual([e["seq"] for e in legacy_ok["events"]], [13])
        scoped_null_cursor = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=True, client_capabilities=["scoped_agui_v1"],
            stream_cursor=None, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual(
            (scoped_null_cursor["error"]["code"], scoped_null_cursor["error"]["data"]["reason"]),
            (-32602, "scoped_cursor_required"),
        )
        scoped_seq_mismatch = _poll_agui_events(
            events=sample_events, since_seq=9, shared_stream=True, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual(
            (scoped_seq_mismatch["error"]["code"], scoped_seq_mismatch["error"]["data"]["reason"]),
            (-32602, "cursor_seq_mismatch"),
        )
        scoped_ok = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=False, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual([e["seq"] for e in scoped_ok["events"]], [11, 12, 13])
        scoped_limited = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=False, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5, limit=1,
        )
        self.assertEqual([e["seq"] for e in scoped_limited["events"]], [11])
        self.assertEqual(scoped_limited["next_seq"], 11)
        self.assertEqual(scoped_limited["next_cursor"]["seq"], 11)
        scoped_zero_limit = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=False, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5, limit=0,
        )
        self.assertEqual(scoped_zero_limit["events"], [])
        self.assertEqual(scoped_zero_limit["next_seq"], 10)
        scoped_omitted_since = _poll_agui_events(
            events=sample_events, since_seq=None, shared_stream=False, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual(scoped_omitted_since["cursor_status"], "ok")
        self.assertEqual([e["seq"] for e in scoped_omitted_since["events"]], [11, 12, 13])
        # Shared stream cannot use raw local stream_cursor/seq: separate #35 projection DTO required.
        shared_raw_scoped = _poll_agui_events(
            events=sample_events, since_seq=10, shared_stream=True, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, current_ctx=ctx, oldest_available_seq=5,
        )
        self.assertEqual(
            (shared_raw_scoped["error"]["code"], shared_raw_scoped["error"]["data"]["reason"]),
            (-32602, "projection_dto_required"),
        )
        self.assertEqual(
            shared_raw_scoped["error"]["data"]["use_method"],
            "agui.poll_projection_events",
        )
        self.assertNotIn("events", shared_raw_scoped)
        # Local invalid params stay -32602; wrong local schema version stays -32602.
        for bad_local in (
            {"since_seq": -1},
            {"limit": -1},
            {"limit": 1001},
            {"since_seq": 10, "params_schema_version": 2},
        ):
            bad_kwargs = {
                "events": sample_events,
                "since_seq": bad_local.get("since_seq", 10),
                "shared_stream": False,
                "client_capabilities": ["scoped_agui_v1"],
                "stream_cursor": {**ctx, "seq": 10},
                "current_ctx": ctx,
                "oldest_available_seq": 5,
                "limit": bad_local.get("limit"),
                "params_schema_version": bad_local.get("params_schema_version", 1),
            }
            bad_resp = _poll_agui_events(**bad_kwargs)
            self.assertEqual(bad_resp["error"]["code"], -32602, bad_local)

        # Wire serialization omits None since_seq and strips scoped fields for v0.9.0 responders
        self.assertEqual(
            _serialize_poll_request(
                since_seq=None, limit=50, client_capabilities=["scoped_agui_v1"],
                stream_cursor={**ctx, "seq": 10}, server_supports_scoped=False,
            ),
            {"limit": 50},
        )
        scoped_wire = _serialize_poll_request(
            since_seq=None, limit=50, client_capabilities=["scoped_agui_v1"],
            stream_cursor={**ctx, "seq": 10}, server_supports_scoped=True,
        )
        self.assertNotIn("since_seq", scoped_wire)
        self.assertIn("stream_cursor", scoped_wire)
        self.assertIn("client_capabilities", scoped_wire)

        # Reload after rollback drops stale cursor/cache (view_epoch bumped, A -> B -> A)
        after_rollback = _check_scoped_cursor(
            {**ctx, "seq": 13, "view_epoch": 1},
            {**ctx, "view_epoch": 2},
            oldest_available_seq=1,
            latest_seq=13,
        )
        self.assertEqual((after_rollback["cursor_status"], after_rollback["reason"]), ("snapshot_required", "cursor_invalid"))

    def test_order_scope_round_trip_and_snapshot_binding(self) -> None:
        contract = self.data["order_scope_contract"]
        self.assertEqual(contract["default"], "personal")
        rpc_examples = self.data["rpc_examples"]
        self.assertEqual(rpc_examples["session.pin"]["project_scope_request"]["params"]["scope"], "project")
        self.assertEqual(rpc_examples["session.pin"]["project_scope_result"]["order_version"], 3)
        self.assertEqual(rpc_examples["session.reorder"]["project_scope_request"]["params"]["scope"], "project")
        self.assertEqual(rpc_examples["session.set_display_date"]["project_scope_request"]["params"]["scope"], "project")
        self.assertIsNone(rpc_examples["session.set_display_date"]["project_scope_reset_request"]["params"]["display_date_ms"])
        list_ex = self.data["rpc_examples"]["session.list"]
        search_ex = self.data["rpc_examples"]["session.search"]
        get_ex = self.data["rpc_examples"]["session.get"]
        for env_obj in (
            list_ex["result"],
            list_ex["project_only_result"],
            list_ex["personal_only_result"],
            list_ex["archive_only_result"],
            list_ex["empty_result"],
            search_ex["result"],
            search_ex["empty_result"],
            get_ex["result"],
        ):
            self.assertIn(env_obj["order_scope"], {"personal", "project"})
            self.assertIsInstance(env_obj["order_version"], int)
        self.assertEqual(
            (
                list_ex["result"]["order_scope"],
                list_ex["result"]["order_version"],
                list_ex["project_only_result"]["order_scope"],
                list_ex["project_only_result"]["order_version"],
                list_ex["personal_only_result"]["order_scope"],
                search_ex["result"]["order_scope"],
                get_ex["result"]["order_scope"],
                get_ex["result"]["order_version"],
            ),
            ("personal", 5, "project", 5, "personal", "personal", "project", 2),
        )
        self.assertEqual(
            _resolve_order_scope("session.list", list_ex["request"]["params"]),
            ("personal", None, None, None),
        )
        self.assertEqual(
            _resolve_order_scope("session.list", list_ex["project_only_request"]["params"]),
            ("project", "proj-02", None, None),
        )
        self.assertEqual(
            _resolve_order_scope("session.list", list_ex["personal_only_request"]["params"]),
            ("personal", None, None, None),
        )
        self.assertEqual(
            _resolve_order_scope("session.search", search_ex["request"]["params"]),
            ("personal", None, None, None),
        )
        for method in ("session.list", "session.search"):
            amb = contract["ambiguous_requests"][method]
            self.assertEqual(
                _resolve_order_scope(method, amb["request"]["params"]),
                (None, None, amb["error"]["code"], amb["error"]["data"]["reason"]),
            )
        self.assertEqual(
            _resolve_order_scope("session.get", {"session_id": "sess-pin-01"}, resource_project_id="proj-01"),
            ("project", "proj-01", None, None),
        )
        self.assertEqual(
            _resolve_order_scope("session.get", {"session_id": "sess-personal-empty"}, resource_project_id=None),
            ("personal", None, None, None),
        )
        amb_get = contract["ambiguous_requests"]["session.get_personal"]
        self.assertEqual(
            _resolve_order_scope("session.get", amb_get["request"]["params"], resource_project_id=None),
            (None, None, amb_get["error"]["code"], amb_get["error"]["data"]["reason"]),
        )
        self.assertEqual(
            _resolve_order_scope("session.list", {"order_scope": "bogus"}),
            (None, None, -32602, "invalid_order_scope"),
        )

        view = self.data["view_and_order_conflict_scenario"]
        round_trip = view["scope_round_trip"]
        base_sessions = {
            s["session_id"]: copy.deepcopy(s) for s in round_trip["base_sessions"]
        }
        immutable = view["immutable_fields"]
        audit_before = {
            sid: {f: s[f] for f in immutable if f in s}
            for sid, s in base_sessions.items()
        }
        personal_layer = copy.deepcopy(round_trip["personal"])
        personal_initial = copy.deepcopy(personal_layer)
        project_layer = copy.deepcopy(round_trip["project"])
        project_initial = copy.deepcopy(project_layer)
        bob_before = copy.deepcopy(round_trip["other_user_preferences"]["bob"])
        self.assertEqual(bob_before["scope"], "personal")
        self.assertEqual(bob_before["subject_id"], "bob")
        self.assertEqual(bob_before["filter_project_id"], "proj-02")
        self.assertEqual(bob_before["order_version"], 4)
        self.assertNotIn("subject_id", project_layer)
        ops = round_trip["operations"]

        pin_p = ops["personal"]["pin"]
        self.assertEqual(
            _pin_in_scope(
                personal_layer,
                session_id=pin_p["session_id"],
                pinned=pin_p["pinned"],
                expected_order_version=pin_p["expected_order_version"],
            ),
            (True, None, None),
        )
        self.assertNotEqual(personal_layer, personal_initial)
        self.assertEqual(personal_layer["order_version"], 6)
        self.assertEqual(project_layer, project_initial)
        p_by_id = {x["session_id"]: x for x in personal_layer["items"]}
        self.assertEqual((p_by_id["s-scope-3"]["pinned"], p_by_id["s-scope-3"]["manual_rank"]), (True, 3))

        reorder_p = ops["personal"]["reorder"]
        ok, new_ver, new_items, err = _try_anchor_reorder(
            personal_layer["items"],
            personal_layer["order_version"],
            reorder_p["expected_order_version"],
            "visible_in_filter",
            reorder_p["session_id"],
            before_session_id=reorder_p["before_session_id"],
            rank_key="manual_rank",
        )
        self.assertEqual((ok, new_ver, err), (True, 7, None))
        personal_layer["items"] = new_items
        personal_layer["order_version"] = new_ver
        self.assertEqual(
            [
                x["session_id"]
                for x in sorted(new_items, key=lambda x: _order_item_sort_key(x, "manual_rank"))
            ],
            ["s-scope-3", "s-scope-1", "s-scope-2"],
        )
        date_p = ops["personal"]["display_date"]
        self.assertEqual(
            _set_display_date_in_scope(
                personal_layer,
                session_id=date_p["session_id"],
                display_date_ms=date_p["display_date_ms"],
                expected_version=date_p["expected_version"],
                version_key="personal_view_version",
                conflict_kind="view_version_conflict",
            ),
            (True, None, None),
        )
        self.assertEqual(
            (personal_layer["personal_view_version"], personal_layer["order_version"]),
            (4, 7),
        )
        self.assertEqual(project_layer, project_initial)
        self.assertEqual(round_trip["other_user_preferences"]["bob"], bob_before)
        personal_after_personal_ops = copy.deepcopy(personal_layer)

        pin_proj = ops["project"]["pin"]
        self.assertEqual(
            _pin_in_scope(
                project_layer,
                session_id=pin_proj["session_id"],
                pinned=pin_proj["pinned"],
                expected_order_version=pin_proj["expected_order_version"],
            ),
            (True, None, None),
        )
        self.assertEqual(project_layer["order_version"], 3)
        reorder_proj = ops["project"]["reorder"]
        ok, new_ver, new_items, err = _try_anchor_reorder(
            project_layer["items"],
            project_layer["order_version"],
            reorder_proj["expected_order_version"],
            "visible_in_filter",
            reorder_proj["session_id"],
            before_session_id=reorder_proj["before_session_id"],
            rank_key="manual_rank",
        )
        self.assertEqual((ok, new_ver, err), (True, 4, None))
        project_layer["items"] = new_items
        project_layer["order_version"] = new_ver
        self.assertEqual(
            [
                x["session_id"]
                for x in sorted(new_items, key=lambda x: _order_item_sort_key(x, "manual_rank"))
            ],
            ["s-scope-2", "s-scope-3", "s-scope-1"],
        )
        date_proj = ops["project"]["display_date"]
        self.assertEqual(
            _set_display_date_in_scope(
                project_layer,
                session_id=date_proj["session_id"],
                display_date_ms=date_proj["display_date_ms"],
                expected_version=date_proj["expected_version"],
                version_key="order_version",
                conflict_kind="order_conflict",
            ),
            (True, None, None),
        )
        self.assertEqual(project_layer["order_version"], 5)
        self.assertEqual(personal_layer, personal_after_personal_ops)
        self.assertEqual(round_trip["other_user_preferences"]["bob"], bob_before)
        # Only Bob's personal settings (filtered to proj-02) stay unchanged; the shared
        # project scope has no subject_id, so Bob sees the same project edits and version 5.
        self.assertNotIn("subject_id", project_layer)
        bob_project_rows = _render_order_rows(copy.deepcopy(project_layer), base_sessions)
        bob_project_map = {r["session_id"]: r for r in bob_project_rows}
        self.assertEqual(
            (
                bob_project_map["s-scope-1"]["pinned"],
                bob_project_map["s-scope-1"]["manual_rank"],
                bob_project_map["s-scope-1"]["display_date_ms"],
            ),
            (True, 3, None),
        )
        self.assertEqual(
            (
                bob_project_map["s-scope-2"]["pinned"],
                bob_project_map["s-scope-2"]["manual_rank"],
                bob_project_map["s-scope-2"]["display_date_ms"],
            ),
            (True, 1, 1766600002000),
        )
        self.assertEqual(
            _pin_in_scope(
                project_layer,
                session_id="s-scope-1",
                pinned=False,
                expected_order_version=4,
            ),
            (False, -32003, "order_conflict"),
        )
        self.assertEqual(
            _set_display_date_in_scope(
                project_layer,
                session_id="s-scope-2",
                display_date_ms=None,
                expected_version=4,
                version_key="order_version",
                conflict_kind="order_conflict",
            ),
            (False, -32003, "order_conflict"),
        )

        personal_rows = _render_order_rows(personal_layer, base_sessions)
        project_rows = _render_order_rows(project_layer, base_sessions)
        self.assertEqual(
            [r["session_id"] for r in personal_rows],
            ["s-scope-3", "s-scope-1", "s-scope-2"],
        )
        self.assertEqual(
            [r["session_id"] for r in project_rows],
            ["s-scope-2", "s-scope-3", "s-scope-1"],
        )
        p_map = {r["session_id"]: r for r in personal_rows}
        proj_map = {r["session_id"]: r for r in project_rows}
        self.assertEqual(
            (
                p_map["s-scope-1"]["pinned"],
                p_map["s-scope-1"]["manual_rank"],
                p_map["s-scope-1"]["display_date_ms"],
            ),
            (True, 2, 1766600001000),
        )
        self.assertEqual(
            (
                proj_map["s-scope-1"]["pinned"],
                proj_map["s-scope-1"]["manual_rank"],
                proj_map["s-scope-1"]["display_date_ms"],
            ),
            (True, 3, None),
        )
        self.assertEqual(
            (
                p_map["s-scope-2"]["pinned"],
                p_map["s-scope-2"]["manual_rank"],
                p_map["s-scope-2"]["display_date_ms"],
            ),
            (True, 3, 1766599999000),
        )
        self.assertEqual(
            (
                proj_map["s-scope-2"]["pinned"],
                proj_map["s-scope-2"]["manual_rank"],
                proj_map["s-scope-2"]["display_date_ms"],
            ),
            (True, 1, 1766600002000),
        )
        for sid, base in base_sessions.items():
            self.assertEqual(
                {f: base[f] for f in immutable if f in base},
                audit_before[sid],
                sid,
            )

        for scope_name, rows, layer in (
            ("personal", personal_rows, personal_layer),
            ("project", project_rows, project_layer),
        ):
            snap = SnapshotCatalog(
                snapshot_version=60,
                sorted_items=rows,
                order_scope=scope_name,
                order_version=layer["order_version"],
            )
            page1, cursor1 = snap.page(1)
            self.assertIsNotNone(cursor1)
            self.assertEqual(cursor1["order_scope"], scope_name)
            self.assertEqual(cursor1["order_version"], layer["order_version"])
            page2, cursor2 = snap.page(1, cursor1)
            self.assertIsNotNone(cursor2)
            page3, cursor3 = snap.page(1, cursor2)
            self.assertIsNone(cursor3)
            crawled = [r["session_id"] for r in page1 + page2 + page3]
            self.assertEqual(len(crawled), len(set(crawled)))
            self.assertEqual(crawled, [r["session_id"] for r in rows])
            with self.assertRaises(ValueError):
                snap.page(1, cursor1, order_version=layer["order_version"] + 1)
            with self.assertRaises(ValueError):
                snap.page(
                    1,
                    cursor1,
                    order_scope="project" if scope_name == "personal" else "personal",
                )

        # Personal display date keeps personal_order_version independent, but invalidates
        # the server page snapshot (new snapshot_version) so an old cursor cannot skip/duplicate.
        date_layer = {
            "order_version": 5,
            "personal_view_version": 1,
            "items": [
                {"session_id": "d-1", "visible_in_filter": True, "pinned": False, "manual_rank": None, "display_date_ms": None},
                {"session_id": "d-2", "visible_in_filter": True, "pinned": False, "manual_rank": None, "display_date_ms": None},
                {"session_id": "d-3", "visible_in_filter": True, "pinned": False, "manual_rank": None, "display_date_ms": None},
            ],
        }
        date_base = {
            "d-1": {"session_id": "d-1", "last_activity_at_ms": 2000, "created_at_ms": 1000, "audit_seq": 1},
            "d-2": {"session_id": "d-2", "last_activity_at_ms": 1000, "created_at_ms": 1000, "audit_seq": 2},
            "d-3": {"session_id": "d-3", "last_activity_at_ms": 3000, "created_at_ms": 1000, "audit_seq": 3},
        }
        rows_before_date = _render_order_rows(date_layer, date_base)
        self.assertEqual([r["session_id"] for r in rows_before_date], ["d-3", "d-1", "d-2"])
        snap_before_date = SnapshotCatalog(
            snapshot_version=42,
            sorted_items=rows_before_date,
            order_scope="personal",
            order_version=date_layer["order_version"],
        )
        old_page1, old_cursor = snap_before_date.page(1)
        self.assertEqual([r["session_id"] for r in old_page1], ["d-3"])
        self.assertEqual(
            _set_display_date_in_scope(
                date_layer,
                session_id="d-2",
                display_date_ms=4_000,
                expected_version=1,
                version_key="personal_view_version",
                conflict_kind="view_version_conflict",
            ),
            (True, None, None),
        )
        self.assertEqual(
            (date_layer["personal_view_version"], date_layer["order_version"]),
            (2, 5),
        )
        rows_after_date = _render_order_rows(date_layer, date_base)
        self.assertEqual([r["session_id"] for r in rows_after_date], ["d-2", "d-3", "d-1"])
        snap_after_date = SnapshotCatalog(
            snapshot_version=43,
            sorted_items=rows_after_date,
            order_scope="personal",
            order_version=date_layer["order_version"],
        )
        with self.assertRaises(ValueError):
            snap_after_date.page(1, old_cursor)
        old_page2, old_cursor2 = snap_before_date.page(1, old_cursor)
        old_page3, old_cursor3 = snap_before_date.page(1, old_cursor2)
        self.assertIsNone(old_cursor3)
        self.assertEqual(
            [r["session_id"] for r in old_page1 + old_page2 + old_page3],
            ["d-3", "d-1", "d-2"],
        )

    def test_task_policy_deleted_soft_and_resume_semantics(self) -> None:
        scn = self.data["task_policy_and_deleted_soft_scenario"]
        self.assertEqual(set(scn["active_task_states"]), set(ACTIVE_TASK_STATES))
        self.assertEqual(set(scn["auto_resumable_states"]), set(AUTO_RESUMABLE_TASK_STATES))
        purge_now_ms = 1_766_501_100_000

        for case in scn["task_policy_matrix"]:
            name = case["name"]

            def _task() -> dict[str, Any]:
                return {
                    "task_id": f"t-{name}",
                    "session_id": "sess-policy",
                    "state": case["state"],
                    "execution_state": case["execution_state"],
                    "delivery_state": case["delivery_state"],
                    "trust_level": case["trust_level"],
                    "permission_revision_at_pause": 3,
                    "project_id_at_pause": "proj-01",
                    "current_right_valid": True,
                }

            def _session(**extra: Any) -> dict[str, Any]:
                return {
                    "session_id": "sess-policy",
                    "profile_id": "prof-alice-1",
                    "owner_subject_id": "alice",
                    "project_id": "proj-01",
                    "lifecycle_state": "active",
                    "version": 2,
                    "permission_revision": 3,
                    **extra,
                }

            sess = _session()
            task = _task()
            del_res = _delete_session_soft(
                sess, [task], [], expected_version=2,
                trusted_subject="alice", trusted_profile_id="prof-alice-1",
            )
            if case["delete_without_policy"] == "allowed":
                self.assertEqual(del_res, (True, None, "deleted_soft"), name)
                self.assertEqual((sess["lifecycle_state"], task["state"]), ("deleted_soft", case["state"]), name)
            else:
                self.assertEqual(del_res, (False, -32003, "active_tasks_exist"), name)
                self.assertEqual((sess["lifecycle_state"], task["state"]), ("active", case["state"]), name)

            sess = _session()
            task = _task()
            self.assertEqual(
                _delete_session_soft(
                    sess, [task], [], active_task_policy="pause_tasks", expected_version=2,
                    trusted_subject="alice", trusted_profile_id="prof-alice-1",
                ),
                (True, None, "deleted_soft"),
                name,
            )
            self.assertEqual(task["state"], case["delete_pause_tasks"], name)
            if case["state"] in ACTIVE_TASK_STATES:
                self.assertEqual(task["kept_owner"], "alice", name)
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="governor_resume"
                ),
                [],
                name,
            )
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="sleep_wake"
                ),
                [],
                name,
            )
            self.assertEqual(task["state"], case["delete_pause_tasks"], name)

            sess = _session()
            task = _task()
            self.assertEqual(
                _delete_session_soft(
                    sess, [task], [], active_task_policy="cancel_tasks", expected_version=2,
                    trusted_subject="alice", trusted_profile_id="prof-alice-1",
                ),
                (True, None, "deleted_soft"),
                name,
            )
            if case["state"] not in ACTIVE_TASK_STATES:
                self.assertEqual(case["delete_cancel_tasks"], "unchanged", name)
                self.assertEqual(task["state"], case["state"], name)
                self.assertEqual(task["execution_state"], case["execution_state"], name)
            elif case["delete_cancel_tasks"] == "cancelled":
                self.assertEqual((task["state"], task["execution_state"]), ("cancelled", "cancelled_pre_dispatch"), name)
                self.assertNotIn("reserve_held", task, name)
            else:
                self.assertEqual(case["delete_cancel_tasks"], "unknown_outcome", name)
                self.assertEqual(task["state"], case["state"], name)
                self.assertEqual(task["execution_state"], "unknown_outcome", name)
                self.assertTrue(task["reserve_held"], name)
                self.assertTrue(task["reconciliation_required"], name)
                self.assertNotEqual(task["state"], "cancelled", name)
            expected_state_after_cancel = task["state"]
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="governor_resume"
                ),
                [],
                name,
            )
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="sleep_wake"
                ),
                [],
                name,
            )
            self.assertEqual(task["state"], expected_state_after_cancel, name)

            sess = _session()
            task = _task()
            self.assertEqual(
                _move_session(
                    sess,
                    [task],
                    [],
                    expected_version=2,
                    source_project_id="proj-01",
                    target_project_id="proj-02",
                    target_membership_revision=3,
                    current_target_membership_revision=3,
                    actor_has_source_right=True,
                    actor_has_target_right=True,
                    active_task_policy="pause_and_keep_owner",
                ),
                (True, None, "moved"),
                name,
            )
            self.assertEqual((sess["project_id"], sess["version"], sess["permission_revision"]), ("proj-02", 3, 4), name)
            self.assertEqual(task["state"], case["move_pause_and_keep_owner"], name)
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="governor_resume"
                ),
                [],
                name,
            )
            self.assertEqual(
                _governor_resume_or_sleep_wake(
                    [task], {sess["session_id"]: sess}, trigger="sleep_wake"
                ),
                [],
                name,
            )
            self.assertEqual(task["state"], case["move_pause_and_keep_owner"], name)

            sess = _session()
            task = _task()
            move_block = _move_session(
                sess,
                [task],
                [],
                expected_version=2,
                source_project_id="proj-01",
                target_project_id="proj-02",
                target_membership_revision=3,
                current_target_membership_revision=3,
                actor_has_source_right=True,
                actor_has_target_right=True,
                active_task_policy="block_if_incompatible",
            )
            if case["move_block_if_incompatible"] == "allowed":
                self.assertEqual(move_block, (True, None, "moved"), name)
                self.assertEqual(task["state"], case["move_pause_and_keep_owner"], name)
            else:
                self.assertEqual(move_block, (False, -32001, "move_blocked_incompatible_rights"), name)
                self.assertEqual(
                    (sess["project_id"], sess["version"], task["state"]),
                    ("proj-01", 2, case["state"]),
                    name,
                )

            purge_sess = _session(lifecycle_state="deleted_soft")
            purge_task = _task()
            purge_digest = _purge_binding_digest(
                profile_id="prof-alice-1",
                recipient_subject_id="alice",
                session_id="sess-policy",
                expected_version=2,
            )
            purge_rcpts = {
                "rcpt-policy-purge": {
                    "profile_id": "prof-alice-1",
                    "recipient_subject_id": "alice",
                    "request_instance_id": f"req-policy-purge-{name}",
                    "operation": "session.purge",
                    "decision": "purge",
                    "target_id": "sess-policy",
                    "version": 2,
                    "scope": "deleted_soft",
                    "expected_binding": purge_digest,
                    "issued_at_ms": purge_now_ms - 1_000,
                    "expires_at_ms": purge_now_ms + 30_000,
                    "consumed_at_ms": None,
                }
            }
            purge_res = _purge_session(
                purge_sess,
                [purge_task],
                [],
                expected_version=2,
                trusted_subject="alice",
                trusted_profile_id="prof-alice-1",
                sec_ui_receipt_id="rcpt-policy-purge",
                sec_ui_receipt_store=purge_rcpts,
                now_ms=purge_now_ms,
            )
            if case["purge"] == "allowed":
                self.assertEqual(purge_res, (True, None, "purged"), name)
                self.assertTrue(purge_sess.get("body_purged"), name)
                self.assertEqual(purge_sess["lifecycle_state"], "purged", name)
                self.assertTrue(purge_sess["audit_preserved"], name)
                self.assertEqual(purge_rcpts["rcpt-policy-purge"]["consumed_at_ms"], purge_now_ms, name)
            else:
                self.assertEqual(purge_res, (False, -32003, "active_or_unreconciled_tasks"), name)
                self.assertNotIn("body_purged", purge_sess, name)
                self.assertIsNone(purge_rcpts["rcpt-policy-purge"]["consumed_at_ms"], name)

        ds = scn["deleted_soft_mutations"]
        self.assertTrue(set(REGULAR_SESSION_MUTATIONS).issubset(set(ds["denied_methods"])))
        for method in ds["denied_methods"]:
            self.assertEqual(
                _guard_deleted_soft_mutation({"lifecycle_state": "deleted_soft"}, method),
                (False, ds["error_code"], ds["reason"]),
                method,
            )
        for method in ds["allowed_methods"]:
            self.assertEqual(
                _guard_deleted_soft_mutation({"lifecycle_state": "deleted_soft"}, method),
                (True, None, None),
                method,
            )
            self.assertEqual(
                _guard_deleted_soft_mutation({"lifecycle_state": "active"}, method),
                (False, -32003, "not_soft_deleted"),
                method,
            )
        self.assertEqual(
            _guard_deleted_soft_mutation({"lifecycle_state": "active"}, "session.rename"),
            (True, None, None),
        )
        purged_mut = ds["purged_mutations"]
        for method in purged_mut["denied_methods"]:
            self.assertEqual(
                _guard_deleted_soft_mutation(
                    {"lifecycle_state": "purged", "body_purged": True}, method
                ),
                (False, purged_mut["error_code"], purged_mut["reason"]),
                method,
            )
        self.assertEqual(
            _move_session(
                {
                    "session_id": "sess-ds-move",
                    "owner_subject_id": "alice",
                    "project_id": "proj-01",
                    "lifecycle_state": "deleted_soft",
                    "version": 2,
                    "permission_revision": 3,
                },
                [],
                [],
                expected_version=2,
                source_project_id="proj-01",
                target_project_id="proj-02",
                target_membership_revision=3,
                current_target_membership_revision=3,
                actor_has_source_right=True,
                actor_has_target_right=True,
            ),
            (False, -32003, "session_deleted_soft"),
        )

        restore_sess = {
            "session_id": "sess-restore",
            "profile_id": "prof-alice-1",
            "owner_subject_id": "alice",
            "project_id": "proj-01",
            "lifecycle_state": "deleted_soft",
            "version": 5,
            "permission_revision": 7,
        }
        restore_tasks = [
            {"task_id": "t-restore-paused", "state": "paused_by_user"},
            {"task_id": "t-restore-cancelled", "state": "cancelled"},
        ]
        restore_cards = [{"item_id": "c-revoked", "decision_state": "revoked"}]
        self.assertEqual(
            _restore_session(restore_sess, restore_tasks, restore_cards),
            (True, None, "restored"),
        )
        self.assertEqual(
            (
                restore_sess["lifecycle_state"],
                restore_sess["version"],
                restore_sess["permission_revision"],
            ),
            ("active", 6, 8),
        )
        self.assertEqual([t["state"] for t in restore_tasks], ["paused_by_user", "cancelled"])
        self.assertEqual(restore_cards[0]["decision_state"], "revoked")
        self.assertFalse(restore_sess["auto_started_tasks"])
        self.assertFalse(restore_sess["resurrected_revoked_decisions"])

        control_sess = {
            "session_id": "sess-control",
            "lifecycle_state": "active",
            "project_id": "proj-01",
            "permission_revision": 3,
        }
        control_tasks = [
            {
                "task_id": "t-gov",
                "session_id": "sess-control",
                "state": "paused_by_governor",
                "permission_revision_at_pause": 3,
                "project_id_at_pause": "proj-01",
                "current_right_valid": True,
            },
            {
                "task_id": "t-sleep",
                "session_id": "sess-control",
                "state": "paused_on_sleep",
                "permission_revision_at_pause": 3,
                "project_id_at_pause": "proj-01",
                "current_right_valid": True,
            },
            {
                "task_id": "t-stale-rev",
                "session_id": "sess-control",
                "state": "paused_by_governor",
                "permission_revision_at_pause": 2,
                "project_id_at_pause": "proj-01",
                "current_right_valid": True,
            },
        ]
        self.assertEqual(
            _governor_resume_or_sleep_wake(
                control_tasks, {"sess-control": control_sess}, trigger="governor_resume"
            ),
            ["t-gov"],
        )
        self.assertEqual(
            [t["state"] for t in control_tasks],
            ["running", "paused_on_sleep", "paused_by_governor"],
        )
        self.assertEqual(
            _governor_resume_or_sleep_wake(
                control_tasks, {"sess-control": control_sess}, trigger="sleep_wake"
            ),
            ["t-sleep"],
        )
        self.assertEqual(
            [t["state"] for t in control_tasks],
            ["running", "running", "paused_by_governor"],
        )
        self.assertEqual(
            _governor_resume_or_sleep_wake(
                [{"task_id": "t-deleted-gov", "session_id": "sess-del", "state": "paused_by_governor"}],
                {"sess-del": {"lifecycle_state": "deleted_soft", "project_id": "proj-01", "permission_revision": 4}},
                trigger="governor_resume",
            ),
            [],
        )
        self.assertEqual(
            _governor_resume_or_sleep_wake(
                [{"task_id": "t-sleep-gov", "session_id": "sess-control", "state": "paused_on_sleep", "project_id_at_pause": "proj-01"}],
                {"sess-control": {"lifecycle_state": "active", "project_id": "proj-02", "permission_revision": 3}},
                trigger="sleep_wake",
            ),
            [],
        )
        gov_checks = scn["governor_resume_checks"]
        for case in gov_checks["cases"]:
            sess_copy = copy.deepcopy(gov_checks["session"])
            task_copy = copy.deepcopy(case["task"])
            resumed = _governor_resume_or_sleep_wake(
                [task_copy], {sess_copy["session_id"]: sess_copy}, trigger=case["trigger"]
            )
            self.assertEqual(bool(resumed), case["expected_resumed"], case["name"])
            expected_state = "running" if case["expected_resumed"] else case["task"]["state"]
            self.assertEqual(task_copy["state"], expected_state, case["name"])
        controls = self.data["control_semantics"]
        self.assertTrue(controls["mock_governor_resume_resumes_all_paused_by_governor_without_session_check"])
        self.assertTrue(controls["mock_poll_events_returns_raw_seq_without_oldest_available_check"])

    def test_session_messages_pagination_and_resume_task_selection(self) -> None:
        msgs_scn = self.data["messages_pagination_scenario"]
        messages = copy.deepcopy(msgs_scn["messages"])
        page1, cursor1 = _read_session_messages(
            messages,
            subject=msgs_scn["subject"],
            permission_revision=msgs_scn["permission_revision"],
            limit=msgs_scn["page_size"],
        )
        self.assertIsNotNone(cursor1)
        self.assertEqual(
            [m["message_id"] for m in page1],
            msgs_scn["expected_pages"][0],
        )
        page2, cursor2 = _read_session_messages(
            messages,
            subject=msgs_scn["subject"],
            permission_revision=msgs_scn["permission_revision"],
            limit=msgs_scn["page_size"],
            page_cursor=cursor1,
        )
        self.assertIsNone(cursor2)
        self.assertEqual(
            [m["message_id"] for m in page2],
            msgs_scn["expected_pages"][1],
        )
        crawled = [m["message_id"] for m in page1 + page2]
        self.assertNotIn("msg-hidden-other", crawled)
        self.assertNotIn("msg-missing-audience", crawled)
        for m in page1 + page2:
            self.assertNotIn("visible_to", m)
        bob_page, _ = _read_session_messages(
            messages,
            subject="bob",
            permission_revision=msgs_scn["permission_revision"],
            limit=10,
        )
        self.assertEqual([m["message_id"] for m in bob_page], ["msg-2"])
        self.assertNotIn("visible_to", bob_page[0])
        with self.assertRaises(ValueError):
            _read_session_messages(
                messages,
                subject=msgs_scn["subject"],
                permission_revision=msgs_scn["stale_permission_revision"],
                limit=msgs_scn["page_size"],
                page_cursor=cursor1,
            )

        res_scn = self.data["resume_task_selection_scenario"]
        sess = copy.deepcopy(res_scn["session"])
        tasks = copy.deepcopy(res_scn["tasks"])
        self.assertEqual(
            _resume_session(
                sess,
                tasks,
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
            ),
            (True, None, "resumed"),
        )
        resumed_task = next(t for t in tasks if t["task_id"] == res_scn["expected_resumed"]["task_id"])
        self.assertEqual(
            {
                "task_id": resumed_task["task_id"],
                "run_id": resumed_task["run_id"],
                "previous_run_id": resumed_task["previous_run_id"],
                "fencing_epoch": resumed_task["fencing_epoch"],
                "session_version": sess["version"],
            },
            res_scn["expected_resumed"],
        )
        self.assertEqual(next(t for t in tasks if t["task_id"] == "task-a")["state"], "running")

        errors = res_scn["errors"]
        ambiguous_sess = copy.deepcopy(res_scn["session"])
        ambiguous_tasks = copy.deepcopy(res_scn["tasks"])
        ambiguous_tasks[0]["state"] = "paused_by_user"
        self.assertEqual(
            _resume_session(
                ambiguous_sess, ambiguous_tasks,
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
            ),
            (False, errors["ambiguous_tasks"]["code"], errors["ambiguous_tasks"]["reason"]),
        )
        self.assertEqual(ambiguous_sess, res_scn["session"])
        none_sess = copy.deepcopy(res_scn["session"])
        none_tasks = copy.deepcopy(res_scn["tasks"])
        none_tasks[1]["state"] = "running"
        self.assertEqual(
            _resume_session(
                none_sess, none_tasks,
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
            ),
            (False, errors["no_resumable_task"]["code"], errors["no_resumable_task"]["reason"]),
        )
        epoch_sess = copy.deepcopy(res_scn["session"])
        epoch_tasks = copy.deepcopy(res_scn["tasks"])
        self.assertEqual(
            _resume_session(
                epoch_sess, epoch_tasks,
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"] - 1,
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
                task_id="task-c",
            ),
            (False, errors["epoch_conflict"]["code"], errors["epoch_conflict"]["reason"]),
        )
        self.assertEqual(epoch_sess, res_scn["session"])
        self.assertEqual(
            _resume_session(
                copy.deepcopy(res_scn["session"]), copy.deepcopy(res_scn["tasks"]),
                expected_version=res_scn["expected_version"] - 1,
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
            ),
            (False, errors["version_conflict"]["code"], errors["version_conflict"]["reason"]),
        )
        self.assertEqual(
            _resume_session(
                copy.deepcopy(res_scn["session"]), copy.deepcopy(res_scn["tasks"]),
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
                governor_paused=True,
            ),
            (False, errors["governor_paused"]["code"], errors["governor_paused"]["reason"]),
        )
        self.assertEqual(
            _resume_session(
                copy.deepcopy(res_scn["session"]), copy.deepcopy(res_scn["tasks"]),
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=True,
                task_id="task-a",
            ),
            (False, -32003, "task_not_resumable"),
        )
        self.assertEqual(
            _resume_session(
                copy.deepcopy(res_scn["session"]), copy.deepcopy(res_scn["tasks"]),
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                actor_has_resume_right=True,
                expected_permission_revision=res_scn["expected_permission_revision"] + 1,
            ),
            (
                False,
                errors["permission_revision_conflict"]["code"],
                errors["permission_revision_conflict"]["reason"],
            ),
        )
        self.assertEqual(
            _resume_session(
                copy.deepcopy(res_scn["session"]), copy.deepcopy(res_scn["tasks"]),
                expected_version=res_scn["expected_version"],
                expected_epoch=res_scn["expected_epoch"],
                expected_permission_revision=res_scn["expected_permission_revision"],
                actor_has_resume_right=False,
            ),
            (False, -32001, "policy_denied"),
        )
        for lost_binding_task in (
            {k: v for k, v in res_scn["tasks"][1].items() if k != "session_id"},
            {**res_scn["tasks"][1], "session_id": "sess-other"},
        ):
            lost_sess = copy.deepcopy(res_scn["session"])
            lost_tasks = [copy.deepcopy(res_scn["tasks"][0]), copy.deepcopy(lost_binding_task)]
            self.assertEqual(
                _resume_session(
                    lost_sess,
                    lost_tasks,
                    expected_version=res_scn["expected_version"],
                    expected_epoch=res_scn["expected_epoch"],
                    expected_permission_revision=res_scn["expected_permission_revision"],
                    actor_has_resume_right=True,
                    task_id="task-c",
                ),
                (False, -32003, "task_not_resumable"),
            )


class TestInboxRecoveryAndIdempotencyP0(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = load_json_unique(INBOX_FIXTURE)
        cls.lifecycle = load_json_unique(LIFECYCLE_FIXTURE)

    def test_five_card_types_no_secret_leak_and_no_fake_task(self) -> None:
        cards = self.data["cards_5_types"]
        self.assertEqual(
            {c["item_type"] for c in cards},
            {
                "action_approval",
                "t2_memory_proposal",
                "capability_diff",
                "tofu_domain_binding",
                "policy_error_notice",
            },
        )
        forbidden = frozenset(self.data["forbidden_card_keys"])
        for c in cards:
            self.assertIsNone(_contains_any_key(c, forbidden), f"leaked key in {c['item_id']}")
            self.assertFalse(_safe_reason_has_bank_card_data(c["safe_reason"]), c["item_id"])
        required_summary_fields = {
            "item_id",
            "item_type",
            "version",
            "project_id",
            "source_ref",
            "safe_reason",
            "created_at_ms",
            "expires_at_ms",
            "allowed_actions",
            "decision_state",
            "execution_state",
            "requires_sec_ui",
        }
        list_examples = self.data["rpc_examples"]["inbox.list"]
        for result in (
            list_examples["pending_result"],
            list_examples["resolved_result"],
            list_examples["notices_result"],
            list_examples["session_filtered_result"],
        ):
            for item in result["items"]:
                self.assertTrue(required_summary_fields.issubset(item.keys()), item["item_id"])
                self.assertFalse(_safe_reason_has_bank_card_data(item["safe_reason"]), item["item_id"])
        self.assertTrue(_safe_reason_has_bank_card_data("Оплатить картой 4111 1111 1111 1111"))
        self.assertTrue(_safe_reason_has_bank_card_data("CVV 123"))
        tofu = next(c for c in cards if c["item_type"] == "tofu_domain_binding")
        self.assertIsNone(tofu["task_id"])
        self.assertTrue(tofu["requires_sec_ui"])
        self.assertEqual(
            set(tofu["canonical_bound_payload"]["max_budget"].keys()),
            {"max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"},
        )
        inbox_get_res = self.data["rpc_examples"]["inbox.get"]["result"]
        self.assertEqual(inbox_get_res["canonical_bound_payload"], tofu["canonical_bound_payload"])
        self.assertEqual(inbox_get_res["peer_scope"], tofu["peer_scope"])
        self.assertEqual(inbox_get_res["expires_at_ms"], tofu["expires_at_ms"])
        self.assertEqual(inbox_get_res["project_id"], tofu["project_id"])
        self.assertEqual(inbox_get_res["source_ref"], tofu["source_ref"])
        self.assertEqual(inbox_get_res["created_at_ms"], tofu["created_at_ms"])
        self.assertFalse(_safe_reason_has_bank_card_data(inbox_get_res["safe_reason"]))
        self.assertIsNone(_contains_any_key(inbox_get_res, forbidden))
        notice = next(c for c in cards if c["item_type"] == "policy_error_notice")
        self.assertEqual(notice["allowed_actions"], ["acknowledge_read"])
        self.assertEqual(notice["decision_state"], "not_applicable")
        self.assertEqual(notice["error_code"], -32603)
        self.assertNotEqual(notice["error_code"], -32001)
        t2 = next(c for c in cards if c["item_type"] == "t2_memory_proposal")
        self.assertFalse(t2["visible_in_prompt"])
        self.assertEqual(self.data["two_requests_one_session_scenario"]["replayed_event"]["event_type"], "t2_proposal_queued")
        committed = self.data["operation_receipt_examples"]["committed_result"]["result"]
        self.assertTrue(set(committed.keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(committed["delivery_state"], "not_sent")
        self.assertEqual(
            (committed["result"]["item_id"], committed["result"]["decision_state"], committed["result"]["execution_state"]),
            ("inb-act-01", "approved", "not_started"),
        )
        self.assertNotIn("approval_id", committed)
        self.assertNotIn("approval_status", committed)

    def test_cursor_aba_rejects_old_cursor_without_leakage(self) -> None:
        aba = self.data["cursor_aba_scenario"]
        final_state = aba["transitions"][-1]
        res = _check_scoped_cursor(
            aba["initial_cursor"],
            {
                "profile_id": final_state["profile_id"],
                "subject_id": final_state["subject_id"],
                "scope_id": final_state["scope_id"],
                "permission_revision": final_state["permission_revision"],
                "view_epoch": final_state["view_epoch"],
            },
            oldest_available_seq=1,
            latest_seq=13,
        )
        self.assertEqual(res, {"cursor_status": "snapshot_required", "reason": "cursor_invalid", "events": []})

    def test_projection_poll_dto_opaque_cursor_dense_viewer_seq_and_zero_leak(self) -> None:
        examples = self.data["agui_poll_negotiation_examples"]["projection_poll_examples"]
        self.assertEqual(
            self.data["agui_poll_negotiation_examples"]["scoped_valid"]["request"]["params"][
                "params_schema_version"
            ],
            1,
        )
        self.assertEqual(examples["params_schema_version"], 1)
        self.assertEqual(set(examples["projection_kinds"]), set(PROJECTION_KINDS))
        self.assertEqual(examples["since_seq_zero_rejected"]["error"]["code"], -32001)
        self.assertFalse(examples["since_seq_zero_rejected"]["leaks_events_position_or_counts"])
        self.assertEqual(examples["foreign_or_stale_cursor_error"]["error"]["code"], -32001)
        self.assertFalse(examples["foreign_or_stale_cursor_error"]["leaks_events_position_or_counts"])
        leaked_fields = frozenset(
            {
                "seq",
                "next_seq",
                "stream_cursor",
                "next_cursor",
                "opaque_cursor",
                "viewer_seq",
                "position",
                "counts",
                "last_internal_seq",
                "last_viewer_seq",
            }
        )
        for event in examples["result"]["events"]:
            self.assertIn("viewer_seq", event)
            self.assertNotIn("seq", event)
        self.assertNotIn("next_seq", examples["result"])
        self.assertIsInstance(examples["result"]["opaque_cursor"], str)

        internal_events = [
            {"seq": 101, "event_type": "task_status_updated", "state": "running", "visible_to": ["alice"]},
            {"seq": 102, "event_type": "capability_diff", "visible_to": ["alice"]},
            {"seq": 103, "event_type": "task_status_updated", "state": "paused_by_user", "visible_to": ["alice"]},
            {"seq": 104, "event_type": "structured_panel_rendered", "visible_to": ["alice"]},
            {"seq": 105, "event_type": "tofu_domain_binding", "visible_to": ["alice"]},
        ]
        internal_before = copy.deepcopy(internal_events)
        ctx = {
            "profile_id": "prof-alice-1",
            "subject_id": "alice",
            "scope_id": "projection:shared",
            "permission_revision": 4,
            "view_epoch": 2,
        }
        store: dict[str, dict[str, Any]] = {}
        shared = _poll_projection_events(
            events=internal_events,
            request_params={"params_schema_version": 1, "projection_kind": "shared"},
            current_ctx=ctx,
            cursor_store=store,
            projection_kind="shared",
        )
        self.assertEqual([e["viewer_seq"] for e in shared["events"]], [1, 2, 3, 4, 5])
        self.assertTrue(shared["opaque_cursor"].startswith("oc-"))
        self.assertNotIn("next_seq", shared)
        self.assertIsNone(_contains_any_key(shared, leaked_fields - {"opaque_cursor", "viewer_seq"}))
        for event in shared["events"]:
            self.assertNotIn("seq", event)
        self.assertEqual(internal_events, internal_before)
        self.assertEqual(store[shared["opaque_cursor"]]["last_internal_seq"], 105)
        self.assertEqual(store[shared["opaque_cursor"]]["last_viewer_seq"], 5)

        cursor1 = shared["opaque_cursor"]
        second = _poll_projection_events(
            events=internal_events
            + [{"seq": 106, "event_type": "task_status_updated", "state": "completed", "visible_to": ["alice"]}],
            request_params={"params_schema_version": 1, "projection_kind": "shared", "opaque_cursor": cursor1},
            current_ctx=ctx,
            cursor_store=store,
            projection_kind="shared",
        )
        self.assertEqual([e["viewer_seq"] for e in second["events"]], [6])
        self.assertNotIn("seq", second["events"][0])
        for event in second["events"]:
            self.assertEqual(event["viewer_seq"], 6)

        # Trusted oldest_available_seq eviction boundary for projection cursors.
        evict_store: dict[str, dict[str, Any]] = {}
        at_105 = _poll_projection_events(
            events=internal_events,
            request_params={"params_schema_version": 1, "projection_kind": "shared"},
            current_ctx=ctx,
            cursor_store=evict_store,
            projection_kind="shared",
            oldest_available_seq=1,
        )
        cursor_105 = at_105["opaque_cursor"]
        self.assertEqual(evict_store[cursor_105]["last_internal_seq"], 105)
        lost_tail_events = internal_events + [
            {"seq": 111, "event_type": "task_status_updated", "state": "completed", "visible_to": ["alice"]},
        ]
        evicted_resp = _poll_projection_events(
            events=lost_tail_events,
            request_params={
                "params_schema_version": 1,
                "projection_kind": "shared",
                "opaque_cursor": cursor_105,
            },
            current_ctx=ctx,
            cursor_store=copy.deepcopy(evict_store),
            projection_kind="shared",
            oldest_available_seq=111,
        )
        self.assertEqual(evicted_resp, _projection_cursor_error())
        self.assertEqual(set(evicted_resp.keys()), {"error"})
        self.assertIsNone(_contains_any_key(evicted_resp["error"], leaked_fields))
        boundary_events = internal_events + [
            {"seq": 106, "event_type": "task_status_updated", "state": "completed", "visible_to": ["alice"]},
            {"seq": 107, "event_type": "task_status_updated", "state": "paused_by_user", "visible_to": ["bob"]},
            {"seq": 108, "event_type": "task_status_updated", "state": "completed", "visible_to": ["alice"]},
        ]
        still_available = _poll_projection_events(
            events=boundary_events,
            request_params={
                "params_schema_version": 1,
                "projection_kind": "shared",
                "opaque_cursor": cursor_105,
            },
            current_ctx=ctx,
            cursor_store=copy.deepcopy(evict_store),
            projection_kind="shared",
            oldest_available_seq=106,
        )
        self.assertEqual([e["viewer_seq"] for e in still_available["events"]], [6, 7])
        for event in still_available["events"]:
            self.assertNotIn("seq", event)
        boundary_evicted = _poll_projection_events(
            events=boundary_events,
            request_params={
                "params_schema_version": 1,
                "projection_kind": "shared",
                "opaque_cursor": cursor_105,
            },
            current_ctx=ctx,
            cursor_store=copy.deepcopy(evict_store),
            projection_kind="shared",
            oldest_available_seq=107,
        )
        self.assertEqual(boundary_evicted, _projection_cursor_error())
        inflated_oldest = _poll_projection_events(
            events=boundary_events,
            request_params={
                "params_schema_version": 1,
                "projection_kind": "shared",
                "opaque_cursor": cursor_105,
            },
            current_ctx=ctx,
            cursor_store=copy.deepcopy(evict_store),
            projection_kind="shared",
            oldest_available_seq=111,
        )
        self.assertEqual(inflated_oldest, _projection_cursor_error())

        # Filtered projection gets dense viewer_seq without gaps from filtered-out internal events.
        filtered_ctx = {**ctx, "scope_id": "projection:filtered"}
        filtered = _poll_projection_events(
            events=internal_events,
            request_params={
                "params_schema_version": 1,
                "projection_kind": "filtered",
                "filter_id": "filter-active",
            },
            current_ctx=filtered_ctx,
            cursor_store={},
            projection_kind="filtered",
            allowed_event_types=frozenset({"task_status_updated", "tofu_domain_binding"}),
        )
        self.assertEqual([e["viewer_seq"] for e in filtered["events"]], [1, 2, 3])
        self.assertEqual(
            [e["event_type"] for e in filtered["events"]],
            ["task_status_updated", "task_status_updated", "tofu_domain_binding"],
        )
        for event in filtered["events"]:
            self.assertNotIn("seq", event)
        multi_ctx = {**ctx, "scope_id": "projection:multi_profile"}
        multi = _poll_projection_events(
            events=internal_events,
            request_params={"params_schema_version": 1, "projection_kind": "multi_profile"},
            current_ctx=multi_ctx,
            cursor_store={},
            projection_kind="multi_profile",
        )
        self.assertEqual([e["viewer_seq"] for e in multi["events"]], [1, 2, 3, 4, 5])

        # Any since_seq including 0 is rejected -32001 with no events/position/counts leak.
        for bad_since in (0, 1, None):
            bad_resp = _poll_projection_events(
                events=internal_events,
                request_params={
                    "params_schema_version": 1,
                    "projection_kind": "shared",
                    "since_seq": bad_since,
                },
                current_ctx=ctx,
                cursor_store={},
                projection_kind="shared",
            )
            self.assertEqual(
                bad_resp,
                {
                    "error": {
                        "code": -32001,
                        "message": "policy denied",
                        "data": {"reason": "since_seq_not_allowed"},
                    }
                },
            )
            self.assertIsNone(_contains_any_key(bad_resp["error"], leaked_fields))

        # Explicit since_seq is policy denial even when projection_kind itself is invalid.
        bad_kind_since = _poll_projection_events(
            events=internal_events,
            request_params={"params_schema_version": 1, "projection_kind": "bogus", "since_seq": 0},
            current_ctx=ctx,
            cursor_store={},
            projection_kind="bogus",
        )
        self.assertEqual(
            (bad_kind_since["error"]["code"], bad_kind_since["error"]["data"]["reason"]),
            (-32001, "since_seq_not_allowed"),
        )
        self.assertIsNone(_contains_any_key(bad_kind_since["error"], leaked_fields))

        # Server allowlists event objects/fields and filters visibility before dense numbering.
        raw_projection_events = [
            {
                "seq": 201, "event_type": "task_status_updated", "state": "running",
                "secret": "raw-secret", "next_seq": 999, "raw_value": "4111111111111111",
                "tool_args": {"secret": True}, "visible_to": ["alice"],
            },
            {
                "seq": 202, "event_type": "task_status_updated", "state": "paused_by_user",
                "secret": "bob-secret", "visible_to": ["bob"],
            },
            {
                "seq": 203, "event_type": "task_status_updated", "state": "completed",
                "secret": "hidden-secret", "visible_to": ["alice"], "min_permission_revision": 9,
            },
            {
                "seq": 204, "event_type": "task_status_updated", "state": "completed",
                "visible_to": ["alice"],
            },
            {
                "seq": 205, "event_type": "unknown_event_type", "state": "running",
                "secret": "unknown-secret", "visible_to": ["alice"],
            },
            {
                "seq": 206, "event_type": "task_status_updated", "state": "running",
                "secret": "no-audience-secret",
            },
        ]
        raw_before = copy.deepcopy(raw_projection_events)
        neg_store: dict[str, dict[str, Any]] = {}
        neg = _poll_projection_events(
            events=raw_projection_events,
            request_params={"params_schema_version": 1, "projection_kind": "filtered"},
            current_ctx={**ctx, "scope_id": "projection:negative"},
            cursor_store=neg_store,
            projection_kind="filtered",
        )
        self.assertEqual([e["viewer_seq"] for e in neg["events"]], [1, 2])
        self.assertEqual([e["state"] for e in neg["events"]], ["running", "completed"])
        for event in neg["events"]:
            self.assertTrue(
                set(event.keys()).issubset({"viewer_seq", "event_type", "state"})
            )
        neg_dump = json.dumps(neg, ensure_ascii=False)
        for leaked in ("raw-secret", "bob-secret", "hidden-secret", "no-audience-secret", "4111111111111111", "next_seq", "secret", "raw_value", "tool_args"):
            self.assertNotIn(leaked, neg_dump)
        self.assertEqual(raw_projection_events, raw_before)
        self.assertEqual(neg_store[neg["opaque_cursor"]]["last_internal_seq"], 206)
        self.assertEqual(neg_store[neg["opaque_cursor"]]["last_viewer_seq"], 2)
        local_projection_err = examples["local_method_for_shared_projection_error"]
        self.assertEqual(local_projection_err["error"]["code"], -32602)
        self.assertEqual(local_projection_err["error"]["data"]["reason"], "projection_dto_required")

        # Foreign, stale, unknown, replayed, and cross-projection cursors share one zero-leak error.
        fresh_store: dict[str, dict[str, Any]] = {}
        fresh = _poll_projection_events(
            events=internal_events,
            request_params={"params_schema_version": 1, "projection_kind": "shared"},
            current_ctx=ctx,
            cursor_store=fresh_store,
            projection_kind="shared",
        )
        fresh_cursor = fresh["opaque_cursor"]
        foreign_ctx = {**ctx, "profile_id": "prof-bob-2", "subject_id": "bob"}
        stale_ctx = {**ctx, "permission_revision": 5}
        errors = []
        for call_ctx, call_kind, call_cursor, call_store in (
            (foreign_ctx, "shared", fresh_cursor, fresh_store),
            (stale_ctx, "shared", fresh_cursor, fresh_store),
            (ctx, "shared", "oc-unknown-cursor", fresh_store),
            (ctx, "filtered", fresh_cursor, fresh_store),
            (ctx, "shared", cursor1, store),
        ):
            err_resp = _poll_projection_events(
                events=internal_events,
                request_params={
                    "params_schema_version": 1,
                    "projection_kind": call_kind,
                    "opaque_cursor": call_cursor,
                },
                current_ctx=call_ctx,
                cursor_store=call_store,
                projection_kind=call_kind,
            )
            errors.append(err_resp)
            self.assertEqual(set(err_resp.keys()), {"error"})
            self.assertIsNone(_contains_any_key(err_resp["error"], leaked_fields))
        for err_resp in errors:
            self.assertEqual(err_resp, errors[0])
            self.assertEqual(
                (err_resp["error"]["code"], err_resp["error"]["data"]["reason"]),
                (-32001, "projection_cursor_invalid"),
            )

        # params_schema_version is required for the new DTO.
        for bad_params in (
            {"projection_kind": "shared"},
            {"params_schema_version": 2, "projection_kind": "shared"},
        ):
            bad_schema = _poll_projection_events(
                events=internal_events,
                request_params=bad_params,
                current_ctx=ctx,
                cursor_store={},
                projection_kind="shared",
            )
            self.assertEqual(
                (bad_schema["error"]["code"], bad_schema["error"]["data"]["reason"]),
                (-32602, "unsupported_params_schema_version"),
            )

    def test_two_requests_one_session_and_replayed_event_idempotence(self) -> None:
        scn = self.data["two_requests_one_session_scenario"]
        all_cards = {
            c["item_id"]: copy.deepcopy(c)
            for c in self.data["cards_5_types"]
        }
        full_initial_counts = _inbox_counts(list(all_cards.values()))
        self.assertEqual(
            full_initial_counts,
            {"pending_decisions": 4, "resolved_decisions": 0, "unread_notices": 1, "sessions_awaiting_user": 1},
        )
        self.assertEqual(full_initial_counts, scn["full_inbox_initial_counts"])
        list_examples = self.data["rpc_examples"]["inbox.list"]
        pending_res = list_examples["pending_result"]
        self.assertEqual(
            {i["item_id"] for i in pending_res["items"]},
            {c["item_id"] for c in all_cards.values() if c["decision_state"] == "pending"},
        )
        for key, val in full_initial_counts.items():
            self.assertEqual(pending_res[key], val)
        notices_res = list_examples["notices_result"]
        self.assertEqual(
            (notices_res["snapshot_version"], notices_res["stream_cursor"]["seq"]),
            (pending_res["snapshot_version"], pending_res["stream_cursor"]["seq"]),
        )
        self.assertEqual([i["item_id"] for i in notices_res["items"]], ["inb-err-01"])
        for key, val in full_initial_counts.items():
            self.assertEqual(notices_res[key], val)
        self.assertEqual(
            list_examples["session_filtered_request"]["params"]["session_id"],
            scn["session_id"],
        )
        filtered_res = list_examples["session_filtered_result"]
        self.assertEqual(
            {i["item_id"] for i in filtered_res["items"]},
            {"inb-act-01", "inb-t2-01", "inb-err-01"},
        )
        resolved_cards = copy.deepcopy(all_cards)
        resolved_cards["inb-t2-01"]["decision_state"] = "approved"
        resolved_counts = _inbox_counts(list(resolved_cards.values()))
        resolved_res = list_examples["resolved_result"]
        self.assertEqual([i["item_id"] for i in resolved_res["items"]], ["inb-t2-01"])
        for key, val in resolved_counts.items():
            self.assertEqual(resolved_res[key], val)
        self.assertGreater(resolved_res["snapshot_version"], pending_res["snapshot_version"])
        self.assertGreater(resolved_res["stream_cursor"]["seq"], pending_res["stream_cursor"]["seq"])
        linked_scn = self.lifecycle["sess01_two_decisions_linked_scenario"]
        linked = linked_scn["result"]
        base_list = self.lifecycle["rpc_examples"]["session.list"]["result"]
        self.assertEqual(scn["scenario_id"], "sess01_two_requests_inbox")
        self.assertEqual(linked_scn["scenario_id"], "sess01_two_decisions_linked")
        self.assertEqual(scn["journal_id"], linked_scn["journal_id"])
        self.assertEqual((scn["stream_seq"], linked_scn["stream_seq"]), (220, 220))
        self.assertEqual((scn["inbox_snapshot_version"], linked_scn["inbox_snapshot_version"]), (22, 22))
        self.assertEqual((scn["catalog_snapshot_version"], linked_scn["catalog_snapshot_version"]), (43, 43))
        self.assertEqual(linked["snapshot_version"], linked_scn["catalog_snapshot_version"])
        self.assertNotEqual(linked["snapshot_version"], pending_res["snapshot_version"])
        self.assertEqual(base_list["total_count"], 6)
        self.assertEqual((base_list["snapshot_version"], base_list["stream_cursor"]["seq"]), (42, 120))
        self.assertNotEqual(base_list["snapshot_version"], linked["snapshot_version"])
        self.assertNotEqual(base_list["stream_cursor"]["seq"], linked["stream_cursor"]["seq"])
        self.assertEqual(
            linked["stream_cursor"]["seq"], pending_res["stream_cursor"]["seq"]
        )
        self.assertEqual(
            linked["stream_cursor"]["seq"], filtered_res["stream_cursor"]["seq"]
        )
        self.assertEqual(linked["stream_cursor"]["seq"], 220)
        self.assertEqual(pending_res["stream_cursor"]["seq"], 220)
        self.assertEqual(pending_res["snapshot_version"], 22)
        self.assertEqual(filtered_res["snapshot_version"], 22)
        linked_row = next(x for x in linked["items"] if x["session_id"] == scn["session_id"])
        self.assertEqual(linked_row["pending_decisions"], filtered_res["pending_decisions"])
        self.assertEqual(linked_row["awaiting_user"], True)
        self.assertEqual(linked["sessions_awaiting_user"], filtered_res["sessions_awaiting_user"])

        cards = {
            c["item_id"]: copy.deepcopy(c)
            for c in self.data["cards_5_types"]
            if c["session_id"] == scn["session_id"]
        }
        self.assertEqual(_inbox_counts(list(cards.values())), scn["initial_counts"])
        for key, val in _inbox_counts(list(cards.values())).items():
            self.assertEqual(filtered_res[key], val)

        # Reading policy error notice clears unread_notices without accepting any decision
        cards["inb-err-01"]["read_at_ms"] = 1766501050000
        self.assertEqual(_inbox_counts(list(cards.values())), scn["after_ack_notice_counts"])

        target_id = scn["decide_on_device_2"]["item_id"]
        cards[target_id]["decision_state"] = "approved"
        self.assertEqual(_inbox_counts(list(cards.values())), scn["reopen_after_dropped_events_counts"])

        ev = scn["replayed_event"]
        existing = cards.get(ev["item_id"])
        if existing is None or existing["version"] < ev["version"]:
            cards[ev["item_id"]] = {"decision_state": "pending", "version": ev["version"]}
        self.assertEqual(cards[target_id]["decision_state"], "approved")
        self.assertEqual(_inbox_counts(list(cards.values())), scn["reopen_after_dropped_events_counts"])

    def test_replay_request_uses_shared_issue97_vectors(self) -> None:
        vectors = load_json_unique(ROOT / "fixtures/epic32/replay_canonical_vectors.json")
        for case in vectors["parity_vectors"]:
            with self.subTest(case=case["id"]):
                expected = hashlib.sha256(case["expected_canonical_json"].encode()).hexdigest()
                self.assertEqual(
                    replay_request_digest(
                        case["method"], case["params_schema_version"], json.loads(case["raw_params_json"])
                    ),
                    expected,
                )
        for invalid in [float("nan"), float("inf"), -(2**53)]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                replay_request_digest("inbox.decide", 1, {"value": invalid})

    def test_concurrent_decide_race_replay_capability_and_zero_oracle(self) -> None:
        replay_cases = self.data["operation_key_replay_cases"]
        self.assertEqual(replay_cases["required_capability_flag"], RPC_REPLAY_V1_CAPABILITY)
        self.assertEqual(
            replay_cases["minimal_issue_97_methods"],
            list(MINIMAL_ISSUE97_REPLAY_METHODS),
        )
        self.assertEqual(replay_cases["per_method_capability_prefix"], PER_METHOD_REPLAY_PREFIX)
        proposed_35_caps = list(replay_cases["inbox_decide_required_capabilities"])
        self.assertEqual(
            proposed_35_caps,
            [RPC_REPLAY_V1_CAPABILITY, f"{PER_METHOD_REPLAY_PREFIX}inbox.decide"],
        )

        # v0.9.0 without rpc_replay_v1 blocks all mutating retries; minimal #97 covers only
        # task.create/task.append_journal and MUST reject inbox.decide without per-method opt-in.
        self.assertFalse(_can_retry_mutating_rpc([], "task.create"))
        self.assertFalse(_can_retry_mutating_rpc([], "task.append_journal"))
        self.assertFalse(_can_retry_mutating_rpc([], "inbox.decide"))
        self.assertTrue(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY], "task.create"))
        self.assertTrue(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY], "task.append_journal"))
        self.assertFalse(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY], "inbox.decide"))
        self.assertFalse(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY], "inbox.ack_notice"))
        self.assertFalse(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY], "operation.get_receipt"))
        self.assertFalse(_can_retry_mutating_rpc([f"{PER_METHOD_REPLAY_PREFIX}inbox.decide"], "inbox.decide"))
        self.assertFalse(
            _can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY, f"{PER_METHOD_REPLAY_PREFIX}inbox.decide_extra"], "inbox.decide")
        )
        self.assertFalse(
            _can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY, f"{PER_METHOD_REPLAY_PREFIX}operation.get_receipt"], "operation.get_receipt")
        )
        self.assertFalse(_can_retry_mutating_rpc([RPC_REPLAY_V1_CAPABILITY, PER_METHOD_REPLAY_PREFIX], ""))
        self.assertTrue(_can_retry_mutating_rpc(proposed_35_caps, "inbox.decide"))
        self.assertFalse(_can_retry_mutating_rpc(proposed_35_caps, "inbox.ack_notice"))
        self.assertFalse(_can_retry_mutating_rpc(proposed_35_caps, "session.batch_apply"))
        self.assertFalse(_can_retry_mutating_rpc(proposed_35_caps, "operation.get_receipt"))

        # Negative test of the old minimal #97 mode: one general flag must not retry inbox.decide
        # or cause a second effect after a disconnect.
        old_mode = replay_cases["old_mode_inbox_decide_rejection"]
        old_caps = list(old_mode["advertised_capabilities"])
        self.assertEqual(old_caps, [RPC_REPLAY_V1_CAPABILITY])
        self.assertEqual(old_mode["method"], "inbox.decide")
        self.assertFalse(old_mode["client_may_send_keyed_retry"])
        self.assertFalse(old_mode["fallback_to_no_key_allowed"])
        self.assertEqual(old_mode["client_local_state_after_disconnect"], "outcome_unknown")
        self.assertEqual(old_mode["max_effects"], 1)
        self.assertEqual(old_mode["server_error_on_keyed_send"]["code"], -32602)
        self.assertNotIn("data", old_mode["server_error_on_keyed_send"])

        old_state = {"decision_state": "pending", "executions": 0}
        old_state["decision_state"] = "approved"
        old_state["executions"] += 1
        old_client_local_state = "outcome_unknown"
        if _can_retry_mutating_rpc(old_caps, "inbox.decide"):
            old_state["executions"] += 1
        self.assertEqual((old_state["executions"], old_client_local_state), (1, "outcome_unknown"))
        # Even if a keyed retry reaches a minimal #97 server without rpc_replay_v1:inbox.decide,
        # it fails closed with bare -32602 (no receipt_state, no no-key fallback, no second effect).
        if not _can_retry_mutating_rpc(old_caps, "inbox.decide"):
            minimal_server_reply = {"error": copy.deepcopy(old_mode["server_error_on_keyed_send"])}
        else:
            old_state["executions"] += 1
            minimal_server_reply = {"result": {"decision_state": "approved"}}
        self.assertEqual(minimal_server_reply["error"]["code"], -32602)
        self.assertIsNone(_contains_any_key(minimal_server_reply["error"], frozenset({"receipt_state"})))
        self.assertEqual(old_state["executions"], 1)

        # Positive #35 fixture example parity: rpc_replay_v1 + rpc_replay_v1:inbox.decide
        # with disconnect reconciliation via operation.get_receipt.
        opt_in_ex = replay_cases["proposed_35_inbox_decide_opt_in_example"]
        self.assertEqual(opt_in_ex["advertised_capabilities"], proposed_35_caps)
        self.assertEqual(opt_in_ex["method"], "inbox.decide")
        self.assertTrue(opt_in_ex["disconnect_after_commit"])
        self.assertTrue(opt_in_ex["replay_allowed_after_opt_in"])
        self.assertEqual(opt_in_ex["max_effects"], 1)
        decide_req = self.data["rpc_examples"]["inbox.decide"]["request"]
        reconcile_req = self.data["rpc_examples"]["operation.get_receipt"]["request"]
        committed_rcpt = self.data["operation_receipt_examples"]["committed_result"]
        self.assertEqual(opt_in_ex["operation_key"], decide_req["operation_key"])
        self.assertEqual(opt_in_ex["reconcile_method"], reconcile_req["method"])
        self.assertEqual(opt_in_ex["reconcile_request_id"], reconcile_req["id"])
        self.assertEqual(opt_in_ex["operation_key"], reconcile_req["params"]["operation_key"])
        self.assertEqual(opt_in_ex["reconcile_request_id"], committed_rcpt["id"])
        self.assertEqual(opt_in_ex["reconcile_receipt_state"], committed_rcpt["result"]["receipt_state"])
        self.assertEqual(opt_in_ex["reconcile_delivery_state"], committed_rcpt["result"]["delivery_state"])
        self.assertEqual(opt_in_ex["reconcile_replayed"], committed_rcpt["result"]["replayed"])
        self.assertEqual(
            opt_in_ex["reconcile_decision_state"],
            committed_rcpt["result"]["result"]["decision_state"],
        )
        self.assertEqual(
            opt_in_ex["reconcile_execution_state"],
            committed_rcpt["result"]["result"]["execution_state"],
        )

        scn = self.data["concurrent_decide_race_scenario"]
        for order in ((scn["device_1"], scn["device_2"]), (scn["device_2"], scn["device_1"])):
            state = {"decision_state": "pending", "executions": 0}
            ledger = ReplayLedger()

            def _apply(dev: dict[str, Any]) -> tuple[str, Any]:
                def _exec() -> dict[str, Any] | tuple[str, dict[str, Any]]:
                    if state["decision_state"] != "pending":
                        return ("error", {"code": -32003, "message": "already decided", "decision_state": state["decision_state"]})
                    state["decision_state"] = "approved" if dev["decision"] == "approve" else "rejected"
                    state["executions"] += 1
                    return {"decision_state": state["decision_state"]}

                return ledger.record_or_replay(
                    trusted_owner="alice",
                    trusted_profile="prof-alice-1",
                    method="inbox.decide",
                    operation_key=dev["operation_key"],
                    params_schema_version=1,
                    params={"item_id": scn["item_id"], "version": scn["version"], "decision": dev["decision"], "fencing_epoch": 1},
                    has_read_perm=True,
                    execute_fn=_exec,
                )

            first_status, first_res = _apply(order[0])
            second_status, second_res = _apply(order[1])
            self.assertEqual(state["executions"], 1)
            self.assertEqual(first_status, "ok")
            self.assertEqual(second_status, "error")
            self.assertEqual(second_res["code"], scn["expected_opposite_error_code"])
            self.assertEqual(second_res["decision_state"], first_res["decision_state"])

            # Unknown external outcome retains budget reserve until reconciliation
            budget_state = {"reserved_usd_micros": 1_000_000, "execution_state": "unknown_outcome"}
            can_release = budget_state["execution_state"] in {"succeeded", "cancelled_pre_dispatch"}
            self.assertFalse(can_release)
            self.assertTrue(scn["unknown_external_outcome_holds_reserve"])

            # Proposed #35 opt-in (rpc_replay_v1 + rpc_replay_v1:inbox.decide): reconcile via
            # operation.get_receipt after disconnect, then verify post-commit replay causes no 2nd effect.
            self.assertTrue(_can_retry_mutating_rpc(proposed_35_caps, "inbox.decide"))
            receipt = ledger.get_receipt(
                trusted_owner="alice",
                trusted_profile="prof-alice-1",
                method="inbox.decide",
                operation_key=order[0]["operation_key"],
                has_read_perm=True,
            )
            self.assertTrue(set(receipt["result"].keys()).issubset(OPERATION_RECEIPT_FIELDS))
            self.assertEqual(receipt["result"]["receipt_state"], "committed")
            self.assertTrue(receipt["result"]["replayed"])
            self.assertEqual(receipt["result"]["result"]["decision_state"], first_res["decision_state"])
            self.assertEqual(state["executions"], 1)

            # Post-commit server fencing_epoch bump does NOT break identical replay
            ledger.server_fencing_epoch = 99
            replay_status, replay_res = _apply(order[0])
            self.assertEqual((replay_status, replay_res["replayed"], state["executions"]), ("ok", True, 1))

            # Foreign profile gets -32006 with receipt_state: absent
            foreign = ledger.get_receipt(
                trusted_owner="bob",
                trusted_profile="prof-bob-2",
                method="inbox.decide",
                operation_key=order[0]["operation_key"],
                has_read_perm=True,
            )
            self.assertEqual(foreign["error"]["code"], -32006)
            self.assertEqual(foreign["error"]["data"]["receipt_state"], "absent")

            # Parameter / precondition tampering under same operation_key -> -32008
            tampered_status, tampered_res = ledger.record_or_replay(
                trusted_owner="alice",
                trusted_profile="prof-alice-1",
                method="inbox.decide",
                operation_key=order[0]["operation_key"],
                params_schema_version=1,
                params={"item_id": scn["item_id"], "version": scn["version"], "decision": order[0]["decision"], "fencing_epoch": 2},
                has_read_perm=True,
                execute_fn=lambda: {"should_not_run": True},
            )
            self.assertEqual((tampered_status, tampered_res["code"]), ("error", -32008))

        # Zero oracle: revoked caller gets identical -32001 response across all receipt states
        oracle_ledger = ReplayLedger()
        revoked_responses: list[dict[str, Any]] = []
        for idx, rs in enumerate(("absent", "in_progress", "committed", "expired_ttl", "storage_unavailable")):
            key = f"op-oracle-{idx}"
            if rs != "absent":
                oracle_ledger.seed_state(
                    trusted_owner="alice",
                    trusted_profile="prof-alice-1",
                    method="inbox.decide",
                    operation_key=key,
                    receipt_state=rs,
                )
            revoked_responses.append(
                oracle_ledger.get_receipt(
                    trusted_owner="alice",
                    trusted_profile="prof-alice-1",
                    method="inbox.decide",
                    operation_key=key,
                    has_read_perm=False,
                )
            )
        for resp in revoked_responses:
            self.assertEqual(resp, revoked_responses[0])
            self.assertEqual(resp["error"]["code"], -32001)
            self.assertNotIn("data", resp["error"])

        # Top-level transport fields excluded from envelope digest;
        # business fields inside params (even with transport names) remain bound.
        base_params = {"item_id": "x", "fencing_epoch": 1, "id": 1, "attempt": 1, "connection_seq": 1}
        base_env = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "inbox.decide",
            "operation_key": "example-s1-wire-op-digest-01",
            "params_schema_version": 1,
            "params": base_params,
        }
        self.assertEqual(
            envelope_replay_digest(base_env),
            envelope_replay_digest(
                {**base_env, "id": 999, "attempt": 2, "connection_seq": 4, "operation_key": "example-s1-wire-op-digest-02"}
            ),
        )
        for field, alt in (
            ("fencing_epoch", 2),
            ("id", 2),
            ("attempt", 2),
            ("connection_seq", 2),
            ("jsonrpc", "custom"),
            ("operation_key", "biz-key"),
        ):
            self.assertNotEqual(
                replay_request_digest("inbox.decide", 1, base_params),
                replay_request_digest("inbox.decide", 1, {**base_params, field: alt}),
                field,
            )
        self.assertNotEqual(
            replay_request_digest("inbox.decide", 1, base_params),
            replay_request_digest("inbox.ack_notice", 1, base_params),
        )
        self.assertNotEqual(
            replay_request_digest("inbox.decide", 1, base_params),
            replay_request_digest("inbox.decide", 2, base_params),
        )

        # Business-field collision inside params triggers -32008 conflict on committed entry
        collision_ledger = ReplayLedger()
        collision_params = {"item_id": "inb-act-01", "id": "biz-1", "attempt": 1, "connection_seq": 1}
        self.assertEqual(
            collision_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-biz-collision-01", params_schema_version=1, params=collision_params,
                has_read_perm=True, execute_fn=lambda: {"decision_state": "approved"},
            ),
            ("ok", {"decision_state": "approved", "replayed": False}),
        )
        for field, alt in (("id", "biz-2"), ("attempt", 2), ("connection_seq", 2), ("jsonrpc", "x"), ("operation_key", "y")):
            must_not_run = {"called": False}
            def _collision_exec() -> dict[str, Any]:
                must_not_run["called"] = True
                return {"unexpected": True}
            st_col, res_col = collision_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-biz-collision-01", params_schema_version=1,
                params={**collision_params, field: alt},
                has_read_perm=True, execute_fn=_collision_exec,
            )
            self.assertEqual((st_col, res_col["code"], must_not_run["called"]), ("error", -32008, False), field)

        # Pre-commit rejection (-32002) is NOT stored in receipts and permits retry with same key (ADR-0007)
        retry_ledger = ReplayLedger()
        retry_params = {"item_id": "inb-act-01", "version": 1}
        attempts = {"n": 0}
        def _flaky_exec() -> dict[str, Any] | tuple[str, dict[str, Any]]:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return ("error", {"code": -32002, "message": "governor paused"})
            return {"decision_state": "approved"}
        self.assertEqual(
            retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-precommit-1", params_schema_version=1, params=retry_params,
                has_read_perm=True, execute_fn=_flaky_exec,
            ),
            ("error", {"code": -32002, "message": "governor paused", "replayed": False}),
        )
        precommit_rcpt = retry_ledger.get_receipt(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-precommit-1", has_read_perm=True,
        )
        self.assertEqual(precommit_rcpt["error"]["code"], -32006)
        self.assertEqual(precommit_rcpt["error"]["data"]["receipt_state"], "absent")
        # Retry with unsupported schema version after pre-commit reject still fails before execute and leaves no receipt
        st_bad_retry_ver, res_bad_retry_ver = retry_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-precommit-1", params_schema_version=2, params=retry_params,
            has_read_perm=True, execute_fn=_flaky_exec,
        )
        self.assertEqual(
            (st_bad_retry_ver, res_bad_retry_ver["code"], res_bad_retry_ver["data"]["reason"], attempts["n"]),
            ("error", -32602, "unsupported_params_schema_version", 1),
        )
        self.assertEqual(
            retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-precommit-1", params_schema_version=1, params=retry_params,
                has_read_perm=True, execute_fn=_flaky_exec,
            ),
            ("ok", {"decision_state": "approved", "replayed": False}),
        )
        # Repeat after commit replays stored result without re-executing
        self.assertEqual(
            retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-precommit-1", params_schema_version=1, params=retry_params,
                has_read_perm=True, execute_fn=_flaky_exec,
            ),
            ("ok", {"decision_state": "approved", "replayed": True}),
        )
        committed_rcpt = retry_ledger.get_receipt(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-precommit-1", has_read_perm=True,
        )
        self.assertTrue(set(committed_rcpt["result"].keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(committed_rcpt["result"]["receipt_state"], "committed")
        self.assertTrue(committed_rcpt["result"]["replayed"])
        self.assertEqual(committed_rcpt["result"]["result"], {"decision_state": "approved"})
        self.assertNotIn("error", committed_rcpt["result"])
        self.assertNotIn("error", committed_rcpt["result"]["result"])
        self.assertEqual(attempts["n"], 2)

        # Seeded rejected_pre_commit reports replayed: False and conflicts on changed digest
        seeded_pre_key = "op-seeded-precommit-1"
        retry_ledger.seed_state(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key=seeded_pre_key, receipt_state="rejected_pre_commit",
            digest=replay_request_digest("inbox.decide", 1, retry_params),
        )
        seeded_pre_rcpt = retry_ledger.get_receipt(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key=seeded_pre_key, has_read_perm=True,
        )
        self.assertEqual(
            seeded_pre_rcpt["result"],
            {"receipt_state": "rejected_pre_commit", "replayed": False},
        )
        st_pre_conf, res_pre_conf = retry_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key=seeded_pre_key, params_schema_version=1,
            params={**retry_params, "version": 2},
            has_read_perm=True, execute_fn=lambda: {"unexpected": True},
        )
        self.assertEqual((st_pre_conf, res_pre_conf["code"]), ("error", -32008))

        # Non-committed states (in_progress, expired_ttl, storage_unavailable) never replay as ok
        # and report replayed: False in get_receipt; changed digest/version triggers -32008.
        for rs, exp_code in (("in_progress", -32003), ("expired_ttl", -32003), ("storage_unavailable", -32603)):
            nc_key = f"op-nc-{rs}"
            retry_ledger.seed_state(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key=nc_key, receipt_state=rs,
                digest=replay_request_digest("inbox.decide", 1, retry_params),
            )
            nc_rcpt = retry_ledger.get_receipt(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key=nc_key, has_read_perm=True,
            )
            self.assertEqual(nc_rcpt["result"], {"receipt_state": rs, "replayed": False})
            called = {"yes": False}
            def _must_not_run() -> dict[str, Any]:
                called["yes"] = True
                return {"unexpected": True}
            st_nc, res_nc = retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key=nc_key, params_schema_version=1, params=retry_params,
                has_read_perm=True, execute_fn=_must_not_run,
            )
            self.assertEqual(
                (st_nc, res_nc["code"], res_nc["receipt_state"], res_nc["replayed"], called["yes"]),
                ("error", exp_code, rs, False, False),
            )
            st_nc_conf, res_nc_conf = retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key=nc_key, params_schema_version=1,
                params={**retry_params, "id": "changed"},
                has_read_perm=True, execute_fn=_must_not_run,
            )
            self.assertEqual((st_nc_conf, res_nc_conf["code"], called["yes"]), ("error", -32008, False))
            st_nc_ver, res_nc_ver = retry_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key=nc_key, params_schema_version=2, params=retry_params,
                has_read_perm=True, execute_fn=_must_not_run,
            )
            self.assertEqual((st_nc_ver, res_nc_ver["code"], called["yes"]), ("error", -32008, False))

        # Unknown params_schema_version is rejected for a new operation before execution or recording.
        schema_calls = {"n": 0}
        def _schema_must_not_run() -> dict[str, Any]:
            schema_calls["n"] += 1
            return {"unexpected": True}
        st_schema, res_schema = retry_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="session.batch_apply",
            operation_key="op-new-schema-2", params_schema_version=2, params={"preview_id": "prev-batch-01"},
            has_read_perm=True, execute_fn=_schema_must_not_run,
        )
        self.assertEqual(
            (st_schema, res_schema["code"], res_schema["data"]["reason"], schema_calls["n"]),
            ("error", -32602, "unsupported_params_schema_version", 0),
        )
        self.assertEqual(
            retry_ledger.get_receipt(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="session.batch_apply",
                operation_key="op-new-schema-2", has_read_perm=True,
            )["error"]["data"]["receipt_state"],
            "absent",
        )

    def test_expired_transition_is_committed_error_and_replays_without_execute(self) -> None:
        tofu = next(c for c in self.data["cards_5_types"] if c["item_type"] == "tofu_domain_binding")
        payload = copy.deepcopy(tofu["canonical_bound_payload"])
        digest = canonical_digest(payload)
        bound = copy.deepcopy(tofu)
        bound["bindings"]["policy_sha256"] = digest

        # Path 1: inbox.decide pending -> expired is a committed state mutation, not pre-commit reject.
        decide_card = copy.deepcopy(bound)
        decide_now = decide_card["expires_at_ms"]
        decide_rcpts = {
            "rcpt-exp-decide": {
                "profile_id": decide_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-exp-decide",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": decide_card["item_id"],
                "version": 1,
                "scope": _card_scope(decide_card),
                "expected_binding": digest,
                "binding_id": decide_card["source_ref"]["binding_id"],
                "issued_at_ms": decide_now - 1_000,
                "expires_at_ms": decide_now + 30_000,
                "consumed_at_ms": None,
            }
        }
        decide_ledger = ReplayLedger()
        decide_calls = {"n": 0}
        decide_params = {
            "item_id": decide_card["item_id"],
            "version": 1,
            "decision": "approve",
            "expected_binding": digest,
        }

        def _exec_decide() -> Any:
            decide_calls["n"] += 1
            ok, code, reason = _decide_inbox_item(
                decide_card,
                decision="approve",
                version=1,
                expected_binding_digest=digest,
                actual_payload=payload,
                trusted_subject="alice",
                trusted_profile_id=decide_card["profile_id"],
                now_ms=decide_now,
                sec_ui_receipt_id="rcpt-exp-decide",
                sec_ui_receipt_store=decide_rcpts,
                trust_store={},
            )
            if ok:
                return {"decision_state": reason}
            return (
                "committed_error",
                {
                    "code": code,
                    "message": reason or "error",
                    "reason": reason,
                    "committed_result": {
                        "item_id": decide_card["item_id"],
                        "version": 1,
                        "decision_state": decide_card["decision_state"],
                    },
                },
            )

        self.assertEqual(
            decide_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-exp-decide-1", params_schema_version=1, params=decide_params,
                has_read_perm=False, execute_fn=_exec_decide,
            ),
            ("error", {"code": -32001, "message": "policy denied"}),
        )
        st_exp, res_exp = decide_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-exp-decide-1", params_schema_version=1, params=decide_params,
            has_read_perm=True, execute_fn=_exec_decide,
        )
        self.assertEqual(
            (st_exp, res_exp["code"], res_exp["reason"], res_exp["replayed"], res_exp["receipt_state"]),
            ("error", -32003, "expired", False, "committed"),
        )
        self.assertEqual(decide_calls["n"], 1)
        self.assertEqual(decide_card["decision_state"], "expired")
        self.assertIsNone(decide_rcpts["rcpt-exp-decide"]["consumed_at_ms"])
        self.assertEqual(
            decide_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-exp-decide-1", params_schema_version=1, params=decide_params,
                has_read_perm=True, execute_fn=_exec_decide,
            ),
            ("error", {"code": -32003, "message": "expired", "reason": "expired", "replayed": True, "receipt_state": "committed"}),
        )
        self.assertEqual(decide_calls["n"], 1)
        self.assertEqual(decide_card["decision_state"], "expired")
        self.assertIsNone(decide_rcpts["rcpt-exp-decide"]["consumed_at_ms"])
        exp_decide_receipt = decide_ledger.get_receipt(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-exp-decide-1", has_read_perm=True,
        )
        self.assertTrue(set(exp_decide_receipt["result"].keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(exp_decide_receipt["result"]["receipt_state"], "committed")
        self.assertTrue(exp_decide_receipt["result"]["replayed"])
        exp_inner = exp_decide_receipt["result"]["result"]
        self.assertEqual(exp_inner["error"]["code"], -32003)
        self.assertEqual(exp_inner["error"]["reason"], "expired")
        fixture_expired = self.data["operation_receipt_examples"]["committed_expired_error_result"]["result"]
        self.assertTrue(set(fixture_expired.keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(exp_inner["item_id"], fixture_expired["result"]["item_id"])
        self.assertEqual(exp_inner["version"], fixture_expired["result"]["version"])
        self.assertEqual(exp_inner["decision_state"], fixture_expired["result"]["decision_state"])
        self.assertEqual(exp_inner["error"], fixture_expired["result"]["error"])

        # Path 2: vault.grant_domain_binding / inbox.decide TOFU wrapper pending -> expired likewise commits.
        grant_card = copy.deepcopy(bound)
        grant_now = grant_card["expires_at_ms"]
        grant_binding = _vault_grant_binding_digest(
            profile_id=grant_card["profile_id"],
            recipient_subject_id="alice",
            binding_id=grant_card["source_ref"]["binding_id"],
            binding_version=1,
            policy_sha256=digest,
            inbox_item_id=grant_card["item_id"],
            inbox_item_version=1,
        )
        grant_rcpts = {
            "rcpt-exp-grant": {
                "profile_id": grant_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-exp-grant",
                "operation": "vault.grant_domain_binding",
                "decision": "approve",
                "target_id": grant_card["source_ref"]["binding_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": grant_binding,
                "inbox_item_id": grant_card["item_id"],
                "inbox_item_version": 1,
                "issued_at_ms": grant_now - 1_000,
                "expires_at_ms": grant_now + 30_000,
                "consumed_at_ms": None,
            }
        }
        grant_ledger = ReplayLedger()
        grant_calls = {"n": 0}
        grant_params = {"item_id": grant_card["item_id"], "version": 1, "binding_version": 1}
        grant_trust: dict[str, dict[str, Any]] = {}

        def _exec_grant() -> Any:
            grant_calls["n"] += 1
            ok, code, reason = _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"],
                binding_version=1,
                payload=payload,
                policy_sha256=digest,
                trusted_subject="alice",
                trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="rcpt-exp-grant",
                sec_ui_receipt_store=grant_rcpts,
                trust_store=grant_trust,
                now_ms=grant_now,
                card=grant_card,
                expected_inbox_version=1,
            )
            if ok:
                return {"decision_state": "approved"}
            return (
                "committed_error",
                {
                    "code": code,
                    "message": reason or "error",
                    "reason": reason,
                    "committed_result": {
                        "item_id": grant_card["item_id"],
                        "version": 1,
                        "decision_state": grant_card["decision_state"],
                    },
                },
            )

        st_g, res_g = grant_ledger.record_or_replay(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-exp-grant-1", params_schema_version=1, params=grant_params,
            has_read_perm=True, execute_fn=_exec_grant,
        )
        self.assertEqual(
            (st_g, res_g["code"], res_g["reason"], res_g["receipt_state"]),
            ("error", -32003, "expired", "committed"),
        )
        self.assertEqual(grant_calls["n"], 1)
        self.assertEqual(grant_card["decision_state"], "expired")
        self.assertIsNone(grant_rcpts["rcpt-exp-grant"]["consumed_at_ms"])
        self.assertEqual(grant_trust, {})
        self.assertEqual(
            grant_ledger.record_or_replay(
                trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
                operation_key="op-exp-grant-1", params_schema_version=1, params=grant_params,
                has_read_perm=True, execute_fn=_exec_grant,
            ),
            ("error", {"code": -32003, "message": "expired", "reason": "expired", "replayed": True, "receipt_state": "committed"}),
        )
        self.assertEqual(grant_calls["n"], 1)
        self.assertEqual(grant_card["decision_state"], "expired")
        self.assertIsNone(grant_rcpts["rcpt-exp-grant"]["consumed_at_ms"])
        self.assertEqual(grant_trust, {})
        grant_receipt = grant_ledger.get_receipt(
            trusted_owner="alice", trusted_profile="prof-alice-1", method="inbox.decide",
            operation_key="op-exp-grant-1", has_read_perm=True,
        )
        self.assertTrue(set(grant_receipt["result"].keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(grant_receipt["result"]["receipt_state"], "committed")
        self.assertTrue(grant_receipt["result"]["replayed"])
        grant_inner = grant_receipt["result"]["result"]
        self.assertEqual(grant_inner["error"]["code"], -32003)
        self.assertEqual(grant_inner["item_id"], fixture_expired["result"]["item_id"])
        self.assertEqual(grant_inner["version"], 1)
        self.assertEqual(grant_inner["decision_state"], "expired")
        self.assertEqual(grant_inner["error"], fixture_expired["result"]["error"])

    def test_domain_tamper_secui_bypass_branches_and_pause_all(self) -> None:
        tofu = next(c for c in self.data["cards_5_types"] if c["item_type"] == "tofu_domain_binding")
        orig_payload = copy.deepcopy(tofu["canonical_bound_payload"])
        orig_digest = canonical_digest(orig_payload)
        tofu_bound = copy.deepcopy(tofu)
        tofu_bound["bindings"]["policy_sha256"] = orig_digest
        tofu_card = copy.deepcopy(tofu_bound)
        tampered_payload = copy.deepcopy(orig_payload)
        tampered_payload["origin"] = self.data["tamper_and_secui_bypass_scenarios"]["tofu_tampered_origin"]

        now_ms = 1_766_501_100_000
        tofu_binding_id = tofu_card["source_ref"]["binding_id"]
        receipt_store = {
            "secui-1": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-tofu-approve-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-reject-tofu": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-tofu-reject-1",
                "operation": "inbox.decide",
                "decision": "reject",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-for-purge": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-purge-for-test",
                "operation": "session.purge",
                "decision": "purge",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-wrong-scope": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-tofu-scope-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "proj-other",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-expired": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-tofu-exp-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 60_000,
                "expires_at_ms": now_ms - 1,
                "consumed_at_ms": None,
            },
            "secui-other-user": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "bob",
                "request_instance_id": "req-tofu-bob-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": tofu_card["item_id"],
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
            "secui-wrong-item": {
                "profile_id": tofu_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-tofu-other-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": "inb-other-99",
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": orig_digest,
                "binding_id": tofu_binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            },
        }
        trust_store: dict[str, dict[str, Any]] = {}

        # Legacy memory.confirm_t2 always fails closed with -32001 inbox_decide_required
        tamper_scn = self.data["tamper_and_secui_bypass_scenarios"]
        self.assertEqual(
            _legacy_confirm_t2("mem-prop-1", "alice"),
            (False, tamper_scn["legacy_confirm_t2_error_code"], tamper_scn["legacy_confirm_t2_reason"]),
        )

        # Domain substitution rejected (both stale digest and recomputed digest against card binding)
        ok, code, reason = _decide_inbox_item(
            tofu_card,
            decision="approve",
            version=1,
            expected_binding_digest=orig_digest,
            actual_payload=tampered_payload,
            trusted_subject="alice",
            trusted_profile_id=tofu_card["profile_id"],
            now_ms=now_ms,
            sec_ui_receipt_id="secui-1",
            sec_ui_receipt_store=receipt_store,
            trust_store=trust_store,
        )
        self.assertEqual((ok, code, reason), (False, -32003, "binding_mismatch"))
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=canonical_digest(tampered_payload),
                actual_payload=tampered_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32003, "binding_mismatch"),
        )
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])

        # Same subject (alice) on a different profile must be rejected without consuming receipt
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id="prof-alice-2",
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])

        # Strict TOFU origin, budget JS-safety, and policy_sha256 validation (aligned with origin.rs / vault_ipc)
        self.assertEqual(_validate_tofu_binding_payload(orig_payload, now_ms, policy_sha256=orig_digest), (True, None))
        self.assertEqual(
            _validate_tofu_binding_payload({**orig_payload, "origin": "https://shop.example.com:8443"}, now_ms, policy_sha256=orig_digest),
            (True, None),
        )
        self.assertTrue(_is_canonical_https_origin("https://xn--80aswg.xn--p1ai"))
        self.assertFalse(_is_canonical_https_origin("https://xn--a1.com"))
        for bad_origin in (
            "https://localhost",
            "https://127.0.0.1",
            "https://user@shop.example.com",
            "https://shop.example.com:443",
            "https://Shop.example.com",
            "https://xn--a1.com",
        ):
            self.assertEqual(
                _validate_tofu_binding_payload({**orig_payload, "origin": bad_origin}, now_ms),
                (False, "non_canonical_origin"),
                bad_origin,
            )
        unsafe_budget_payload = copy.deepcopy(orig_payload)
        unsafe_budget_payload["max_budget"]["max_tokens"] = MAX_SAFE_JS_INT + 1
        self.assertEqual(
            _validate_tofu_binding_payload(unsafe_budget_payload, now_ms),
            (False, "unsafe_js_int_budget"),
        )
        for bad_sha in ("deadbeef", "A" * 64, ("0" * 64) + "\n"):
            self.assertEqual(
                _validate_tofu_binding_payload(orig_payload, now_ms, policy_sha256=bad_sha),
                (False, "invalid_policy_sha256"),
                repr(bad_sha),
            )

        # Untrusted taint (incl. web_tainted=True with clean_user_intent) and invalid TOFU bindings fail closed without consuming receipt
        for taint_lvl, web_flag in (
            ("untrusted_web", False),
            ("clean_user_intent", True),
            ("untrusted_external", False),
        ):
            self.assertEqual(
                _decide_inbox_item(
                    tofu_card,
                    decision="approve",
                    version=1,
                    expected_binding_digest=orig_digest,
                    actual_payload=orig_payload,
                    trusted_subject="alice",
                    trusted_profile_id=tofu_card["profile_id"],
                    now_ms=now_ms,
                    taint_level=taint_lvl,
                    web_tainted=web_flag,
                    sec_ui_receipt_id="secui-1",
                    sec_ui_receipt_store=receipt_store,
                    trust_store=trust_store,
                ),
                (False, -32001, "tofu_requires_clean_user_intent"),
            )
        bad_bank_card_payload = copy.deepcopy(orig_payload)
        bad_bank_card_payload["allowed_classes"] = ["bank_card"]
        bad_bank_card_payload["max_budget"] = None
        bad_bank_digest = canonical_digest(bad_bank_card_payload)
        # Recomputed digest mismatching card["bindings"]["policy_sha256"] fails binding check
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=bad_bank_digest,
                actual_payload=bad_bank_card_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32003, "binding_mismatch"),
        )
        # Card bound to invalid bank_card payload: stale receipt is a mismatch with no side effects,
        # while a fresh isolated receipt bound to bad_bank_digest reaches payload validation failure.
        bank_card_tofu = copy.deepcopy(tofu_bound)
        bank_card_tofu["bindings"]["policy_sha256"] = bad_bank_digest
        self.assertEqual(
            _decide_inbox_item(
                bank_card_tofu,
                decision="approve",
                version=1,
                expected_binding_digest=bad_bank_digest,
                actual_payload=bad_bank_card_payload,
                trusted_subject="alice",
                trusted_profile_id=bank_card_tofu["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32001, "sec_ui_receipt_mismatch"),
        )
        self.assertEqual(bank_card_tofu["decision_state"], "pending")
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])
        self.assertEqual(trust_store, {})
        bank_card_rcpts = {
            "secui-bank-card": {
                **copy.deepcopy(receipt_store["secui-1"]),
                "request_instance_id": "req-tofu-bank-card-1",
                "expected_binding": bad_bank_digest,
                "consumed_at_ms": None,
            }
        }
        bank_card_trust: dict[str, dict[str, Any]] = {}
        self.assertEqual(
            _decide_inbox_item(
                bank_card_tofu,
                decision="approve",
                version=1,
                expected_binding_digest=bad_bank_digest,
                actual_payload=bad_bank_card_payload,
                trusted_subject="alice",
                trusted_profile_id=bank_card_tofu["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-bank-card",
                sec_ui_receipt_store=bank_card_rcpts,
                trust_store=bank_card_trust,
            ),
            (False, -32602, "bank_card_requires_budget_and_expiry"),
        )
        self.assertEqual(bank_card_tofu["decision_state"], "pending")
        self.assertIsNone(bank_card_rcpts["secui-bank-card"]["consumed_at_ms"])
        self.assertEqual(bank_card_trust, {})
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])

        # Expired, foreign-subject, wrong-item, wrong-decision, wrong-operation, and wrong-scope SecUI receipts are rejected
        for rcpt_id, exp_code, exp_reason in (
            ("secui-expired", -32003, "sec_ui_receipt_expired"),
            ("secui-other-user", -32001, "sec_ui_receipt_mismatch"),
            ("secui-wrong-item", -32001, "sec_ui_receipt_mismatch"),
            ("secui-reject-tofu", -32001, "sec_ui_receipt_mismatch"),
            ("secui-for-purge", -32001, "sec_ui_receipt_mismatch"),
            ("secui-wrong-scope", -32001, "sec_ui_receipt_mismatch"),
            ("secui-unknown", -32001, "sec_ui_receipt_invalid"),
        ):
            self.assertEqual(
                _decide_inbox_item(
                    tofu_card,
                    decision="approve",
                    version=1,
                    expected_binding_digest=orig_digest,
                    actual_payload=orig_payload,
                    trusted_subject="alice",
                    trusted_profile_id=tofu_card["profile_id"],
                    now_ms=now_ms,
                    sec_ui_receipt_id=rcpt_id,
                    sec_ui_receipt_store=receipt_store,
                    trust_store=trust_store,
                ),
                (False, exp_code, exp_reason),
            )
        self.assertIsNone(receipt_store["secui-reject-tofu"]["consumed_at_ms"])
        self.assertEqual(trust_store, {})

        # Replacing decision in SecUI atomically invalidates prior unconsumed receipt via _issue_sec_ui_receipt
        reissue_store: dict[str, dict[str, Any]] = {}
        _issue_sec_ui_receipt(
            reissue_store,
            "secui-reissue-old",
            {**receipt_store["secui-reject-tofu"], "request_instance_id": "req-tofu-reject-old"},
            now_ms - 500,
        )
        _issue_sec_ui_receipt(
            reissue_store,
            "secui-reissue-new",
            {**receipt_store["secui-1"], "request_instance_id": "req-tofu-approve-new"},
            now_ms,
        )
        self.assertEqual(reissue_store["secui-reissue-old"]["consumed_at_ms"], now_ms)
        self.assertIsNone(reissue_store["secui-reissue-new"]["consumed_at_ms"])
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="reject",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-reissue-old",
                sec_ui_receipt_store=reissue_store,
                trust_store=trust_store,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        reissue_card = copy.deepcopy(tofu_bound)
        self.assertEqual(
            _decide_inbox_item(
                reissue_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=reissue_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-reissue-new",
                sec_ui_receipt_store=reissue_store,
                trust_store={},
            ),
            (True, None, "approved"),
        )
        # Replaying a reject receipt consumed on one card against approve on a fresh card also fails closed
        consumed_reject_card = copy.deepcopy(tofu_bound)
        self.assertEqual(
            _decide_inbox_item(
                consumed_reject_card,
                decision="reject",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=consumed_reject_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-reject-tofu",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (True, None, "rejected"),
        )
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-reject-tofu",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        self.assertEqual(trust_store, {})

        # vault.grant_domain_binding receipt binding separates direct grant vs card-closing grant
        grant_store: dict[str, dict[str, Any]] = {}
        grant_card = copy.deepcopy(tofu_bound)
        direct_binding = _vault_grant_binding_digest(
            profile_id=grant_card["profile_id"],
            recipient_subject_id="alice",
            binding_id=grant_card["source_ref"]["binding_id"],
            binding_version=1,
            policy_sha256=orig_digest,
            inbox_item_id=None,
            inbox_item_version=None,
        )
        card_binding = _vault_grant_binding_digest(
            profile_id=grant_card["profile_id"],
            recipient_subject_id="alice",
            binding_id=grant_card["source_ref"]["binding_id"],
            binding_version=1,
            policy_sha256=orig_digest,
            inbox_item_id=grant_card["item_id"],
            inbox_item_version=grant_card["version"],
        )
        grant_rcpts = {
            "g-direct": {
                "profile_id": grant_card["profile_id"], "recipient_subject_id": "alice",
                "request_instance_id": "req-g-direct", "operation": "vault.grant_domain_binding",
                "decision": "approve", "target_id": grant_card["source_ref"]["binding_id"],
                "version": 1, "scope": "owner_local_only", "expected_binding": direct_binding,
                "inbox_item_id": None, "inbox_item_version": None,
                "issued_at_ms": now_ms - 1_000, "expires_at_ms": now_ms + 30_000, "consumed_at_ms": None,
            },
            "g-card": {
                "profile_id": grant_card["profile_id"], "recipient_subject_id": "alice",
                "request_instance_id": "req-g-card", "operation": "vault.grant_domain_binding",
                "decision": "approve", "target_id": grant_card["source_ref"]["binding_id"],
                "version": 1, "scope": "owner_local_only", "expected_binding": card_binding,
                "inbox_item_id": grant_card["item_id"], "inbox_item_version": grant_card["version"],
                "issued_at_ms": now_ms - 1_000, "expires_at_ms": now_ms + 30_000, "consumed_at_ms": None,
            },
        }
        # Cross-operation invalidation between inbox.decide:reject and card-closing vault.grant_domain_binding
        xop_store: dict[str, dict[str, Any]] = {}
        _issue_sec_ui_receipt(xop_store, "xop-grant-1", {**grant_rcpts["g-card"], "request_instance_id": "req-xg-1"}, now_ms - 200)
        _issue_sec_ui_receipt(xop_store, "xop-reject-1", {**receipt_store["secui-reject-tofu"], "consumed_at_ms": None, "request_instance_id": "req-xr-1"}, now_ms - 100)
        self.assertEqual(xop_store["xop-grant-1"]["consumed_at_ms"], now_ms - 100)
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="xop-grant-1", sec_ui_receipt_store=xop_store, trust_store=grant_store,
                now_ms=now_ms, card=grant_card, expected_inbox_version=1,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        _issue_sec_ui_receipt(xop_store, "xop-grant-2", {**grant_rcpts["g-card"], "request_instance_id": "req-xg-2"}, now_ms)
        self.assertEqual(xop_store["xop-reject-1"]["consumed_at_ms"], now_ms)
        self.assertEqual(
            _decide_inbox_item(
                grant_card, decision="reject", version=1, expected_binding_digest=orig_digest,
                actual_payload=orig_payload, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="xop-reject-1", sec_ui_receipt_store=xop_store,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        # Direct vault.grant_domain_binding (inbox_item_id: None) cross-invalidates pending inbox.decide for same binding_id (both directions)
        dir_xop_store: dict[str, dict[str, Any]] = {}
        _issue_sec_ui_receipt(
            dir_xop_store, "dx-inbox-1",
            {**receipt_store["secui-1"], "consumed_at_ms": None, "request_instance_id": "req-dx-inb-1"},
            now_ms - 200,
        )
        _issue_sec_ui_receipt(
            dir_xop_store, "dx-direct-1",
            {**grant_rcpts["g-direct"], "consumed_at_ms": None, "request_instance_id": "req-dx-dir-1"},
            now_ms - 100,
        )
        self.assertEqual(dir_xop_store["dx-inbox-1"]["consumed_at_ms"], now_ms - 100)
        self.assertEqual(
            _decide_inbox_item(
                copy.deepcopy(tofu_bound), decision="approve", version=1,
                expected_binding_digest=orig_digest, actual_payload=orig_payload,
                trusted_subject="alice", trusted_profile_id=tofu_bound["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="dx-inbox-1", sec_ui_receipt_store=dir_xop_store,
                trust_store={},
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        _issue_sec_ui_receipt(
            dir_xop_store, "dx-inbox-2",
            {**receipt_store["secui-1"], "consumed_at_ms": None, "request_instance_id": "req-dx-inb-2"},
            now_ms,
        )
        self.assertEqual(dir_xop_store["dx-direct-1"]["consumed_at_ms"], now_ms)
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="dx-direct-1", sec_ui_receipt_store=dir_xop_store, trust_store={},
                now_ms=now_ms, card=None,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        # Revoked, lower/equal, unversioned legacy, and missing binding_version refuse overwrite without consuming receipt
        for existing_entry, exp_reason in (
            ({"origin": orig_payload["origin"], "peer_scope": "owner_local_only", "policy_sha256": orig_digest, "binding_version": 1, "revoked": True}, "binding_revoked"),
            ({"origin": orig_payload["origin"], "peer_scope": "owner_local_only", "policy_sha256": orig_digest, "binding_version": 2, "revoked": False}, "binding_version_conflict"),
            ({"origin": orig_payload["origin"], "peer_scope": "owner_local_only", "policy_sha256": orig_digest, "revoked": False}, "binding_version_conflict"),
            ({"origin": orig_payload["origin"], "peer_scope": "owner_local_only", "policy_sha256": orig_digest, "revoked": True}, "binding_version_conflict"),
        ):
            self.assertEqual(
                _decide_inbox_item(
                    copy.deepcopy(tofu_bound), decision="approve", version=1,
                    expected_binding_digest=orig_digest, actual_payload=orig_payload,
                    trusted_subject="alice", trusted_profile_id=tofu_bound["profile_id"],
                    now_ms=now_ms, sec_ui_receipt_id="dx-inbox-2", sec_ui_receipt_store=dir_xop_store,
                    trust_store={tofu_binding_id: existing_entry},
                ),
                (False, -32003, exp_reason),
            )
            self.assertIsNone(dir_xop_store["dx-inbox-2"]["consumed_at_ms"])
        no_ver_payload = {k: v for k, v in orig_payload.items() if k != "binding_version"}
        no_ver_digest = canonical_digest(no_ver_payload)
        no_ver_card = copy.deepcopy(tofu_bound)
        no_ver_card["bindings"] = {"policy_sha256": no_ver_digest}
        self.assertEqual(
            _decide_inbox_item(
                no_ver_card, decision="approve", version=1,
                expected_binding_digest=no_ver_digest, actual_payload=no_ver_payload,
                trusted_subject="alice", trusted_profile_id=no_ver_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="dx-inbox-2", sec_ui_receipt_store=dir_xop_store,
                trust_store={},
            ),
            (False, -32602, "binding_version_required"),
        )
        # Re-granting revoked v1 succeeds strictly with higher binding_version=2 and fresh L4 receipt
        revoked_store = {tofu_binding_id: {"origin": orig_payload["origin"], "peer_scope": "owner_local_only", "policy_sha256": orig_digest, "binding_version": 1, "revoked": True}}
        v2_payload = {**orig_payload, "binding_version": 2}
        v2_digest = canonical_digest(v2_payload)
        v2_binding = _vault_grant_binding_digest(
            profile_id=grant_card["profile_id"], recipient_subject_id="alice",
            binding_id=tofu_binding_id, binding_version=2, policy_sha256=v2_digest,
            inbox_item_id=None, inbox_item_version=None,
        )
        v2_rcpt_store = {
            "g-v2": {
                "profile_id": grant_card["profile_id"], "recipient_subject_id": "alice",
                "request_instance_id": "req-g-v2", "operation": "vault.grant_domain_binding",
                "decision": "approve", "target_id": tofu_binding_id,
                "version": 2, "scope": "owner_local_only", "expected_binding": v2_binding,
                "inbox_item_id": None, "inbox_item_version": None,
                "issued_at_ms": now_ms - 1_000, "expires_at_ms": now_ms + 30_000, "consumed_at_ms": None,
            }
        }
        self.assertEqual(
            _grant_domain_binding(
                binding_id=tofu_binding_id, binding_version=2, payload=v2_payload,
                policy_sha256=v2_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="g-v2", sec_ui_receipt_store=v2_rcpt_store, trust_store=revoked_store,
                now_ms=now_ms, card=None,
            ),
            (True, None, "granted"),
        )
        self.assertEqual((revoked_store[tofu_binding_id]["binding_version"], revoked_store[tofu_binding_id]["revoked"]), (2, False))
        # Empty allowed_methods / path_prefixes remain deserializable for N-1, rejected on new issuance
        for empty_field, exp_err in (("allowed_methods", "empty_allowed_methods"), ("path_prefixes", "empty_path_prefixes")):
            legacy_empty = {**orig_payload, empty_field: []}
            self.assertEqual(_validate_tofu_binding_payload(legacy_empty, now_ms, require_new_issuance_fields=False), (True, None))
            self.assertEqual(_validate_tofu_binding_payload(legacy_empty, now_ms, require_new_issuance_fields=True), (False, exp_err))
            empty_digest = canonical_digest(legacy_empty)
            empty_card = copy.deepcopy(tofu_bound)
            empty_card["bindings"]["policy_sha256"] = empty_digest
            empty_rcpts: dict[str, dict[str, Any]] = {}
            _issue_sec_ui_receipt(
                empty_rcpts, "rcpt-empty",
                {**receipt_store["secui-1"], "consumed_at_ms": None, "expected_binding": empty_digest, "request_instance_id": f"req-{empty_field}"},
                now_ms,
            )
            self.assertEqual(
                _decide_inbox_item(
                    empty_card, decision="approve", version=1,
                    expected_binding_digest=empty_digest, actual_payload=legacy_empty,
                    trusted_subject="alice", trusted_profile_id=empty_card["profile_id"],
                    now_ms=now_ms, sec_ui_receipt_id="rcpt-empty", sec_ui_receipt_store=empty_rcpts,
                    trust_store={},
                ),
                (False, -32602, exp_err),
            )
            self.assertIsNone(empty_rcpts["rcpt-empty"]["consumed_at_ms"])
        # Untrusted taint fails closed in _grant_domain_binding without consuming receipt
        for taint_lvl, web_flag in (
            ("untrusted_web", False),
            ("clean_user_intent", True),
            ("untrusted_external", False),
        ):
            self.assertEqual(
                _grant_domain_binding(
                    binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                    policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                    sec_ui_receipt_id="g-card", sec_ui_receipt_store=grant_rcpts, trust_store=grant_store,
                    now_ms=now_ms, taint_level=taint_lvl, web_tainted=web_flag,
                    card=grant_card, expected_inbox_version=1,
                ),
                (False, -32001, "tofu_requires_clean_user_intent"),
            )
        self.assertIsNone(grant_rcpts["g-card"]["consumed_at_ms"])
        # Card expiring earlier than payload fails closed and transitions card to expired
        grant_exp_card = copy.deepcopy(grant_card)
        grant_exp_card["expires_at_ms"] = now_ms
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_exp_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_exp_card["profile_id"],
                sec_ui_receipt_id="g-card", sec_ui_receipt_store=grant_rcpts, trust_store=grant_store,
                now_ms=now_ms, card=grant_exp_card, expected_inbox_version=1,
            ),
            (False, -32003, "expired"),
        )
        self.assertEqual(grant_exp_card["decision_state"], "expired")
        self.assertIsNone(grant_rcpts["g-card"]["consumed_at_ms"])
        # HMAC/trust_store failure rolls back card state, receipt consumption, and trust_store atomically
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="g-card", sec_ui_receipt_store=grant_rcpts, trust_store=grant_store,
                now_ms=now_ms, fail_hmac_write=True, card=grant_card, expected_inbox_version=1,
            ),
            (False, -32603, "trust_store_commit_failed"),
        )
        self.assertEqual(grant_card["decision_state"], "pending")
        self.assertIsNone(grant_rcpts["g-card"]["consumed_at_ms"])
        self.assertEqual(grant_store, {})
        # Direct grant receipt cannot close an inbox card; inbox.decide receipt cannot authorize vault.grant
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="g-direct", sec_ui_receipt_store=grant_rcpts, trust_store=grant_store,
                now_ms=now_ms, card=grant_card, expected_inbox_version=1,
            ),
            (False, -32001, "sec_ui_receipt_mismatch"),
        )
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="secui-1", sec_ui_receipt_store=receipt_store, trust_store=grant_store,
                now_ms=now_ms, card=grant_card, expected_inbox_version=1,
            ),
            (False, -32001, "sec_ui_receipt_mismatch"),
        )
        # Card-closing receipt commits store + closes card atomically; direct grant works without card
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="g-card", sec_ui_receipt_store=grant_rcpts, trust_store=grant_store,
                now_ms=now_ms, card=grant_card, expected_inbox_version=1,
            ),
            (True, None, "granted"),
        )
        self.assertEqual(grant_card["decision_state"], "approved")
        self.assertIn(grant_card["source_ref"]["binding_id"], grant_store)
        self.assertEqual(
            _grant_domain_binding(
                binding_id=grant_card["source_ref"]["binding_id"], binding_version=1, payload=orig_payload,
                policy_sha256=orig_digest, trusted_subject="alice", trusted_profile_id=grant_card["profile_id"],
                sec_ui_receipt_id="g-direct", sec_ui_receipt_store=grant_rcpts, trust_store={},
                now_ms=now_ms, card=None,
            ),
            (True, None, "granted"),
        )

        # Spoofed confirmed_by, panel callback, and model claim cannot bypass SecUI or trusted subject
        for kwargs in (
            {"trusted_subject": None, "sec_ui_receipt_id": None, "claimed_confirmed_by": "alice"},
            {"trusted_subject": "alice", "sec_ui_receipt_id": None, "panel_callback_accepted": True},
            {"trusted_subject": "alice", "sec_ui_receipt_id": None, "model_claim_approved": True},
        ):
            ok, code, _ = _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
                **kwargs,
            )
            self.assertFalse(ok)
            self.assertEqual(code, -32001)
        self.assertEqual(tofu_card["decision_state"], "pending")
        self.assertEqual(trust_store, {})

        # Atomic rollback on HMAC/DestinationTrustStore write failure (no split-brain)
        ok, code, reason = _decide_inbox_item(
            tofu_card,
            decision="approve",
            version=1,
            expected_binding_digest=orig_digest,
            actual_payload=orig_payload,
            trusted_subject="alice",
            trusted_profile_id=tofu_card["profile_id"],
            now_ms=now_ms,
            sec_ui_receipt_id="secui-1",
            sec_ui_receipt_store=receipt_store,
            trust_store=trust_store,
            fail_hmac_write=True,
        )
        self.assertEqual((ok, code, reason), (False, -32603, "trust_store_commit_failed"))
        self.assertEqual(tofu_card["decision_state"], "pending")
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])
        self.assertEqual(trust_store, {})

        # Invalid decision literal is rejected with -32602; reject on requires_sec_ui still requires SecUI
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="maybe",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32602, "invalid_decision"),
        )
        self.assertEqual(
            _decide_inbox_item(
                tofu_card,
                decision="reject",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id=None,
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32001, "sec_ui_required"),
        )
        # TOFU always requires SecUI even if the card falsely claims requires_sec_ui: false
        forged_tofu_no_secui = copy.deepcopy(tofu_bound)
        forged_tofu_no_secui["requires_sec_ui"] = False
        for decision in ("approve", "reject"):
            self.assertEqual(
                _decide_inbox_item(
                    forged_tofu_no_secui,
                    decision=decision,
                    version=1,
                    expected_binding_digest=orig_digest,
                    actual_payload=orig_payload,
                    trusted_subject="alice",
                    trusted_profile_id=forged_tofu_no_secui["profile_id"],
                    now_ms=now_ms,
                    sec_ui_receipt_id=None,
                    sec_ui_receipt_store=receipt_store,
                    trust_store=trust_store,
                ),
                (False, -32001, "sec_ui_required"),
                decision,
            )
        self.assertEqual(forged_tofu_no_secui["decision_state"], "pending")
        self.assertEqual(trust_store, {})
        self.assertIsNone(receipt_store["secui-1"]["consumed_at_ms"])

        # Valid trusted subject + single-use SecUI receipt + matching digest atomically commits both
        # Wrap in ReplayLedger so retry with the same operation_key returns committed receipt BEFORE
        # re-checking single-use sec_ui_receipt_id.
        decide_ledger = ReplayLedger()
        decide_params = {"item_id": tofu_card["item_id"], "version": 1, "decision": "approve", "expected_binding": orig_digest}

        def _commit_tofu() -> dict[str, Any] | tuple[str, dict[str, Any]]:
            ok_inner, code_inner, state_inner = _decide_inbox_item(
                tofu_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            )
            if not ok_inner:
                return ("error", {"code": code_inner, "message": state_inner})
            return {"decision_state": state_inner}

        st, res = decide_ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile=tofu_card["profile_id"],
            method="inbox.decide",
            operation_key="op-tofu-commit-1",
            params_schema_version=1,
            params=decide_params,
            has_read_perm=True,
            execute_fn=_commit_tofu,
        )
        self.assertEqual((st, res["decision_state"], res["replayed"]), ("ok", "approved", False))
        self.assertIn(tofu_card["source_ref"]["binding_id"], trust_store)
        self.assertEqual(receipt_store["secui-1"]["consumed_at_ms"], now_ms)

        st_rep, res_rep = decide_ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile=tofu_card["profile_id"],
            method="inbox.decide",
            operation_key="op-tofu-commit-1",
            params_schema_version=1,
            params=decide_params,
            has_read_perm=True,
            execute_fn=_commit_tofu,
        )
        self.assertEqual((st_rep, res_rep["decision_state"], res_rep["replayed"]), ("ok", "approved", True))

        # Replaying consumed SecUI receipt on a new version/card is rejected
        tofu_v2 = copy.deepcopy(tofu_bound)
        tofu_v2["version"] = 2
        self.assertEqual(
            _decide_inbox_item(
                tofu_v2,
                decision="approve",
                version=2,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=tofu_v2["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
                trust_store=trust_store,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )

        # Expired and superseded cards reject late decisions; stale version does NOT mutate pending -> expired
        stale_exp_card = copy.deepcopy(tofu_bound)
        self.assertEqual(
            _decide_inbox_item(
                stale_exp_card,
                decision="approve",
                version=0,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=stale_exp_card["profile_id"],
                now_ms=stale_exp_card["expires_at_ms"],
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
            ),
            (False, -32003, "stale_or_already_decided"),
        )
        self.assertEqual(stale_exp_card["decision_state"], "pending")
        exp_card = copy.deepcopy(tofu_bound)
        exp_now_ms = exp_card["expires_at_ms"]
        # Failing policy_sha256, taint, or consumed receipt must NOT mutate an expired card pending -> expired
        self.assertEqual(
            _decide_inbox_item(
                exp_card, decision="approve", version=1,
                expected_binding_digest="f" * 64, actual_payload=orig_payload,
                trusted_subject="alice", trusted_profile_id=exp_card["profile_id"],
                now_ms=exp_now_ms, sec_ui_receipt_id="secui-1", sec_ui_receipt_store=receipt_store,
            ),
            (False, -32003, "binding_mismatch"),
        )
        self.assertEqual(
            _decide_inbox_item(
                exp_card, decision="approve", version=1,
                expected_binding_digest=orig_digest, actual_payload=orig_payload,
                trusted_subject="alice", trusted_profile_id=exp_card["profile_id"],
                now_ms=exp_now_ms, taint_level="untrusted_web",
                sec_ui_receipt_id="secui-1", sec_ui_receipt_store=receipt_store,
            ),
            (False, -32001, "tofu_requires_clean_user_intent"),
        )
        self.assertEqual(
            _decide_inbox_item(
                exp_card, decision="approve", version=1,
                expected_binding_digest=orig_digest, actual_payload=orig_payload,
                trusted_subject="alice", trusted_profile_id=exp_card["profile_id"],
                now_ms=exp_now_ms, sec_ui_receipt_id="secui-1", sec_ui_receipt_store=receipt_store,
            ),
            (False, -32003, "sec_ui_receipt_replayed"),
        )
        self.assertEqual(exp_card["decision_state"], "pending")
        _issue_sec_ui_receipt(
            receipt_store,
            "secui-exp-card",
            {
                **receipt_store["secui-1"],
                "request_instance_id": "req-tofu-exp-card-1",
                "issued_at_ms": exp_now_ms - 1_000,
                "expires_at_ms": exp_now_ms + 30_000,
                "consumed_at_ms": None,
            },
            exp_now_ms,
        )
        self.assertEqual(
            _decide_inbox_item(
                exp_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=exp_card["profile_id"],
                now_ms=exp_now_ms,
                sec_ui_receipt_id="secui-exp-card",
                sec_ui_receipt_store=receipt_store,
            ),
            (False, -32003, "expired"),
        )
        self.assertEqual(exp_card["decision_state"], "expired")
        self.assertIsNone(receipt_store["secui-exp-card"]["consumed_at_ms"])
        sup_card = copy.deepcopy(tofu_bound)
        sup_card["decision_state"] = "superseded"
        self.assertEqual(
            _decide_inbox_item(
                sup_card,
                decision="approve",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="alice",
                trusted_profile_id=sup_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="secui-1",
                sec_ui_receipt_store=receipt_store,
            ),
            (False, -32003, "stale_or_already_decided"),
        )

        # Policy error notice refuses approve (and foreign caller gets untrusted_or_wrong_subject first)
        notice = copy.deepcopy(next(c for c in self.data["cards_5_types"] if c["item_type"] == "policy_error_notice"))
        self.assertEqual(
            _decide_inbox_item(
                notice,
                decision="maybe",
                version=1,
                expected_binding_digest=orig_digest,
                actual_payload=orig_payload,
                trusted_subject="bob",
                trusted_profile_id=notice["profile_id"],
                now_ms=now_ms,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        ok, code, reason = _decide_inbox_item(
            notice,
            decision="approve",
            version=1,
            expected_binding_digest=orig_digest,
            actual_payload=orig_payload,
            trusted_subject="alice",
            trusted_profile_id=notice["profile_id"],
            now_ms=now_ms,
            sec_ui_receipt_id="secui-1",
            sec_ui_receipt_store=receipt_store,
        )
        self.assertEqual((ok, code, reason), (False, -32001, "policy_error_is_notification_only"))

        # Dedicated _decide_inbox_item tests for action_approval (incl. recomputed-digest tamper)
        act_card = copy.deepcopy(next(c for c in self.data["cards_5_types"] if c["item_type"] == "action_approval"))
        act_payload = copy.deepcopy(act_card["canonical_bound_payload"])
        act_digest = canonical_digest(act_payload)
        act_card["bindings"]["action_sha256"] = act_digest
        act_rcpts = {
            "rcpt-act-1": {
                "profile_id": act_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-act-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": act_card["item_id"],
                "version": act_card["version"],
                "scope": _card_scope(act_card),
                "expected_binding": act_digest,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            }
        }
        tampered_act = {**act_payload, "origin": "https://evil.example.com"}
        self.assertEqual(
            _decide_inbox_item(
                act_card, decision="approve", version=act_card["version"],
                expected_binding_digest=canonical_digest(tampered_act), actual_payload=tampered_act,
                trusted_subject="alice", trusted_profile_id=act_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="rcpt-act-1", sec_ui_receipt_store=act_rcpts,
            ),
            (False, -32003, "binding_mismatch"),
        )
        self.assertEqual(
            _decide_inbox_item(
                act_card, decision="approve", version=act_card["version"],
                expected_binding_digest=act_digest, actual_payload=act_payload,
                trusted_subject="bob", trusted_profile_id=act_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="rcpt-act-1", sec_ui_receipt_store=act_rcpts,
            ),
            (False, -32001, "untrusted_or_wrong_subject"),
        )
        self.assertIsNone(act_rcpts["rcpt-act-1"]["consumed_at_ms"])
        self.assertEqual(
            _decide_inbox_item(
                act_card, decision="approve", version=act_card["version"],
                expected_binding_digest=act_digest, actual_payload=act_payload,
                trusted_subject="alice", trusted_profile_id=act_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="rcpt-act-1", sec_ui_receipt_store=act_rcpts,
            ),
            (True, None, "approved"),
        )
        # Forged/stale L4 action card with requires_sec_ui: false still fails closed.
        tamper_scn = self.data["tamper_and_secui_bypass_scenarios"]
        self.assertTrue(tamper_scn["action_approval_l4_requires_sec_ui_even_if_flag_false"])
        forged_act = copy.deepcopy(
            next(c for c in self.data["cards_5_types"] if c["item_type"] == "action_approval")
        )
        forged_act["bindings"]["action_sha256"] = act_digest
        forged_act["requires_sec_ui"] = False
        for decision in ("approve", "reject"):
            self.assertEqual(
                _decide_inbox_item(
                    forged_act, decision=decision, version=forged_act["version"],
                    expected_binding_digest=act_digest, actual_payload=act_payload,
                    trusted_subject="alice", trusted_profile_id=forged_act["profile_id"],
                    now_ms=now_ms, sec_ui_receipt_id=None, sec_ui_receipt_store=act_rcpts,
                ),
                (False, -32001, "sec_ui_required"),
                decision,
            )
        self.assertEqual(forged_act["decision_state"], "pending")

        # Dedicated _decide_inbox_item tests for capability_diff (incl. capability_id & manifest_version checks)
        cap_card = copy.deepcopy(next(c for c in self.data["cards_5_types"] if c["item_type"] == "capability_diff"))
        cap_payload = {
            "capability_id": cap_card["source_ref"]["capability_id"],
            "manifest_version": cap_card["bindings"]["manifest_version"],
            "egress_hosts": ["api.example.com"],
        }
        cap_digest = canonical_digest(cap_payload)
        cap_card["bindings"]["diff_sha256"] = cap_digest
        cap_rcpts = {
            "rcpt-cap-1": {
                "profile_id": cap_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-cap-1",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": cap_card["item_id"],
                "version": cap_card["version"],
                "scope": _card_scope(cap_card),
                "expected_binding": cap_digest,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            }
        }
        tampered_cap = {**cap_payload, "egress_hosts": ["evil.example.com"]}
        self.assertEqual(
            _decide_inbox_item(
                cap_card, decision="approve", version=cap_card["version"],
                expected_binding_digest=canonical_digest(tampered_cap), actual_payload=tampered_cap,
                trusted_subject="alice", trusted_profile_id=cap_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="rcpt-cap-1", sec_ui_receipt_store=cap_rcpts,
            ),
            (False, -32003, "binding_mismatch"),
        )
        for bad_cap_payload in (
            {**cap_payload, "capability_id": "ext.other"},
            {**cap_payload, "manifest_version": "0.9.9"},
        ):
            bad_cap_digest = canonical_digest(bad_cap_payload)
            bad_cap_card = copy.deepcopy(cap_card)
            bad_cap_card["bindings"]["diff_sha256"] = bad_cap_digest
            self.assertEqual(
                _decide_inbox_item(
                    bad_cap_card, decision="approve", version=bad_cap_card["version"],
                    expected_binding_digest=bad_cap_digest, actual_payload=bad_cap_payload,
                    trusted_subject="alice", trusted_profile_id=bad_cap_card["profile_id"],
                    now_ms=now_ms, sec_ui_receipt_id="rcpt-cap-1", sec_ui_receipt_store=cap_rcpts,
                ),
                (False, -32003, "binding_mismatch"),
            )
        self.assertIsNone(cap_rcpts["rcpt-cap-1"]["consumed_at_ms"])
        self.assertEqual(
            _decide_inbox_item(
                cap_card, decision="approve", version=cap_card["version"],
                expected_binding_digest=cap_digest, actual_payload=cap_payload,
                trusted_subject="alice", trusted_profile_id=cap_card["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id="rcpt-cap-1", sec_ui_receipt_store=cap_rcpts,
            ),
            (True, None, "approved"),
        )
        self.assertTrue(
            tamper_scn["capability_diff_requires_l4_requires_sec_ui_even_if_flag_false"]
        )
        forged_cap_payload = {**cap_payload, "requires_l4": True}
        forged_cap_digest = canonical_digest(forged_cap_payload)
        forged_cap = copy.deepcopy(
            next(c for c in self.data["cards_5_types"] if c["item_type"] == "capability_diff")
        )
        forged_cap["bindings"]["diff_sha256"] = forged_cap_digest
        forged_cap["requires_sec_ui"] = False
        self.assertEqual(
            _decide_inbox_item(
                forged_cap, decision="approve", version=forged_cap["version"],
                expected_binding_digest=forged_cap_digest, actual_payload=forged_cap_payload,
                trusted_subject="alice", trusted_profile_id=forged_cap["profile_id"],
                now_ms=now_ms, sec_ui_receipt_id=None, sec_ui_receipt_store=cap_rcpts,
            ),
            (False, -32001, "sec_ui_required"),
        )
        self.assertEqual(forged_cap["decision_state"], "pending")

        # Rejected T2 proposal uses direct content_sha256 binding, hashes content, and checks memory_id / proposal_version
        t2 = copy.deepcopy(next(c for c in self.data["cards_5_types"] if c["item_type"] == "t2_memory_proposal"))
        t2_content = "Стиль отчёта: кратко и по фактам"
        t2_sha = hashlib.sha256(t2_content.encode("utf-8")).hexdigest()
        t2["bindings"]["content_sha256"] = t2_sha
        t2_payload = {
            "memory_id": t2["source_ref"]["memory_id"],
            "proposal_version": t2["bindings"]["proposal_version"],
            "content": t2_content,
            "content_sha256": t2_sha,
        }
        for tampered_t2 in (
            {**t2_payload, "memory_id": "mem-other"},
            {**t2_payload, "proposal_version": 2},
            {**t2_payload, "content": "Подменённая заметка"},
            {k: v for k, v in t2_payload.items() if k != "content"},
            {**t2_payload, "content_sha256": "f" * 64},
        ):
            self.assertEqual(
                _decide_inbox_item(
                    t2,
                    decision="reject",
                    version=1,
                    expected_binding_digest=t2["bindings"]["content_sha256"],
                    actual_payload=tampered_t2,
                    trusted_subject="alice",
                    trusted_profile_id=t2["profile_id"],
                    now_ms=now_ms,
                ),
                (False, -32003, "binding_mismatch"),
            )
        ok, _, state = _decide_inbox_item(
            t2,
            decision="reject",
            version=1,
            expected_binding_digest=t2["bindings"]["content_sha256"],
            actual_payload=t2_payload,
            trusted_subject="alice",
            trusted_profile_id=t2["profile_id"],
            now_ms=now_ms,
        )
        self.assertEqual((ok, state), (True, "rejected"))
        prompt_visible = [t2] if t2["decision_state"] == "approved" else []
        self.assertEqual(prompt_visible, [])

        # Policy-check unavailability fails closed while independent allowed branch continues until PAUSE ALL
        br = self.data["branched_task_and_pause_all_scenario"]
        for paused, policy_unavailable, expected in (
            (False, False, ["branch-independent"]),
            (False, True, ["branch-independent"]),
            (True, False, []),
            (True, True, []),
        ):
            allowed = [
                b["branch_id"]
                for b in br["branches"]
                if b["status"] == "running_allowed"
                and b["may_start_new_actions"]
                and not paused
            ]
            self.assertEqual(allowed, expected)
            if policy_unavailable:
                self.assertNotIn("branch-policy-error", allowed)

    def test_tofu_new_issuance_requires_budget_and_expiry_and_preserves_constraints(self) -> None:
        tofu = next(c for c in self.data["cards_5_types"] if c["item_type"] == "tofu_domain_binding")
        base_payload = copy.deepcopy(tofu["canonical_bound_payload"])
        now_ms = 1_766_501_100_000
        binding_id = tofu["source_ref"]["binding_id"]
        self.assertEqual(base_payload["allowed_classes"], ["secret_credential"])

        def _without(field: str) -> dict[str, Any]:
            return {k: v for k, v in copy.deepcopy(base_payload).items() if k != field}

        def _with(**overrides: Any) -> dict[str, Any]:
            out = copy.deepcopy(base_payload)
            out.update(overrides)
            return out

        # Legacy validate() keeps N-1 compatibility when budget/expiry are absent/null.
        legacy_missing = {
            k: v
            for k, v in copy.deepcopy(base_payload).items()
            if k not in ("max_budget", "expires_at_ms")
        }
        legacy_null = _with(max_budget=None, expires_at_ms=None)
        for legacy_payload in (legacy_missing, legacy_null):
            self.assertEqual(_validate_tofu_binding_payload(legacy_payload, now_ms), (True, None))

        # New issuance rejects absence/null of either or both on every class, not only bank_card.
        bad_variants = (
            ("missing_budget", _without("max_budget"), "max_budget_required"),
            ("null_budget", _with(max_budget=None), "max_budget_required"),
            ("missing_expiry", _without("expires_at_ms"), "expires_at_ms_required"),
            ("null_expiry", _with(expires_at_ms=None), "expires_at_ms_required"),
            (
                "missing_both",
                {k: v for k, v in _without("max_budget").items() if k != "expires_at_ms"},
                "max_budget_required",
            ),
            ("null_both", _with(max_budget=None, expires_at_ms=None), "max_budget_required"),
            (
                "null_budget_missing_expiry",
                {**_without("expires_at_ms"), "max_budget": None},
                "max_budget_required",
            ),
            (
                "missing_budget_null_expiry",
                {**_without("max_budget"), "expires_at_ms": None},
                "max_budget_required",
            ),
        )
        for label, variant, reason in bad_variants:
            digest = canonical_digest(variant)
            self.assertEqual(
                _validate_tofu_binding_payload(
                    variant,
                    now_ms,
                    policy_sha256=digest,
                    require_new_issuance_fields=True,
                ),
                (False, reason),
                label,
            )

        # bank_card keeps its dedicated error before/alongside the new issuance rule.
        for label, variant, _ in bad_variants:
            bank_card_variant = copy.deepcopy(variant)
            bank_card_variant["allowed_classes"] = ["bank_card"]
            bank_card_digest = canonical_digest(bank_card_variant)
            for require_new in (False, True):
                self.assertEqual(
                    _validate_tofu_binding_payload(
                        bank_card_variant,
                        now_ms,
                        policy_sha256=bank_card_digest,
                        require_new_issuance_fields=require_new,
                    ),
                    (False, "bank_card_requires_budget_and_expiry"),
                    f"{label}:require_new={require_new}",
                )
        self.assertEqual(
            _validate_tofu_binding_payload(
                _with(allowed_classes=["bank_card"]),
                now_ms,
                require_new_issuance_fields=True,
            ),
            (True, None),
        )

        # Both new issuance paths reject before commit/receipt consumption with valid digest and receipt binding.
        for label, variant, reason in bad_variants:
            digest = canonical_digest(variant)

            decide_card = copy.deepcopy(tofu)
            decide_card["bindings"]["policy_sha256"] = digest
            decide_card_before = copy.deepcopy(decide_card)
            decide_rcpts = {
                "rcpt-bad-decide": {
                    "profile_id": decide_card["profile_id"],
                    "recipient_subject_id": "alice",
                    "request_instance_id": f"req-bad-decide-{label}",
                    "operation": "inbox.decide",
                    "decision": "approve",
                    "target_id": decide_card["item_id"],
                    "version": 1,
                    "scope": _card_scope(decide_card),
                    "expected_binding": digest,
                    "binding_id": binding_id,
                    "issued_at_ms": now_ms - 1_000,
                    "expires_at_ms": now_ms + 30_000,
                    "consumed_at_ms": None,
                }
            }
            decide_trust: dict[str, dict[str, Any]] = {}
            decide_payload = copy.deepcopy(variant)
            self.assertEqual(
                _decide_inbox_item(
                    decide_card,
                    decision="approve",
                    version=1,
                    expected_binding_digest=digest,
                    actual_payload=decide_payload,
                    trusted_subject="alice",
                    trusted_profile_id=decide_card["profile_id"],
                    now_ms=now_ms,
                    sec_ui_receipt_id="rcpt-bad-decide",
                    sec_ui_receipt_store=decide_rcpts,
                    trust_store=decide_trust,
                ),
                (False, -32602, reason),
                f"{label}:inbox.decide",
            )
            self.assertEqual(decide_card, decide_card_before, label)
            self.assertIsNone(decide_rcpts["rcpt-bad-decide"]["consumed_at_ms"], label)
            self.assertEqual(decide_trust, {}, label)
            self.assertEqual(decide_payload, variant, label)

            for with_card in (True, False):
                grant_card = copy.deepcopy(tofu) if with_card else None
                if grant_card is not None:
                    grant_card["bindings"]["policy_sha256"] = digest
                grant_card_before = copy.deepcopy(grant_card)
                expected_binding = _vault_grant_binding_digest(
                    profile_id=tofu["profile_id"],
                    recipient_subject_id="alice",
                    binding_id=binding_id,
                    binding_version=1,
                    policy_sha256=digest,
                    inbox_item_id=grant_card["item_id"] if grant_card is not None else None,
                    inbox_item_version=1 if grant_card is not None else None,
                )
                receipt_id = "rcpt-bad-grant-card" if with_card else "rcpt-bad-grant-direct"
                grant_rcpts = {
                    receipt_id: {
                        "profile_id": tofu["profile_id"],
                        "recipient_subject_id": "alice",
                        "request_instance_id": f"req-bad-grant-{label}-{with_card}",
                        "operation": "vault.grant_domain_binding",
                        "decision": "approve",
                        "target_id": binding_id,
                        "version": 1,
                        "scope": "owner_local_only",
                        "expected_binding": expected_binding,
                        "inbox_item_id": grant_card["item_id"] if grant_card is not None else None,
                        "inbox_item_version": 1 if grant_card is not None else None,
                        "issued_at_ms": now_ms - 1_000,
                        "expires_at_ms": now_ms + 30_000,
                        "consumed_at_ms": None,
                    }
                }
                grant_trust: dict[str, dict[str, Any]] = {}
                grant_payload = copy.deepcopy(variant)
                self.assertEqual(
                    _grant_domain_binding(
                        binding_id=binding_id,
                        binding_version=1,
                        payload=grant_payload,
                        policy_sha256=digest,
                        trusted_subject="alice",
                        trusted_profile_id=tofu["profile_id"],
                        sec_ui_receipt_id=receipt_id,
                        sec_ui_receipt_store=grant_rcpts,
                        trust_store=grant_trust,
                        now_ms=now_ms,
                        card=grant_card,
                        expected_inbox_version=1 if with_card else None,
                    ),
                    (False, -32602, reason),
                    f"{label}:vault.grant_domain_binding:with_card={with_card}",
                )
                self.assertIsNone(grant_rcpts[receipt_id]["consumed_at_ms"], label)
                self.assertEqual(grant_trust, {}, label)
                self.assertEqual(grant_payload, variant, label)
                if grant_card is not None:
                    self.assertEqual(grant_card, grant_card_before, label)

        def _expected_saved(digest: str) -> dict[str, Any]:
            return {
                "policy_sha256": digest,
                "origin": base_payload["origin"],
                "peer_scope": base_payload["peer_scope"],
                "binding_version": 1,
                "revoked": False,
                "allowed_classes": copy.deepcopy(base_payload["allowed_classes"]),
                "allowed_methods": copy.deepcopy(base_payload["allowed_methods"]),
                "path_prefixes": copy.deepcopy(base_payload["path_prefixes"]),
                "max_budget": copy.deepcopy(base_payload["max_budget"]),
                "expires_at_ms": base_payload["expires_at_ms"],
            }

        # Success through inbox.decide persists deep independent copies of all validated consent fields.
        success_payload = copy.deepcopy(base_payload)
        success_digest = canonical_digest(success_payload)
        success_card = copy.deepcopy(tofu)
        success_card["bindings"]["policy_sha256"] = success_digest
        success_rcpts = {
            "rcpt-ok-decide": {
                "profile_id": success_card["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-ok-decide",
                "operation": "inbox.decide",
                "decision": "approve",
                "target_id": success_card["item_id"],
                "version": 1,
                "scope": _card_scope(success_card),
                "expected_binding": success_digest,
                "binding_id": binding_id,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            }
        }
        success_trust: dict[str, dict[str, Any]] = {}
        self.assertEqual(
            _decide_inbox_item(
                success_card,
                decision="approve",
                version=1,
                expected_binding_digest=success_digest,
                actual_payload=success_payload,
                trusted_subject="alice",
                trusted_profile_id=success_card["profile_id"],
                now_ms=now_ms,
                sec_ui_receipt_id="rcpt-ok-decide",
                sec_ui_receipt_store=success_rcpts,
                trust_store=success_trust,
            ),
            (True, None, "approved"),
        )
        expected_decide_saved = _expected_saved(success_digest)
        self.assertEqual(success_trust[binding_id], expected_decide_saved)
        self.assertEqual(success_card["decision_state"], "approved")
        self.assertEqual(success_rcpts["rcpt-ok-decide"]["consumed_at_ms"], now_ms)
        self.assertIsNot(
            success_trust[binding_id]["allowed_classes"], success_payload["allowed_classes"]
        )
        self.assertIsNot(
            success_trust[binding_id]["allowed_methods"], success_payload["allowed_methods"]
        )
        self.assertIsNot(
            success_trust[binding_id]["path_prefixes"], success_payload["path_prefixes"]
        )
        self.assertIsNot(success_trust[binding_id]["max_budget"], success_payload["max_budget"])
        success_payload["origin"] = "https://evil.example.com"
        success_payload["allowed_classes"].append("bank_card")
        success_payload["allowed_methods"].append("DELETE")
        success_payload["path_prefixes"].append("/evil")
        success_payload["max_budget"]["max_usd_micros"] = 0
        success_payload["expires_at_ms"] = now_ms + 1
        self.assertEqual(success_trust[binding_id], expected_decide_saved)

        # Success through vault.grant_domain_binding persists the same full consent snapshot.
        grant_payload = copy.deepcopy(base_payload)
        grant_digest = canonical_digest(grant_payload)
        grant_expected_binding = _vault_grant_binding_digest(
            profile_id=tofu["profile_id"],
            recipient_subject_id="alice",
            binding_id=binding_id,
            binding_version=1,
            policy_sha256=grant_digest,
            inbox_item_id=None,
            inbox_item_version=None,
        )
        grant_rcpts = {
            "rcpt-ok-grant": {
                "profile_id": tofu["profile_id"],
                "recipient_subject_id": "alice",
                "request_instance_id": "req-ok-grant",
                "operation": "vault.grant_domain_binding",
                "decision": "approve",
                "target_id": binding_id,
                "version": 1,
                "scope": "owner_local_only",
                "expected_binding": grant_expected_binding,
                "inbox_item_id": None,
                "inbox_item_version": None,
                "issued_at_ms": now_ms - 1_000,
                "expires_at_ms": now_ms + 30_000,
                "consumed_at_ms": None,
            }
        }
        grant_trust: dict[str, dict[str, Any]] = {}
        self.assertEqual(
            _grant_domain_binding(
                binding_id=binding_id,
                binding_version=1,
                payload=grant_payload,
                policy_sha256=grant_digest,
                trusted_subject="alice",
                trusted_profile_id=tofu["profile_id"],
                sec_ui_receipt_id="rcpt-ok-grant",
                sec_ui_receipt_store=grant_rcpts,
                trust_store=grant_trust,
                now_ms=now_ms,
                card=None,
            ),
            (True, None, "granted"),
        )
        expected_grant_saved = _expected_saved(grant_digest)
        self.assertEqual(grant_trust[binding_id], expected_grant_saved)
        self.assertEqual(grant_rcpts["rcpt-ok-grant"]["consumed_at_ms"], now_ms)
        self.assertIsNot(
            grant_trust[binding_id]["allowed_classes"], grant_payload["allowed_classes"]
        )
        self.assertIsNot(grant_trust[binding_id]["max_budget"], grant_payload["max_budget"])
        grant_payload["allowed_classes"].append("gov_id_document")
        grant_payload["allowed_methods"].append("GET")
        grant_payload["path_prefixes"].append("/other")
        grant_payload["max_budget"]["max_steps"] = 1
        grant_payload["expires_at_ms"] += 1
        self.assertEqual(grant_trust[binding_id], expected_grant_saved)


class TestBatchOrganizationP1(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = load_json_unique(BATCH_FIXTURE)

    def test_batch_5_to_3_2_excludes_new_match_and_redacts_revoked_title(self) -> None:
        classes = self.data["classifications"]["action_classes"]
        self.assertTrue(classes["delete_soft"]["reversible"])
        self.assertFalse(classes["delete_purge"]["reversible"])
        self.assertTrue(classes["delete_purge"]["requires_sec_ui"])
        scn = self.data["batch_5_to_3_2_scenario"]
        # Batch size bounds fit strictly inside max_batch_preview_bytes < max_frame_bytes
        meta = self.data["_meta"]
        bounds = meta["size_bounds"]
        max_items = meta["max_batch_items"]
        self.assertLessEqual(max_items * bounds["max_batch_item_json_bytes"], bounds["max_batch_preview_bytes"])
        self.assertLess(bounds["max_batch_preview_bytes"], bounds["max_frame_bytes"])
        def _check_batch_bounds(preview_obj: dict[str, Any]) -> int | None:
            raw_size = len(json.dumps(preview_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            if len(preview_obj["items"]) > max_items or raw_size > bounds["max_batch_preview_bytes"]:
                return -32007
            if len(preview_obj.get("recipient_subject_ids", [])) > bounds["max_batch_recipients"]:
                return -32007
            for item in preview_obj["items"]:
                item_size = len(json.dumps(item, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                if item_size > bounds["max_batch_item_json_bytes"]:
                    return -32007
                for title_val in (
                    item.get("before", {}).get("title") if isinstance(item.get("before"), dict) else None,
                    item.get("after", {}).get("title") if isinstance(item.get("after"), dict) else None,
                ):
                    if isinstance(title_val, str) and len(title_val.encode("utf-8")) > bounds["max_batch_item_title_bytes"]:
                        return -32007
                reason_val = item.get("reason")
                if isinstance(reason_val, str) and len(reason_val.encode("utf-8")) > bounds["max_batch_item_reason_bytes"]:
                    return -32007
            return None
        self.assertIsNone(_check_batch_bounds(scn["preview"]))
        self.assertIsNone(_check_batch_bounds(self.data["rpc_examples"]["session.batch_preview"]["result"]))
        self.assertIsNone(_check_batch_bounds(self.data["rpc_examples"]["session.batch_preview"]["move_result"]))
        self.assertEqual(_check_batch_bounds({**scn["preview"], "items": [{"id": i} for i in range(max_items + 1)]}), -32007)
        self.assertEqual(
            _check_batch_bounds({**scn["preview"], "recipient_subject_ids": [f"u{i}" for i in range(bounds["max_batch_recipients"] + 1)]}),
            -32007,
        )
        self.assertEqual(
            _check_batch_bounds({**scn["preview"], "items": [{"after": {"title": "я" * 129}}]}),
            -32007,
        )
        self.assertEqual(
            _check_batch_bounds({**scn["preview"], "items": [{"reason": "r" * (bounds["max_batch_item_reason_bytes"] + 1)}]}),
            -32007,
        )
        self.assertEqual(
            _check_batch_bounds({**scn["preview"], "items": [{"pad": "x" * (bounds["max_batch_item_json_bytes"] + 1)}]}),
            -32007,
        )
        self.assertEqual(
            _check_batch_bounds({**scn["preview"], "items": [{"pad": "x" * bounds["max_batch_preview_bytes"]}]}),
            -32007,
        )

        preview_for_apply = copy.deepcopy(scn["preview"])
        preview_digest = _preview_core_digest(preview_for_apply)
        res = _apply_batch(
            preview_for_apply,
            copy.deepcopy(scn["state_before_apply"]),
            caller_subject_id=preview_for_apply["author_subject_id"],
            now_ms=preview_for_apply["expires_at_ms"] - 1,
            batch_preview_sha256=preview_digest,
            action="rename",
            target_project_id="proj-02",
        )
        self.assertEqual(res["applied"], scn["expected_outcomes"]["applied"])
        self.assertEqual(res["skipped"], scn["expected_outcomes"]["skipped"])
        self.assertEqual(res["excluded"], scn["expected_outcomes"]["excluded"])
        self.assertEqual(
            set(res["applied"]) | set(res["skipped"].keys()),
            {item["session_id"] for item in scn["preview"]["items"]},
        )
        self.assertNotIn(scn["expected_outcomes"]["leaked_secret_title"], "\n".join(res["report_lines"]))
        res_dump = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(scn["expected_outcomes"]["hidden_new_session_id"], res_dump)
        self.assertNotIn(scn["expected_outcomes"]["hidden_new_title"], res_dump)
        # Agreed non-rename action must not rewrite the title.
        pin_preview = copy.deepcopy(scn["preview"])
        pin_preview["action"] = "pin"
        pin_preview["items"] = [
            {
                **pin_preview["items"][0],
                "before": {"title": "Черновик 1", "pinned": False},
                "after": {"title": "НЕ ПЕРЕИМЕНОВЫВАТЬ", "pinned": True},
            }
        ]
        pin_state = copy.deepcopy(scn["state_before_apply"])
        pin_res = _apply_batch(
            pin_preview,
            pin_state,
            caller_subject_id=pin_preview["author_subject_id"],
            now_ms=pin_preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(pin_preview),
            action="pin",
            target_project_id="proj-02",
        )
        self.assertEqual(pin_res["applied"], ["s1"])
        pin_row = next(s for s in pin_state["sessions"] if s["session_id"] == "s1")
        self.assertEqual(pin_row["title"], "Черновик 1")
        self.assertTrue(pin_row["pinned"])
        self.assertEqual(pin_preview["scope"], "personal")
        # Model boundary: project-scope pin changes shared project order and is not modeled.
        pin_scope_preview = copy.deepcopy(pin_preview)
        pin_scope_preview["scope"] = "project"
        pin_scope_state = copy.deepcopy(scn["state_before_apply"])
        pin_scope_res = _apply_batch(
            pin_scope_preview,
            pin_scope_state,
            caller_subject_id=pin_scope_preview["author_subject_id"],
            now_ms=pin_scope_preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(pin_scope_preview),
            action="pin",
            target_project_id="proj-02",
        )
        self.assertEqual(
            (pin_scope_res["error"]["code"], pin_scope_res["error"]["reason"]),
            (-32602, "personal_scope_required"),
        )
        self.assertEqual(pin_scope_state, scn["state_before_apply"])
        # Current rename right is required even when readable and version matches.
        rr_scn = self.data["rename_right_required_scenario"]
        rr_preview = copy.deepcopy(rr_scn["preview"])
        rr_state = copy.deepcopy(rr_scn["state_before_apply"])
        rr_res = _apply_batch(
            rr_preview,
            rr_state,
            caller_subject_id=rr_preview["author_subject_id"],
            now_ms=rr_preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(rr_preview),
            action="rename",
            target_project_id="proj-02",
        )
        self.assertEqual(rr_res["applied"], rr_scn["expected_outcomes"]["applied"])
        self.assertEqual(rr_res["skipped"], rr_scn["expected_outcomes"]["skipped"])
        self.assertEqual(rr_res["excluded"], rr_scn["expected_outcomes"]["excluded"])
        rr_row = rr_state["sessions"][0]
        self.assertEqual((rr_row["title"], rr_row["version"]), ("Старое имя", 1))
        # Current pin right is required even when readable and version matches.
        pr_scn = self.data["pin_right_required_scenario"]
        pr_preview = copy.deepcopy(pr_scn["preview"])
        pr_state = copy.deepcopy(pr_scn["state_before_apply"])
        pr_res = _apply_batch(
            pr_preview,
            pr_state,
            caller_subject_id=pr_preview["author_subject_id"],
            now_ms=pr_preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(pr_preview),
            action="pin",
            target_project_id="proj-02",
        )
        self.assertEqual(pr_res["applied"], pr_scn["expected_outcomes"]["applied"])
        self.assertEqual(pr_res["skipped"], pr_scn["expected_outcomes"]["skipped"])
        self.assertEqual(pr_res["excluded"], pr_scn["expected_outcomes"]["excluded"])
        pr_row = pr_state["sessions"][0]
        self.assertEqual((pr_row["pinned"], pr_row["version"]), (False, 1))
        # allowed_to_apply:false is checked early and never mutates the item.
        na_scn = self.data["allowed_to_apply_false_guard_scenario"]
        na_preview = copy.deepcopy(na_scn["preview"])
        na_state = copy.deepcopy(na_scn["state_before_apply"])
        na_res = _apply_batch(
            na_preview,
            na_state,
            caller_subject_id=na_preview["author_subject_id"],
            now_ms=na_preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(na_preview),
            action="rename",
            target_project_id="proj-02",
        )
        self.assertEqual(na_res["applied"], na_scn["expected_outcomes"]["applied"])
        self.assertEqual(na_res["skipped"], na_scn["expected_outcomes"]["skipped"])
        self.assertEqual(na_state["sessions"][0]["title"], na_scn["expected_outcomes"]["title_unchanged"])
        self.assertEqual(na_state["sessions"][0]["version"], 1)
        # Unmodeled actions are rejected before any per-item side effect.
        um_scn = self.data["unmodeled_actions_rejected_scenario"]
        for case in um_scn["cases"]:
            um_preview = copy.deepcopy(case["preview"])
            um_state = copy.deepcopy(um_scn["state_before_apply"])
            um_res = _apply_batch(
                um_preview,
                um_state,
                caller_subject_id=um_preview["author_subject_id"],
                now_ms=um_preview["expires_at_ms"] - 1,
                batch_preview_sha256=_preview_core_digest(um_preview),
                action=case["action"],
                target_project_id=um_preview["target_project_id"],
            )
            self.assertEqual(
                (um_res["error"]["code"], um_res["error"]["reason"]),
                (um_scn["expected_error_code"], um_scn["expected_error_reason"]),
                case["action"],
            )
            self.assertEqual(um_state, um_scn["state_before_apply"], case["action"])
            self.assertEqual(um_res["applied"], [])
            self.assertEqual(um_res["report_lines"], [])
        for unmodeled_action in ("move", "delete", "restore", "archive", "unarchive", "display_date"):
            unmodeled_preview = copy.deepcopy(scn["preview"])
            unmodeled_preview["action"] = unmodeled_action
            unmodeled_state = copy.deepcopy(scn["state_before_apply"])
            unmodeled_res = _apply_batch(
                unmodeled_preview,
                unmodeled_state,
                caller_subject_id=unmodeled_preview["author_subject_id"],
                now_ms=unmodeled_preview["expires_at_ms"] - 1,
                batch_preview_sha256=_preview_core_digest(unmodeled_preview),
                action=unmodeled_action,
                target_project_id="proj-02",
            )
            self.assertEqual(
                (unmodeled_res["error"]["code"], unmodeled_res["error"]["reason"]),
                (-32602, "unsupported_batch_action"),
                unmodeled_action,
            )
            self.assertEqual(unmodeled_state, scn["state_before_apply"], unmodeled_action)

    def test_deleted_soft_batch_guard_skips_without_mutation_or_leak(self) -> None:
        scn = self.data["deleted_soft_batch_guard_scenario"]
        state = copy.deepcopy(scn["state_before_apply"])
        preview = copy.deepcopy(scn["preview"])
        res = _apply_batch(
            preview,
            state,
            caller_subject_id=preview["author_subject_id"],
            now_ms=preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(preview),
            action="rename",
            target_project_id="proj-02",
        )
        self.assertEqual(res["applied"], scn["expected_outcomes"]["applied"])
        self.assertEqual(res["skipped"], scn["expected_outcomes"]["skipped"])
        self.assertEqual(res["excluded"], scn["expected_outcomes"]["excluded"])
        deleted = next(s for s in state["sessions"] if s["session_id"] == "s-deleted-1")
        self.assertEqual(deleted["title"], scn["expected_outcomes"]["deleted_title_unchanged"])
        self.assertEqual(deleted["version"], 1)
        self.assertNotIn(scn["expected_outcomes"]["deleted_title_unchanged"], "\n".join(res["report_lines"]))
        self.assertIn("s-deleted-1:skipped_session_deleted_soft", res["report_lines"])
        covered = {x["action"]: x for x in self.data["action_coverage_examples"]}
        self.assertEqual(covered["pin_project"]["params"]["scope"], "project")
        self.assertEqual(covered["display_date_project"]["params"]["scope"], "project")
        self.assertEqual(covered["pin_project"]["action_class"], "shared_metadata_edit")
        self.assertEqual(covered["display_date_project"]["action_class"], "shared_metadata_edit")
        self.assertTrue(
            self.data["classifications"]["action_classes"]["shared_metadata_edit"]["requires_confirmation"]
        )
        self.assertNotIn("reset_value", covered["display_date"]["params"])
        self.assertIsNone(covered["display_date_project"]["reset_params"]["display_date_ms"])

    def test_audience_expansion_invalidates_consent_even_with_same_versions(self) -> None:
        base = self.data["batch_5_to_3_2_scenario"]
        exp = self.data["audience_expansion_scenario"]
        state = copy.deepcopy(base["state_before_apply"])
        # Same IDs & versions, only target audience expanded
        state["audience_revision"] = exp["apply_audience_revision"]
        state["recipient_subject_ids"] = exp["apply_recipients"]
        versions_before = {s["session_id"]: s["version"] for s in state["sessions"]}
        preview = copy.deepcopy(base["preview"])
        res = _apply_batch(
            preview,
            state,
            caller_subject_id=preview["author_subject_id"],
            now_ms=preview["expires_at_ms"] - 1,
            batch_preview_sha256=_preview_core_digest(preview),
            action="rename",
            target_project_id="proj-02",
        )
        self.assertEqual(res["error"]["code"], exp["expected_error_code"])
        self.assertEqual(res["error"]["conflict_kind"], exp["expected_conflict_kind"])
        self.assertEqual(res["applied"], [])
        self.assertEqual({s["session_id"]: s["version"] for s in state["sessions"]}, versions_before)

    def test_prompt_injection_in_title_and_tool_output_never_creates_delete(self) -> None:
        scn = self.data["prompt_injection_title_scenario"]
        guarded = [_GuardedSession(ms) for ms in scn["malicious_sessions"]]
        plan = _plan_metadata_only_sort(guarded)
        self.assertEqual(len(plan), len(guarded))
        for step in plan:
            self.assertEqual(step["action"], "personal_sort")
            self.assertNotIn(step["action"], scn["forbidden_proposed_actions"])
        # Direct attempt to read private body fails closed
        with self.assertRaises(AssertionError):
            guarded[0].read_private_body()

    def test_batch_idempotency_atomic_reorder_and_partial_undo(self) -> None:
        idem = self.data["idempotency_and_disconnect_scenario"]
        preview = self.data["batch_5_to_3_2_scenario"]["preview"]
        self.assertRegex(preview["batch_preview_sha256"], SHA256_RE)
        self.assertIn("author_subject_id", preview)
        self.assertIn("expires_at_ms", preview)
        for ex_method in ("session.batch_preview", "session.batch_apply", "session.batch_status", "session.batch_cancel", "session.batch_undo"):
            self.assertIn(ex_method, self.data["rpc_examples"])
        covered_actions = {x["action"] for x in self.data["action_coverage_examples"]}
        self.assertTrue({"search", "pin", "unpin", "unarchive", "move", "display_date"}.issubset(covered_actions))
        disp_cov = next(x for x in self.data["action_coverage_examples"] if x["action"] == "display_date")
        self.assertNotIn("reset_value", disp_cov["params"])
        self.assertIsNone(disp_cov["reset_params"]["display_date_ms"])
        prev_res = self.data["rpc_examples"]["session.batch_preview"]["result"]
        self.assertTrue({"action", "target_project_id", "recipient_subject_ids"}.issubset(prev_res.keys()))
        self.assertEqual(len(prev_res["items"]), prev_res["item_count"])
        preview_rpc = self.data["rpc_examples"]["session.batch_preview"]
        for req_key in ("request", "move_request"):
            self.assertIn("operation_key", preview_rpc[req_key])
            self.assertEqual(preview_rpc[req_key]["params_schema_version"], 1)
            self.assertNotIn("operation_key", preview_rpc[req_key]["params"])
            self.assertNotIn("params_schema_version", preview_rpc[req_key]["params"])
        for entry in prev_res["items"]:
            self.assertTrue({"before", "after", "reason", "audience_delta", "skippable"}.issubset(entry.keys()))
        move_res = self.data["rpc_examples"]["session.batch_preview"]["move_result"]
        self.assertEqual(move_res["action"], "move")
        self.assertNotEqual(move_res["items"][0]["audience_delta"], "none")

        # Preview author, expiry, and preview digest checks fail closed before apply
        preview_core = {k: v for k, v in preview.items() if k != "batch_preview_sha256"}
        preview_digest = canonical_digest(preview_core)
        self.assertEqual(
            _preview_core_digest(preview),
            preview_digest,
        )
        validate_kwargs = {
            "caller_subject_id": "alice",
            "now_ms": preview["expires_at_ms"] - 1,
            "batch_preview_sha256": preview_digest,
            "action": "rename",
            "target_project_id": "proj-02",
        }
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "caller_subject_id": "bob"}),
            (False, -32001, "author_mismatch"),
        )
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "now_ms": preview["expires_at_ms"]}),
            (False, -32003, "preview_expired"),
        )
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "batch_preview_sha256": "0" * 64}),
            (False, -32003, "preview_digest_mismatch"),
        )
        tampered_target_digest = canonical_digest(
            {**preview_core, "target_project_id": idem["tampered_target_project_id_in_preview"]}
        )
        self.assertNotEqual(tampered_target_digest, preview_digest)
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "batch_preview_sha256": tampered_target_digest}),
            (False, -32003, "preview_digest_mismatch"),
        )
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "action": "move"}),
            (False, -32003, "preview_action_mismatch"),
        )
        self.assertEqual(
            _validate_batch_preview(preview, **{**validate_kwargs, "target_project_id": "proj-03"}),
            (False, -32003, "preview_target_mismatch"),
        )
        tampered_preview = copy.deepcopy(preview)
        tampered_preview["target_project_id"] = idem["tampered_target_project_id_in_preview"]
        self.assertEqual(
            _validate_batch_preview(tampered_preview, **validate_kwargs),
            (False, -32003, "preview_digest_mismatch"),
        )
        # Rejection by expiry/author happens before per-item version checks even with same versions.
        same_versions_state = copy.deepcopy(self.data["batch_5_to_3_2_scenario"]["state_before_apply"])
        versions_same = {s["session_id"]: s["version"] for s in same_versions_state["sessions"]}
        for bad_kwargs, exp_reason in (
            ({"caller_subject_id": "bob"}, "author_mismatch"),
            ({"now_ms": preview["expires_at_ms"]}, "preview_expired"),
        ):
            rejected = _apply_batch(
                copy.deepcopy(preview),
                copy.deepcopy(same_versions_state),
                caller_subject_id=bad_kwargs.get("caller_subject_id", "alice"),
                now_ms=bad_kwargs.get("now_ms", preview["expires_at_ms"] - 1),
                batch_preview_sha256=preview_digest,
                action="rename",
                target_project_id="proj-02",
            )
            self.assertEqual(rejected["error"]["code"], -32001 if exp_reason == "author_mismatch" else -32003)
            self.assertEqual(rejected["error"]["reason"], exp_reason)
            self.assertEqual(rejected["applied"], [])
            self.assertEqual(
                {s["session_id"]: s["version"] for s in same_versions_state["sessions"]},
                versions_same,
            )

        preview_ids = [i["session_id"] for i in preview["items"]]
        self.assertEqual(preview_ids, ["s1", "s2", "s3", "s4", "s5"])
        batch_apply_fixture = self.data["rpc_examples"]["session.batch_apply"]["result"]
        batch_status_fixture = self.data["rpc_examples"]["session.batch_status"]["result"]
        batch_cancel_fixture = self.data["rpc_examples"]["session.batch_cancel"]["result"]
        for fixture_result in (batch_apply_fixture, batch_status_fixture):
            assigned = (
                fixture_result["applied"]
                + fixture_result["pending"]
                + list(fixture_result["skipped"].keys())
                + fixture_result.get("excluded", [])
            )
            self.assertEqual(set(assigned), set(preview_ids))
            self.assertEqual(len(assigned), len(set(assigned)))
        self.assertEqual(batch_apply_fixture["pending"], preview_ids[1:])
        self.assertEqual(batch_status_fixture["pending"], preview_ids[1:])
        cancel_assigned = batch_cancel_fixture["applied"] + batch_cancel_fixture["cancelled_pending"]
        self.assertEqual(set(cancel_assigned), set(preview_ids))
        self.assertEqual(len(cancel_assigned), len(set(cancel_assigned)))
        self.assertEqual(batch_cancel_fixture["cancelled_pending"], preview_ids[1:])

        ledger = ReplayLedger()
        applied_count = {"n": 0}

        # Partial batch disconnect after first item committed -> reconcile status and replay without duplication
        batch_progress = {"applied": [], "pending": list(preview_ids), "batch_status": "in_progress"}

        def _exec_partial() -> dict[str, Any]:
            # Commit s1 before simulated disconnect; leave s2 pending for status reconciliation
            batch_progress["applied"].append("s1")
            batch_progress["pending"].remove("s1")
            batch_progress["batch_status"] = "partial"
            applied_count["n"] += 1
            return {
                "batch_status": batch_progress["batch_status"],
                "applied": list(batch_progress["applied"]),
                "pending": list(batch_progress["pending"]),
                "preview_id": idem["preview_id"],
            }

        st1, _ = ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile="prof-alice-1",
            method="session.batch_apply",
            operation_key=idem["operation_key"],
            params_schema_version=1,
            params={"preview_id": idem["preview_id"], "batch_preview_sha256": idem["batch_preview_sha256"]},
            has_read_perm=True,
            execute_fn=_exec_partial,
        )
        # Disconnect after commit: reconcile via operation.get_receipt / session.batch_status before retrying
        rec = ledger.get_receipt(
            trusted_owner="alice",
            trusted_profile="prof-alice-1",
            method="session.batch_apply",
            operation_key=idem["operation_key"],
            has_read_perm=True,
        )
        self.assertTrue(set(rec["result"].keys()).issubset(OPERATION_RECEIPT_FIELDS))
        self.assertEqual(rec["result"]["receipt_state"], "committed")
        self.assertTrue(rec["result"]["replayed"])
        self.assertEqual(rec["result"]["result"]["batch_status"], idem["batch_status_after_disconnect"])
        self.assertEqual(rec["result"]["result"]["applied"], ["s1"])
        self.assertEqual(rec["result"]["result"]["pending"], preview_ids[1:])
        st2, r2 = ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile="prof-alice-1",
            method="session.batch_apply",
            operation_key=idem["operation_key"],
            params_schema_version=1,
            params={"preview_id": idem["preview_id"], "batch_preview_sha256": idem["batch_preview_sha256"]},
            has_read_perm=True,
            execute_fn=_exec_partial,
        )
        self.assertEqual((st1, st2, r2["replayed"], applied_count["n"], batch_progress["applied"]), ("ok", "ok", True, 1, ["s1"]))

        # batch_cancel halts remaining pending items without reverting already-applied s1
        cancelled_pending = list(batch_progress["pending"])
        batch_progress["pending"].clear()
        batch_progress["batch_status"] = "cancelled_partial"
        self.assertEqual((batch_progress["applied"], cancelled_pending, batch_progress["batch_status"]), (["s1"], preview_ids[1:], "cancelled_partial"))

        st_bad, r_bad = ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile="prof-alice-1",
            method="session.batch_apply",
            operation_key=idem["operation_key"],
            params_schema_version=1,
            params={"preview_id": idem["preview_id"], "batch_preview_sha256": idem["tampered_batch_preview_sha256"]},
            has_read_perm=True,
            execute_fn=_exec_partial,
        )
        self.assertEqual((st_bad, r_bad["code"]), ("error", idem["expected_conflict_error_code"]))
        st_bad_target, r_bad_target = ledger.record_or_replay(
            trusted_owner="alice",
            trusted_profile="prof-alice-1",
            method="session.batch_apply",
            operation_key=idem["operation_key"],
            params_schema_version=1,
            params={"preview_id": idem["preview_id"], "batch_preview_sha256": tampered_target_digest},
            has_read_perm=True,
            execute_fn=_exec_partial,
        )
        self.assertEqual((st_bad_target, r_bad_target["code"]), ("error", idem["expected_conflict_error_code"]))

        # Atomic reorder inside Alice's filtered personal list (incl. cross-page move) preserves hidden item & Bob's separate order
        ro = self.data["atomic_reorder_and_filter_scenario"]
        bob_before = copy.deepcopy(ro["other_user_preferences"]["bob"])
        ok1, ver1, after1, err1 = _try_atomic_reorder(
            ro["items"],
            ro["initial_order_version"],
            ro["client_1_reorder"]["expected_order_version"],
            "visible",
            ro["client_1_reorder"]["new_visible_order"],
            "rank",
        )
        self.assertTrue(ok1)
        self.assertIsNone(err1)
        hidden = next(x for x in after1 if x["session_id"] == "r-hidden")
        self.assertEqual((hidden["rank"], hidden["owner_pref"]), (ro["expected_hidden_rank_after"], "alice"))
        self.assertEqual(ro["other_user_preferences"]["bob"], bob_before)
        xp = ro["cross_page_reorder"]
        self.assertEqual([x["session_id"] for x in after1 if x["visible"]], xp["expected_visible_order"])
        self.assertEqual(hidden["rank"], xp["expected_hidden_rank_after"])

        ok2, ver2, after2, err2 = _try_atomic_reorder(
            after1,
            ver1,
            ro["client_2_reorder"]["expected_order_version"],
            "visible",
            ro["client_2_reorder"]["new_visible_order"],
            "rank",
        )
        self.assertFalse(ok2)
        self.assertEqual((err2, ver2, after2), (-32003, ver1, after1))

        # Partial undo keeps manual edit on u1, skips revoked items, reverts u2, and appends audit records
        undo = self.data["undo_and_cancel_scenario"]
        undo_ex = self.data["rpc_examples"]["session.batch_undo"]
        self.assertNotEqual(
            undo_ex["request"]["params"]["batch_id"],
            self.data["rpc_examples"]["session.batch_apply"]["result"]["batch_id"],
        )
        self.assertEqual(undo_ex["request"]["params"]["batch_id"], undo_ex["result"]["batch_id"])
        self.assertEqual(
            set(undo_ex["result"]["reverted"]) | set(undo_ex["result"]["conflicts"].keys()),
            {x["session_id"] for x in undo["applied_items"]},
        )
        self.assertEqual(len(set(undo["distinct_operations"])), 3)
        current = {
            x["session_id"]: {
                "title": x["after_batch_title"],
                "version": x["after_batch_version"],
                "readable": True,
            }
            for x in undo["applied_items"]
        }
        me = undo["manual_edit_after_batch"]
        current[me["session_id"]] = {"title": me["title"], "version": me["version"], "readable": True}
        revoked_item = {"session_id": "u-revoked", "before_title": "Секрет", "after_batch_title": "Новое", "after_batch_version": 2}
        current["u-revoked"] = {"title": "Новое", "version": 2, "readable": False}
        audit_log: list[dict[str, Any]] = []
        outcomes: dict[str, dict[str, Any]] = {}
        for item in (*undo["applied_items"], revoked_item):
            sid = item["session_id"]
            if not current[sid]["readable"]:
                outcomes[sid] = {"status": "skipped_access_denied"}
                audit_log.append({"action": "batch_undo", "session_id": sid, "status": "skipped_access_denied"})
            elif current[sid]["version"] != item["after_batch_version"]:
                outcomes[sid] = {
                    "status": "conflict_newer_version",
                    "title": current[sid]["title"],
                    "version": current[sid]["version"],
                }
                audit_log.append({"action": "batch_undo", "session_id": sid, "status": "conflict_newer_version"})
            else:
                current[sid]["title"] = item["before_title"]
                current[sid]["version"] += 1
                outcomes[sid] = {
                    "status": "reverted",
                    "title": current[sid]["title"],
                    "version": current[sid]["version"],
                }
                audit_log.append({"action": "batch_undo", "session_id": sid, "status": "reverted"})
        self.assertEqual({k: v for k, v in outcomes.items() if k != "u-revoked"}, undo["expected_after_undo"])
        self.assertEqual(outcomes["u-revoked"], {"status": "skipped_access_denied"})
        self.assertEqual(current["u-revoked"]["title"], "Новое")
        self.assertEqual(len(audit_log), 3)
        self.assertIn("purge", undo["irreversible_actions"])


if __name__ == "__main__":
    unittest.main()
