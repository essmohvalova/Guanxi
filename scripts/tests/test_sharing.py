"""Stdlib behavioral and contract-grounding tests for Epic #32 sharing specs (#88, #95, #96)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import hashlib
import itertools
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES_DIR = ROOT / "fixtures" / "epic32"
CONTEXT_DOC = ROOT / "docs" / "architecture" / "context-sharing.md"
GROUPS_DOC = ROOT / "docs" / "architecture" / "agent-groups.md"
FORBIDDEN_LOCAL_MARKERS = ("file:///", "/Users/", "/home/", "C:\\")


def load_json(name: str) -> dict:
    path = FIXTURES_DIR / name
    return json.loads(path.read_text(encoding="utf-8"))


def parse_iso_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def _parse_required_iso(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        dt = parse_iso_utc(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


SHAREABLE_VISIBILITIES = frozenset({"shared_review"})
GRANT_MODES = frozenset({"static_sanitized_snapshot", "pinned_version_ref", "live_grant"})
MAX_RECEIPT_TTL_S = 86_400


def trusted_share_context(**overrides) -> dict:
    """Explicit trusted boundary context for positive test examples only."""
    context = {
        "owner_reachable": True,
        "client_supports_restrictions": True,
        "current_revocation_epoch": 0,
    }
    context.update(overrides)
    return context


def trusted_authority_context(**overrides) -> dict:
    """Explicit current revocation epoch for positive direct-reply/transition examples."""
    context = {"current_revocation_epoch": 0}
    context.update(overrides)
    return context


def trusted_receipt_caller(**overrides) -> dict:
    """Explicit caller authorization for positive receipt-store examples."""
    context = {"caller_authorized": True}
    context.update(overrides)
    return context


PUBLIC_CURSOR_FIELDS = (
    "profile_id",
    "subject_id",
    "scope_id",
    "purpose",
    "session_revision",
    "grant_revision",
    "viewer_seq",
    "opaque_cursor",
)


class CursorPositionRegistry:
    """Single server-side trusted position registry keyed by opaque_cursor (sequential model)."""

    def __init__(self) -> None:
        self._positions: dict[str, dict] = {}

    def seed_trusted_position(self, position: dict) -> None:
        """Server-internal setup only; never call with an untrusted client cursor."""
        entry = dict(position)
        token = entry.get("opaque_cursor")
        last_seq = entry.get("last_seq")
        if not isinstance(token, str) or not token:
            raise ValueError("trusted position requires opaque_cursor")
        if type(last_seq) is not int or last_seq < 0:
            raise ValueError("trusted position requires non-negative integer last_seq")
        self._positions[token] = entry

    def register_cursor(self, cursor: dict, *, last_seq: int) -> dict:
        if not isinstance(cursor, dict):
            raise ValueError("cursor must be a dict")
        token = cursor.get("opaque_cursor")
        if not isinstance(token, str) or not token:
            raise ValueError("cursor requires opaque_cursor")
        if type(last_seq) is not int or last_seq < 0:
            raise ValueError("server position requires non-negative integer last_seq")
        entry = {field: cursor.get(field) for field in PUBLIC_CURSOR_FIELDS}
        entry["last_seq"] = last_seq
        self._positions[token] = entry
        return {field: entry[field] for field in PUBLIC_CURSOR_FIELDS}

    def resolve(self, opaque_cursor: object) -> dict | None:
        if not isinstance(opaque_cursor, str) or not opaque_cursor:
            return None
        entry = self._positions.get(opaque_cursor)
        return dict(entry) if entry is not None else None


def validate_internal_cursor_position(position: dict, *, start_seq: int) -> bool:
    """Internal trusted-state check; position may only come from CursorPositionRegistry."""
    if not isinstance(position, dict) or type(start_seq) is not int or start_seq < 0:
        return False
    last_seq = position.get("last_seq")
    viewer_seq = position.get("viewer_seq")
    return (
        type(last_seq) is int
        and last_seq >= start_seq
        and type(viewer_seq) is int
        and viewer_seq >= 0
    )


def trusted_cursor_registry(ctx: dict | None = None) -> CursorPositionRegistry:
    registry = CursorPositionRegistry()
    if ctx is not None:
        trusted = ctx["revocation_and_lifecycle"]["mid_stream_revoke"].get(
            "trusted_server_cursor_position_after_batch_1"
        )
        if trusted is not None:
            registry.seed_trusted_position(trusted)
    return registry


class OneShotGrantLedger:
    """Sequential one-shot claim step; this model makes no concurrency claims."""

    def __init__(self) -> None:
        self._claims: dict[str, object] = {}

    def claim(self, grant_id: str) -> bool:
        token = object()
        stored = self._claims.setdefault(grant_id, token)
        return stored is token

    def claimed_ids(self) -> set[str]:
        return set(self._claims)


def _valid_allowed_actions(grant: dict) -> bool:
    actions = grant.get("allowed_actions")
    return (
        isinstance(actions, (list, tuple, set))
        and bool(actions)
        and all(isinstance(action, str) and bool(action) for action in actions)
    )


def _grant_ids(grant: dict) -> set[str]:
    return {
        gid
        for gid in (grant.get("grant_id"), grant.get("scope_id"))
        if isinstance(gid, str) and gid
    }


def _parent_grant_ids(grant: dict) -> tuple[str, ...]:
    raw = grant.get("parent_grant_ids", ())
    if not isinstance(raw, (list, tuple, set)):
        return ()
    return tuple(gid for gid in raw if isinstance(gid, str) and gid)


def _epoch_revoked(
    grant: dict,
    recorded_epoch: int | None,
    current_revocation_epoch: int,
) -> tuple[bool | None, str | None]:
    recorded_values = []
    if recorded_epoch is not None:
        recorded_values.append(recorded_epoch)
    if grant.get("revoked_in_epoch") is not None:
        recorded_values.append(grant.get("revoked_in_epoch"))
    if not recorded_values:
        return False, None
    if type(current_revocation_epoch) is not int:
        return None, "invalid_revocation_epoch"
    if any(type(value) is not int for value in recorded_values):
        return None, "invalid_revocation_epoch"
    # A recorded revocation is irreversible even if a restored/stale epoch or an
    # inconsistent overridden value is lower than the recorded one.
    return True, None


def _evaluate_share_boundary(
    record: dict,
    grant: dict,
    *,
    now_ts: datetime,
    current_session_revision: int | None,
    current_grant_revision: int | None,
    owner_reachable: bool = False,
    client_supports_restrictions: bool = False,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int | None = None,
    ambient_only: bool = False,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> tuple[bool, str, dict]:
    meta: dict = {}
    if ambient_only:
        return False, "ambient_access_denied", meta
    if (
        not isinstance(caller_subject_id, str)
        or not caller_subject_id
        or not isinstance(caller_profile_id, str)
        or not caller_profile_id
    ):
        return False, "missing_caller_identity", meta
    if caller_subject_id != grant.get("subject_id"):
        return False, "wrong_caller_subject", meta
    if caller_profile_id != grant.get("profile_id"):
        return False, "wrong_caller_profile", meta
    grant_purpose = grant.get("purpose")
    if grant.get("mode") in GRANT_MODES and (
        not isinstance(grant_purpose, str) or not grant_purpose
    ):
        return False, "missing_purpose", meta
    if requested_purpose is not None and grant_purpose != requested_purpose:
        return False, "purpose_mismatch", meta
    if not _valid_allowed_actions(grant):
        return False, "missing_or_invalid_allowed_actions", meta
    if grant.get("mode") == "pinned_version_ref":
        pinned_version = grant.get("data_version")
        if type(pinned_version) is not int or pinned_version < 0:
            return False, "pinned_data_version_missing_or_invalid", meta
    if not client_supports_restrictions or not grant.get("supports_mandatory_restrictions", False):
        return False, "mandatory_restriction_unsupported", meta
    if grant.get("deleted", False):
        return False, "grant_deleted", meta
    if grant.get("revoked", False):
        return False, "grant_revoked", meta
    if grant.get("parent_revoked", False):
        return False, "parent_grant_revoked", meta
    if revoked_grant_ids:
        if _grant_ids(grant) & revoked_grant_ids:
            return False, "grant_revoked", meta
        if any(gid in revoked_grant_ids for gid in _parent_grant_ids(grant)):
            return False, "parent_grant_revoked", meta
    if type(current_revocation_epoch) is not int:
        return False, "revocation_epoch_unavailable", meta
    epoch_revoked, epoch_error = _epoch_revoked(
        grant,
        revoked_in_epoch,
        current_revocation_epoch,
    )
    if epoch_error is not None:
        return False, epoch_error, meta
    if epoch_revoked:
        return False, "revocation_survives_restore", meta
    if grant.get("mode") in ("live_grant", "pinned_version_ref") and not owner_reachable:
        return False, "owner_unreachable_fail_closed", meta
    grant_session_rev = grant.get("session_revision")
    if type(grant_session_rev) is not int or grant_session_rev != current_session_revision:
        return False, "stale_session_revision", meta
    grant_obj_rev = grant.get("grant_revision")
    if type(grant_obj_rev) is not int or grant_obj_rev != current_grant_revision:
        return False, "stale_grant_revision", meta
    owner_subject_id = grant.get("owner_subject_id")
    owner_profile_id = grant.get("owner_profile_id")
    is_owner = (
        owner_subject_id is not None
        and owner_profile_id is not None
        and grant.get("subject_id") == owner_subject_id
        and grant.get("profile_id") == owner_profile_id
    )
    meta["is_owner"] = is_owner
    requires_expiry = (not is_owner) or grant.get("mode") in (
        "static_sanitized_snapshot",
        "pinned_version_ref",
        "live_grant",
    )
    expires_at_dt: datetime | None = None
    if requires_expiry or "expires_at" in grant:
        expires_at_dt = _parse_required_iso(grant.get("expires_at"))
        if expires_at_dt is None:
            return False, "grant_expiry_missing_or_invalid", meta
        if now_ts >= expires_at_dt:
            return False, "grant_expired", meta
    meta["expires_at_dt"] = expires_at_dt
    live_from_dt: datetime | None = None
    start_seq = grant.get("start_seq")
    is_live_tail = grant.get("mode") == "live_grant" and bool(grant.get("allow_live_tail", False))
    meta["is_live_tail"] = is_live_tail
    meta["start_seq"] = start_seq
    if is_live_tail:
        live_from_dt = _parse_required_iso(grant.get("live_from_ts"))
        if live_from_dt is None:
            return False, "missing_live_from_ts", meta
        if type(start_seq) is not int or start_seq < 0:
            return False, "missing_live_start_seq", meta
        if expires_at_dt is None or live_from_dt >= expires_at_dt:
            return False, "invalid_live_window", meta
    meta["live_from_dt"] = live_from_dt
    return True, "allowed", meta


def evaluate_share_access(
    record: dict,
    grant: dict,
    *,
    now_ts: datetime,
    current_session_revision: int | None,
    current_grant_revision: int | None,
    owner_reachable: bool = False,
    client_supports_restrictions: bool = False,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int | None = None,
    ambient_only: bool = False,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> tuple[bool, str]:
    boundary_ok, boundary_reason, meta = _evaluate_share_boundary(
        record,
        grant,
        now_ts=now_ts,
        current_session_revision=current_session_revision,
        current_grant_revision=current_grant_revision,
        owner_reachable=owner_reachable,
        client_supports_restrictions=client_supports_restrictions,
        revoked_in_epoch=revoked_in_epoch,
        current_revocation_epoch=current_revocation_epoch,
        ambient_only=ambient_only,
        caller_subject_id=caller_subject_id,
        caller_profile_id=caller_profile_id,
        requested_purpose=requested_purpose,
        revoked_grant_ids=revoked_grant_ids,
    )
    if not boundary_ok:
        return False, boundary_reason
    is_owner = bool(meta["is_owner"])
    expires_at_dt = meta["expires_at_dt"]
    live_from_dt = meta["live_from_dt"]
    start_seq = meta["start_seq"]
    is_live_tail = bool(meta["is_live_tail"])
    allowed_actions = set(grant["allowed_actions"])
    if not ({"read_messages", "read_summary"} & allowed_actions):
        return False, "read_action_denied"
    if record.get("memory_tier") == "T2_PROPOSED":
        return False, "quarantined_t2_proposed"
    if record.get("contains_secret"):
        return False, "secret_excluded"
    visibility = record.get("visibility")
    if not isinstance(visibility, str) or visibility not in SHAREABLE_VISIBILITIES:
        if not is_owner:
            if visibility == "personal":
                return False, "private_personal_record"
            return False, "visibility_not_shared"
    has_window_key = "window_start" in grant or "window_end" in grant
    requires_window = grant.get("mode") in GRANT_MODES or not is_owner
    if requires_window and not has_window_key:
        return False, "outside_window"
    if has_window_key or is_live_tail:
        rec_ts = parse_iso_utc(record["ts"])
        rec_seq = record.get("seq")
        in_hist_window = False
        if has_window_key:
            start = _parse_required_iso(grant.get("window_start"))
            end = _parse_required_iso(grant.get("window_end"))
            if start is None or end is None or start >= end:
                return False, "invalid_window"
            hist_seq_ok = True if (rec_seq is None or start_seq is None) else rec_seq <= start_seq
            in_hist_window = (start <= rec_ts < end) and hist_seq_ok
        in_live_tail = False
        if is_live_tail and live_from_dt is not None and expires_at_dt is not None:
            in_live_tail = (
                rec_seq is not None
                and start_seq is not None
                and rec_seq > start_seq
                and live_from_dt <= rec_ts < expires_at_dt
            )
        if not (in_hist_window or in_live_tail):
            return False, "outside_window"
    record_version = record.get("data_version")
    max_ver = grant.get("max_data_version")
    if max_ver is not None:
        if type(max_ver) is not int or max_ver < 0:
            return False, "invalid_max_data_version"
        if type(record_version) is not int:
            return False, "invalid_data_version"
        if record_version > max_ver:
            return False, "version_exceeds_grant"
    if grant.get("mode") == "pinned_version_ref":
        if type(record_version) is not int:
            return False, "invalid_data_version"
        if record_version != grant.get("data_version"):
            return False, "data_version_mismatch"
    return True, "allowed"


def project_record(record: dict, grant: dict) -> dict:
    allowed = set(grant["allowed_actions"])
    restrictions = set(record.get("restrictions") or ())
    can_read_record = bool({"read_messages", "read_summary"} & allowed)
    out: dict = {
        "ts": record["ts"],
        "kind": record["kind"],
        "data_version": record["data_version"],
        "verified_outcome": record["verified_outcome"],
        "restrictions": list(record["restrictions"]),
        "can_read_messages": "read_messages" in allowed,
        "can_read_summary": "read_summary" in allowed,
        "can_read_artifact": "read_artifact" in allowed,
        "can_use_in_llm": "use_in_llm" in allowed and "no_llm" not in restrictions,
        "can_write_memory": "write_memory" in allowed,
        "can_execute_tool": "execute_tool" in allowed,
        "can_approve_action": "approve_action" in allowed,
        "can_forward": "forward" in allowed and "no_forward" not in restrictions,
        "can_export": "export" in allowed and "no_export" not in restrictions,
    }
    if can_read_record:
        out["record_id"] = record["record_id"]
    if record["kind"] == "tool_call":
        if "tool_name_status" in allowed:
            out["tool_name"] = record["tool_name"]
            out["tool_status"] = record["tool_status"]
        if "tool_args" in allowed:
            out["sanitized_args"] = record["sanitized_args"]
        if "tool_output" in allowed:
            out["sanitized_output"] = record["sanitized_output"]
    elif record["kind"] == "artifact":
        if "read_artifact" in allowed and "artifact_body" in record:
            out["artifact_body"] = record["artifact_body"]
    elif "read_messages" in allowed:
        out["summary_text"] = record["summary_text"]
    return out


def compact_allowed(
    records: list[dict],
    grant: dict,
    *,
    now_ts: datetime,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    current_session_revision: int | None = None,
    current_grant_revision: int | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
    revoked_in_epoch: int | None = None,
    owner_reachable: bool = False,
    client_supports_restrictions: bool = False,
    current_revocation_epoch: int | None = None,
) -> dict:
    boundary_ok, boundary_reason, _ = _evaluate_share_boundary(
        {},
        grant,
        now_ts=now_ts,
        current_session_revision=current_session_revision,
        current_grant_revision=current_grant_revision,
        owner_reachable=owner_reachable,
        client_supports_restrictions=client_supports_restrictions,
        revoked_in_epoch=revoked_in_epoch,
        current_revocation_epoch=current_revocation_epoch,
        caller_subject_id=caller_subject_id,
        caller_profile_id=caller_profile_id,
        requested_purpose=requested_purpose,
        revoked_grant_ids=revoked_grant_ids,
    )
    if not boundary_ok:
        return {"ok": False, "error": boundary_reason}
    allowed_actions = set(grant["allowed_actions"])
    if not ({"read_messages", "read_summary"} & allowed_actions):
        return {"ok": False, "error": "read_action_denied"}
    can_summarize = "read_summary" in allowed_actions
    included_ids: list[str] = []
    source_refs: list[dict] = []
    summary_parts: list[str] = []
    restrictions: set[str] = set()
    for rec in records:
        ok, _ = evaluate_share_access(
            rec,
            grant,
            now_ts=now_ts,
            current_session_revision=current_session_revision,
            current_grant_revision=current_grant_revision,
            owner_reachable=owner_reachable,
            client_supports_restrictions=client_supports_restrictions,
            revoked_in_epoch=revoked_in_epoch,
            current_revocation_epoch=current_revocation_epoch,
            caller_subject_id=caller_subject_id,
            caller_profile_id=caller_profile_id,
            requested_purpose=requested_purpose,
            revoked_grant_ids=revoked_grant_ids,
        )
        if not ok:
            continue
        proj = project_record(rec, grant)
        included_ids.append(rec["record_id"])
        source_refs.append(
            {
                "source_ref": rec["record_id"],
                "data_version": rec["data_version"],
                "verified_outcome": rec["verified_outcome"],
                "restrictions": list(rec["restrictions"]),
            }
        )
        restrictions.update(rec["restrictions"])
        if can_summarize:
            if proj.get("kind") == "tool_call":
                summary_parts.append(f"{proj.get('tool_name')}:{proj.get('tool_status')}")
            else:
                summary_parts.append(proj.get("summary_text", ""))
    return {
        "ok": True,
        "included_ids": included_ids,
        "summary_visible": can_summarize,
        "summary_text": " | ".join(summary_parts) if can_summarize else "",
        "provenance": source_refs,
        "restrictions": sorted(restrictions),
    }


def transform_or_forward(
    compacted: dict,
    *,
    new_text: str,
    grant: dict,
    action: str,
    requested_restrictions: list[str] | None = None,
    uses_llm: bool = False,
) -> dict:
    allowed = set(grant["allowed_actions"])
    if action == "paraphrase":
        if "read_summary" not in allowed:
            return {"ok": False, "error": "read_summary_denied"}
        if uses_llm and "use_in_llm" not in allowed:
            return {"ok": False, "error": "llm_use_denied"}
    elif action == "forward":
        if "forward" not in allowed:
            return {"ok": False, "error": "forward_denied"}
        if "no_forward" in compacted["restrictions"]:
            return {"ok": False, "error": "restriction_no_forward"}
    elif action == "export":
        if "export" not in allowed:
            return {"ok": False, "error": "export_denied"}
        if "no_export" in compacted["restrictions"]:
            return {"ok": False, "error": "restriction_no_export"}
    elif action == "refetch":
        if "read_summary" not in allowed and "read_messages" not in allowed:
            return {"ok": False, "error": "refetch_denied"}
    else:
        return {"ok": False, "error": "unknown_action"}
    # no_llm forbids any model-mediated transformation even when use_in_llm is granted,
    # including paraphrase with uses_llm=True.
    if uses_llm and "no_llm" in compacted["restrictions"]:
        return {"ok": False, "error": "restriction_no_llm"}
    # Union prevents callers from stripping source restrictions via override.
    merged_restrictions = sorted(set(compacted["restrictions"]) | set(requested_restrictions or []))
    return {
        "ok": True,
        "summary_text": new_text,
        "provenance": [dict(item) for item in compacted["provenance"]],
        "restrictions": merged_restrictions,
    }


def transition_snapshot_to_live(
    snapshot_grant: dict,
    *,
    new_grant: dict,
    cursor_registry: CursorPositionRegistry,
    switch_seq: int,
    current_audience_digest: str,
    current_session_revision: int,
    current_snapshot_grant_revision: int,
    now_ts: datetime | None = None,
    new_preview_confirmed: bool = False,
    revoked_grant_ids: set[str] | None = None,
    current_revocation_epoch: int | None = None,
    revoked_in_epoch: int | None = None,
    snapshot_revoked_in_epoch: int | None = None,
    new_grant_revoked_in_epoch: int | None = None,
    requested_purpose: str | None = None,
    current_snapshot_seq_0: int | None = None,
) -> dict:
    def reject(reason: str) -> dict:
        return {"ok": False, "error_code": -32001, "reason": reason}

    if not isinstance(cursor_registry, CursorPositionRegistry):
        return reject("cursor_registry_unavailable")
    if snapshot_grant.get("revoked") or snapshot_grant.get("deleted"):
        return {"ok": False, "error_code": -32001, "reason": "snapshot_grant_inactive"}
    if snapshot_grant.get("mode") != "static_sanitized_snapshot":
        return {"ok": False, "error_code": -32001, "reason": "invalid_snapshot_grant"}
    if type(current_revocation_epoch) is not int:
        return reject("revocation_epoch_unavailable")
    if snapshot_grant.get("parent_revoked") or (
        revoked_grant_ids
        and any(gid in revoked_grant_ids for gid in _parent_grant_ids(snapshot_grant))
    ):
        return reject("snapshot_parent_grant_revoked")
    if revoked_grant_ids and (_grant_ids(snapshot_grant) & revoked_grant_ids):
        return reject("snapshot_grant_revoked")
    snap_epoch_revoked, snap_epoch_error = _epoch_revoked(
        snapshot_grant,
        snapshot_revoked_in_epoch if snapshot_revoked_in_epoch is not None else revoked_in_epoch,
        current_revocation_epoch,
    )
    if snap_epoch_error is not None:
        return reject(snap_epoch_error)
    if snap_epoch_revoked:
        return reject("snapshot_revocation_survives_restore")
    if now_ts is None:
        return {"ok": False, "error_code": -32001, "reason": "missing_now_ts"}
    snap_expires_dt = _parse_required_iso(snapshot_grant.get("expires_at"))
    if snap_expires_dt is None:
        return {"ok": False, "error_code": -32001, "reason": "snapshot_expiry_missing_or_invalid"}
    if now_ts >= snap_expires_dt:
        return {"ok": False, "error_code": -32001, "reason": "snapshot_expired"}
    snap_g_rev = snapshot_grant.get("grant_revision")
    if (
        type(snap_g_rev) is not int
        or snap_g_rev < 1
        or type(current_snapshot_grant_revision) is not int
        or snap_g_rev != current_snapshot_grant_revision
    ):
        return reject("stale_snapshot_grant_revision")
    if new_grant.get("revoked") or new_grant.get("deleted"):
        return {"ok": False, "error_code": -32001, "reason": "live_grant_inactive"}
    if new_grant.get("parent_revoked") or (
        revoked_grant_ids
        and any(gid in revoked_grant_ids for gid in _parent_grant_ids(new_grant))
    ):
        return reject("live_parent_grant_revoked")
    if revoked_grant_ids and (_grant_ids(new_grant) & revoked_grant_ids):
        return reject("live_grant_revoked")
    live_epoch_revoked, live_epoch_error = _epoch_revoked(
        new_grant,
        new_grant_revoked_in_epoch,
        current_revocation_epoch,
    )
    if live_epoch_error is not None:
        return reject(live_epoch_error)
    if live_epoch_revoked:
        return reject("live_revocation_survives_restore")
    if new_grant is snapshot_grant or new_grant.get("scope_id") == snapshot_grant.get("scope_id"):
        return {"ok": False, "error_code": -32001, "reason": "must_use_separate_grant"}
    if new_grant.get("mode") != "live_grant" or not new_grant.get("allow_live_tail", False):
        return {"ok": False, "error_code": -32001, "reason": "invalid_live_grant"}
    snap_purpose = snapshot_grant.get("purpose")
    live_purpose = new_grant.get("purpose")
    if not isinstance(snap_purpose, str) or not snap_purpose:
        return reject("missing_purpose")
    if not isinstance(live_purpose, str) or not live_purpose:
        return reject("missing_purpose")
    if not isinstance(requested_purpose, str) or not requested_purpose or requested_purpose != live_purpose:
        return reject("purpose_mismatch")
    if snap_purpose != live_purpose and not new_preview_confirmed:
        return reject("purpose_mismatch")
    if not _valid_allowed_actions(snapshot_grant) or not _valid_allowed_actions(new_grant):
        return reject("missing_or_invalid_allowed_actions")
    if not set(new_grant["allowed_actions"]).issubset(set(snapshot_grant["allowed_actions"])):
        return reject("allowed_actions_escalation")
    live_expires_dt = _parse_required_iso(new_grant.get("expires_at"))
    if live_expires_dt is None:
        return {"ok": False, "error_code": -32001, "reason": "live_expiry_missing_or_invalid"}
    if now_ts >= live_expires_dt:
        return {"ok": False, "error_code": -32001, "reason": "live_grant_expired"}
    live_from_dt = _parse_required_iso(new_grant.get("live_from_ts"))
    if live_from_dt is None:
        return {"ok": False, "error_code": -32001, "reason": "missing_live_from_ts"}
    if live_from_dt >= live_expires_dt:
        return {"ok": False, "error_code": -32001, "reason": "invalid_live_window"}
    if not snapshot_grant.get("supports_mandatory_restrictions", False) or not new_grant.get(
        "supports_mandatory_restrictions", False
    ):
        return {"ok": False, "error_code": -32001, "reason": "mandatory_restriction_unsupported"}
    for field in ("owner_subject_id", "owner_profile_id", "subject_id", "profile_id"):
        snap_val = snapshot_grant.get(field)
        live_val = new_grant.get(field)
        if not snap_val or not live_val or live_val != snap_val:
            return {"ok": False, "error_code": -32001, "reason": "audience_identity_mismatch"}
    authoritative_seq = (
        current_snapshot_seq_0
        if current_snapshot_seq_0 is not None
        else snapshot_grant.get("snapshot_seq_0")
    )
    if (
        type(authoritative_seq) is not int
        or authoritative_seq < 0
        or type(switch_seq) is not int
        or switch_seq != authoritative_seq
        or type(new_grant.get("start_seq")) is not int
        or new_grant.get("start_seq") != authoritative_seq
    ):
        return {"ok": False, "error_code": -32001, "reason": "start_seq_mismatch"}
    snap_sess = snapshot_grant.get("session_revision")
    live_sess = new_grant.get("session_revision")
    if (
        type(snap_sess) is not int
        or snap_sess != current_session_revision
        or type(live_sess) is not int
        or live_sess != current_session_revision
    ):
        return {"ok": False, "error_code": -32001, "reason": "stale_session_revision"}
    live_g_rev = new_grant.get("grant_revision")
    if type(live_g_rev) is not int or live_g_rev < 1:
        return {"ok": False, "error_code": -32001, "reason": "invalid_grant_revision"}
    if (
        new_grant.get("audience_digest") != current_audience_digest
        and not new_preview_confirmed
    ):
        return {"ok": False, "error_code": -32001, "reason": "audience_change_requires_preview"}
    new_cursor = {
        "profile_id": new_grant["profile_id"],
        "subject_id": new_grant["subject_id"],
        "scope_id": new_grant["scope_id"],
        "purpose": live_purpose,
        "session_revision": live_sess,
        "grant_revision": live_g_rev,
        "viewer_seq": 0,
        "opaque_cursor": f"cur-{new_grant['scope_id']}-s{live_sess}-g{live_g_rev}-0",
    }
    registered_cursor = cursor_registry.register_cursor(
        new_cursor,
        last_seq=authoritative_seq,
    )
    return {"ok": True, "error_code": None, "cursor": registered_cursor}


def check_surface_access(
    surface: str,
    record: dict,
    grant: dict,
    *,
    now_ts: datetime,
    current_session_revision: int,
    current_grant_revision: int,
    owner_reachable: bool = False,
    client_supports_restrictions: bool = False,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int | None = None,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> tuple[bool, str]:
    valid_surfaces = {"search", "link", "history", "notification", "future_agent_context"}
    if surface not in valid_surfaces:
        return False, "unknown_surface"
    ok, reason = evaluate_share_access(
        record,
        grant,
        now_ts=now_ts,
        current_session_revision=current_session_revision,
        current_grant_revision=current_grant_revision,
        owner_reachable=owner_reachable,
        client_supports_restrictions=client_supports_restrictions,
        revoked_in_epoch=revoked_in_epoch,
        current_revocation_epoch=current_revocation_epoch,
        caller_subject_id=caller_subject_id,
        caller_profile_id=caller_profile_id,
        requested_purpose=requested_purpose,
        revoked_grant_ids=revoked_grant_ids,
    )
    if not ok:
        return False, reason
    if surface == "future_agent_context":
        allowed = set(grant["allowed_actions"])
        if not ({"read_messages", "read_summary"} & allowed):
            return False, "read_action_denied"
        if "no_llm" in set(record.get("restrictions") or ()):
            return False, "restriction_no_llm"
        if "use_in_llm" not in allowed:
            return False, "llm_use_denied"
    return True, "allowed"


def poll_with_cursor(
    cursor: dict,
    *,
    cursor_registry: CursorPositionRegistry,
    active_grant: dict,
    current_session_revision: int,
    current_grant_revision: int,
    pending_events: list[dict],
    now_ts: datetime,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    owner_reachable: bool = False,
    client_supports_restrictions: bool = False,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> dict:
    def deny() -> dict:
        return {"ok": False, "error_code": -32001, "events": []}

    if (
        not isinstance(cursor, dict)
        or not isinstance(active_grant, dict)
        or not isinstance(cursor_registry, CursorPositionRegistry)
    ):
        return deny()
    if (
        not isinstance(caller_subject_id, str)
        or not caller_subject_id
        or not isinstance(caller_profile_id, str)
        or not caller_profile_id
    ):
        return deny()
    grant_subject = active_grant.get("subject_id")
    grant_profile = active_grant.get("profile_id")
    grant_scope = active_grant.get("scope_id")
    grant_purpose = active_grant.get("purpose")
    if (
        not isinstance(grant_subject, str)
        or not grant_subject
        or not isinstance(grant_profile, str)
        or not grant_profile
        or not isinstance(grant_scope, str)
        or not grant_scope
    ):
        return deny()
    # Independently authenticated principal must match both the grant and the cursor.
    if caller_subject_id != grant_subject or caller_profile_id != grant_profile:
        return deny()
    if cursor.get("subject_id") != caller_subject_id or cursor.get("profile_id") != caller_profile_id:
        return deny()
    if not isinstance(grant_purpose, str) or not grant_purpose:
        return deny()
    if not isinstance(requested_purpose, str) or requested_purpose != grant_purpose:
        return deny()
    position = cursor_registry.resolve(cursor.get("opaque_cursor"))
    if position is None:
        return deny()
    # Public cursor fields must match the server-side position; any client-supplied
    # last_seq or other extra field never replaces the trusted registered position.
    for field in PUBLIC_CURSOR_FIELDS:
        if cursor.get(field) != position.get(field):
            return deny()
    if (
        position.get("subject_id") != caller_subject_id
        or position.get("profile_id") != caller_profile_id
        or position.get("scope_id") != grant_scope
        or position.get("purpose") != grant_purpose
    ):
        return deny()
    if not _valid_allowed_actions(active_grant) or "read_messages" not in set(
        active_grant["allowed_actions"]
    ):
        return deny()
    parent_revoked = active_grant.get("parent_revoked", False) or bool(
        revoked_grant_ids
        and (
            bool(_grant_ids(active_grant) & revoked_grant_ids)
            or any(gid in revoked_grant_ids for gid in _parent_grant_ids(active_grant))
        )
    )
    poll_epoch_revoked, poll_epoch_error = _epoch_revoked(
        active_grant,
        revoked_in_epoch,
        current_revocation_epoch,
    )
    start_seq = active_grant.get("start_seq")
    grant_sess_rev = active_grant.get("session_revision")
    grant_obj_rev = active_grant.get("grant_revision")
    expires_at_dt = _parse_required_iso(active_grant.get("expires_at"))
    live_from_dt = _parse_required_iso(active_grant.get("live_from_ts"))
    handled_viewer_seq = position.get("viewer_seq")
    expected_token = (
        f"cur-{grant_scope}-s{grant_sess_rev}-g{grant_obj_rev}-{handled_viewer_seq}"
        if (
            type(grant_sess_rev) is int
            and type(grant_obj_rev) is int
            and type(handled_viewer_seq) is int
        )
        else None
    )
    if (
        not owner_reachable
        or not client_supports_restrictions
        or not active_grant.get("supports_mandatory_restrictions", False)
        or type(current_revocation_epoch) is not int
        or poll_epoch_error is not None
        or poll_epoch_revoked
        or active_grant.get("revoked", False)
        or active_grant.get("deleted", False)
        or parent_revoked
        or active_grant.get("mode") != "live_grant"
        or not active_grant.get("allow_live_tail", False)
        or "since_seq" in cursor
        or cursor.get("scope_id") != grant_scope
        or type(grant_sess_rev) is not int
        or grant_sess_rev != current_session_revision
        or type(grant_obj_rev) is not int
        or grant_obj_rev != current_grant_revision
        or type(position.get("session_revision")) is not int
        or position.get("session_revision") != grant_sess_rev
        or type(position.get("grant_revision")) is not int
        or position.get("grant_revision") != grant_obj_rev
        or type(start_seq) is not int
        or start_seq < 0
        or not validate_internal_cursor_position(position, start_seq=start_seq)
        or expected_token is None
        or cursor.get("opaque_cursor") != expected_token
        or position.get("opaque_cursor") != expected_token
        or expires_at_dt is None
        or now_ts >= expires_at_dt
        or live_from_dt is None
        or live_from_dt >= expires_at_dt
    ):
        return {"ok": False, "error_code": -32001, "events": []}
    viewer_seq = position["viewer_seq"]
    last_internal = position["last_seq"]
    events: list[dict] = []
    for ev in pending_events:
        if ev["seq"] <= last_internal:
            continue
        last_internal = ev["seq"]
        ok, _ = evaluate_share_access(
            ev,
            active_grant,
            now_ts=now_ts,
            current_session_revision=current_session_revision,
            current_grant_revision=current_grant_revision,
            owner_reachable=owner_reachable,
            client_supports_restrictions=client_supports_restrictions,
            revoked_in_epoch=revoked_in_epoch,
            current_revocation_epoch=current_revocation_epoch,
            caller_subject_id=caller_subject_id,
            caller_profile_id=caller_profile_id,
            requested_purpose=requested_purpose,
            revoked_grant_ids=revoked_grant_ids,
        )
        if not ok:
            continue
        viewer_seq += 1
        proj = project_record(ev, active_grant)
        proj["viewer_seq"] = viewer_seq
        events.append(proj)
    # `last_internal` stays server-side; the visible cursor response exposes only
    # the opaque token and the dense viewer sequence, never raw channel seq.
    next_cursor = {
        "profile_id": grant_profile,
        "subject_id": grant_subject,
        "scope_id": grant_scope,
        "purpose": grant_purpose,
        "session_revision": grant_sess_rev,
        "grant_revision": grant_obj_rev,
        "viewer_seq": viewer_seq,
        "opaque_cursor": (
            f"cur-{grant_scope}-s{grant_sess_rev}-g{grant_obj_rev}-{viewer_seq}"
        ),
    }
    registered_next_cursor = cursor_registry.register_cursor(
        next_cursor,
        last_seq=last_internal,
    )
    return {"ok": True, "error_code": None, "events": events, "next_cursor": registered_next_cursor}


def project_scoped_to_v090_poll_dto(poll_result: dict) -> dict:
    """Wire-shape transition only (not N-1 safe): unmodified N-1 clients send next_seq as since_seq and fail -32001."""
    return {
        "events": [
            {
                "seq": ev["viewer_seq"],
                "timestamp_ms": int(parse_iso_utc(ev["ts"]).timestamp() * 1000),
                "event": {k: v for k, v in ev.items() if k != "viewer_seq"},
            }
            for ev in poll_result["events"]
        ],
        "next_seq": poll_result["next_cursor"]["viewer_seq"],
        "opaque_cursor": poll_result["next_cursor"]["opaque_cursor"],
    }


def run_delegation_sequence(
    order: tuple[str, ...],
    *,
    close_on_reply: bool,
    consume_before_route: bool = False,
) -> tuple[int, int]:
    wait_open = True
    responder = "B"
    route_rev = 1
    seen_msg_ids: set[str] = set()
    results = 0
    resume_events = 0

    for event in order:
        if event == "delegate_c":
            if wait_open:
                responder = "C"
                route_rev = 2
        elif event in ("timeout", "revoke"):
            wait_open = False
        elif event in ("reply_b", "reply_c", "retry_c"):
            if event == "reply_b":
                who, msg_id, rev = "B", "msg-b", 1
            else:
                who, msg_id, rev = "C", "msg-c", 2

            if consume_before_route:
                if msg_id in seen_msg_ids:
                    continue
                seen_msg_ids.add(msg_id)
                if not wait_open or who != responder or rev != route_rev:
                    continue
            else:
                if not wait_open or who != responder or rev != route_rev:
                    continue
                if msg_id in seen_msg_ids:
                    continue
                seen_msg_ids.add(msg_id)

            results += 1
            resume_events += 1
            if close_on_reply:
                wait_open = False
        else:
            raise ValueError(f"unknown event: {event}")

    return results, resume_events


def validate_direct_reply(
    reply: dict,
    grant: dict,
    *,
    assignment_open: bool,
    requires_verifier_b: bool,
    now_ts: datetime,
    used_grants: OneShotGrantLedger,
    current_route_revision: int | None = None,
    requested_purpose: str | None = None,
    authenticated_agent_id: str | None = None,
    authenticated_run_id: str | None = None,
    revoked_grant_ids: set[str] | None = None,
    required_approvers: tuple[str, ...] | set[str] | None = None,
    current_revocation_epoch: int | None = None,
    revoked_in_epoch: int | None = None,
) -> tuple[bool, str]:
    if not assignment_open:
        return False, "assignment_closed"
    if requires_verifier_b:
        return False, "verifier_b_required"
    if grant.get("revoked", False) or (
        revoked_grant_ids is not None and bool(_grant_ids(grant) & revoked_grant_ids)
    ):
        return False, "direct_reply_revoked"
    if grant.get("deleted", False):
        return False, "direct_reply_deleted"
    if grant.get("parent_revoked", False) or (
        revoked_grant_ids is not None
        and any(gid in revoked_grant_ids for gid in _parent_grant_ids(grant))
    ):
        return False, "direct_reply_parent_revoked"
    if type(current_revocation_epoch) is not int:
        return False, "revocation_epoch_unavailable"
    epoch_revoked, epoch_error = _epoch_revoked(
        grant,
        revoked_in_epoch,
        current_revocation_epoch,
    )
    if epoch_error is not None:
        return False, epoch_error
    if epoch_revoked:
        return False, "revocation_survives_restore"
    grant_purpose = grant.get("purpose")
    if not isinstance(grant_purpose, str) or not grant_purpose:
        return False, "missing_purpose"
    if (
        not isinstance(requested_purpose, str)
        or not requested_purpose
        or requested_purpose != grant_purpose
    ):
        return False, "purpose_mismatch"
    raw_approved = grant.get("approved_by")
    if not isinstance(raw_approved, (list, tuple, set)):
        return False, "missing_bilateral_approval"
    approved = {a for a in raw_approved if isinstance(a, str) and a}
    if len(approved) < 2 or grant.get("to_recipient") not in approved:
        return False, "missing_bilateral_approval"
    resp_actor = grant.get("responsible_actor")
    if not isinstance(resp_actor, str) or not resp_actor or resp_actor not in approved:
        return False, "missing_bilateral_approval"
    if required_approvers is not None:
        req = {a for a in required_approvers if isinstance(a, str) and a}
        if not req or not req.issubset(approved):
            return False, "missing_bilateral_approval"
    if not grant.get("one_shot", False):
        return False, "not_one_shot"
    if (
        reply.get("continue_dialogue", False)
        or grant.get("can_continue_dialogue", True)
        or reply.get("reroute", False)
        or grant.get("can_reroute", True)
        or reply.get("read_recipient_session", False)
        or grant.get("can_read_recipient_session", True)
    ):
        return False, "scope_violation"
    if (
        not grant.get("grant_id")
        or not grant.get("from_agent_id")
        or not grant.get("from_run_id")
    ):
        return False, "missing_instance_binding"
    if reply.get("grant_id") != grant["grant_id"]:
        return False, "wrong_grant_id"
    if reply.get("assignment_id") != grant["assignment_id"]:
        return False, "wrong_assignment"
    if (
        authenticated_agent_id != grant["from_agent_id"]
        or authenticated_run_id != grant["from_run_id"]
    ):
        return False, "wrong_executor_instance"
    if reply.get("from_actor") != grant["from_actor"]:
        return False, "wrong_sender"
    if reply.get("to_recipient") != grant["to_recipient"]:
        return False, "wrong_recipient"
    grant_route_revision = grant.get("route_revision")
    reply_route_revision = reply.get("route_revision")
    if (
        type(grant_route_revision) is not int
        or type(reply_route_revision) is not int
        or reply_route_revision != grant_route_revision
        or type(current_route_revision) is not int
        or grant_route_revision != current_route_revision
    ):
        return False, "stale_route_revision"
    if reply.get("result_kind") != grant["result_kind"]:
        return False, "wrong_result_kind"
    expires_at_dt = _parse_required_iso(grant.get("expires_at"))
    if expires_at_dt is None:
        return False, "direct_reply_expiry_missing_or_invalid"
    if now_ts >= expires_at_dt:
        return False, "direct_reply_expired"
    # Claim one-shot grant only after all instance, route, TTL, and kind checks pass.
    if not used_grants.claim(grant["grant_id"]):
        return False, "direct_reply_already_used"
    return True, "accepted"


def run_aba_route_case(aba_case: dict, *, reply: dict | None = None) -> tuple[bool, str]:
    current_rev = 0
    current_responder: str | None = None
    for step in aba_case["transitions"]:
        step_rev = step["route_revision"]
        if step_rev <= current_rev:
            return False, "non_monotonic_route_revision"
        current_rev = step_rev
        current_responder = step["responder"]
    target_reply = aba_case["late_reply"] if reply is None else reply
    if target_reply["route_revision"] != current_rev:
        return False, "stale_route_revision"
    if target_reply["responder"] != current_responder:
        return False, "wrong_responder"
    return True, "accepted"


def run_cycle_case(case: dict, *, elapsed_ms: int = 0) -> tuple[bool, str]:
    if "hops" in case:
        _root_id = case["chain_root_id"]
        hops = case["hops"]
        max_hops = case["max_hops"]
        if not hops or not _root_id:
            return False, "invalid_chain"
        visited = {hops[0]}
        for hop_index, next_node in enumerate(hops[1:], start=1):
            # Fresh message_id per hop does not reset chain_root_id or visited nodes.
            if next_node in visited or hop_index > max_hops:
                return True, "cycle_detected_or_hop_limit"
            visited.add(next_node)
        return False, "completed"

    graph: dict[str, list[str]] = {}
    for src, dst in case["wait_edges"]:
        graph.setdefault(src, []).append(dst)
        stack = [dst]
        seen: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur == src:
                return True, "mutual_wait_deadlock_stop"
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(graph.get(cur, ()))
    if elapsed_ms >= case["max_wait_ms"]:
        return True, "wait_timeout"
    return False, "waiting"


class ReceiptStore:
    def __init__(self) -> None:
        self._records: dict[tuple[str, str, str, str], dict] = {}
        self._retention_floor_s: dict[tuple[str, str, str], int] = {}
        # Durable immutable server-side binding of operation_key to trusted server time.
        # Survives receipt eviction and never trusts client-provided timestamps.
        self._trusted_key_bindings: dict[tuple[str, str, str, str], dict] = {}
        self.executions = 0
        self.debits = 0
        self.settlements = 0

    @staticmethod
    def _canonical(payload: dict) -> str:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _payload_digest(encoded: str) -> str:
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def _unknown_response(
        operation_key: str,
        assignment_id: str,
        hint: str,
        *,
        consent_state: str = "accepted",
    ) -> dict:
        return {
            "status": "unknown_outcome",
            "assignment_id": assignment_id,
            "operation_key": operation_key,
            "delivery_state": "possibly_sent",
            "consent_state": consent_state,
            "result_state": "unknown",
            "reserve_held": True,
            "reconcile_hint": hint,
            "allowed_user_actions": ["reconcile_status", "view_audit_record"],
        }

    def evict_expired(self, *, now_epoch_s: int) -> int:
        evicted = 0
        for key in list(self._records.keys()):
            rec = self._records[key]
            if not rec["settled"] or rec["reserve_held"]:
                continue
            if rec["expires_at_s"] is not None and now_epoch_s >= rec["expires_at_s"]:
                scope = key[:3]
                prev_floor = self._retention_floor_s.get(scope)
                created_s = rec["created_at_s"]
                if created_s is not None:
                    self._retention_floor_s[scope] = (
                        created_s if prev_floor is None else max(prev_floor, created_s)
                    )
                del self._records[key]
                evicted += 1
        return evicted

    def submit(
        self,
        *,
        owner_id: str,
        profile_id: str,
        method: str,
        operation_key: str,
        rpc_id: int,
        payload: dict,
        params_schema_version: int = 1,
        caller_authorized: bool = False,
        external_uncertain: bool = False,
        now_epoch_s: int | None = None,
        receipt_ttl_s: int | None = None,
        is_retry: bool = False,
        operation_created_at_s: int | None = None,
    ) -> dict:
        if type(params_schema_version) is not int or params_schema_version < 1:
            return {
                "status": "invalid_params_schema_version",
                "rpc_id": rpc_id,
                "result": None,
            }
        if receipt_ttl_s is not None:
            if (
                type(receipt_ttl_s) is not int
                or receipt_ttl_s <= 0
                or receipt_ttl_s > MAX_RECEIPT_TTL_S
            ):
                return {
                    "status": "invalid_receipt_ttl",
                    "rpc_id": rpc_id,
                    "result": None,
                }
            if type(now_epoch_s) is not int:
                return {
                    "status": "missing_trusted_time",
                    "rpc_id": rpc_id,
                    "result": None,
                }
        scope = (owner_id, profile_id, method)
        key = (owner_id, profile_id, method, operation_key)
        encoded = self._canonical(payload)
        digest = self._payload_digest(encoded)
        existing = self._records.get(key)
        if existing is not None:
            if not caller_authorized:
                return {"status": "denied_redacted", "rpc_id": rpc_id, "result": None}
            if (
                existing["params_schema_version"] != params_schema_version
                or existing["payload"] != encoded
            ):
                return {"status": "conflict", "rpc_id": rpc_id, "result": None}
            receipt_expired = existing["expires_at_s"] is not None and (
                now_epoch_s is None or now_epoch_s >= existing["expires_at_s"]
            )
            if (
                existing["status"] == "settled"
                and existing["settled"]
                and not existing["reserve_held"]
            ):
                if receipt_expired:
                    return {
                        "status": "settled",
                        "rpc_id": rpc_id,
                        "settled": True,
                        "reserve_held": False,
                        "receipt_expired": True,
                        "result_state": "expired",
                        "result": None,
                    }
                return {
                    "status": "settled",
                    "rpc_id": rpc_id,
                    "settled": True,
                    "reserve_held": False,
                    "result": existing["result"],
                }
            if receipt_expired:
                return {
                    "rpc_id": rpc_id,
                    **self._unknown_response(
                        operation_key,
                        existing["assignment_id"],
                        "receipt_expired_reconcile_before_retry",
                    ),
                }
            if existing["status"] == "unknown_outcome":
                return {"rpc_id": rpc_id, **existing["unknown_response"]}
            return {
                "status": "accepted_cached",
                "rpc_id": rpc_id,
                "result": existing["result"],
            }
        if not caller_authorized:
            return {"status": "denied_redacted", "rpc_id": rpc_id, "result": None}
        # A previously bound key whose receipt was evicted must never execute again,
        # regardless of is_retry or freshly supplied client-side operation_created_at_s.
        binding = self._trusted_key_bindings.get(key)
        if binding is not None:
            if (
                binding.get("params_schema_version") != params_schema_version
                or binding.get("payload_sha256") != digest
            ):
                return {"status": "conflict", "rpc_id": rpc_id, "result": None}
            return {
                "rpc_id": rpc_id,
                **self._unknown_response(
                    operation_key,
                    payload["assignment_id"],
                    "receipt_missing_or_evicted_reconcile_before_retry",
                    consent_state="unknown",
                ),
            }
        floor_s = self._retention_floor_s.get(scope)
        if is_retry or (
            floor_s is not None
            and (operation_created_at_s is None or operation_created_at_s <= floor_s)
        ):
            return {
                "rpc_id": rpc_id,
                **self._unknown_response(
                    operation_key,
                    payload["assignment_id"],
                    "receipt_missing_or_evicted_reconcile_before_retry",
                    consent_state="unknown",
                ),
            }
        trusted_created_s = now_epoch_s
        self._trusted_key_bindings[key] = {
            "created_at_s": trusted_created_s,
            "params_schema_version": params_schema_version,
            "payload_sha256": digest,
            "assignment_id": payload["assignment_id"],
        }
        self.executions += 1
        self.debits += 1
        expires_at_s = (
            now_epoch_s + receipt_ttl_s
            if (now_epoch_s is not None and receipt_ttl_s is not None)
            else None
        )
        if external_uncertain:
            unknown_response = self._unknown_response(
                operation_key,
                payload["assignment_id"],
                "query_status_before_retry",
            )
            rec = {
                "assignment_id": payload["assignment_id"],
                "params_schema_version": params_schema_version,
                "payload": encoded,
                "created_at_s": trusted_created_s,
                "expires_at_s": expires_at_s,
                "status": "unknown_outcome",
                "reserve_held": True,
                "settled": False,
                "unknown_response": unknown_response,
                "result": None,
            }
            self._records[key] = rec
            return {"rpc_id": rpc_id, **unknown_response}
        rec = {
            "assignment_id": payload["assignment_id"],
            "params_schema_version": params_schema_version,
            "payload": encoded,
            "created_at_s": trusted_created_s,
            "expires_at_s": expires_at_s,
            "status": "accepted",
            "reserve_held": False,
            "settled": True,
            "result": {"assignment_id": payload["assignment_id"], "accepted": True},
        }
        self._records[key] = rec
        return {"status": "accepted", "rpc_id": rpc_id, "result": rec["result"]}

    def reconcile_late_confirm(
        self,
        *,
        owner_id: str,
        profile_id: str,
        method: str,
        operation_key: str,
        caller_authorized: bool = False,
        confirmed_result: dict | None = None,
        trusted_confirmation: bool = False,
    ) -> dict:
        # ADR-0009: trusted reconciliation / internal one-time settlement is separate
        # from public projection. An unauthorized call without trusted evidence never
        # confirms the effect, and unauthorized responses are identical for known and
        # absent keys without traces of settlement or reserve state.
        key = (owner_id, profile_id, method, operation_key)
        existing = self._records.get(key)
        trusted = trusted_confirmation is True
        if existing is not None and not existing["settled"] and trusted:
            existing["settled"] = True
            existing["reserve_held"] = False
            existing["status"] = "settled"
            if confirmed_result is not None:
                existing["result"] = confirmed_result
            self.settlements += 1
        if not caller_authorized:
            return {"status": "denied_redacted", "result": None}
        if existing is None:
            return {
                "status": "unknown_outcome",
                "settled": False,
                "reserve_held": True,
                "authority_restored": False,
                "result": None,
            }
        return {
            "status": existing["status"],
            "settled": bool(existing["settled"]),
            "reserve_held": bool(existing["reserve_held"]),
            "authority_restored": False,
            "result": existing["result"] if existing["settled"] else None,
            **(
                {"confirmation_required": True}
                if not trusted and not existing["settled"]
                else {}
            ),
        }


def replay_group_cursor(
    cursor: dict,
    *,
    expected_group_id: str,
    expected_profile_id: str,
    expected_participant_id: str,
    expected_scope_id: str,
    current_revision: int,
    removed: bool,
) -> dict:
    viewer_seq = cursor.get("viewer_seq")
    if type(viewer_seq) is not int or viewer_seq < 0:
        return {"ok": False, "error_code": -32001, "events": []}
    expected_token = (
        f"cur-{expected_group_id}-{expected_profile_id}-{expected_participant_id}"
        f"-{expected_scope_id}-r{current_revision}-{viewer_seq}"
    )
    if (
        removed
        or cursor.get("group_id") != expected_group_id
        or cursor.get("profile_id") != expected_profile_id
        or cursor.get("participant_id") != expected_participant_id
        or cursor.get("scope_id") != expected_scope_id
        or cursor.get("permission_revision") != current_revision
        or cursor.get("opaque_cursor") != expected_token
    ):
        return {"ok": False, "error_code": -32001, "events": []}
    return {"ok": True, "error_code": None, "events": []}


def deliver_group_report(scenario: dict) -> dict:
    group_id = scenario["group_id"]
    owner_id = scenario.get("owner_id", group_id)
    pub_seq = scenario["publish_seq"]
    all_fields = set(scenario["public_fields"]) | set(scenario["restricted_fields"])
    channel_events = [
        {"_internal_seq": pub_seq - 1, "fields": {f: f"pre-{f}" for f in scenario["public_fields"]}},
        {"_internal_seq": pub_seq, "fields": {f: f"val-{f}" for f in all_fields}},
        {"_internal_seq": pub_seq + 1, "fields": {f: f"post-{f}" for f in scenario["public_fields"]}},
    ]
    seen_voters: set[tuple[str, str]] = set()
    seen_vote_keys: set[tuple[str, str, str, str]] = set()
    refused_voters: set[str] = set()
    votes = 0
    outcomes: dict[str, dict] = {}
    member_roster: list[dict] = []
    admin_roster: list[dict] = []

    for p in scenario["participants"]:
        pid = p["id"]
        profile_id = p["profile_id"]
        scope_id = p["scope_id"]
        allowed = set(p["allowed_fields"])
        removed_at = pub_seq if p["removed_before_read"] else None
        rejoined_at = pub_seq + 1 if p["removed_before_read"] and p["rejoins_after_publish"] else None
        base_rev = 1
        rev_while_removed = 2
        rev_on_rejoin = 3

        visible_events: list[dict] = []
        visible_seqs: list[int] = []
        pre_removal_cursor: dict | None = None
        viewer_seq = 0
        for ev in channel_events:
            seq = ev["_internal_seq"]
            if (
                removed_at is not None
                and seq >= removed_at
                and (rejoined_at is None or seq < rejoined_at)
            ):
                continue
            ev_rev = rev_on_rejoin if (rejoined_at is not None and seq >= rejoined_at) else base_rev
            viewer_seq += 1
            opaque_cursor = (
                f"cur-{group_id}-{profile_id}-{pid}-{scope_id}-r{ev_rev}-{viewer_seq}"
            )
            projected = {k: v for k, v in ev["fields"].items() if k in allowed}
            projected["viewer_seq"] = viewer_seq
            projected["opaque_cursor"] = opaque_cursor
            visible_events.append(projected)
            visible_seqs.append(seq)
            if removed_at is not None and seq == pub_seq - 1:
                pre_removal_cursor = {
                    "group_id": group_id,
                    "profile_id": profile_id,
                    "participant_id": pid,
                    "scope_id": scope_id,
                    "permission_revision": ev_rev,
                    "viewer_seq": viewer_seq,
                    "opaque_cursor": opaque_cursor,
                }

        viewer_seqs = [ev["viewer_seq"] for ev in visible_events]
        # A removed participant must not see the publication seq as a gap event.
        gap_events = [
            ev
            for ev, seq in zip(visible_events, visible_seqs)
            if seq == pub_seq and p["removed_before_read"]
        ]
        raw_seq_exposed = any("_internal_seq" in ev or "seq" in ev for ev in visible_events)
        seq_gap_detected = any(b - a != 1 for a, b in zip(viewer_seqs, viewer_seqs[1:]))
        hidden_leaked = any(
            marker in k
            for ev in visible_events
            for k in ev
            for marker in ("hidden", "skipped", "gap")
        )

        if p["removed_before_read"]:
            current_rev = rev_on_rejoin if rejoined_at is not None else rev_while_removed
            hidden_search_hits = [
                ev for ev in visible_events if ev.get("report_id") == "val-report_id"
            ]
            hidden_link_ok = any(
                ev.get("report_id") == "val-report_id" for ev in visible_events
            )
            admin_roster.append(
                {
                    "participant_id": pid,
                    "role": p["role"],
                    "membership_state": "active" if rejoined_at is not None else "removed",
                    "delivery_state": "denied_hidden",
                }
            )
            outcomes[pid] = {
                "delivered": False,
                "events": visible_events,
                "rejoin_gap_events": gap_events,
                "pre_removal_cursor": pre_removal_cursor,
                "current_permission_revision": current_rev,
                "rev_while_removed": rev_while_removed,
                "visible_count": len(visible_events),
                "search_hits_hidden": hidden_search_hits,
                "link_hidden_error_code": None if hidden_link_ok else -32001,
                "hidden_count_leaked": hidden_leaked,
                "cursor_leaks": raw_seq_exposed or seq_gap_detected,
                "votes": 0,
            }
            continue

        reconnected = (not p["online_at_publish"]) and p.get("rejoins_after_publish", False)
        is_delivered = p["online_at_publish"] or reconnected
        member_state = "active" if is_delivered else "offline"
        delivery_state = "delivered" if is_delivered else "pending_offline"
        entry = {
            "participant_id": pid,
            "role": p["role"],
            "membership_state": member_state,
            "delivery_state": delivery_state,
        }
        member_roster.append(entry)
        admin_roster.append(dict(entry))
        if not is_delivered:
            outcomes[pid] = {
                "delivered": False,
                "events": [],
                "received_on_reconnect": False,
                "projection": {},
                "votes": 0,
                "refused": False,
                "can_vote": p["can_vote"],
                "hidden_count_leaked": False,
                "cursor_leaks": False,
            }
            continue

        p_votes = 0
        for reply in p.get("replies", []):
            if not p["can_vote"]:
                continue
            op_key = reply["operation_key"]
            identity = (profile_id, pid)
            scoped_key = (owner_id, profile_id, "group.vote", op_key)
            # One vote per verified participant identity; operation_key is scoped per
            # (owner_id, profile_id, method, operation_key), so a changed key still cannot
            # produce a second vote and equal keys across profiles stay distinct operations.
            if identity in seen_voters or scoped_key in seen_vote_keys:
                continue
            seen_voters.add(identity)
            seen_vote_keys.add(scoped_key)
            if reply.get("vote") == "refuse":
                refused_voters.add(pid)
                continue
            p_votes += 1
            votes += 1

        report_proj = visible_events[1] if len(visible_events) > 1 else {}
        outcomes[pid] = {
            "delivered": True,
            "events": visible_events,
            "received_on_reconnect": reconnected,
            "projection": report_proj,
            "votes": p_votes,
            "refused": pid in refused_voters,
            "can_vote": p["can_vote"],
            "hidden_count_leaked": hidden_leaked,
            "cursor_leaks": raw_seq_exposed or seq_gap_detected,
        }

    return {
        "participants": outcomes,
        "total_votes": votes,
        "refused_voters": sorted(refused_voters),
        "member_roster": member_roster,
        "admin_roster": admin_roster,
    }


def evaluate_gather_multiple(
    invited: list[str],
    replies: list[dict],
    *,
    eligible_voters: dict[str, str],
    quorum: int,
    elapsed_ms: int,
    deadline_ms: int,
) -> dict:
    owner_id = "owner-synthetic"
    invited_set = {
        pid for pid in invited if isinstance(pid, str) and pid in eligible_voters
    }
    approved: set[str] = set()
    refused: set[str] = set()
    seen_identity: set[tuple[str, str]] = set()
    seen_keys: set[tuple[str, str, str, str]] = set()
    for reply in replies:
        pid = reply.get("participant_id")
        profile_id = reply.get("profile_id")
        if (
            not isinstance(pid, str)
            or not isinstance(profile_id, str)
            or eligible_voters.get(pid) != profile_id
            or pid not in invited_set
        ):
            continue
        identity = (profile_id, pid)
        scoped_key = (owner_id, profile_id, "gather.vote", reply["operation_key"])
        if identity in seen_identity or scoped_key in seen_keys:
            continue
        seen_identity.add(identity)
        seen_keys.add(scoped_key)
        if reply["vote"] == "approve":
            approved.add(pid)
        elif reply["vote"] == "refuse":
            refused.add(pid)
    pending = sorted(invited_set - approved - refused)
    if len(approved) >= quorum:
        status = "quorum_reached"
    elif elapsed_ms >= deadline_ms:
        status = "deadline_incomplete"
    else:
        status = "waiting"
    return {
        "status": status,
        "approved": sorted(approved),
        "refused": sorted(refused),
        "pending": pending,
        "quorum_met": len(approved) >= quorum,
    }


def run_auto_reply_loop(limits: dict, *, turns: list[dict], human_paused: bool = False) -> int:
    consecutive_agent = 0
    chain_depth = 0
    emitted = 0
    last_ts_ms: dict[tuple[str, str], int] = {}
    for turn in turns:
        if human_paused and limits["stop_on_human_pause"]:
            break
        sender = turn["sender"]
        recipient = turn["recipient"]
        ts_ms = turn["ts_ms"]
        if sender == "human":
            consecutive_agent = 0
            continue
        if limits["require_explicit_mention_or_assignment"] and not (
            turn.get("explicit_mention", False) or turn.get("is_assignment", False)
        ):
            continue
        pair = (sender, recipient)
        if pair in last_ts_ms and (ts_ms - last_ts_ms[pair]) < limits["cooldown_ms"]:
            continue
        if consecutive_agent >= limits["max_consecutive_agent_turns"]:
            break
        if chain_depth >= limits["max_chain_depth"]:
            break
        consecutive_agent += 1
        chain_depth += 1
        emitted += 1
        last_ts_ms[pair] = ts_ms
    return emitted


def resolve_a2a_task_access(
    *,
    context_id: str,
    task_id: str,
    authorized_contexts: set[str],
    authorized_tasks: set[str],
    task_to_context: dict[str, str],
    is_owner_profile: bool = False,
) -> tuple[bool, int | None, str]:
    # Check access strictly within the authorized scope BEFORE validating task/context relation.
    if is_owner_profile and context_id in authorized_contexts:
        if task_id not in authorized_tasks or task_id not in task_to_context:
            return False, -32006, "not_found_owner_only"
        if task_to_context[task_id] != context_id:
            return False, -32602, "invalid_params_mismatch"
        return True, None, "ok"
    if (
        context_id not in authorized_contexts
        or task_id not in authorized_tasks
        or task_id not in task_to_context
    ):
        return False, -32001, "policy_denied_uniform"
    if task_to_context[task_id] != context_id:
        return False, -32602, "invalid_params_mismatch"
    return True, None, "ok"


def subscribe_to_task_a2a(events: list[dict], viewers: list[dict], *, separate_views: bool) -> dict:
    field_sets = {frozenset(v["allowed_fields"]) for v in viewers}
    if len(field_sets) > 1 and not separate_views:
        return {"ok": False, "error": "divergent_field_projections_violate_3_5_2", "streams": {}}
    streams: dict[str, list[dict]] = {}
    for viewer in viewers:
        allowed = set(viewer["allowed_fields"])
        viewer_stream: list[dict] = []
        viewer_seq = 0
        for ev in events:
            viewer_seq += 1
            projected = {k: v for k, v in ev.items() if k in allowed}
            projected["viewer_seq"] = viewer_seq
            viewer_stream.append(projected)
        streams[viewer["id"]] = viewer_stream
    return {"ok": True, "error": None, "streams": streams}


class TestSharingContractsAndDocs(unittest.TestCase):
    def test_v0_9_0_contract_surface_matches_live_sources(self) -> None:
        lib_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs").read_text(encoding="utf-8")
        ver_match = re.search(r'pub const CONTRACT_VERSION:\s*&str\s*=\s*"([^"]+)";', lib_rs)
        self.assertIsNotNone(ver_match)
        self.assertEqual(ver_match.group(1), "0.9.0")

        ports_arr_match = re.search(
            r"pub const CONTRACT_PORTS:\s*\[&str;\s*(\d+)\]\s*=\s*\[(.*?)\];",
            lib_rs,
            re.DOTALL,
        )
        self.assertIsNotNone(ports_arr_match)
        declared_modules = re.findall(r'"([^"]+)"', ports_arr_match.group(2))
        self.assertEqual(int(ports_arr_match.group(1)), 9)
        self.assertEqual(len(declared_modules), 9)

        methods_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs").read_text(
            encoding="utf-8"
        )
        block_match = re.search(r"define_rpc_methods!\s*\{(.*?)\}", methods_rs, re.DOTALL)
        self.assertIsNotNone(block_match)
        methods = re.findall(
            r'\(\s*"([^"]+)"\s*,\s*read_only:\s*(?:true|false)\s*\)',
            block_match.group(1),
        )
        self.assertEqual(len(methods), 21)

        ports_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "ports.rs").read_text(encoding="utf-8")
        traits = re.findall(r"^pub trait (\w+Port)\b", ports_rs, re.MULTILINE)
        self.assertEqual(len(traits), 8)

        memory_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "memory_otel.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("!matches!(self, MemoryTier::T2Proposed)", memory_rs)

        vault_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "vault_ipc" / "mod.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("OwnerLocalOnly", vault_rs)

        for name in ("sharing_context.json", "sharing_delegation.json", "sharing_groups.json"):
            self.assertEqual(load_json(name)["meta"]["contract_version"], "0.9.0")

        # v0.9.0 output fields AgUiEnvelope.seq and PollEventsResponse.next_seq are mandatory;
        # both specs and fixture must track this #35 gap explicitly.
        agui_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "agui" / "mod.rs").read_text(
            encoding="utf-8"
        )
        env_match = re.search(r"pub struct AgUiEnvelope\s*\{(.*?)\}", agui_rs, re.DOTALL)
        self.assertIsNotNone(env_match)
        self.assertRegex(env_match.group(1), r"\bpub seq:\s*u64\b")
        self.assertRegex(env_match.group(1), r"\bpub timestamp_ms:\s*u64\b")
        self.assertRegex(env_match.group(1), r"\bpub event:\s*AgUiEvent\b")
        self.assertNotRegex(env_match.group(1), r"#\[serde\(default[^\]]*\)\]\s*pub seq:")

        dtos_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "dtos.rs").read_text(
            encoding="utf-8"
        )
        req_match = re.search(r"pub struct PollEventsRequest\s*\{(.*?)\}", dtos_rs, re.DOTALL)
        self.assertIsNotNone(req_match)
        self.assertRegex(req_match.group(1), r"#\[serde\(default\)\]\s*pub since_seq:\s*u64\b")

        resp_match = re.search(r"pub struct PollEventsResponse\s*\{(.*?)\}", dtos_rs, re.DOTALL)
        self.assertIsNotNone(resp_match)
        self.assertRegex(resp_match.group(1), r"\bpub next_seq:\s*u64\b")
        self.assertNotRegex(resp_match.group(1), r"#\[serde\(default[^\]]*\)\]\s*pub next_seq:")

        for doc in (CONTEXT_DOC, GROUPS_DOC):
            doc_text = doc.read_text(encoding="utf-8")
            self.assertIn("PollEventsRequest.since_seq", doc_text)
            self.assertIn("AgUiEnvelope.seq", doc_text)
            self.assertIn("PollEventsResponse.next_seq", doc_text)
        ctx_text = CONTEXT_DOC.read_text(encoding="utf-8")
        self.assertNotIn("payer=A1", ctx_text)
        self.assertNotIn("payer=A)", ctx_text)
        live_row = next(
            line for line in ctx_text.splitlines() if "`share.issue_live_grant`" in line
        )
        self.assertIn("expires_at", live_row)
        dto_gap = load_json("sharing_context.json")["scoped_stream_dto_gap"]
        self.assertEqual(
            dto_gap["v090_owner_local_input_field_type"],
            "u64_serde_default_not_option",
        )
        self.assertEqual(
            dto_gap["v090_required_output_fields"],
            ["AgUiEnvelope.seq", "PollEventsResponse.next_seq"],
        )
        self.assertEqual(
            dto_gap["v090_envelope_fields"],
            ["seq", "timestamp_ms", "event"],
        )
        self.assertTrue(dto_gap["raw_internal_seq_forbidden"])
        self.assertEqual(
            dto_gap["options_for_issue_35"],
            ["separate_scoped_stream_dto_without_raw_seq"],
        )
        self.assertEqual(
            dto_gap["option_2_status"],
            "rejected_for_unmodified_n_minus_1_clients",
        )

    def test_scoped_stream_dto_and_share_required_fields_are_consistent(self) -> None:
        ctx = load_json("sharing_context.json")
        groups = load_json("sharing_groups.json")
        dto_gap = ctx["scoped_stream_dto_gap"]
        groups_stream = groups["scoped_stream_contract"]

        # Both fixtures and both specs agree on the single separate DTO for shared/filtered streams.
        self.assertEqual(
            dto_gap["options_for_issue_35"],
            ["separate_scoped_stream_dto_without_raw_seq"],
        )
        self.assertEqual(dto_gap["recommended_option"], groups_stream["issue_35_dto"])
        self.assertEqual(dto_gap["shared_stream_required_fields"], groups_stream["required_fields"])
        self.assertEqual(
            set(dto_gap["shared_stream_required_fields"]),
            {"opaque_cursor", "viewer_seq"},
        )
        self.assertEqual(
            set(dto_gap["shared_stream_forbidden_fields"]),
            set(groups_stream["forbidden_fields"]),
        )
        self.assertTrue(
            {"since_seq", "seq", "next_seq", "hidden_count"}.issubset(
                set(dto_gap["shared_stream_forbidden_fields"])
            )
        )
        self.assertTrue(dto_gap["shared_stream_rejects_any_since_seq"])
        self.assertTrue(groups_stream["reject_any_since_seq"])
        self.assertIn(0, dto_gap["shared_stream_rejected_since_seq_values"])
        self.assertIn(0, groups_stream["rejected_since_seq_values"])
        self.assertEqual(dto_gap["shared_stream_error_code"], -32001)
        self.assertEqual(groups_stream["error_code"], -32001)
        self.assertTrue(dto_gap["owner_local_v090_stream_unchanged"])
        self.assertTrue(groups_stream["owner_local_v090_stream_unchanged"])

        ctx_text = CONTEXT_DOC.read_text(encoding="utf-8")
        groups_text = GROUPS_DOC.read_text(encoding="utf-8")
        self.assertNotIn("либо (рекомендуется)", ctx_text)
        self.assertNotIn("необходимо выбрать один из двух вариантов", ctx_text)
        for text in (ctx_text, groups_text):
            self.assertNotIn("либо плотный viewer_seq", text)
            self.assertIn("отдельный DTO", text)
            self.assertIn("opaque_cursor", text)
            self.assertIn("viewer_seq", text)
            self.assertIn("включая `0`", text)
            self.assertIn("-32001", text)
            self.assertIn("v0.9.0", text)
        groups_section4 = groups_text.split("## 4.", 1)[1]
        self.assertIn("отдельный DTO", groups_section4)
        self.assertIn("opaque_cursor", groups_section4)
        self.assertIn("viewer_seq", groups_section4)
        self.assertIn("`since_seq`", groups_section4)
        self.assertIn("включая `0`", groups_section4)
        self.assertIn("-32001", groups_section4)
        self.assertIn("без** сырых `seq`/`next_seq`", groups_section4)
        self.assertIn("v0.9.0", groups_section4)

        # §6 table matches the fixture per exact RPC column (not substring mentions in params).
        table_rows: dict[str, list[str]] = {}
        for line in ctx_text.splitlines():
            if not line.strip().startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) != 7:
                continue
            for row in ctx["ui_preview_actions"]:
                if cells[1] == f"`{row['rpc']}`":
                    table_rows[row["rpc"]] = cells
        self.assertEqual(
            set(table_rows),
            {"share.preview", "share.list_active", "share.issue_snapshot",
             "share.issue_pinned_ref", "share.issue_live_grant", "share.revoke"},
        )
        for row in ctx["ui_preview_actions"]:
            cells = table_rows[row["rpc"]]
            required_cell = cells[2]
            conditional_cell = cells[3]
            self.assertIn("session_id", row["required_fields"])
            self.assertIn("conditional_fields", row)
            self.assertFalse(set(row["required_fields"]) & set(row["conditional_fields"]))
            self.assertIn("`session_id`", required_cell, f"{row['rpc']} missing session_id")
            for field in row["required_fields"]:
                self.assertIn(f"`{field}`", required_cell, f"{row['rpc']} missing {field}")
            for field in row["conditional_fields"]:
                self.assertIn(
                    f"`{field}`",
                    conditional_cell,
                    f"{row['rpc']} missing conditional {field}",
                )
                self.assertNotIn(
                    f"`{field}`",
                    required_cell,
                    f"{row['rpc']} conditional {field} must be separate from required",
                )
        for rpc in ("share.preview", "share.issue_snapshot", "share.issue_live_grant"):
            required_cell = table_rows[rpc][2]
            for field in ("purpose", "supports_mandatory_restrictions", "expires_at"):
                self.assertIn(f"`{field}`", required_cell, f"{rpc} must require {field}")
        snapshot_row = table_rows["share.issue_snapshot"]
        self.assertIn("`operation_key`", snapshot_row[2])
        live_row = table_rows["share.issue_live_grant"]
        for field in ("live_from_ts", "start_seq", "allow_live_tail"):
            self.assertIn(f"`{field}`", live_row[2])
        self.assertIn("`current_snapshot_grant_revision`", live_row[3])

        # #97 uses integer params_schema_version everywhere instead of old string format name.
        self.assertIn("`params_schema_version`", ctx_text)
        self.assertIn("логический контрпример", ctx_text)
        self.assertIn("не** оценка вероятности", ctx_text)
        delegation_text = (FIXTURES_DIR / "sharing_delegation.json").read_text(encoding="utf-8")
        for text in (ctx_text, groups_text, delegation_text):
            self.assertNotIn("param_format_version", text)
        self.assertIn('"params_schema_version": 1', delegation_text)
        self.assertIn('"mutated_params_schema_version": 2', delegation_text)

    def test_docs_have_no_local_paths_and_keep_relative_links_valid(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for doc in (CONTEXT_DOC, GROUPS_DOC):
            text = doc.read_text(encoding="utf-8")
            for marker in FORBIDDEN_LOCAL_MARKERS:
                self.assertNotIn(marker, text, f"forbidden local path marker {marker} in {doc.name}")
            for raw_target in link_re.findall(text):
                if raw_target.startswith(("http://", "https://", "#")):
                    continue
                path_part = raw_target.split("#", 1)[0]
                target = (doc.parent / path_part).resolve()
                self.assertTrue(target.is_relative_to(ROOT.resolve()), f"link escapes repo: {raw_target}")
                self.assertTrue(target.exists(), f"broken link in {doc.name}: {raw_target}")


class TestIssue88ContextSharing(unittest.TestCase):
    def test_boundary_matrix_covers_all_15_combinations_without_auto_inheritance(self) -> None:
        ctx = load_json("sharing_context.json")
        pairs = {(row["boundary"], row["actor_kind"]) for row in ctx["boundary_matrix"]}
        expected_boundaries = {
            "same_session",
            "sibling_session_same_project",
            "different_project",
            "different_profile",
            "different_node",
        }
        expected_actors = {"human", "orchestrator", "subagent"}
        self.assertEqual(pairs, {(b, a) for b in expected_boundaries for a in expected_actors})
        self.assertTrue(all(not row["auto_inherits_session"] for row in ctx["boundary_matrix"]))

    def test_time_window_half_open_10_to_12(self) -> None:
        ctx = load_json("sharing_context.json")
        observer = ctx["grants"]["observer"]
        observer_live = ctx["grants"]["observer_live"]
        snapshot = ctx["grants"]["snapshot"]
        dummy = {
            "record_id": "probe",
            "kind": "message",
            "visibility": "shared_review",
            "data_version": 2,
            "verified_outcome": "pass",
            "contains_secret": False,
            "memory_tier": None,
            "restrictions": [],
        }
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")
        probe_results = []
        for probe in ctx["window"]["probes"]:
            rec = {**dummy, "ts": probe["ts"]}
            allowed, _ = evaluate_share_access(
                rec,
                observer,
                now_ts=now_ok,
                current_session_revision=observer["session_revision"],
                current_grant_revision=observer["grant_revision"],
                caller_subject_id=observer["subject_id"],
                caller_profile_id=observer["profile_id"],
                **trusted_share_context(),
            )
            self.assertEqual(allowed, probe["expected_allowed"], f"probe failed: {probe}")
            probe_results.append(allowed)

        self.assertEqual(probe_results[:3], [False, True, False])
        self.assertFalse(probe_results[3])

        # Exact inclusive start and last second inside window must pass.
        for inside_ts in ("2026-12-22T10:00:00Z", "2026-12-22T11:59:59Z"):
            allowed, _ = evaluate_share_access(
                {**dummy, "ts": inside_ts},
                observer,
                now_ts=now_ok,
                current_session_revision=observer["session_revision"],
                current_grant_revision=observer["grant_revision"],
                caller_subject_id=observer["subject_id"],
                caller_profile_id=observer["profile_id"],
                **trusted_share_context(),
            )
            self.assertTrue(allowed, inside_ts)

        # Historical grant rejects 12:30 event; separate live_grant accepts it only with seq > start_seq.
        mid_day_live = {**dummy, "ts": "2026-12-22T12:30:00Z", "seq": 21}
        hist_mid_ok, hist_mid_reason = evaluate_share_access(
            mid_day_live,
            observer,
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(hist_mid_ok)
        self.assertEqual(hist_mid_reason, "outside_window")

        live_mid_ok, live_mid_reason = evaluate_share_access(
            mid_day_live,
            observer_live,
            now_ts=now_ok,
            current_session_revision=observer_live["session_revision"],
            current_grant_revision=observer_live["grant_revision"],
            caller_subject_id=observer_live["subject_id"],
            caller_profile_id=observer_live["profile_id"],
            **trusted_share_context(),
        )
        self.assertTrue(live_mid_ok, live_mid_reason)

        # Live tail rejects seq <= start_seq, exact 12:00:00Z end, backdated live seq, and >= expires_at.
        for bad_rec in (
            {**dummy, "ts": "2026-12-22T12:30:00Z", "seq": 20},
            {**dummy, "ts": "2026-12-22T12:00:00Z", "seq": 21},
            {**dummy, "ts": "2026-12-22T11:00:00Z", "seq": 21},
            {**dummy, "ts": "2026-12-22T23:59:59Z", "seq": 22},
            {**dummy, "ts": "2026-12-23T10:30:00Z", "seq": 23},
        ):
            ok_bad, reason_bad = evaluate_share_access(
                bad_rec,
                observer_live,
                now_ts=now_ok,
                current_session_revision=observer_live["session_revision"],
                current_grant_revision=observer_live["grant_revision"],
                caller_subject_id=observer_live["subject_id"],
                caller_profile_id=observer_live["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(ok_bad, f"should reject {bad_rec}")
            self.assertEqual(reason_bad, "outside_window")

        # Grant expiry boundary is also strict (< expires_at), and missing/None expiry or live fields fail closed.
        ok_before_exp, _ = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z"},
            observer,
            now_ts=parse_iso_utc("2026-12-22T23:59:58Z"),
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        ok_at_exp, reason_at_exp = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z"},
            observer,
            now_ts=parse_iso_utc("2026-12-22T23:59:59Z"),
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        self.assertTrue(ok_before_exp)
        self.assertFalse(ok_at_exp)
        self.assertEqual(reason_at_exp, "grant_expired")
        for bad_grant, expected_reason in (
            ({k: v for k, v in observer.items() if k != "expires_at"}, "grant_expiry_missing_or_invalid"),
            ({**observer, "expires_at": None}, "grant_expiry_missing_or_invalid"),
            ({k: v for k, v in observer_live.items() if k != "expires_at"}, "grant_expiry_missing_or_invalid"),
            ({**observer_live, "expires_at": None}, "grant_expiry_missing_or_invalid"),
            ({k: v for k, v in observer_live.items() if k != "live_from_ts"}, "missing_live_from_ts"),
            ({**observer_live, "live_from_ts": None}, "missing_live_from_ts"),
            ({k: v for k, v in observer_live.items() if k != "start_seq"}, "missing_live_start_seq"),
            ({**observer_live, "live_from_ts": observer_live["expires_at"]}, "invalid_live_window"),
        ):
            miss_ok, miss_reason = evaluate_share_access(
                {**dummy, "ts": "2026-12-22T11:00:00Z"},
                bad_grant,
                now_ts=now_ok,
                current_session_revision=bad_grant["session_revision"],
                current_grant_revision=bad_grant["grant_revision"],
                caller_subject_id=bad_grant["subject_id"],
                caller_profile_id=bad_grant["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(miss_ok, expected_reason)
            self.assertEqual(miss_reason, expected_reason)

        # Missing window on a share grant fails closed instead of skipping window filtering.
        for missing_window_grant in (
            {k: v for k, v in observer.items() if k not in ("window_start", "window_end")},
            {k: v for k, v in observer_live.items() if k not in ("window_start", "window_end")},
        ):
            win_ok, win_reason = evaluate_share_access(
                {**dummy, "ts": "2026-12-23T10:30:00Z"},
                missing_window_grant,
                now_ts=now_ok,
                current_session_revision=missing_window_grant["session_revision"],
                current_grant_revision=missing_window_grant["grant_revision"],
                caller_subject_id=missing_window_grant["subject_id"],
                caller_profile_id=missing_window_grant["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(win_ok)
            self.assertEqual(win_reason, "outside_window")

        # Newer data_version inside the window is rejected by max_data_version.
        ver_ok, ver_reason = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z", "data_version": 3},
            observer,
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(ver_ok)
        self.assertEqual(ver_reason, "version_exceeds_grant")

        # pinned_version_ref requires the exact pinned data_version; a lower version
        # is rejected even though it is below max_data_version.
        self.assertEqual(observer["data_version"], 2)
        lower_ver_ok, lower_ver_reason = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z", "data_version": 1},
            observer,
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(lower_ver_ok)
        self.assertEqual(lower_ver_reason, "data_version_mismatch")
        missing_pin_grant = {k: v for k, v in observer.items() if k != "data_version"}
        missing_pin_ok, missing_pin_reason = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z"},
            missing_pin_grant,
            now_ts=now_ok,
            current_session_revision=missing_pin_grant["session_revision"],
            current_grant_revision=missing_pin_grant["grant_revision"],
            caller_subject_id=missing_pin_grant["subject_id"],
            caller_profile_id=missing_pin_grant["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(missing_pin_ok)
        self.assertEqual(missing_pin_reason, "pinned_data_version_missing_or_invalid")
        # Snapshot/live keep the max_data_version upper-bound check.
        snap_max_ok, snap_max_reason = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z", "data_version": 3},
            snapshot,
            now_ts=now_ok,
            current_session_revision=snapshot["session_revision"],
            current_grant_revision=snapshot["grant_revision"],
            caller_subject_id=snapshot["subject_id"],
            caller_profile_id=snapshot["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(snap_max_ok)
        self.assertEqual(snap_max_reason, "version_exceeds_grant")

        # Boundary defaults are fail-closed: missing trusted flags/revocation epoch and
        # unavailable current authoritative data deny instead of permitting access.
        for omitted_kwargs, expected_reason in (
            ({"client_supports_restrictions": False}, "mandatory_restriction_unsupported"),
            ({"current_revocation_epoch": None}, "revocation_epoch_unavailable"),
            ({"owner_reachable": False}, "owner_unreachable_fail_closed"),
        ):
            boundary_kwargs = trusted_share_context()
            boundary_kwargs.update(omitted_kwargs)
            denied_ok, denied_reason = evaluate_share_access(
                {**dummy, "ts": "2026-12-22T11:00:00Z"},
                observer,
                now_ts=now_ok,
                current_session_revision=observer["session_revision"],
                current_grant_revision=observer["grant_revision"],
                caller_subject_id=observer["subject_id"],
                caller_profile_id=observer["profile_id"],
                **boundary_kwargs,
            )
            self.assertFalse(denied_ok)
            self.assertEqual(denied_reason, expected_reason)
        default_ok, default_reason = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z"},
            {**observer, "revoked_in_epoch": 4},
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
        )
        self.assertFalse(default_ok)
        self.assertEqual(default_reason, "mandatory_restriction_unsupported")

    def test_observer_projection_compaction_and_no_leak_of_args_handoff_agui(self) -> None:
        ctx = load_json("sharing_context.json")
        records = ctx["sample_log"]
        owner = ctx["grants"]["owner"]
        observer = ctx["grants"]["observer"]
        executor = ctx["grants"]["executor"]
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")

        tool_rec = next(r for r in records if r["record_id"] == "rec-tool-1100")
        obs_view = project_record(tool_rec, observer)
        self.assertEqual(obs_view["tool_name"], "table.verify_checksum")
        self.assertEqual(obs_view["tool_status"], "ok")
        self.assertTrue(obs_view["can_read_messages"])
        self.assertTrue(obs_view["can_read_summary"])
        for denied_flag in (
            "can_read_artifact",
            "can_use_in_llm",
            "can_write_memory",
            "can_execute_tool",
            "can_approve_action",
            "can_forward",
            "can_export",
        ):
            self.assertFalse(obs_view[denied_flag], denied_flag)
        for forbidden in (
            "sanitized_args",
            "sanitized_output",
            "secret_args_canary",
            "handoff_envelope",
            "agui_stream",
        ):
            self.assertNotIn(forbidden, obs_view)

        exec_view = project_record(tool_rec, executor)
        self.assertIn("sanitized_args", exec_view)
        self.assertIn("sanitized_output", exec_view)
        self.assertTrue(exec_view["can_read_artifact"])
        self.assertTrue(exec_view["can_use_in_llm"])
        self.assertTrue(exec_view["can_execute_tool"])
        for denied_flag in (
            "can_read_summary",
            "can_write_memory",
            "can_approve_action",
            "can_forward",
            "can_export",
        ):
            self.assertFalse(exec_view[denied_flag], denied_flag)
        for forbidden in ("secret_args_canary", "handoff_envelope", "agui_stream"):
            self.assertNotIn(forbidden, exec_view)

        owner_view = project_record(tool_rec, owner)
        for allowed_flag in (
            "can_read_messages",
            "can_read_summary",
            "can_read_artifact",
            "can_use_in_llm",
            "can_write_memory",
            "can_execute_tool",
            "can_approve_action",
            "can_forward",
            "can_export",
        ):
            if allowed_flag == "can_forward":
                self.assertFalse(owner_view[allowed_flag], allowed_flag)
            else:
                self.assertTrue(owner_view[allowed_flag], allowed_flag)
        # Mandatory record restrictions override permissive allowed_actions in effective can_* flags.
        restricted_owner_view = project_record(
            {**tool_rec, "restrictions": ["no_llm", "no_forward", "no_export"]},
            owner,
        )
        self.assertFalse(restricted_owner_view["can_use_in_llm"])
        self.assertFalse(restricted_owner_view["can_forward"])
        self.assertFalse(restricted_owner_view["can_export"])
        self.assertNotIn("secret_args_canary", owner_view)
        self.assertNotIn("handoff_envelope", owner_view)
        self.assertNotIn("agui_stream", owner_view)
        raw_flag_owner_view = project_record(
            tool_rec, {**owner, "allow_raw_handoff": True, "allow_raw_agui": True}
        )
        self.assertNotIn("handoff_envelope", raw_flag_owner_view)
        self.assertNotIn("agui_stream", raw_flag_owner_view)

        # Artifact payload is gated on read_artifact.
        art_rec = {**tool_rec, "record_id": "art-1", "kind": "artifact", "artifact_body": "v2-rows"}
        self.assertNotIn("artifact_body", project_record(art_rec, observer))
        self.assertEqual(project_record(art_rec, executor)["artifact_body"], "v2-rows")

        # Personal record requires matching owner_subject_id AND owner_profile_id (no hardcoded id).
        priv_rec = next(r for r in records if r["record_id"] == "rec-private-1040")
        non_secret_personal = {**priv_rec, "contains_secret": False}
        ok_owner_priv, _ = evaluate_share_access(
            non_secret_personal,
            owner,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=owner["subject_id"],
            caller_profile_id=owner["profile_id"],
            **trusted_share_context(),
        )
        ok_obs_priv, reason_obs_priv = evaluate_share_access(
            non_secret_personal,
            observer,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            **trusted_share_context(),
        )
        spoof_grant = {**observer, "subject_id": "user-owner", "owner_subject_id": "other-owner"}
        ok_spoof_priv, _ = evaluate_share_access(
            non_secret_personal,
            spoof_grant,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=spoof_grant["subject_id"],
            caller_profile_id=spoof_grant["profile_id"],
            **trusted_share_context(),
        )
        self.assertTrue(ok_owner_priv)
        self.assertFalse(ok_obs_priv)
        self.assertEqual(reason_obs_priv, "private_personal_record")
        self.assertFalse(ok_spoof_priv)

        # Visibility uses a fail-closed allowlist for non-owners (missing/unknown/restricted denied).
        no_vis_rec = {k: v for k, v in non_secret_personal.items() if k != "visibility"}
        for hidden_rec in (
            no_vis_rec,
            {**no_vis_rec, "visibility": None},
            {**no_vis_rec, "visibility": "owner_quarantine"},
            {**no_vis_rec, "visibility": "project_restricted"},
            {**no_vis_rec, "visibility": "unknown_future_scope"},
            {**no_vis_rec, "visibility": ["shared_review"]},
        ):
            obs_vis_ok, obs_vis_reason = evaluate_share_access(
                hidden_rec,
                observer,
                now_ts=now_ok,
                current_session_revision=1,
                current_grant_revision=1,
                caller_subject_id=observer["subject_id"],
                caller_profile_id=observer["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(obs_vis_ok, f"should deny {hidden_rec.get('visibility')!r}")
            self.assertEqual(obs_vis_reason, "visibility_not_shared")
            owner_vis_ok, _ = evaluate_share_access(
                hidden_rec,
                owner,
                now_ts=now_ok,
                current_session_revision=1,
                current_grant_revision=1,
                caller_subject_id=owner["subject_id"],
                caller_profile_id=owner["profile_id"],
                **trusted_share_context(),
            )
            self.assertTrue(owner_vis_ok, f"owner should read {hidden_rec.get('visibility')!r}")

        compacted = compact_allowed(
            records,
            observer,
            now_ts=now_ok,
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            requested_purpose=observer["purpose"],
            revoked_grant_ids=set(),
            **trusted_share_context(),
        )
        self.assertTrue(compacted["summary_visible"])
        self.assertEqual(compacted["included_ids"], ctx["compaction_expected"]["included_record_ids"])
        self.assertEqual(compacted["restrictions"], ctx["compaction_expected"]["preserved_restrictions"])
        self.assertNotIn("SYNTH_TOKEN_DEMO_001", compacted["summary_text"])
        self.assertNotIn("SYNTH_SECRET_ARG_CANARY", compacted["summary_text"])
        self.assertNotIn("CSV", compacted["summary_text"])
        req_keys = set(ctx["compaction_expected"]["required_provenance_keys"])
        for prov in compacted["provenance"]:
            self.assertTrue(req_keys.issubset(prov.keys()))

        # Executor without read_summary gets no compacted summary_text.
        exec_compacted = compact_allowed(
            records,
            executor,
            now_ts=now_ok,
            caller_subject_id=executor["subject_id"],
            caller_profile_id=executor["profile_id"],
            current_session_revision=executor["session_revision"],
            current_grant_revision=executor["grant_revision"],
            requested_purpose=executor["purpose"],
            revoked_grant_ids=set(),
            **trusted_share_context(),
        )
        self.assertFalse(exec_compacted["summary_visible"])
        self.assertEqual(exec_compacted["summary_text"], "")

        # Executor pinned_version_ref positive probes require the exact data_version.
        exec_tool_ok, exec_tool_reason = evaluate_share_access(
            tool_rec,
            executor,
            now_ts=now_ok,
            current_session_revision=executor["session_revision"],
            current_grant_revision=executor["grant_revision"],
            caller_subject_id=executor["subject_id"],
            caller_profile_id=executor["profile_id"],
            requested_purpose=executor["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(exec_tool_ok, exec_tool_reason)
        exec_lower_ok, exec_lower_reason = evaluate_share_access(
            {**tool_rec, "data_version": 1},
            executor,
            now_ts=now_ok,
            current_session_revision=executor["session_revision"],
            current_grant_revision=executor["grant_revision"],
            caller_subject_id=executor["subject_id"],
            caller_profile_id=executor["profile_id"],
            requested_purpose=executor["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(exec_lower_ok)
        self.assertEqual(exec_lower_reason, "data_version_mismatch")

        # Compaction refuses before producing any summary/provenance on boundary failures.
        for compact_kwargs, expected_error in (
            (
                {
                    "caller_subject_id": "intruder",
                    "caller_profile_id": observer["profile_id"],
                },
                "wrong_caller_subject",
            ),
            (
                {
                    "caller_subject_id": observer["subject_id"],
                    "caller_profile_id": observer["profile_id"],
                    "current_session_revision": observer["session_revision"] + 1,
                },
                "stale_session_revision",
            ),
            (
                {
                    "caller_subject_id": observer["subject_id"],
                    "caller_profile_id": observer["profile_id"],
                    "revoked_grant_ids": {"root-share-grant-1"},
                },
                "parent_grant_revoked",
            ),
        ):
            base_compact_kwargs = {
                "now_ts": now_ok,
                "caller_subject_id": observer["subject_id"],
                "caller_profile_id": observer["profile_id"],
                "current_session_revision": observer["session_revision"],
                "current_grant_revision": observer["grant_revision"],
                "requested_purpose": observer["purpose"],
                "revoked_grant_ids": set(),
                **trusted_share_context(),
            }
            base_compact_kwargs.update(compact_kwargs)
            denied_compacted = compact_allowed(
                records,
                {**observer, "parent_grant_ids": ["root-share-grant-1"]},
                **base_compact_kwargs,
            )
            self.assertFalse(denied_compacted["ok"])
            self.assertEqual(denied_compacted["error"], expected_error)
            for forbidden in (
                "included_ids",
                "provenance",
                "summary_text",
                "restrictions",
            ):
                self.assertNotIn(forbidden, denied_compacted)

        # tool_name_status alone cannot read/search/compact a record or expose record_id/provenance.
        status_only_grant = {**observer, "allowed_actions": ["tool_name_status"]}
        msg_rec = next(r for r in records if r["record_id"] == "rec-open-1030")
        status_access_ok, status_access_reason = evaluate_share_access(
            msg_rec,
            status_only_grant,
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            requested_purpose=observer["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(status_access_ok)
        self.assertEqual(status_access_reason, "read_action_denied")
        for surface in ("search", "link", "history", "notification", "future_agent_context"):
            surface_ok, surface_reason = check_surface_access(
                surface,
                msg_rec,
                status_only_grant,
                now_ts=now_ok,
                current_session_revision=observer["session_revision"],
                current_grant_revision=observer["grant_revision"],
                caller_subject_id=observer["subject_id"],
                caller_profile_id=observer["profile_id"],
                requested_purpose=observer["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(surface_ok, surface)
            self.assertEqual(surface_reason, "read_action_denied")
        status_compacted = compact_allowed(
            records,
            status_only_grant,
            now_ts=now_ok,
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            requested_purpose=observer["purpose"],
            revoked_grant_ids=set(),
            **trusted_share_context(),
        )
        self.assertFalse(status_compacted["ok"])
        self.assertEqual(status_compacted["error"], "read_action_denied")
        for forbidden in ("included_ids", "provenance", "summary_text", "restrictions"):
            self.assertNotIn(forbidden, status_compacted)
        self.assertNotIn("record_id", project_record(msg_rec, status_only_grant))

        # future_agent_context denied by record no_llm, wrong purpose, missing use_in_llm,
        # or a grant that only carries tool_name_status.
        no_llm_future_ok, no_llm_future_reason = check_surface_access(
            "future_agent_context",
            non_secret_personal,
            owner,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=owner["subject_id"],
            caller_profile_id=owner["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(no_llm_future_ok)
        self.assertEqual(no_llm_future_reason, "restriction_no_llm")
        future_exec_ok, future_exec_reason = check_surface_access(
            "future_agent_context",
            tool_rec,
            executor,
            now_ts=now_ok,
            current_session_revision=executor["session_revision"],
            current_grant_revision=executor["grant_revision"],
            caller_subject_id=executor["subject_id"],
            caller_profile_id=executor["profile_id"],
            requested_purpose=executor["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(future_exec_ok, future_exec_reason)
        future_bad_purpose_ok, future_bad_purpose_reason = check_surface_access(
            "future_agent_context",
            tool_rec,
            executor,
            now_ts=now_ok,
            current_session_revision=executor["session_revision"],
            current_grant_revision=executor["grant_revision"],
            caller_subject_id=executor["subject_id"],
            caller_profile_id=executor["profile_id"],
            requested_purpose="unknown_purpose",
            **trusted_share_context(),
        )
        self.assertFalse(future_bad_purpose_ok)
        self.assertEqual(future_bad_purpose_reason, "purpose_mismatch")
        future_obs_ok, future_obs_reason = check_surface_access(
            "future_agent_context",
            msg_rec,
            observer,
            now_ts=now_ok,
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
            requested_purpose=observer["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(future_obs_ok)
        self.assertEqual(future_obs_reason, "llm_use_denied")
        status_owner_future_ok, status_owner_future_reason = check_surface_access(
            "future_agent_context",
            tool_rec,
            {**owner, "allowed_actions": ["tool_name_status"]},
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=owner["subject_id"],
            caller_profile_id=owner["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(status_owner_future_ok)
        self.assertEqual(status_owner_future_reason, "read_action_denied")

        # Rephrase/forward/export enforce permissions and preserve restrictions against stripping.
        paraphrased = transform_or_forward(
            compacted,
            new_text="Paraphrased summary of review",
            grant=observer,
            action="paraphrase",
            requested_restrictions=[],
        )
        self.assertTrue(paraphrased["ok"])
        self.assertEqual(paraphrased["restrictions"], compacted["restrictions"])
        self.assertEqual(paraphrased["provenance"], compacted["provenance"])

        # LLM-based paraphrase requires use_in_llm in addition to read_summary.
        llm_para_obs = transform_or_forward(
            compacted,
            new_text="LLM paraphrase",
            grant=observer,
            action="paraphrase",
            uses_llm=True,
        )
        self.assertFalse(llm_para_obs["ok"])
        self.assertEqual(llm_para_obs["error"], "llm_use_denied")
        llm_para_exec = transform_or_forward(
            compacted,
            new_text="LLM paraphrase",
            grant=executor,
            action="paraphrase",
            uses_llm=True,
        )
        self.assertFalse(llm_para_exec["ok"])
        self.assertEqual(llm_para_exec["error"], "read_summary_denied")
        llm_para_owner = transform_or_forward(
            compacted,
            new_text="LLM paraphrase",
            grant=owner,
            action="paraphrase",
            uses_llm=True,
        )
        self.assertTrue(llm_para_owner["ok"])
        self.assertEqual(llm_para_owner["restrictions"], compacted["restrictions"])

        fwd_obs = transform_or_forward(
            compacted, new_text="fwd", grant=observer, action="forward"
        )
        self.assertFalse(fwd_obs["ok"])
        self.assertEqual(fwd_obs["error"], "forward_denied")

        fwd_owner = transform_or_forward(
            compacted, new_text="fwd", grant=owner, action="forward"
        )
        self.assertFalse(fwd_owner["ok"])
        self.assertEqual(fwd_owner["error"], "restriction_no_forward")
        forwardable_compacted = {
            **compacted,
            "restrictions": ["cite_source_ref", "no_replay"],
        }
        fwd_owner_ok = transform_or_forward(
            forwardable_compacted,
            new_text="fwd-allowed",
            grant=owner,
            action="forward",
            requested_restrictions=[],
        )
        self.assertTrue(fwd_owner_ok["ok"])
        self.assertEqual(fwd_owner_ok["restrictions"], forwardable_compacted["restrictions"])
        self.assertEqual(fwd_owner_ok["provenance"], forwardable_compacted["provenance"])

        exp_obs = transform_or_forward(
            compacted, new_text="exp", grant=observer, action="export"
        )
        self.assertFalse(exp_obs["ok"])
        self.assertEqual(exp_obs["error"], "export_denied")

        no_export_compacted = {
            **compacted,
            "restrictions": [*compacted["restrictions"], "no_export"],
        }
        exp_owner_blocked = transform_or_forward(
            no_export_compacted, new_text="exp", grant=owner, action="export"
        )
        self.assertFalse(exp_owner_blocked["ok"])
        self.assertEqual(exp_owner_blocked["error"], "restriction_no_export")

        exp_owner_ok = transform_or_forward(
            compacted, new_text="exp", grant=owner, action="export"
        )
        self.assertTrue(exp_owner_ok["ok"])
        self.assertEqual(exp_owner_ok["restrictions"], compacted["restrictions"])

        # no_llm restriction blocks model-mediated paraphrase/export even when use_in_llm is granted.
        no_llm_compacted = {
            **compacted,
            "restrictions": sorted(set([*compacted["restrictions"], "no_llm"])),
        }
        llm_para_no_llm_owner = transform_or_forward(
            no_llm_compacted,
            new_text="LLM paraphrase must be denied by no_llm",
            grant=owner,
            action="paraphrase",
            uses_llm=True,
        )
        llm_export_no_llm_owner = transform_or_forward(
            no_llm_compacted,
            new_text="LLM export must be denied by no_llm",
            grant=owner,
            action="export",
            uses_llm=True,
        )
        deterministic_para_no_llm = transform_or_forward(
            no_llm_compacted,
            new_text="Deterministic paraphrase",
            grant=owner,
            action="paraphrase",
            uses_llm=False,
        )
        self.assertFalse(llm_para_no_llm_owner["ok"])
        self.assertEqual(llm_para_no_llm_owner["error"], "restriction_no_llm")
        self.assertFalse(llm_export_no_llm_owner["ok"])
        self.assertEqual(llm_export_no_llm_owner["error"], "restriction_no_llm")
        self.assertTrue(deterministic_para_no_llm["ok"])
        self.assertIn("no_llm", deterministic_para_no_llm["restrictions"])

        refetch_obs = transform_or_forward(
            compacted,
            new_text="refetched",
            grant=observer,
            action="refetch",
            requested_restrictions=["audit_required"],
        )
        self.assertTrue(refetch_obs["ok"])
        self.assertTrue(set(compacted["restrictions"]).issubset(refetch_obs["restrictions"]))
        self.assertIn("audit_required", refetch_obs["restrictions"])

        refetch_denied = transform_or_forward(
            compacted,
            new_text="refetched",
            grant={**observer, "allowed_actions": ["tool_name_status"]},
            action="refetch",
        )
        self.assertFalse(refetch_denied["ok"])
        self.assertEqual(refetch_denied["error"], "refetch_denied")

    def test_cursor_revocation_aba_offline_n_minus_1_and_restore(self) -> None:
        ctx = load_json("sharing_context.json")
        snap = ctx["grants"]["snapshot"]
        obs = ctx["grants"]["observer"]
        obs_live = ctx["grants"]["observer_live"]
        rev_case = ctx["revocation_and_lifecycle"]["mid_stream_revoke"]
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")
        pending = [
            {
                "seq": 22,
                "ts": "2026-12-22T15:10:00Z",
                "record_id": "live-secret",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": None,
                "contains_secret": True,
                "memory_tier": None,
                "summary_text": "SYNTH_TOKEN_LIVE_HIDDEN",
                "restrictions": ["owner_only"],
            },
            {
                "seq": 23,
                "ts": "2026-12-22T15:12:00Z",
                "record_id": "live-t2",
                "kind": "memory",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": None,
                "contains_secret": False,
                "memory_tier": "T2_PROPOSED",
                "summary_text": "Unconfirmed live hypothesis",
                "restrictions": ["quarantined_no_prompt"],
            },
            {
                "seq": 24,
                "ts": "2026-12-22T15:15:00Z",
                "record_id": "live-ok-24",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Allowed live result",
                "restrictions": ["cite_source_ref"],
            },
        ]
        main_registry = trusted_cursor_registry(ctx)
        transition_registry = CursorPositionRegistry()

        # Modes table matches grants and enforces default snapshot semantics.
        modes = ctx["modes"]
        self.assertEqual(
            set(modes.keys()),
            {"static_sanitized_snapshot", "pinned_version_ref", "live_grant"},
        )
        self.assertEqual(
            [k for k, v in modes.items() if v["default"]],
            ["static_sanitized_snapshot"],
        )
        self.assertFalse(modes["static_sanitized_snapshot"]["retractable_after_export"])
        self.assertFalse(modes["static_sanitized_snapshot"]["rechecks_each_read"])
        self.assertFalse(modes["static_sanitized_snapshot"]["allows_future_events"])
        self.assertTrue(modes["pinned_version_ref"]["retractable_after_export"])
        self.assertTrue(modes["pinned_version_ref"]["rechecks_each_read"])
        self.assertFalse(modes["pinned_version_ref"]["allows_future_events"])
        self.assertTrue(modes["live_grant"]["retractable_after_export"])
        self.assertTrue(modes["live_grant"]["rechecks_each_read"])
        self.assertTrue(modes["live_grant"]["allows_future_events"])
        self.assertEqual(snap["mode"], "static_sanitized_snapshot")
        self.assertEqual(obs["mode"], "pinned_version_ref")
        self.assertEqual(obs_live["mode"], "live_grant")
        self.assertNotIn("last_seq", rev_case["cursor_after_batch_1"])
        self.assertEqual(
            rev_case["trusted_server_cursor_position_after_batch_1"]["last_seq"],
            21,
        )

        # Snapshot -> live transition requires separate snapshot grant, matching session_revision, and new cursor.
        trans = ctx["revocation_and_lifecycle"]["snapshot_to_live_transition"]
        self.assertTrue(trans["requires_separate_grant"])
        self.assertTrue(trans["requires_new_cursor"])
        self.assertEqual(snap["scope_id"], trans["snapshot_scope_id"])
        self.assertEqual(snap["session_revision"], trans["snapshot_session_revision"])
        self.assertEqual(snap["grant_revision"], trans["snapshot_grant_revision"])
        self.assertEqual(obs_live["scope_id"], trans["live_scope_id"])
        self.assertEqual(obs_live["session_revision"], trans["live_session_revision"])
        self.assertEqual(obs_live["grant_revision"], trans["live_grant_revision"])
        bad_mode = transition_snapshot_to_live(
            obs,
            new_grant=obs_live,
            cursor_registry=transition_registry,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            now_ts=now_ok,
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertFalse(bad_mode["ok"])
        self.assertEqual(bad_mode["reason"], "invalid_snapshot_grant")
        bad_same = transition_snapshot_to_live(
            snap,
            new_grant=snap,
            cursor_registry=transition_registry,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            now_ts=now_ok,
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertFalse(bad_same["ok"])
        bad_aud = transition_snapshot_to_live(
            snap,
            new_grant={**obs_live, "audience_digest": "aud-expanded"},
            cursor_registry=transition_registry,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            now_ts=now_ok,
            new_preview_confirmed=False,
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertFalse(bad_aud["ok"])
        self.assertEqual(bad_aud["reason"], "audience_change_requires_preview")

        # transition_snapshot_to_live rejects missing/expired TTL, missing live_from_ts, missing restrictions, identity mismatch, stale rev, and start_seq mismatch.
        no_now_tr = transition_snapshot_to_live(
            snap,
            new_grant=obs_live,
            cursor_registry=transition_registry,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertFalse(no_now_tr["ok"])
        self.assertEqual(no_now_tr["error_code"], -32001)
        self.assertEqual(no_now_tr["reason"], "missing_now_ts")
        for bad_snap, bad_live, expected_reason in (
            (
                {k: v for k, v in snap.items() if k != "expires_at"},
                obs_live,
                "snapshot_expiry_missing_or_invalid",
            ),
            (
                {**snap, "expires_at": "2026-12-22T15:00:00Z"},
                obs_live,
                "snapshot_expired",
            ),
            (
                snap,
                {k: v for k, v in obs_live.items() if k != "expires_at"},
                "live_expiry_missing_or_invalid",
            ),
            (
                snap,
                {**obs_live, "expires_at": "2026-12-22T15:00:00Z"},
                "live_grant_expired",
            ),
            (
                snap,
                {k: v for k, v in obs_live.items() if k != "live_from_ts"},
                "missing_live_from_ts",
            ),
            (
                snap,
                {**obs_live, "live_from_ts": obs_live["expires_at"]},
                "invalid_live_window",
            ),
            (
                {**snap, "supports_mandatory_restrictions": False},
                obs_live,
                "mandatory_restriction_unsupported",
            ),
            (
                snap,
                {**obs_live, "supports_mandatory_restrictions": False},
                "mandatory_restriction_unsupported",
            ),
            (
                snap,
                {**obs_live, "owner_subject_id": "other-owner"},
                "audience_identity_mismatch",
            ),
            (
                snap,
                {**obs_live, "owner_profile_id": "other-prof"},
                "audience_identity_mismatch",
            ),
            (
                snap,
                {**obs_live, "subject_id": "other-user"},
                "audience_identity_mismatch",
            ),
            (
                snap,
                {**obs_live, "profile_id": "other-profile"},
                "audience_identity_mismatch",
            ),
            (snap, {**obs_live, "start_seq": 19}, "start_seq_mismatch"),
            (
                snap,
                {k: v for k, v in obs_live.items() if k != "start_seq"},
                "start_seq_mismatch",
            ),
            (snap, {**obs_live, "session_revision": 2}, "stale_session_revision"),
            ({**snap, "session_revision": 2}, obs_live, "stale_session_revision"),
            (snap, {**obs_live, "grant_revision": 0}, "invalid_grant_revision"),
        ):
            bad_tr = transition_snapshot_to_live(
                bad_snap,
                new_grant=bad_live,
                cursor_registry=transition_registry,
                switch_seq=trans["snapshot_seq_0"],
                current_audience_digest=obs_live["audience_digest"],
                current_session_revision=1,
                current_snapshot_grant_revision=trans["snapshot_grant_revision"],
                now_ts=now_ok,
                new_preview_confirmed=True,
                requested_purpose=bad_live.get("purpose", obs_live["purpose"]),
                **trusted_authority_context(),
            )
            self.assertFalse(bad_tr["ok"], expected_reason)
            self.assertEqual(bad_tr["reason"], expected_reason)

        switched = transition_snapshot_to_live(
            snap,
            new_grant=obs_live,
            cursor_registry=transition_registry,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            now_ts=now_ok,
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertTrue(switched["ok"])
        self.assertEqual(switched["cursor"]["viewer_seq"], 0)
        self.assertNotIn("last_seq", switched["cursor"])
        bad_start_switch = transition_snapshot_to_live(
            snap,
            new_grant={**obs_live, "start_seq": 0},
            cursor_registry=transition_registry,
            switch_seq=0,
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            current_snapshot_grant_revision=trans["snapshot_grant_revision"],
            now_ts=now_ok,
            requested_purpose=obs_live["purpose"],
            **trusted_authority_context(),
        )
        self.assertFalse(bad_start_switch["ok"])
        self.assertEqual(bad_start_switch["reason"], "start_seq_mismatch")
        # Old snapshot grant cannot poll live stream.
        old_snap_poll = poll_with_cursor(
            switched["cursor"],
            cursor_registry=transition_registry,
            active_grant=snap,
            current_session_revision=snap["session_revision"],
            current_grant_revision=snap["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=snap["subject_id"],
            caller_profile_id=snap["profile_id"],
            requested_purpose=snap["purpose"],
        )
        self.assertFalse(old_snap_poll["ok"])
        self.assertEqual(old_snap_poll["error_code"], -32001)

        # Bare or mixed since_seq is rejected on shared/filtered streams even with scope_id.
        for bad_seq_cursor in (
            {"since_seq": 0},
            {"since_seq": 20},
            {**rev_case["cursor_after_batch_1"], "since_seq": 0},
            {**rev_case["cursor_after_batch_1"], "since_seq": 20},
        ):
            bare_poll = poll_with_cursor(
                bad_seq_cursor,
                cursor_registry=main_registry,
                active_grant=obs_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(bare_poll["ok"])
            self.assertEqual(bare_poll["error_code"], -32001)

        # Forged/missing opaque_cursor and last_seq < start_seq (historical leak) fail closed.
        pending_with_hist = [
            {
                "seq": 15,
                "ts": "2026-12-22T11:00:00Z",
                "record_id": "hist-15",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Historical event must not replay via live cursor",
                "restrictions": [],
            },
            *pending,
        ]
        self.assertFalse(
            validate_internal_cursor_position({"last_seq": 19, "viewer_seq": 0}, start_seq=20)
        )
        self.assertTrue(
            validate_internal_cursor_position({"last_seq": 20, "viewer_seq": 0}, start_seq=20)
        )
        bad_internal_zero = {
            **rev_case["cursor_after_batch_1"],
            "last_seq": 0,
            "viewer_seq": 0,
            "opaque_cursor": "cur-share-88-obs-live-s1-g1-0",
        }
        bad_internal_19 = {**bad_internal_zero, "last_seq": 19}
        for bad_cur, trusted_internal in (
            ({**rev_case["cursor_after_batch_1"], "opaque_cursor": "cur-forged"}, None),
            (
                {k: v for k, v in rev_case["cursor_after_batch_1"].items() if k != "opaque_cursor"},
                None,
            ),
            (bad_internal_zero, bad_internal_zero),
            (bad_internal_19, bad_internal_19),
        ):
            case_registry = trusted_cursor_registry(ctx)
            if trusted_internal is not None:
                case_registry.seed_trusted_position(trusted_internal)
            bad_cur_poll = poll_with_cursor(
                bad_cur,
                cursor_registry=case_registry,
                active_grant=obs_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending_with_hist,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(bad_cur_poll["ok"], str(bad_cur))
            self.assertEqual(bad_cur_poll["error_code"], -32001)
            self.assertEqual(bad_cur_poll["events"], [])

        # live_grant with allow_live_tail=False cannot poll live tail.
        no_tail_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "allow_live_tail": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(no_tail_poll["ok"])
        self.assertEqual(no_tail_poll["error_code"], -32001)

        # Valid live poll filters out secret + T2_PROPOSED without exposing raw seq/next_seq gap.
        before = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(before["ok"])
        self.assertEqual(len(before["events"]), 1)
        self.assertEqual(before["events"][0]["record_id"], "live-ok-24")
        expected_vseq = rev_case["cursor_after_batch_1"]["viewer_seq"] + 1
        self.assertEqual(before["events"][0]["viewer_seq"], expected_vseq)
        self.assertNotIn("seq", before["events"][0])
        self.assertNotIn("next_seq", before)
        self.assertNotIn("hidden_count", before)
        mapped_dto = project_scoped_to_v090_poll_dto(before)
        self.assertEqual(
            set(mapped_dto["events"][0].keys()),
            {"seq", "timestamp_ms", "event"},
        )
        self.assertEqual(mapped_dto["events"][0]["seq"], expected_vseq)
        self.assertEqual(
            mapped_dto["events"][0]["timestamp_ms"],
            int(parse_iso_utc("2026-12-22T15:15:00Z").timestamp() * 1000),
        )
        self.assertEqual(mapped_dto["next_seq"], expected_vseq)
        self.assertNotIn("seq", mapped_dto["events"][0]["event"])
        self.assertNotIn("payload", mapped_dto["events"][0])
        self.assertEqual(mapped_dto["opaque_cursor"], before["next_cursor"]["opaque_cursor"])
        # Client-supplied last_seq cannot rewind/replace the server-side position bound to opaque_cursor.
        pending_with_visible_21 = [
            {
                "seq": 21,
                "ts": "2026-12-22T15:05:00Z",
                "record_id": "live-visible-21",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Visible event already covered by trusted position",
                "restrictions": [],
            },
            *pending,
        ]
        tampered_poll = poll_with_cursor(
            {**rev_case["cursor_after_batch_1"], "last_seq": 20},
            cursor_registry=trusted_cursor_registry(ctx),
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending_with_visible_21,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(tampered_poll["ok"])
        self.assertEqual(
            [ev["record_id"] for ev in tampered_poll["events"]],
            ["live-ok-24"],
        )
        self.assertEqual(tampered_poll["events"][0]["viewer_seq"], expected_vseq)
        self.assertNotIn("last_seq", json.dumps(tampered_poll))
        # Unmodified N-1 client ignores opaque_cursor and sends mapped_dto["next_seq"] as since_seq -> -32001.
        n1_page2 = poll_with_cursor(
            {"since_seq": mapped_dto["next_seq"]},
            cursor_registry=main_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(n1_page2["ok"])
        self.assertEqual(n1_page2["error_code"], -32001)
        self.assertEqual(n1_page2["events"], [])

        # Active grant expiry and missing/None expires_at or live_from_ts block poll immediately.
        expired_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=parse_iso_utc("2026-12-22T23:59:59Z"),
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(expired_poll["ok"])
        self.assertEqual(expired_poll["error_code"], -32001)
        for bad_live_poll_grant in (
            {k: v for k, v in obs_live.items() if k != "expires_at"},
            {**obs_live, "expires_at": None},
            {k: v for k, v in obs_live.items() if k != "live_from_ts"},
            {**obs_live, "live_from_ts": None},
        ):
            miss_poll = poll_with_cursor(
                rev_case["cursor_after_batch_1"],
                cursor_registry=main_registry,
                active_grant=bad_live_poll_grant,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(miss_poll["ok"])
            self.assertEqual(miss_poll["error_code"], -32001)
            self.assertEqual(miss_poll["events"], [])

        # Grant or session revision mismatch blocks poll even when cursor matches current revisions.
        for bad_rev_grant, cur_sess, cur_grant in (
            ({**obs_live, "session_revision": 1}, 2, 1),
            ({**obs_live, "grant_revision": 1}, 1, 2),
        ):
            rev_mismatch_poll = poll_with_cursor(
                rev_case["cursor_after_batch_1"],
                cursor_registry=main_registry,
                active_grant=bad_rev_grant,
                current_session_revision=cur_sess,
                current_grant_revision=cur_grant,
                pending_events=pending,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(rev_mismatch_poll["ok"])
            self.assertEqual(rev_mismatch_poll["error_code"], -32001)

        # Individual grant revoke bumps ONLY grant_revision, leaves session_revision and other grants intact.
        after_revoke = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "revoked": True},
            current_session_revision=rev_case["session_revision_unchanged"],
            current_grant_revision=rev_case["revoked_at_grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(after_revoke["ok"])
        self.assertEqual(after_revoke["error_code"], rev_case["expected_error_code"])
        self.assertEqual(after_revoke["events"], [])
        self.assertNotIn("hidden_count", after_revoke)
        self.assertFalse(rev_case["other_grants_affected"])
        self.assertFalse(rev_case["other_recipients_affected"])
        self.assertFalse(rev_case["already_received_copy_retractable"])
        self.assertFalse(rev_case["remotely_delivered_bytes_retractable"])
        self.assertTrue(rev_case["future_agent_context_closed"])

        # Even without revoked flag, old grant/cursor fails when grant_revision bumped.
        stale_grant_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=rev_case["session_revision_unchanged"],
            current_grant_revision=rev_case["revoked_at_grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(stale_grant_poll["ok"])
        self.assertEqual(stale_grant_poll["error_code"], -32001)

        rec = ctx["sample_log"][1]
        for surface in rev_case["closed_surfaces"]:
            surf_ok, surf_reason = check_surface_access(
                surface,
                rec,
                {**obs_live, "revoked": True},
                now_ts=now_ok,
                current_session_revision=rev_case["session_revision_unchanged"],
                current_grant_revision=rev_case["revoked_at_grant_revision"],
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(surf_ok, surface)
            self.assertEqual(surf_reason, "grant_revoked")

        # Another recipient's separate grant remains valid after individual revoke of obs_live.
        other_grant = {
            **obs,
            "subject_id": "user-reviewer-2",
            "profile_id": "prof-c",
            "scope_id": "share-88-other",
            "session_revision": rev_case["session_revision_unchanged"],
            "grant_revision": 1,
        }
        other_ok, other_reason = evaluate_share_access(
            rec,
            other_grant,
            now_ts=now_ok,
            current_session_revision=rev_case["session_revision_unchanged"],
            current_grant_revision=other_grant["grant_revision"],
            caller_subject_id=other_grant["subject_id"],
            caller_profile_id=other_grant["profile_id"],
            **trusted_share_context(),
        )
        self.assertTrue(other_ok, other_reason)

        # Source permission change bumps session_revision and invalidates old grants despite unchanged grant_revision.
        perm_chg = ctx["revocation_and_lifecycle"]["session_permission_change"]
        self.assertTrue(perm_chg["invalidates_old_links_and_grants"])
        self.assertFalse(perm_chg["remotely_delivered_bytes_retractable"])
        for old_g in (obs, other_grant):
            chg_ok, chg_reason = evaluate_share_access(
                rec,
                old_g,
                now_ts=now_ok,
                current_session_revision=perm_chg["updated_session_revision"],
                current_grant_revision=perm_chg["grant_revision_unchanged"],
                caller_subject_id=old_g["subject_id"],
                caller_profile_id=old_g["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(chg_ok)
            self.assertEqual(chg_reason, "stale_session_revision")

        # Deleting active share/session cancels grant & subscription; exported/remote bytes non-retractable.
        del_case = ctx["revocation_and_lifecycle"]["delete_active_share_or_session"]
        self.assertTrue(del_case["cancels_grant"])
        self.assertTrue(del_case["cancels_subscription"])
        self.assertTrue(del_case["bumps_session_revision_on_session_delete"])
        self.assertTrue(del_case["invalidates_all_session_grants"])
        self.assertFalse(del_case["already_exported_copy_retractable"])
        self.assertFalse(del_case["remotely_delivered_bytes_retractable"])
        self.assertFalse(del_case["expands_privileges"])
        self.assertFalse(del_case["erases_revocation_audit"])
        del_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "deleted": True},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(del_poll["ok"])
        self.assertEqual(del_poll["error_code"], del_case["expected_error_code"])
        del_ref_ok, del_ref_reason = evaluate_share_access(
            rec,
            {**obs, "deleted": True},
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(del_ref_ok)
        self.assertEqual(del_ref_reason, "grant_deleted")

        # Project move A -> B -> A bumps session_revision 1 -> 2 -> 3; updated grant r3 rejects old cursor s1-g1, accepts fresh s3-g1.
        aba = ctx["revocation_and_lifecycle"]["project_move_aba"]
        self.assertFalse(aba["remotely_delivered_bytes_retractable"])
        aba_grant_r3 = {
            **obs_live,
            "session_revision": aba["returned_session_revision"],
            "grant_revision": aba["grant_revision_unchanged"],
            "revoked": False,
        }
        old_aba_cursor = {
            **rev_case["cursor_after_batch_1"],
            "session_revision": aba["old_cursor_session_revision"],
            "grant_revision": aba["grant_revision_unchanged"],
            "opaque_cursor": "cur-share-88-obs-live-s1-g1-1",
        }
        aba_poll = poll_with_cursor(
            old_aba_cursor,
            cursor_registry=main_registry,
            active_grant=aba_grant_r3,
            current_session_revision=aba["returned_session_revision"],
            current_grant_revision=aba["grant_revision_unchanged"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=aba_grant_r3["subject_id"],
            caller_profile_id=aba_grant_r3["profile_id"],
            requested_purpose=aba_grant_r3["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(aba_poll["ok"])
        self.assertEqual(aba_poll["error_code"], aba["expected_error_code"])
        fresh_aba_cursor = {
            "profile_id": aba_grant_r3["profile_id"],
            "subject_id": aba_grant_r3["subject_id"],
            "scope_id": aba_grant_r3["scope_id"],
            "purpose": aba_grant_r3["purpose"],
            "session_revision": aba["returned_session_revision"],
            "grant_revision": aba["grant_revision_unchanged"],
            "viewer_seq": 0,
            "opaque_cursor": "cur-share-88-obs-live-s3-g1-0",
        }
        aba_registry = trusted_cursor_registry(ctx)
        aba_registry.seed_trusted_position(
            {**fresh_aba_cursor, "last_seq": aba_grant_r3["start_seq"]}
        )
        aba_fresh_poll = poll_with_cursor(
            fresh_aba_cursor,
            cursor_registry=aba_registry,
            active_grant=aba_grant_r3,
            current_session_revision=aba["returned_session_revision"],
            current_grant_revision=aba["grant_revision_unchanged"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=aba_grant_r3["subject_id"],
            caller_profile_id=aba_grant_r3["profile_id"],
            requested_purpose=aba_grant_r3["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(aba_fresh_poll["ok"])
        self.assertEqual(len(aba_fresh_poll["events"]), 1)

        # Wrong profile, subject, or scope_id must fail closed.
        for field in ("profile_id", "subject_id", "scope_id"):
            bad_cursor = {**rev_case["cursor_after_batch_1"], field: "intruder"}
            res = poll_with_cursor(
                bad_cursor,
                cursor_registry=main_registry,
                active_grant={**obs_live, "revoked": False},
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(res["ok"], field)
            self.assertEqual(res["error_code"], -32001)

        # Owner offline fails closed for both live_grant and pinned_version_ref.
        offline_live_cfg = ctx["revocation_and_lifecycle"]["owner_offline_live_grant"]
        offline_pin_cfg = ctx["revocation_and_lifecycle"]["owner_offline_pinned_ref"]
        offline_live_ok, offline_live_reason = evaluate_share_access(
            rec,
            obs_live,
            now_ts=now_ok,
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            **trusted_share_context(owner_reachable=offline_live_cfg["owner_reachable"]),
        )
        offline_pin_ok, offline_pin_reason = evaluate_share_access(
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=obs["session_revision"],
            current_grant_revision=obs["grant_revision"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(owner_reachable=offline_pin_cfg["owner_reachable"]),
        )
        self.assertEqual(offline_live_ok, offline_live_cfg["expected_allowed"])
        self.assertEqual(offline_live_reason, offline_live_cfg["expected_reason"])
        self.assertEqual(offline_pin_ok, offline_pin_cfg["expected_allowed"])
        self.assertEqual(offline_pin_reason, offline_pin_cfg["expected_reason"])

        n1_cfg = ctx["revocation_and_lifecycle"]["n_minus_1_missing_restriction"]
        n1_ok, n1_reason = evaluate_share_access(
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(
                client_supports_restrictions=n1_cfg["client_supports_mandatory_restrictions"]
            ),
        )
        self.assertEqual(n1_ok, n1_cfg["expected_allowed"])
        self.assertEqual(n1_reason, n1_cfg["expected_reason"])

        # Grant-level supports_mandatory_restrictions fails closed when false or omitted.
        obs_no_flag = {k: v for k, v in obs.items() if k != "supports_mandatory_restrictions"}
        obs_live_no_flag = {
            k: v for k, v in obs_live.items() if k != "supports_mandatory_restrictions"
        }
        for bad_grant in ({**obs, "supports_mandatory_restrictions": False}, obs_no_flag):
            bad_ok, bad_reason = evaluate_share_access(
                rec,
                bad_grant,
                now_ts=now_ok,
                current_session_revision=1,
                current_grant_revision=1,
                caller_subject_id=bad_grant["subject_id"],
                caller_profile_id=bad_grant["profile_id"],
                **trusted_share_context(),
            )
            self.assertFalse(bad_ok)
            self.assertEqual(bad_reason, n1_cfg["expected_reason"])
        for bad_live in ({**obs_live, "supports_mandatory_restrictions": False}, obs_live_no_flag):
            bad_poll = poll_with_cursor(
                rev_case["cursor_after_batch_1"],
                cursor_registry=main_registry,
                active_grant=bad_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertFalse(bad_poll["ok"])
            self.assertEqual(bad_poll["error_code"], -32001)

        restore = ctx["revocation_and_lifecycle"]["backup_restore_after_revoke"]
        res_ok, res_reason = evaluate_share_access(
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            revoked_in_epoch=restore["grant_revoked_in_epoch"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(
                current_revocation_epoch=restore["current_revocation_epoch"]
            ),
        )
        self.assertFalse(res_ok)
        self.assertEqual(res_reason, "revocation_survives_restore")
        self.assertLess(
            restore["inconsistent_lower_current_epoch"],
            restore["grant_revoked_in_epoch"],
        )
        stale_epoch_res_ok, stale_epoch_res_reason = evaluate_share_access(
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            revoked_in_epoch=restore["grant_revoked_in_epoch"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(
                current_revocation_epoch=restore["inconsistent_lower_current_epoch"]
            ),
        )
        self.assertFalse(stale_epoch_res_ok)
        self.assertEqual(stale_epoch_res_reason, "revocation_survives_restore")

        # Re-login rechecks revocation_epoch and keeps revoked grant closed.
        relogin = ctx["revocation_and_lifecycle"]["relogin_after_revoke"]
        relogin_ok, relogin_reason = check_surface_access(
            "history",
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            revoked_in_epoch=relogin["grant_revoked_in_epoch"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(
                current_revocation_epoch=relogin["current_revocation_epoch"]
            ),
        )
        self.assertFalse(relogin_ok)
        self.assertEqual(relogin_reason, relogin["expected_reason"])

        ambient_cases = ctx["revocation_and_lifecycle"]["ambient_access_denied"]
        self.assertEqual(
            {item["basis"] for item in ambient_cases},
            {"node_trust_only", "https_tofu_only", "shared_project_only"},
        )
        for amb_case in ambient_cases:
            amb_ok, amb_reason = evaluate_share_access(
                rec,
                obs,
                now_ts=now_ok,
                current_session_revision=1,
                current_grant_revision=1,
                ambient_only=True,
                caller_subject_id=obs["subject_id"],
                caller_profile_id=obs["profile_id"],
                **trusted_share_context(),
            )
            self.assertEqual(amb_ok, amb_case["expected_allowed"], amb_case["basis"])
            self.assertEqual(amb_reason, "ambient_access_denied")

        # evaluate_share_access enforces caller (subject_id, profile_id), purpose, and parent grant chain revocation.
        valid_id_ok, _ = evaluate_share_access(
            rec,
            {**obs, "parent_grant_ids": ["root-grant-1"]},
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            requested_purpose=obs["purpose"],
            revoked_grant_ids={"other-grant"},
            **trusted_share_context(),
        )
        self.assertTrue(valid_id_ok)
        for bad_kwargs, expected_reason in (
            ({}, "missing_caller_identity"),
            ({"caller_subject_id": obs["subject_id"]}, "missing_caller_identity"),
            (
                {"caller_subject_id": "intruder", "caller_profile_id": obs["profile_id"]},
                "wrong_caller_subject",
            ),
            (
                {"caller_subject_id": obs["subject_id"], "caller_profile_id": "intruder-prof"},
                "wrong_caller_profile",
            ),
            (
                {
                    "caller_subject_id": obs["subject_id"],
                    "caller_profile_id": obs["profile_id"],
                    "requested_purpose": "wrong_purpose",
                },
                "purpose_mismatch",
            ),
            (
                {
                    "caller_subject_id": obs["subject_id"],
                    "caller_profile_id": obs["profile_id"],
                    "revoked_grant_ids": {"root-grant-1"},
                },
                "parent_grant_revoked",
            ),
            (
                {
                    "caller_subject_id": obs["subject_id"],
                    "caller_profile_id": obs["profile_id"],
                    "revoked_grant_ids": {obs["scope_id"]},
                },
                "grant_revoked",
            ),
        ):
            chk_ok, chk_reason = evaluate_share_access(
                rec,
                {**obs, "parent_grant_ids": ["root-grant-1"]},
                now_ts=now_ok,
                current_session_revision=1,
                current_grant_revision=1,
                **bad_kwargs,
                **trusted_share_context(),
            )
            self.assertFalse(chk_ok, expected_reason)
            self.assertEqual(chk_reason, expected_reason)
        parent_flag_ok, parent_flag_reason = evaluate_share_access(
            rec,
            {**obs, "parent_revoked": True},
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
            **trusted_share_context(),
        )
        self.assertFalse(parent_flag_ok)
        self.assertEqual(parent_flag_reason, "parent_grant_revoked")
        parent_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant={**obs_live, "parent_grant_ids": ["root-live-1"]},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            revoked_grant_ids={"root-live-1"},
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertFalse(parent_poll["ok"])
        self.assertEqual(parent_poll["error_code"], -32001)
        purpose_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            cursor_registry=main_registry,
            active_grant=obs_live,
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose="wrong_purpose",
            **trusted_share_context(),
        )
        self.assertFalse(purpose_poll["ok"])
        self.assertEqual(purpose_poll["error_code"], -32001)

        # All 6 UI preview actions match docs/architecture/context-sharing.md §6.
        context_md = CONTEXT_DOC.read_text(encoding="utf-8")
        expected_ui_actions = {
            "preview_as_recipient": "share.preview",
            "list_active_grants": "share.list_active",
            "issue_static_snapshot": "share.issue_snapshot",
            "issue_pinned_version_ref": "share.issue_pinned_ref",
            "issue_live_grant": "share.issue_live_grant",
            "revoke_share_grant": "share.revoke",
        }
        ui_rows = ctx["ui_preview_actions"]
        self.assertEqual(len(ui_rows), 6)
        self.assertEqual({row["action"]: row["rpc"] for row in ui_rows}, expected_ui_actions)
        for row in ui_rows:
            self.assertEqual(row["status"], "proposed")
            self.assertIn(row["gap_issue"], {"#35", "#35/#39"})
            self.assertIn(f"`{row['rpc']}`", context_md)

    def test_poll_requires_authenticated_principal_and_rejects_foreign_cursor(self) -> None:
        ctx = load_json("sharing_context.json")
        obs_live = ctx["grants"]["observer_live"]
        rev_case = ctx["revocation_and_lifecycle"]["mid_stream_revoke"]
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")
        pending = [
            {
                "seq": 24,
                "ts": "2026-12-22T15:15:00Z",
                "record_id": "live-ok-24",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Allowed live result",
                "restrictions": ["cite_source_ref"],
            }
        ]
        cursor = rev_case["cursor_after_batch_1"]
        registry = trusted_cursor_registry(ctx)
        live_grant = {**obs_live, "revoked": False}
        common = {
            "cursor_registry": registry,
            "active_grant": live_grant,
            "current_session_revision": obs_live["session_revision"],
            "current_grant_revision": obs_live["grant_revision"],
            "pending_events": pending,
            "now_ts": now_ok,
            **trusted_share_context(),
        }
        positive = poll_with_cursor(
            cursor,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **common,
        )
        self.assertTrue(positive["ok"])
        self.assertEqual([ev["record_id"] for ev in positive["events"]], ["live-ok-24"])
        self.assertEqual(positive["events"][0]["viewer_seq"], 2)
        self.assertEqual(positive["next_cursor"]["viewer_seq"], 2)
        self.assertEqual(positive["next_cursor"]["purpose"], obs_live["purpose"])
        self.assertNotIn("last_seq", positive["next_cursor"])
        self.assertNotIn("last_seq", json.dumps(positive))
        self.assertNotIn("seq", positive["events"][0])
        self.assertNotIn("next_seq", positive)

        default_denied = poll_with_cursor(
            cursor,
            cursor_registry=registry,
            active_grant=live_grant,
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
        )
        self.assertEqual(default_denied, {"ok": False, "error_code": -32001, "events": []})

        # Missing/undefined or mismatched independently authenticated subject/profile yields no data or position.
        for bad_subject, bad_profile in (
            (None, obs_live["profile_id"]),
            (obs_live["subject_id"], None),
            ("", obs_live["profile_id"]),
            (obs_live["subject_id"], ""),
            ("intruder", obs_live["profile_id"]),
            (obs_live["subject_id"], "intruder-prof"),
        ):
            denied = poll_with_cursor(
                cursor,
                caller_subject_id=bad_subject,
                caller_profile_id=bad_profile,
                requested_purpose=obs_live["purpose"],
                **common,
            )
            self.assertEqual(denied, {"ok": False, "error_code": -32001, "events": []})
            for forbidden in ("next_cursor", "viewer_seq", "hidden_count", "position"):
                self.assertNotIn(forbidden, denied)

        for bad_purpose in (None, "", "wrong_purpose"):
            denied_purpose = poll_with_cursor(
                cursor,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=bad_purpose,
                **common,
            )
            self.assertEqual(denied_purpose, {"ok": False, "error_code": -32001, "events": []})

        # Foreign active cursor tied to another recipient/grant cannot borrow live_grant or caller identity.
        foreign_live_grant = {
            **obs_live,
            "grant_id": "grant-foreign-live-1",
            "subject_id": "user-reviewer-2",
            "profile_id": "prof-c",
            "scope_id": "share-88-foreign-live",
            "purpose": "review_foreign_live",
        }
        foreign_cursor = {
            "profile_id": "prof-c",
            "subject_id": "user-reviewer-2",
            "scope_id": "share-88-foreign-live",
            "purpose": "review_foreign_live",
            "session_revision": 1,
            "grant_revision": 1,
            "viewer_seq": 1,
            "opaque_cursor": "cur-share-88-foreign-live-s1-g1-1",
        }
        registry.seed_trusted_position({**foreign_cursor, "last_seq": 21})
        foreign_cursor_on_own_grant = poll_with_cursor(
            foreign_cursor,
            cursor_registry=registry,
            active_grant=foreign_live_grant,
            current_session_revision=1,
            current_grant_revision=1,
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=foreign_live_grant["purpose"],
            **trusted_share_context(),
        )
        self.assertEqual(
            foreign_cursor_on_own_grant, {"ok": False, "error_code": -32001, "events": []}
        )
        foreign_cursor_on_obs_grant = poll_with_cursor(
            foreign_cursor,
            cursor_registry=registry,
            active_grant=live_grant,
            current_session_revision=1,
            current_grant_revision=1,
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertEqual(
            foreign_cursor_on_obs_grant, {"ok": False, "error_code": -32001, "events": []}
        )
        # Independent foreign grant remains valid; revoking only obs_live scope does not affect it.
        foreign_positive = poll_with_cursor(
            foreign_cursor,
            cursor_registry=registry,
            active_grant=foreign_live_grant,
            current_session_revision=1,
            current_grant_revision=1,
            pending_events=pending,
            now_ts=now_ok,
            caller_subject_id=foreign_live_grant["subject_id"],
            caller_profile_id=foreign_live_grant["profile_id"],
            requested_purpose=foreign_live_grant["purpose"],
            revoked_grant_ids={obs_live["scope_id"]},
            **trusted_share_context(),
        )
        self.assertTrue(foreign_positive["ok"])
        self.assertEqual(len(foreign_positive["events"]), 1)
        self.assertEqual(foreign_positive["events"][0]["viewer_seq"], 2)

    def test_transition_revalidates_snapshot_revision_revocation_epoch_and_purpose(self) -> None:
        ctx = load_json("sharing_context.json")
        snap = ctx["grants"]["snapshot"]
        obs_live = ctx["grants"]["observer_live"]
        trans = ctx["revocation_and_lifecycle"]["snapshot_to_live_transition"]
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")

        def tr(snapshot_grant: dict, new_grant: dict, **overrides) -> dict:
            kwargs = {
                "new_grant": new_grant,
                "cursor_registry": CursorPositionRegistry(),
                "switch_seq": trans["snapshot_seq_0"],
                "current_audience_digest": obs_live["audience_digest"],
                "current_session_revision": 1,
                "current_snapshot_grant_revision": trans["snapshot_grant_revision"],
                "now_ts": now_ok,
                "requested_purpose": obs_live["purpose"],
                **trusted_authority_context(),
            }
            kwargs.update(overrides)
            return transition_snapshot_to_live(snapshot_grant, **kwargs)

        positive = tr(snap, obs_live)
        self.assertTrue(positive["ok"])
        self.assertEqual(positive["cursor"]["viewer_seq"], 0)
        self.assertEqual(positive["cursor"]["purpose"], obs_live["purpose"])
        self.assertNotIn("seq", positive["cursor"])
        self.assertNotIn("last_seq", positive["cursor"])
        self.assertNotIn("next_seq", positive)

        for bad_kwargs, expected_reason in (
            ({"current_revocation_epoch": None}, "revocation_epoch_unavailable"),
            ({"current_snapshot_seq_0": 0}, "start_seq_mismatch"),
        ):
            refused = tr(snap, obs_live, **bad_kwargs)
            self.assertFalse(refused["ok"])
            self.assertEqual(refused["reason"], expected_reason)

        # Stale current_snapshot_grant_revision blocks even when snapshot has revoked=false.
        for stale_kwargs in (
            {"current_snapshot_grant_revision": trans["stale_snapshot_grant_revision"]},
            {"current_snapshot_grant_revision": "1"},
        ):
            stale = tr(snap, obs_live, **stale_kwargs)
            self.assertFalse(stale["ok"])
            self.assertEqual(stale["reason"], "stale_snapshot_grant_revision")
            self.assertNotIn("cursor", stale)
        stale_grant_rev = tr({**snap, "grant_revision": 2}, obs_live)
        self.assertFalse(stale_grant_rev["ok"])
        self.assertEqual(stale_grant_rev["reason"], "stale_snapshot_grant_revision")

        # Revocation via revoked_grant_ids for own grant/parent blocks; unrelated revocation does not.
        for snapshot_grant, new_grant, revoked_ids, expected_reason in (
            (snap, obs_live, {snap["scope_id"]}, "snapshot_grant_revoked"),
            (
                {**snap, "parent_grant_ids": trans["parent_grant_ids"]},
                obs_live,
                {trans["parent_grant_ids"][0]},
                "snapshot_parent_grant_revoked",
            ),
            (snap, obs_live, {obs_live["scope_id"]}, "live_grant_revoked"),
            (
                snap,
                {**obs_live, "parent_grant_ids": trans["parent_grant_ids"]},
                {trans["parent_grant_ids"][0]},
                "live_parent_grant_revoked",
            ),
        ):
            revoked = tr(snapshot_grant, new_grant, revoked_grant_ids=revoked_ids)
            self.assertFalse(revoked["ok"], expected_reason)
            self.assertEqual(revoked["reason"], expected_reason)
        unrelated_revoke = tr(snap, obs_live, revoked_grant_ids={"unrelated-grant-99"})
        self.assertTrue(unrelated_revoke["ok"])

        # Actual retroactive revocation_epoch rejects even without revoked=true (explicit or stored epoch).
        epoch_revoked = tr(
            snap,
            obs_live,
            snapshot_revoked_in_epoch=trans["snapshot_revoked_in_epoch"],
            current_revocation_epoch=trans["current_revocation_epoch"],
        )
        self.assertFalse(epoch_revoked["ok"])
        self.assertEqual(epoch_revoked["reason"], "snapshot_revocation_survives_restore")
        epoch_not_yet = tr(
            snap,
            obs_live,
            snapshot_revoked_in_epoch=trans["snapshot_revoked_in_epoch"],
            current_revocation_epoch=trans["snapshot_revoked_in_epoch"] - 1,
        )
        self.assertFalse(epoch_not_yet["ok"])
        self.assertEqual(epoch_not_yet["reason"], "snapshot_revocation_survives_restore")
        inconsistent_epoch = tr(
            {**snap, "revoked_in_epoch": trans["snapshot_revoked_in_epoch"]},
            obs_live,
            snapshot_revoked_in_epoch=99,
            current_revocation_epoch=trans["current_revocation_epoch"],
        )
        self.assertFalse(inconsistent_epoch["ok"])
        self.assertEqual(inconsistent_epoch["reason"], "snapshot_revocation_survives_restore")
        stored_epoch_revoked = tr(
            {**snap, "revoked_in_epoch": trans["snapshot_revoked_in_epoch"]},
            obs_live,
            current_revocation_epoch=trans["current_revocation_epoch"],
        )
        self.assertFalse(stored_epoch_revoked["ok"])
        self.assertEqual(stored_epoch_revoked["reason"], "snapshot_revocation_survives_restore")
        live_epoch_revoked = tr(
            snap,
            {**obs_live, "revoked_in_epoch": trans["snapshot_revoked_in_epoch"]},
            current_revocation_epoch=trans["current_revocation_epoch"],
        )
        self.assertFalse(live_epoch_revoked["ok"])
        self.assertEqual(live_epoch_revoked["reason"], "live_revocation_survives_restore")
        invalid_epoch = tr(
            snap,
            obs_live,
            snapshot_revoked_in_epoch="4",
            current_revocation_epoch=trans["current_revocation_epoch"],
        )
        self.assertFalse(invalid_epoch["ok"])
        self.assertEqual(invalid_epoch["reason"], "invalid_revocation_epoch")

        # Purpose and authority (allowed_actions) are revalidated on every transition path.
        for snapshot_grant, new_grant, overrides, expected_reason in (
            (snap, obs_live, {"requested_purpose": "wrong_purpose"}, "purpose_mismatch"),
            (snap, obs_live, {"requested_purpose": None}, "purpose_mismatch"),
            (
                {k: v for k, v in snap.items() if k != "purpose"},
                obs_live,
                {},
                "missing_purpose",
            ),
            (
                snap,
                {k: v for k, v in obs_live.items() if k != "purpose"},
                {},
                "missing_purpose",
            ),
            (
                snap,
                {**obs_live, "allowed_actions": [*obs_live["allowed_actions"], "export"]},
                {},
                "allowed_actions_escalation",
            ),
            (
                snap,
                {**obs_live, "purpose": "separate_live_purpose"},
                {"requested_purpose": "separate_live_purpose"},
                "purpose_mismatch",
            ),
        ):
            bad_tr = tr(snapshot_grant, new_grant, **overrides)
            self.assertFalse(bad_tr["ok"], expected_reason)
            self.assertEqual(bad_tr["reason"], expected_reason)
        purpose_with_consent = tr(
            snap,
            {**obs_live, "purpose": "separate_live_purpose"},
            requested_purpose="separate_live_purpose",
            new_preview_confirmed=True,
        )
        self.assertTrue(purpose_with_consent["ok"])

        # End-to-end cursor flow through real helpers: transition cursor -> hidden + visible events
        # -> unchanged next_cursor on page 2 without duplicates/gaps; stale/substituted rejected.
        flow_registry = CursorPositionRegistry()
        flow_transition = tr(snap, obs_live, cursor_registry=flow_registry)
        self.assertTrue(flow_transition["ok"])
        self.assertNotIn("last_seq", flow_transition["cursor"])
        flow_batch = [
            {
                "seq": 21,
                "ts": "2026-12-22T15:05:00Z",
                "record_id": "live-hidden-secret",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": None,
                "contains_secret": True,
                "memory_tier": None,
                "summary_text": "SYNTH_TOKEN_FLOW_HIDDEN",
                "restrictions": ["owner_only"],
            },
            {
                "seq": 22,
                "ts": "2026-12-22T15:06:00Z",
                "record_id": "live-hidden-t2",
                "kind": "memory",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": None,
                "contains_secret": False,
                "memory_tier": "T2_PROPOSED",
                "summary_text": "Unconfirmed flow hypothesis",
                "restrictions": ["quarantined_no_prompt"],
            },
            {
                "seq": 23,
                "ts": "2026-12-22T15:15:00Z",
                "record_id": "live-ok-23",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Allowed live result 23",
                "restrictions": ["cite_source_ref"],
            },
        ]
        page1 = poll_with_cursor(
            flow_transition["cursor"],
            cursor_registry=flow_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=flow_batch,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(page1["ok"])
        self.assertEqual([ev["record_id"] for ev in page1["events"]], ["live-ok-23"])
        self.assertEqual(page1["events"][0]["viewer_seq"], 1)
        self.assertNotIn("seq", page1["events"][0])
        self.assertNotIn("hidden_count", page1)
        self.assertNotIn("last_seq", page1["next_cursor"])
        self.assertNotEqual(
            page1["next_cursor"]["opaque_cursor"],
            flow_transition["cursor"]["opaque_cursor"],
        )
        page2_batch = [
            *flow_batch,
            {
                "seq": 24,
                "ts": "2026-12-22T15:20:00Z",
                "record_id": "live-hidden-secret-24",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": None,
                "contains_secret": True,
                "memory_tier": None,
                "summary_text": "SYNTH_TOKEN_FLOW_HIDDEN_24",
                "restrictions": ["owner_only"],
            },
            {
                "seq": 25,
                "ts": "2026-12-22T15:30:00Z",
                "record_id": "live-ok-25",
                "kind": "message",
                "visibility": "shared_review",
                "data_version": 2,
                "verified_outcome": "pass",
                "contains_secret": False,
                "memory_tier": None,
                "summary_text": "Allowed live result 25",
                "restrictions": ["cite_source_ref"],
            },
        ]
        page2 = poll_with_cursor(
            page1["next_cursor"],
            cursor_registry=flow_registry,
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=page2_batch,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertTrue(page2["ok"])
        self.assertEqual([ev["record_id"] for ev in page2["events"]], ["live-ok-25"])
        self.assertEqual(page2["events"][0]["viewer_seq"], 2)
        self.assertNotIn("seq", page2["events"][0])
        self.assertNotIn("SYNTH_TOKEN_FLOW_HIDDEN_24", json.dumps(page2))
        self.assertNotIn("last_seq", page2["next_cursor"])
        self.assertEqual(
            [ev["viewer_seq"] for ev in [*page1["events"], *page2["events"]]],
            [1, 2],
        )
        stale_page = poll_with_cursor(
            page1["next_cursor"],
            cursor_registry=flow_registry,
            active_grant={**obs_live, "revoked": False, "grant_revision": 2},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=2,
            pending_events=page2_batch,
            now_ts=now_ok,
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
            requested_purpose=obs_live["purpose"],
            **trusted_share_context(),
        )
        self.assertEqual(stale_page, {"ok": False, "error_code": -32001, "events": []})
        foreign_flow_cursor = {
            "profile_id": "prof-foreign",
            "subject_id": "user-foreign",
            "scope_id": "share-88-foreign-flow",
            "purpose": "foreign_flow_purpose",
            "session_revision": 1,
            "grant_revision": 1,
            "viewer_seq": 1,
            "opaque_cursor": "cur-share-88-foreign-flow-s1-g1-1",
        }
        flow_registry.seed_trusted_position({**foreign_flow_cursor, "last_seq": 23})
        for bad_cursor in (
            {**page1["next_cursor"], "opaque_cursor": "cur-substituted"},
            {**page1["next_cursor"], "opaque_cursor": foreign_flow_cursor["opaque_cursor"]},
        ):
            substituted_page = poll_with_cursor(
                bad_cursor,
                cursor_registry=flow_registry,
                active_grant={**obs_live, "revoked": False},
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=page2_batch,
                now_ts=now_ok,
                caller_subject_id=obs_live["subject_id"],
                caller_profile_id=obs_live["profile_id"],
                requested_purpose=obs_live["purpose"],
                **trusted_share_context(),
            )
            self.assertEqual(
                substituted_page,
                {"ok": False, "error_code": -32001, "events": []},
            )


class TestIssue95Delegation(unittest.TestCase):
    def test_720_permutations_464_236_20_vs_464_256_0(self) -> None:
        delegation = load_json("sharing_delegation.json")
        cfg = delegation["permutation_model"]
        self.assertIn("logical counterexample", delegation["meta"]["notes"])
        self.assertEqual(delegation["meta"]["priority"], "P1")
        events = tuple(cfg["events"])
        self.assertEqual(len(events), 6)

        all_orders = list(itertools.permutations(events))
        self.assertEqual(len(all_orders), cfg["total_permutations"])

        buggy_outcomes = [
            run_delegation_sequence(order, close_on_reply=False) for order in all_orders
        ]
        atomic_outcomes = [
            run_delegation_sequence(order, close_on_reply=True) for order in all_orders
        ]
        buggy_counts = Counter(r for r, _ in buggy_outcomes)
        atomic_counts = Counter(r for r, _ in atomic_outcomes)
        self.assertEqual(
            [buggy_counts[0], buggy_counts[1], buggy_counts[2]],
            cfg["expected_counts_0_1_2"]["dedup_only_msg_id"],
        )
        self.assertEqual(
            [atomic_counts[0], atomic_counts[1], atomic_counts[2]],
            cfg["expected_counts_0_1_2"]["atomic_close_on_reply"],
        )
        self.assertEqual(sum(buggy_counts.values()), 720)
        self.assertEqual(sum(atomic_counts.values()), 720)
        # At most one resume event per assignment in every atomic order (vs 2 in 20 buggy orders).
        self.assertEqual(max(res for _, res in atomic_outcomes), cfg["max_resume_events_atomic"])
        self.assertEqual(sum(1 for _, res in buggy_outcomes if res == 2), 20)
        self.assertTrue(all(r == res for r, res in atomic_outcomes))

        pre_seq = tuple(cfg["pre_delegation_sequence"])
        self.assertEqual(
            run_delegation_sequence(pre_seq, close_on_reply=True, consume_before_route=False)[0],
            cfg["pre_delegation_expected_results"]["check_before_consume"],
        )
        self.assertEqual(
            run_delegation_sequence(pre_seq, close_on_reply=True, consume_before_route=True)[0],
            cfg["pre_delegation_expected_results"]["consume_before_check_bug"],
        )

    def test_aba_route_direct_reply_constraints_and_cycles(self) -> None:
        data = load_json("sharing_delegation.json")
        kinds = {item["kind"]: item for item in data["message_kinds"]}
        self.assertEqual(
            set(kinds),
            {
                "notification",
                "question",
                "assignment",
                "clarification",
                "progress",
                "result",
                "execution_handoff",
            },
        )
        self.assertFalse(kinds["notification"]["expects_substantive_reply"])
        self.assertTrue(kinds["question"]["expects_substantive_reply"])
        self.assertTrue(kinds["assignment"]["creates_independent_task"])
        self.assertTrue(kinds["clarification"]["expects_substantive_reply"])
        self.assertFalse(kinds["progress"]["expects_substantive_reply"])
        self.assertTrue(kinds["result"]["closes_assignment_atomically"])
        self.assertTrue(kinds["execution_handoff"]["same_task_id"])
        self.assertTrue(kinds["execution_handoff"]["new_fencing_epoch"])
        self.assertTrue(kinds["execution_handoff"]["distinct_from_assignment"])
        self.assertTrue(all(item.get("keeps_task_ownership", False) for item in (
            kinds["notification"],
            kinds["question"],
            kinds["clarification"],
            kinds["progress"],
        )))
        topo_pairs = {
            (t["source"], t["target"], t["same_node"]) for t in data["topologies"]
        }
        self.assertEqual(
            topo_pairs,
            {
                ("orchestrator_a", "orchestrator_b", True),
                ("orchestrator_a", "orchestrator_b", False),
                ("subagent_a1", "orchestrator_b", True),
                ("subagent_a1", "orchestrator_b", False),
                ("subagent_a1", "subagent_b1", True),
                ("subagent_a1", "subagent_b1", False),
            },
        )
        self.assertTrue(all(t["bilateral_auth_required"] for t in data["topologies"]))

        aba = data["aba_route_case"]
        aba_ok, aba_reason = run_aba_route_case(aba)
        self.assertEqual(aba_ok, aba["expected_accepted"])
        self.assertEqual(aba_reason, aba["expected_reason"])
        aba_cur_ok, aba_cur_reason = run_aba_route_case(
            aba, reply={"responder": "A", "route_revision": 3, "message_id": "msg-a-cur"}
        )
        self.assertTrue(aba_cur_ok, aba_cur_reason)
        aba_non_mono_ok, aba_non_mono_reason = run_aba_route_case(
            {
                **aba,
                "transitions": [
                    {"route_revision": 2, "responder": "B"},
                    {"route_revision": 1, "responder": "A"},
                ],
            }
        )
        self.assertFalse(aba_non_mono_ok)
        self.assertEqual(aba_non_mono_reason, "non_monotonic_route_revision")

        direct = data["direct_reply_grant"]
        now_ok = parse_iso_utc("2026-12-22T15:00:00Z")
        valid_reply = {
            "grant_id": direct["grant_id"],
            "assignment_id": direct["assignment_id"],
            "from_actor": direct["from_actor"],
            "to_recipient": direct["to_recipient"],
            "route_revision": direct["route_revision"],
            "result_kind": direct["result_kind"],
        }
        auth_kwargs = {
            "authenticated_agent_id": direct["from_agent_id"],
            "authenticated_run_id": direct["from_run_id"],
            "required_approvers": (
                data["audit_roles"]["initiator"],
                data["audit_roles"]["responsible"],
            ),
            "current_revocation_epoch": 0,
        }
        # Mandatory verifier B blocks direct reply without consuming grant.
        used = OneShotGrantLedger()
        man_ok, man_reason = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=True,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        self.assertFalse(man_ok)
        self.assertEqual(man_reason, "verifier_b_required")
        self.assertEqual(used.claimed_ids(), set())

        # Revoked, deleted, or unapproved/unilateral grants fail closed without consuming grant.
        for bad_dr_grant, bad_dr_kwargs, expected_reason in (
            ({**direct, "revoked": True}, {}, "direct_reply_revoked"),
            (direct, {"revoked_grant_ids": {direct["grant_id"]}}, "direct_reply_revoked"),
            ({**direct, "deleted": True}, {}, "direct_reply_deleted"),
            ({**direct, "approved_by": []}, {}, "missing_bilateral_approval"),
            ({k: v for k, v in direct.items() if k != "approved_by"}, {}, "missing_bilateral_approval"),
            ({**direct, "approved_by": ["orch-a"]}, {}, "missing_bilateral_approval"),
            ({**direct, "approved_by": ["orch-b"]}, {}, "missing_bilateral_approval"),
            ({**direct, "approved_by": ["orch-a", "worker-c"]}, {}, "missing_bilateral_approval"),
        ):
            dr_ok, dr_reason = validate_direct_reply(
                valid_reply,
                bad_dr_grant,
                assignment_open=True,
                requires_verifier_b=False,
                now_ts=now_ok,
                used_grants=used,
                current_route_revision=direct["route_revision"],
                requested_purpose=direct["purpose"],
                **auth_kwargs,
                **bad_dr_kwargs,
            )
            self.assertFalse(dr_ok, expected_reason)
            self.assertEqual(dr_reason, expected_reason)
        no_resp_ok, no_resp_reason = validate_direct_reply(
            valid_reply,
            {k: v for k, v in direct.items() if k != "responsible_actor"},
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            authenticated_agent_id=direct["from_agent_id"],
            authenticated_run_id=direct["from_run_id"],
            **trusted_authority_context(),
        )
        self.assertFalse(no_resp_ok)
        self.assertEqual(no_resp_reason, "missing_bilateral_approval")
        self.assertEqual(used.claimed_ids(), set())

        # Same-named new executor, different run_id, missing auth, wrong grant_id, or unbound grant fail closed.
        spoof_same_name = validate_direct_reply(
            {
                **valid_reply,
                "from_agent_id": direct["from_agent_id"],
                "from_run_id": direct["from_run_id"],
            },
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            authenticated_agent_id="agent-worker-c-02",
            authenticated_run_id=direct["from_run_id"],
            **trusted_authority_context(),
        )
        new_run_same_agent = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            authenticated_agent_id=direct["from_agent_id"],
            authenticated_run_id="run-95-c-02",
            **trusted_authority_context(),
        )
        missing_auth = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **trusted_authority_context(),
        )
        wrong_grant = validate_direct_reply(
            {**valid_reply, "grant_id": "drg-other"},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        unbound_grant = validate_direct_reply(
            valid_reply,
            {k: v for k, v in direct.items() if k != "from_run_id"},
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        self.assertEqual(spoof_same_name, (False, "wrong_executor_instance"))
        self.assertEqual(new_run_same_agent, (False, "wrong_executor_instance"))
        self.assertEqual(missing_auth, (False, "wrong_executor_instance"))
        self.assertEqual(wrong_grant, (False, "wrong_grant_id"))
        self.assertEqual(unbound_grant, (False, "missing_instance_binding"))
        self.assertEqual(used.claimed_ids(), set())

        # Expired TTL and wrong result_kind are rejected before consuming one-shot grant.
        exp_ok, exp_reason = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=parse_iso_utc(direct["expires_at"]),
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        kind_ok, kind_reason = validate_direct_reply(
            {**valid_reply, "result_kind": "unverified_draft"},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        cont_ok, cont_reason = validate_direct_reply(
            {**valid_reply, "continue_dialogue": True},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        self.assertFalse(exp_ok)
        self.assertEqual(exp_reason, "direct_reply_expired")
        self.assertFalse(kind_ok)
        self.assertEqual(kind_reason, "wrong_result_kind")
        self.assertFalse(cont_ok)
        self.assertEqual(cont_reason, "scope_violation")
        self.assertEqual(used.claimed_ids(), set())

        # Missing/invalid expires_at is a clean denial, never an exception, without consuming grant.
        for bad_exp_grant in (
            {k: v for k, v in direct.items() if k != "expires_at"},
            {**direct, "expires_at": None},
            {**direct, "expires_at": "not-a-timestamp"},
            {**direct, "expires_at": "2026-12-22T18:00:00"},
        ):
            bad_exp_ok, bad_exp_reason = validate_direct_reply(
                valid_reply,
                bad_exp_grant,
                assignment_open=True,
                requires_verifier_b=False,
                now_ts=now_ok,
                used_grants=used,
                current_route_revision=direct["route_revision"],
                requested_purpose=direct["purpose"],
                **auth_kwargs,
            )
            self.assertFalse(bad_exp_ok)
            self.assertEqual(bad_exp_reason, "direct_reply_expiry_missing_or_invalid")

        # A -> B -> A: old reply/grant pair matching rev 1 is stale against authoritative rev 3.
        old_aba_direct = {**direct, "route_revision": 1}
        old_aba_reply = {**valid_reply, "route_revision": 1}
        stale_route_ok, stale_route_reason = validate_direct_reply(
            old_aba_reply,
            old_aba_direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=3,
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        self.assertFalse(stale_route_ok)
        self.assertEqual(stale_route_reason, "stale_route_revision")

        # Purpose, parent revocation, and missing purpose fail closed before consuming grant.
        for bad_auth_grant, bad_auth_kwargs, expected_reason in (
            (direct, {"requested_purpose": "wrong_purpose"}, "purpose_mismatch"),
            (direct, {"requested_purpose": None}, "purpose_mismatch"),
            ({k: v for k, v in direct.items() if k != "purpose"}, {}, "missing_purpose"),
            ({**direct, "parent_revoked": True}, {}, "direct_reply_parent_revoked"),
            (
                {**direct, "parent_grant_ids": ["drg-parent-1"]},
                {"revoked_grant_ids": {"drg-parent-1"}},
                "direct_reply_parent_revoked",
            ),
        ):
            bad_auth_ok, bad_auth_reason = validate_direct_reply(
                valid_reply,
                bad_auth_grant,
                assignment_open=True,
                requires_verifier_b=False,
                now_ts=now_ok,
                used_grants=used,
                **{
                    "current_route_revision": direct["route_revision"],
                    "requested_purpose": direct["purpose"],
                    **auth_kwargs,
                    **bad_auth_kwargs,
                },
            )
            self.assertFalse(bad_auth_ok, expected_reason)
            self.assertEqual(bad_auth_reason, expected_reason)
        self.assertEqual(used.claimed_ids(), set())

        # Old copy with revoked=false is rejected by current authoritative revocation_epoch; missing epoch denies.
        old_copy_direct = {
            **direct,
            "revoked": False,
            "revoked_in_epoch": direct["old_copy_revoked_in_epoch"],
        }
        epoch_kwargs = {
            **auth_kwargs,
            "current_revocation_epoch": direct["current_revocation_epoch"],
        }
        epoch_ok, epoch_reason = validate_direct_reply(
            valid_reply,
            old_copy_direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **epoch_kwargs,
        )
        self.assertFalse(epoch_ok)
        self.assertEqual(epoch_reason, "revocation_survives_restore")
        for lower_epoch, inconsistent_epoch in (
            (direct["old_copy_revoked_in_epoch"] - 1, None),
            (direct["current_revocation_epoch"], 99),
        ):
            epoch_case_kwargs = {
                **auth_kwargs,
                "current_revocation_epoch": lower_epoch,
            }
            if inconsistent_epoch is not None:
                epoch_case_kwargs["revoked_in_epoch"] = inconsistent_epoch
            lower_ok, lower_reason = validate_direct_reply(
                valid_reply,
                old_copy_direct,
                assignment_open=True,
                requires_verifier_b=False,
                now_ts=now_ok,
                used_grants=used,
                current_route_revision=direct["route_revision"],
                requested_purpose=direct["purpose"],
                **epoch_case_kwargs,
            )
            self.assertFalse(lower_ok)
            self.assertEqual(lower_reason, "revocation_survives_restore")
        missing_epoch_kwargs = {
            k: v for k, v in auth_kwargs.items() if k != "current_revocation_epoch"
        }
        no_epoch_ok, no_epoch_reason = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **missing_epoch_kwargs,
        )
        self.assertFalse(no_epoch_ok)
        self.assertEqual(no_epoch_reason, "revocation_epoch_unavailable")
        self.assertEqual(used.claimed_ids(), set())

        # Valid one-shot direct reply succeeds once and rejects replay.
        claim_probe = OneShotGrantLedger()
        self.assertTrue(claim_probe.claim("drg-claim-probe"))
        self.assertFalse(claim_probe.claim("drg-claim-probe"))
        self.assertEqual(claim_probe.claimed_ids(), {"drg-claim-probe"})
        ok1, reason1 = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        ok2, reason2 = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            current_route_revision=direct["route_revision"],
            requested_purpose=direct["purpose"],
            **auth_kwargs,
        )
        self.assertTrue(ok1, reason1)
        self.assertEqual(used.claimed_ids(), {direct["grant_id"]})
        self.assertFalse(ok2)
        self.assertEqual(reason2, "direct_reply_already_used")

        mandatory = data["mandatory_verification_case"]
        self.assertTrue(mandatory["requires_verifier_b"])
        self.assertFalse(mandatory["direct_reply_allowed"])
        self.assertEqual(mandatory["required_path"], ["worker-c", "orch-b", "orch-a"])

        for cyc in data["cycle_cases"]:
            stopped, reason = run_cycle_case(cyc)
            self.assertEqual(stopped, cyc["expected_stopped"], cyc["id"])
            self.assertEqual(reason, cyc["expected_reason"], cyc["id"])

        # Acyclic hop chain exceeding max_hops stops; acyclic wait stops only at max_wait_ms.
        self.assertEqual(
            run_cycle_case(
                {
                    "chain_root_id": "root-95-hops",
                    "hops": ["A", "B", "C", "D", "E"],
                    "max_hops": 3,
                }
            ),
            (True, "cycle_detected_or_hop_limit"),
        )
        acyclic_wait = {"wait_edges": [["A", "B"]], "max_wait_ms": 30000}
        self.assertEqual(run_cycle_case(acyclic_wait, elapsed_ms=29999), (False, "waiting"))
        self.assertEqual(run_cycle_case(acyclic_wait, elapsed_ms=30000), (True, "wait_timeout"))

    def test_receipt_crash_after_commit_and_rpc_id_not_key(self) -> None:
        crash = load_json("sharing_delegation.json")["receipt_crash_case"]
        self.assertFalse(crash["rpc_id_is_idempotency_key"])
        self.assertIs(type(crash["params_schema_version"]), int)
        self.assertIs(type(crash["mutated_params_schema_version"]), int)
        self.assertTrue(crash["trusted_key_binding"])
        self.assertFalse(crash["client_timestamp_authoritative"])
        invalid_version_store = ReceiptStore()
        invalid_version = invalid_version_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-bad-version",
            rpc_id=1,
            payload=crash["normalized_payload"],
            params_schema_version="1",
            caller_authorized=True,
        )
        self.assertEqual(invalid_version["status"], "invalid_params_schema_version")
        self.assertEqual((invalid_version_store.executions, invalid_version_store.debits), (0, 0))
        store = ReceiptStore()

        first = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=crash["initial_rpc_id"],
            payload=crash["normalized_payload"],
            caller_authorized=True,
        )
        self.assertEqual(first["status"], "accepted")
        self.assertEqual((store.executions, store.debits), (1, 1))

        # Retry after lost receipt with new RpcId returns cached status without double work/debit.
        retry_ok = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=crash["retry_same_op_new_rpc_id"],
            payload=crash["normalized_payload"],
            caller_authorized=True,
        )
        self.assertEqual(retry_ok["status"], "accepted_cached")
        self.assertEqual((store.executions, store.debits), (1, 1))

        # Mutated parameters or params_schema_version under the same operation_key conflict (ADR-0007/#97).
        retry_conflict = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=12,
            payload=crash["mutated_payload"],
            caller_authorized=True,
        )
        self.assertEqual(retry_conflict["status"], "conflict")
        self.assertEqual((store.executions, store.debits), (1, 1))

        retry_fmt_conflict = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=15,
            payload=crash["normalized_payload"],
            params_schema_version=crash["mutated_params_schema_version"],
            caller_authorized=True,
        )
        self.assertEqual(
            retry_fmt_conflict["status"],
            crash["expected_after_crash_retry"]["same_key_changed_params_schema_version"]["status"],
        )
        self.assertEqual((store.executions, store.debits), (1, 1))

        # Revoked caller retrying same key receives redacted denial without cached data leak.
        retry_revoked = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=13,
            payload=crash["normalized_payload"],
            caller_authorized=False,
        )
        self.assertEqual(retry_revoked["status"], "denied_redacted")
        self.assertIsNone(retry_revoked["result"])

        # Same RpcId with a different operation_key is treated as a distinct operation.
        distinct = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["distinct_op_key_same_rpc_id"],
            rpc_id=crash["initial_rpc_id"],
            payload=crash["normalized_payload"],
            caller_authorized=True,
        )
        self.assertEqual(distinct["status"], "accepted")
        self.assertEqual((store.executions, store.debits), (2, 2))

        # Different owner_id with identical profile_id/method/operation_key is isolated (ADR-0007).
        other_owner = store.submit(
            owner_id="owner-bob",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=14,
            payload=crash["mutated_payload"],
            caller_authorized=True,
        )
        self.assertEqual(other_owner["status"], "accepted")
        self.assertEqual((store.executions, store.debits), (3, 3))

        # Uncertain external spend retains reserve, returns all 9 contract fields, forbids blind debit.
        uncertain_cfg = crash["expected_after_crash_retry"]["uncertain_external_spend"]
        ext = ReceiptStore()
        u1 = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=1,
            payload={"assignment_id": "asgn-ext", "amount": 100},
            external_uncertain=True,
            caller_authorized=True,
        )
        u2 = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=2,
            payload={"assignment_id": "asgn-ext", "amount": 100},
            caller_authorized=True,
        )
        self.assertEqual(u1["status"], "unknown_outcome")
        self.assertEqual(u2["status"], "unknown_outcome")
        req_fields = set(uncertain_cfg["required_contract_fields"])
        self.assertTrue(req_fields.issubset(u1.keys()))
        self.assertTrue(req_fields.issubset(u2.keys()))
        self.assertEqual(u1["allowed_user_actions"], uncertain_cfg["allowed_ui_actions"])
        self.assertEqual(u2["allowed_user_actions"], uncertain_cfg["allowed_ui_actions"])
        self.assertTrue(u1["reserve_held"])
        self.assertTrue(u2["reserve_held"])
        self.assertEqual((ext.executions, ext.debits), (1, 1))

        # Expired receipt (or missing now_epoch_s when TTL is set) does not prove absence of effect -> unknown_outcome.
        exp_cfg = crash["expected_after_crash_retry"]["expired_or_missing_receipt"]
        exp_store = ReceiptStore()
        ttl = crash["receipt_ttl_seconds"]
        e1 = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=1,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000,
            receipt_ttl_s=ttl,
            caller_authorized=True,
        )
        e2_no_time = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=2,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=None,
            caller_authorized=True,
        )
        e2 = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=3,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl,
            caller_authorized=True,
        )
        e2_unauth = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=4,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            caller_authorized=False,
            now_epoch_s=1_000 + ttl,
        )
        self.assertEqual(e1["status"], "accepted")
        self.assertEqual(e2_no_time["status"], exp_cfg["status"])
        self.assertTrue(e2_no_time["reserve_held"])
        self.assertEqual(e2["status"], exp_cfg["status"])
        self.assertTrue(e2["reserve_held"])
        self.assertEqual(e2["allowed_user_actions"], exp_cfg["allowed_ui_actions"])
        self.assertEqual(e2_unauth["status"], "denied_redacted")
        self.assertEqual((exp_store.executions, exp_store.debits), (1, 1))

        # Evicted/missing receipt fails closed via is_retry or durable retention floor (no re-execution/debit).
        self.assertEqual(exp_store.evict_expired(now_epoch_s=1_000 + ttl), 1)
        e3_retry = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=5,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 1,
            is_retry=True,
            caller_authorized=True,
        )
        e3_old_ts = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=6,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=1_000,
            caller_authorized=True,
        )
        e3_no_ts = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=7,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=None,
            caller_authorized=True,
        )
        e3_no_ts_with_now = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=8,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=None,
            is_retry=False,
            caller_authorized=True,
        )
        e3_fresh_client_ts = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=10,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 100,
            operation_created_at_s=1_000 + ttl + 100,
            is_retry=False,
            caller_authorized=True,
        )
        e3_unauth = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=9,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            caller_authorized=False,
            is_retry=True,
            now_epoch_s=1_000 + ttl + 1,
        )
        for miss in (e3_retry, e3_old_ts, e3_no_ts, e3_no_ts_with_now, e3_fresh_client_ts):
            self.assertEqual(miss["status"], exp_cfg["status"])
            self.assertEqual(miss["consent_state"], exp_cfg["consent_state_if_missing"])
            self.assertTrue(miss["reserve_held"])
        self.assertEqual(e3_unauth["status"], "denied_redacted")
        self.assertEqual((exp_store.executions, exp_store.debits), (1, 1))
        e4_fresh = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-fresh-after-evict",
            rpc_id=10,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=1_000 + ttl + 1,
            receipt_ttl_s=ttl,
            caller_authorized=True,
        )
        self.assertEqual(e4_fresh["status"], "accepted")
        self.assertEqual((exp_store.executions, exp_store.debits), (2, 2))

        # TTL upper bound and trusted time are validated before any execution/debit.
        ttl_store = ReceiptStore()
        for bad_ttl, expected_status in (
            (crash["max_receipt_ttl_seconds"] + 1, "invalid_receipt_ttl"),
            (0, "invalid_receipt_ttl"),
            (-5, "invalid_receipt_ttl"),
            ("86400", "invalid_receipt_ttl"),
        ):
            rejected_ttl = ttl_store.submit(
                owner_id="owner-alice",
                profile_id="prof-a",
                method="assignment.create",
                operation_key=f"op-bad-ttl-{bad_ttl}",
                rpc_id=1,
                payload=crash["normalized_payload"],
                receipt_ttl_s=bad_ttl,
                now_epoch_s=1_000,
                caller_authorized=True,
            )
            self.assertEqual(rejected_ttl["status"], expected_status)
        missing_time = ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-ttl-no-time",
            rpc_id=2,
            payload=crash["normalized_payload"],
            receipt_ttl_s=ttl,
            now_epoch_s=None,
            caller_authorized=True,
        )
        self.assertEqual(missing_time["status"], "missing_trusted_time")
        default_submit = ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-default-untrusted",
            rpc_id=3,
            payload=crash["normalized_payload"],
        )
        self.assertEqual(default_submit["status"], "denied_redacted")
        self.assertEqual((ttl_store.executions, ttl_store.debits), (0, 0))

        # After receipt eviction, changed payload or params_schema_version conflicts using the
        # minimal stored fingerprint; accepted same-params retry still cannot re-execute.
        evicted_payload_conflict = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=11,
            payload=crash["mutated_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 200,
            caller_authorized=True,
        )
        evicted_version_conflict = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=12,
            payload=crash["normalized_payload"],
            params_schema_version=crash["mutated_params_schema_version"],
            now_epoch_s=1_000 + ttl + 200,
            caller_authorized=True,
        )
        self.assertEqual(
            evicted_payload_conflict["status"],
            exp_cfg["evicted_key_changed_payload"]["status"],
        )
        self.assertEqual(
            evicted_version_conflict["status"],
            exp_cfg["evicted_key_changed_params_schema_version"]["status"],
        )
        self.assertEqual((exp_store.executions, exp_store.debits), (2, 2))
        binding = exp_store._trusted_key_bindings[
            ("owner-alice", "prof-a", "assignment.create", "op-exp-1")
        ]
        self.assertTrue(exp_cfg["evicted_binding_stores_only_fingerprint"])
        self.assertIn("payload_sha256", binding)
        self.assertNotIn("payload", binding)
        self.assertNotIn(crash["normalized_payload"]["target"], json.dumps(binding))

        # Trusted server-time key binding and retention floor survive eviction; client timestamps are not authoritative.
        trusted_clock_store = ReceiptStore()
        tc1 = trusted_clock_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-trusted-clock-1",
            rpc_id=1,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=2_000,
            operation_created_at_s=1,
            receipt_ttl_s=100,
            caller_authorized=True,
        )
        self.assertEqual(tc1["status"], "accepted")
        self.assertEqual(trusted_clock_store.evict_expired(now_epoch_s=2_100), 1)
        tc_old_key_fresh_client_ts = trusted_clock_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-trusted-clock-1",
            rpc_id=2,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=5_000,
            operation_created_at_s=5_000,
            is_retry=False,
            caller_authorized=True,
        )
        tc_new_key_client_backdated = trusted_clock_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-trusted-clock-2",
            rpc_id=3,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=5_000,
            operation_created_at_s=1_500,
            is_retry=False,
            caller_authorized=True,
        )
        self.assertEqual(tc_old_key_fresh_client_ts["status"], exp_cfg["status"])
        self.assertEqual(tc_old_key_fresh_client_ts["consent_state"], "unknown")
        self.assertTrue(tc_old_key_fresh_client_ts["reserve_held"])
        self.assertEqual(tc_new_key_client_backdated["status"], exp_cfg["status"])
        self.assertTrue(tc_new_key_client_backdated["reserve_held"])
        self.assertEqual((trusted_clock_store.executions, trusted_clock_store.debits), (1, 1))
        tc_new_key_valid = trusted_clock_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-trusted-clock-3",
            rpc_id=4,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=5_000,
            operation_created_at_s=5_000,
            is_retry=False,
            caller_authorized=True,
        )
        self.assertEqual(tc_new_key_valid["status"], "accepted")
        self.assertEqual((trusted_clock_store.executions, trusted_clock_store.debits), (2, 2))

        # Unsettled unknown_outcome records survive evict_expired past receipt_ttl until reconciled.
        uncertain_ttl_store = ReceiptStore()
        ut1 = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=1,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            external_uncertain=True,
            now_epoch_s=1_000,
            receipt_ttl_s=ttl,
            caller_authorized=True,
        )
        self.assertEqual(ut1["status"], "unknown_outcome")
        self.assertTrue(ut1["reserve_held"])
        self.assertEqual(uncertain_ttl_store.evict_expired(now_epoch_s=1_000 + ttl + 10), 0)
        ut_conflict = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=2,
            payload=crash["mutated_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 10,
            caller_authorized=True,
        )
        ut_retry = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=3,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 10,
            caller_authorized=True,
        )
        self.assertEqual(ut_conflict["status"], "conflict")
        self.assertEqual(ut_retry["status"], "unknown_outcome")
        self.assertTrue(ut_retry["reserve_held"])
        ut_confirmed = {
            "assignment_id": crash["normalized_payload"]["assignment_id"],
            "accepted": True,
        }
        ut_settled = uncertain_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            caller_authorized=True,
            trusted_confirmation=True,
            confirmed_result=ut_confirmed,
        )
        ut_settled_duplicate = uncertain_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            caller_authorized=True,
            trusted_confirmation=True,
            confirmed_result={"assignment_id": "forged", "accepted": False},
        )
        self.assertEqual(ut_settled["status"], "settled")
        self.assertTrue(ut_settled["settled"])
        self.assertFalse(ut_settled["reserve_held"])
        self.assertEqual(ut_settled["result"], ut_confirmed)
        self.assertEqual(ut_settled_duplicate["status"], "settled")
        self.assertFalse(ut_settled_duplicate["reserve_held"])
        self.assertEqual(ut_settled_duplicate["result"], ut_confirmed)
        self.assertEqual(
            (uncertain_ttl_store.executions, uncertain_ttl_store.debits, uncertain_ttl_store.settlements),
            (1, 1, 1),
        )
        # Before eviction: expired delivery window preserves known settled state without
        # fictitious reserve hold, expired result disclosure, or re-execution.
        ut_after_settle_expired = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=4,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 11,
            caller_authorized=True,
        )
        ut_after_settle_no_time = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=5,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=None,
            caller_authorized=True,
        )
        for settled_exp in (ut_after_settle_expired, ut_after_settle_no_time):
            self.assertEqual(settled_exp["status"], "settled")
            self.assertTrue(settled_exp["settled"])
            self.assertFalse(settled_exp["reserve_held"])
            self.assertTrue(settled_exp["receipt_expired"])
            self.assertEqual(settled_exp["result_state"], "expired")
            self.assertIsNone(settled_exp["result"])
        ut_after_settle_conflict = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=6,
            payload=crash["mutated_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 11,
            caller_authorized=True,
        )
        ut_after_settle_revoked = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=7,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 11,
            caller_authorized=False,
        )
        ut_after_settle_revoked_rc = uncertain_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            caller_authorized=False,
        )
        self.assertEqual(ut_after_settle_conflict["status"], "conflict")
        self.assertIsNone(ut_after_settle_conflict["result"])
        self.assertEqual(
            ut_after_settle_revoked,
            {"status": "denied_redacted", "rpc_id": 7, "result": None},
        )
        self.assertEqual(
            ut_after_settle_revoked_rc,
            {"status": "denied_redacted", "result": None},
        )
        for forbidden in ("settled", "reserve_held", "receipt_expired", "result_state", "consent_state"):
            self.assertNotIn(forbidden, ut_after_settle_revoked)
            self.assertNotIn(forbidden, ut_after_settle_revoked_rc)
        self.assertEqual(
            (uncertain_ttl_store.executions, uncertain_ttl_store.debits, uncertain_ttl_store.settlements),
            (1, 1, 1),
        )
        self.assertEqual(uncertain_ttl_store.evict_expired(now_epoch_s=1_000 + ttl + 10), 1)
        # After eviction: receipt record is gone, so retry fails closed via durable key binding.
        ut_post_evict_retry = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=8,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 12,
            operation_created_at_s=1_000 + ttl + 12,
            is_retry=False,
            caller_authorized=True,
        )
        ut_post_evict_revoked = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=9,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 12,
            caller_authorized=False,
        )
        ut_post_evict_conflict = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=10,
            payload=crash["mutated_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_000 + ttl + 12,
            caller_authorized=True,
        )
        ut_post_evict_reconcile = uncertain_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            caller_authorized=True,
        )
        self.assertEqual(ut_post_evict_retry["status"], "unknown_outcome")
        self.assertEqual(ut_post_evict_retry["consent_state"], "unknown")
        self.assertTrue(ut_post_evict_retry["reserve_held"])
        self.assertEqual(
            ut_post_evict_revoked,
            {"status": "denied_redacted", "rpc_id": 9, "result": None},
        )
        self.assertEqual(ut_post_evict_conflict["status"], "conflict")
        self.assertIsNone(ut_post_evict_conflict["result"])
        self.assertEqual(ut_post_evict_reconcile["status"], "unknown_outcome")
        self.assertFalse(ut_post_evict_reconcile["settled"])
        self.assertTrue(ut_post_evict_reconcile["reserve_held"])
        self.assertIsNone(ut_post_evict_reconcile["result"])
        self.assertEqual(
            (uncertain_ttl_store.executions, uncertain_ttl_store.debits, uncertain_ttl_store.settlements),
            (1, 1, 1),
        )

        # Concrete short-TTL regression: t=1000, receipt_ttl_s=10, evict(1011) keeps unsettled,
        # trusted reconcile settles, submit(1012) before evict reports settled/reserve_held=False
        # with expired result withheld (None), and post-evict retry fails closed without re-debit.
        short_ttl_store = ReceiptStore()
        st1 = short_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl-10",
            rpc_id=1,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            external_uncertain=True,
            now_epoch_s=1_000,
            receipt_ttl_s=10,
            caller_authorized=True,
        )
        self.assertEqual(st1["status"], "unknown_outcome")
        self.assertTrue(st1["reserve_held"])
        self.assertEqual(short_ttl_store.evict_expired(now_epoch_s=1_011), 0)
        st_rc = short_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl-10",
            caller_authorized=True,
            trusted_confirmation=True,
            confirmed_result=ut_confirmed,
        )
        self.assertEqual(st_rc["status"], "settled")
        self.assertTrue(st_rc["settled"])
        self.assertFalse(st_rc["reserve_held"])
        st_submit_1012 = short_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl-10",
            rpc_id=2,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_012,
            caller_authorized=True,
        )
        st_revoked_1012 = short_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl-10",
            rpc_id=3,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_012,
            caller_authorized=False,
        )
        self.assertEqual(st_submit_1012["status"], "settled")
        self.assertTrue(st_submit_1012["settled"])
        self.assertFalse(st_submit_1012["reserve_held"])
        self.assertTrue(st_submit_1012["receipt_expired"])
        self.assertEqual(st_submit_1012["result_state"], "expired")
        self.assertIsNone(st_submit_1012["result"])
        self.assertEqual(
            st_revoked_1012,
            {"status": "denied_redacted", "rpc_id": 3, "result": None},
        )
        self.assertEqual(
            (short_ttl_store.executions, short_ttl_store.debits, short_ttl_store.settlements),
            (1, 1, 1),
        )
        self.assertEqual(short_ttl_store.evict_expired(now_epoch_s=1_012), 1)
        st_submit_1013 = short_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl-10",
            rpc_id=4,
            payload=crash["normalized_payload"],
            params_schema_version=crash["params_schema_version"],
            now_epoch_s=1_013,
            operation_created_at_s=1_013,
            is_retry=False,
            caller_authorized=True,
        )
        self.assertEqual(st_submit_1013["status"], "unknown_outcome")
        self.assertEqual(st_submit_1013["consent_state"], "unknown")
        self.assertTrue(st_submit_1013["reserve_held"])
        self.assertEqual(
            (short_ttl_store.executions, short_ttl_store.debits, short_ttl_store.settlements),
            (1, 1, 1),
        )

        # Late reliable confirmation after revoke separates trusted settlement from public projection (ADR-0009).
        late_cfg = crash["expected_after_crash_retry"]["late_confirm_after_revoke"]
        auth_late_cfg = crash["expected_after_crash_retry"]["authorized_retry_after_late_confirm"]
        self.assertTrue(late_cfg["trusted_confirmation_requires_explicit_flag"])
        self.assertTrue(late_cfg["caller_authorized_is_not_trusted_confirmation"])
        self.assertFalse(late_cfg["unconfirmed_authorized_call_changes_state"])
        missing_unauth_lc = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-missing",
            caller_authorized=False,
        )
        known_unauth_lc = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            caller_authorized=False,
        )
        self.assertEqual(missing_unauth_lc, known_unauth_lc)
        self.assertEqual(known_unauth_lc, {"status": late_cfg["status"], "result": None})
        for forbidden in late_cfg["public_projection_forbidden_fields"]:
            self.assertNotIn(forbidden, missing_unauth_lc)
            self.assertNotIn(forbidden, known_unauth_lc)
        # Unauthorized request itself did not settle/confirm the effect or spend a settlement.
        still_uncertain = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=20,
            payload={"assignment_id": "asgn-ext", "amount": 100},
            caller_authorized=True,
        )
        self.assertEqual(still_uncertain["status"], "unknown_outcome")
        self.assertTrue(still_uncertain["reserve_held"])
        self.assertEqual((ext.executions, ext.debits, ext.settlements), (1, 1, 0))

        trusted_lc = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            caller_authorized=False,
            trusted_confirmation=True,
        )
        duplicate_trusted_lc = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            caller_authorized=False,
            trusted_confirmation=True,
        )
        self.assertEqual(trusted_lc, known_unauth_lc)
        self.assertEqual(duplicate_trusted_lc, known_unauth_lc)
        self.assertEqual((ext.executions, ext.debits, ext.settlements), (1, 1, 1))
        post_retry = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=3,
            payload={"assignment_id": "asgn-ext", "amount": 100},
            caller_authorized=False,
        )
        auth_post_retry = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=4,
            payload={"assignment_id": "asgn-ext", "amount": 100},
            caller_authorized=True,
        )
        self.assertEqual(post_retry["status"], "denied_redacted")
        self.assertIsNone(post_retry["result"])
        self.assertEqual(auth_post_retry["status"], auth_late_cfg["status"])
        self.assertNotEqual(auth_post_retry["status"], "accepted_cached")
        self.assertEqual(auth_post_retry["settled"], auth_late_cfg["settled"])
        self.assertEqual(auth_post_retry["reserve_held"], auth_late_cfg["reserve_held"])
        self.assertIsNone(auth_post_retry["result"])
        self.assertEqual(ext.executions, late_cfg["debits"])
        self.assertEqual(ext.debits, late_cfg["debits"])
        self.assertEqual(ext.settlements, late_cfg["settlements"])
        self.assertTrue(late_cfg["settled"])
        self.assertTrue(late_cfg["trusted_reconcile_settles_once"])
        self.assertTrue(late_cfg["unauthorized_projection_identical_known_missing"])
        self.assertFalse(late_cfg["reserve_held"])
        self.assertFalse(late_cfg["authority_restored"])
        self.assertFalse(late_cfg["unauthorized_request_confirms_effect"])
        self.assertEqual((ext.executions, ext.debits, ext.settlements), (1, 1, 1))

        # Only trusted reconciliation records confirmed_result; unauthorized projection stays identical.
        ext2 = ReceiptStore()
        ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=1,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            external_uncertain=True,
            caller_authorized=True,
        )
        confirmed = {"assignment_id": "asgn-ext-2", "accepted": True}
        lc_conf = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            caller_authorized=False,
            confirmed_result=confirmed,
        )
        lc_conf_missing = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-missing-2",
            caller_authorized=False,
            confirmed_result=confirmed,
        )
        self.assertEqual(lc_conf, lc_conf_missing)
        self.assertEqual(lc_conf, {"status": "denied_redacted", "result": None})
        for forbidden in late_cfg["public_projection_forbidden_fields"]:
            self.assertNotIn(forbidden, lc_conf)
        auth_after_unsettled = ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=2,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            caller_authorized=True,
        )
        self.assertEqual(auth_after_unsettled["status"], "unknown_outcome")
        self.assertTrue(auth_after_unsettled["reserve_held"])
        self.assertEqual((ext2.executions, ext2.debits, ext2.settlements), (1, 1, 0))
        # caller_authorized=True is not trusted confirmation: status read must not settle or save result.
        unconfirmed_authorized = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            caller_authorized=True,
            confirmed_result=confirmed,
        )
        unconfirmed_explicit_false = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            caller_authorized=True,
            trusted_confirmation=False,
            confirmed_result={"assignment_id": "asgn-ext-2", "accepted": False},
        )
        default_reconcile = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
        )
        for refusal in (unconfirmed_authorized, unconfirmed_explicit_false):
            self.assertEqual(refusal["status"], "unknown_outcome")
            self.assertFalse(refusal["settled"])
            self.assertTrue(refusal["reserve_held"])
            self.assertIsNone(refusal["result"])
            self.assertTrue(refusal["confirmation_required"])
        self.assertEqual(default_reconcile, {"status": "denied_redacted", "result": None})
        self.assertEqual((ext2.executions, ext2.debits, ext2.settlements), (1, 1, 0))
        trusted_conf = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            caller_authorized=False,
            trusted_confirmation=True,
            confirmed_result=confirmed,
        )
        duplicate_tampered_conf = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            caller_authorized=False,
            trusted_confirmation=True,
            confirmed_result={"assignment_id": "asgn-ext-2", "accepted": False},
        )
        self.assertEqual(trusted_conf, lc_conf)
        self.assertEqual(duplicate_tampered_conf, lc_conf)
        unauth_after = ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=3,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            caller_authorized=False,
        )
        auth_after = ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=4,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            caller_authorized=True,
        )
        self.assertEqual(unauth_after["status"], "denied_redacted")
        self.assertIsNone(unauth_after["result"])
        self.assertEqual(auth_after["status"], "settled")
        self.assertEqual(auth_after["result"], confirmed)
        auth_missing = ext2.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-missing-3",
            caller_authorized=True,
        )
        self.assertEqual(auth_missing["status"], "unknown_outcome")
        self.assertFalse(auth_missing["settled"])
        self.assertTrue(auth_missing["reserve_held"])
        self.assertIsNone(auth_missing["result"])
        self.assertEqual((ext2.executions, ext2.debits, ext2.settlements), (1, 1, 1))


class TestIssue96GroupsAndA2A(unittest.TestCase):
    def test_four_participant_delivery_rejoin_and_no_extra_vote(self) -> None:
        data = load_json("sharing_groups.json")
        scenario = data["group_delivery_scenario"]
        self.assertEqual(len(scenario["participants"]), 4)

        res = deliver_group_report(scenario)
        by_id = res["participants"]
        self.assertTrue(by_id["r1_offline"]["received_on_reconnect"])
        for pub in scenario["public_fields"]:
            self.assertIn(pub, by_id["r1_offline"]["projection"])
        self.assertIn("sanitized_args", by_id["r1_offline"]["projection"])
        self.assertNotIn("internal_budget_micros", by_id["r1_offline"]["projection"])

        # r2_removed saw pre (seq=9) and post (seq=11) with contiguous viewer_seq 1, 2 and no gap leak.
        group_id = scenario["group_id"]
        self.assertFalse(by_id["r2_removed"]["delivered"])
        self.assertEqual(by_id["r2_removed"]["rejoin_gap_events"], [])
        self.assertEqual([ev["viewer_seq"] for ev in by_id["r2_removed"]["events"]], [1, 2])
        self.assertEqual(by_id["r2_removed"]["visible_count"], 2)
        self.assertEqual(by_id["r2_removed"]["search_hits_hidden"], [])
        self.assertEqual(by_id["r2_removed"]["link_hidden_error_code"], -32001)
        self.assertFalse(by_id["r2_removed"]["hidden_count_leaked"])
        self.assertFalse(by_id["r2_removed"]["cursor_leaks"])
        self.assertEqual(by_id["r2_removed"]["votes"], 0)
        parts_by_id = {p["id"]: p for p in scenario["participants"]}
        for pid_active in ("r1_offline", "r3_duplicate", "r4_observer"):
            p_meta = parts_by_id[pid_active]
            marker = f"-{p_meta['profile_id']}-{pid_active}-{p_meta['scope_id']}-r1-"
            self.assertTrue(
                all(marker in ev["opaque_cursor"] for ev in by_id[pid_active]["events"])
            )
        r2_meta = parts_by_id["r2_removed"]
        old_r2_cur = by_id["r2_removed"]["pre_removal_cursor"]
        self.assertIsNotNone(old_r2_cur)
        self.assertIn(
            f"-{r2_meta['profile_id']}-r2_removed-{r2_meta['scope_id']}-r1-1",
            old_r2_cur["opaque_cursor"],
        )
        replay_while_removed = replay_group_cursor(
            old_r2_cur,
            expected_group_id=group_id,
            expected_profile_id=r2_meta["profile_id"],
            expected_participant_id="r2_removed",
            expected_scope_id=r2_meta["scope_id"],
            current_revision=by_id["r2_removed"]["rev_while_removed"],
            removed=True,
        )
        replay_after_rejoin = replay_group_cursor(
            old_r2_cur,
            expected_group_id=group_id,
            expected_profile_id=r2_meta["profile_id"],
            expected_participant_id="r2_removed",
            expected_scope_id=r2_meta["scope_id"],
            current_revision=by_id["r2_removed"]["current_permission_revision"],
            removed=False,
        )
        self.assertEqual(replay_while_removed, {"ok": False, "error_code": -32001, "events": []})
        self.assertEqual(replay_after_rejoin, {"ok": False, "error_code": -32001, "events": []})
        new_r2_cur = {
            "group_id": group_id,
            "profile_id": r2_meta["profile_id"],
            "participant_id": "r2_removed",
            "scope_id": r2_meta["scope_id"],
            "permission_revision": by_id["r2_removed"]["current_permission_revision"],
            "viewer_seq": 2,
            "opaque_cursor": by_id["r2_removed"]["events"][-1]["opaque_cursor"],
        }
        self.assertTrue(
            replay_group_cursor(
                new_r2_cur,
                expected_group_id=group_id,
                expected_profile_id=r2_meta["profile_id"],
                expected_participant_id="r2_removed",
                expected_scope_id=r2_meta["scope_id"],
                current_revision=by_id["r2_removed"]["current_permission_revision"],
                removed=False,
            )["ok"]
        )
        for bad_field in ("group_id", "profile_id", "participant_id", "scope_id", "opaque_cursor"):
            self.assertEqual(
                replay_group_cursor(
                    {**new_r2_cur, bad_field: "intruder"},
                    expected_group_id=group_id,
                    expected_profile_id=r2_meta["profile_id"],
                    expected_participant_id="r2_removed",
                    expected_scope_id=r2_meta["scope_id"],
                    current_revision=by_id["r2_removed"]["current_permission_revision"],
                    removed=False,
                ),
                {"ok": False, "error_code": -32001, "events": []},
                bad_field,
            )

        # Permanent removal (rejoins_after_publish=False) hides publish seq=10 and later seq=11.
        perm_scenario = {
            **scenario,
            "participants": [
                {**p, "rejoins_after_publish": False} if p["id"] == "r2_removed" else p
                for p in scenario["participants"]
            ],
        }
        perm_all = deliver_group_report(perm_scenario)
        perm_res = perm_all["participants"]["r2_removed"]
        perm_admin = {row["participant_id"]: row for row in perm_all["admin_roster"]}
        self.assertEqual(perm_admin["r2_removed"]["membership_state"], "removed")
        self.assertEqual(perm_admin["r2_removed"]["delivery_state"], "denied_hidden")
        self.assertFalse(perm_res["delivered"])
        self.assertEqual([ev["viewer_seq"] for ev in perm_res["events"]], [1])
        self.assertEqual(perm_res["visible_count"], 1)
        self.assertEqual(perm_res["search_hits_hidden"], [])
        self.assertEqual(perm_res["link_hidden_error_code"], -32001)
        self.assertEqual(perm_res["rejoin_gap_events"], [])
        self.assertFalse(perm_res["hidden_count_leaked"])
        self.assertFalse(perm_res["cursor_leaks"])
        self.assertEqual(perm_res["votes"], 0)
        self.assertEqual(
            replay_group_cursor(
                perm_res["pre_removal_cursor"],
                expected_group_id=group_id,
                expected_profile_id=r2_meta["profile_id"],
                expected_participant_id="r2_removed",
                expected_scope_id=r2_meta["scope_id"],
                current_revision=perm_res["current_permission_revision"],
                removed=True,
            ),
            {"ok": False, "error_code": -32001, "events": []},
        )
        perm_dump = json.dumps(perm_res["events"])
        self.assertNotIn("val-report_id", perm_dump)
        self.assertNotIn("post-report_id", perm_dump)

        # Member roster hides removed / denied_hidden; admin roster carries them.
        # r1_offline already received the report on reconnect, so its roster state is active/delivered.
        member_by_id = {row["participant_id"]: row for row in res["member_roster"]}
        member_states = {row["membership_state"] for row in res["member_roster"]}
        member_deliveries = {row["delivery_state"] for row in res["member_roster"]}
        self.assertNotIn("removed", member_states)
        self.assertNotIn("denied_hidden", member_deliveries)
        self.assertEqual(member_by_id["r1_offline"]["membership_state"], "active")
        self.assertEqual(member_by_id["r1_offline"]["delivery_state"], "delivered")
        admin_by_id = {row["participant_id"]: row for row in res["admin_roster"]}
        self.assertEqual(admin_by_id["r1_offline"]["delivery_state"], "delivered")
        self.assertEqual(admin_by_id["r2_removed"]["membership_state"], "active")
        self.assertEqual(admin_by_id["r2_removed"]["delivery_state"], "denied_hidden")

        # Participant still offline (no reconnect) remains pending_offline without delivery.
        still_offline_scenario = {
            **scenario,
            "participants": [
                {**p, "rejoins_after_publish": False} if p["id"] == "r1_offline" else p
                for p in scenario["participants"]
            ],
        }
        offline_res = deliver_group_report(still_offline_scenario)
        offline_member = {row["participant_id"]: row for row in offline_res["member_roster"]}
        self.assertFalse(offline_res["participants"]["r1_offline"]["delivered"])
        self.assertEqual(offline_res["participants"]["r1_offline"]["events"], [])
        self.assertEqual(offline_member["r1_offline"]["membership_state"], "offline")
        self.assertEqual(offline_member["r1_offline"]["delivery_state"], "pending_offline")

        # gather_multiple records explicit refusal distinctly from silence and blocks a later approve vote.
        refusal_scenario = {
            **scenario,
            "participants": [
                {
                    **p,
                    "replies": [
                        {"operation_key": "vote-r1-ref", "message_id": "m-r1-ref", "vote": "refuse"},
                        {"operation_key": "vote-r1-dup", "message_id": "m-r1-dup", "vote": "approve"},
                    ],
                }
                if p["id"] == "r1_offline"
                else p
                for p in scenario["participants"]
            ],
        }
        ref_res = deliver_group_report(refusal_scenario)
        self.assertEqual(ref_res["refused_voters"], ["r1_offline"])
        self.assertTrue(ref_res["participants"]["r1_offline"]["refused"])
        self.assertEqual(ref_res["participants"]["r1_offline"]["votes"], 0)
        self.assertFalse(ref_res["participants"]["r4_observer"]["refused"])
        self.assertEqual(ref_res["total_votes"], 1)

        # r3_duplicate sent same key twice + a second distinct key; still counted as 1 vote.
        self.assertEqual(by_id["r3_duplicate"]["votes"], 1)
        self.assertFalse(by_id["r4_observer"]["can_vote"])
        self.assertEqual(by_id["r4_observer"]["votes"], 0)
        self.assertNotIn("sanitized_args", by_id["r4_observer"]["projection"])
        self.assertNotIn("internal_budget_micros", by_id["r4_observer"]["projection"])
        self.assertEqual(res["total_votes"], scenario["expected_total_votes"])

        # Operation key scope includes profile_id: equal key across different profiles counts each
        # participant once, while a key change by one verified participant cannot add a second vote.
        same_key_scenario = {
            **scenario,
            "participants": [
                {
                    **p,
                    "replies": [
                        {
                            "operation_key": "approve",
                            "message_id": f"m-{p['id']}-shared-key",
                            "vote": "approve",
                        }
                    ],
                }
                if p["id"] in ("r1_offline", "r3_duplicate")
                else p
                for p in scenario["participants"]
            ],
        }
        same_key_res = deliver_group_report(same_key_scenario)
        self.assertEqual(same_key_res["participants"]["r1_offline"]["votes"], 1)
        self.assertEqual(same_key_res["participants"]["r3_duplicate"]["votes"], 1)
        self.assertEqual(same_key_res["total_votes"], 2)

        # gather_multiple checks quorum, explicit refusals, silence, and deadline separately.
        gather_cfg = next(
            p for p in data["dispatch_patterns"] if p["pattern"] == "gather_multiple"
        )
        self.assertGreater(gather_cfg["quorum"], 0)
        self.assertGreater(gather_cfg["deadline_ms"], 0)
        self.assertEqual(gather_cfg["on_silence"], "pending_not_refused")
        self.assertEqual(
            gather_cfg["eligible_voter_filter"],
            "can_vote_and_not_removed_before_read",
        )
        eligible_voters = {
            p["id"]: p["profile_id"]
            for p in scenario["participants"]
            if p["can_vote"] and not p["removed_before_read"]
        }
        self.assertEqual(sorted(eligible_voters), ["r1_offline", "r3_duplicate"])
        invited = sorted(eligible_voters)
        gather_replies = [
            {"participant_id": "r1_offline", "profile_id": "prof-node-b",
             "operation_key": "approve", "vote": "approve"},
            {"participant_id": "r2_removed", "profile_id": "prof-node-c",
             "operation_key": "approve", "vote": "refuse"},
            {"participant_id": "r4_observer", "profile_id": "prof-node-d",
             "operation_key": "approve", "vote": "approve"},
            {"participant_id": "r3_duplicate", "profile_id": "prof-node-a",
             "operation_key": "approve", "vote": "approve"},
            {"participant_id": "r3_duplicate", "profile_id": "prof-node-a",
             "operation_key": "approve-again", "vote": "approve"},
        ]
        quorum_res = evaluate_gather_multiple(
            invited,
            gather_replies,
            eligible_voters=eligible_voters,
            quorum=gather_cfg["quorum"],
            elapsed_ms=1_000,
            deadline_ms=gather_cfg["deadline_ms"],
        )
        self.assertEqual(quorum_res["status"], "quorum_reached")
        self.assertEqual(quorum_res["approved"], ["r1_offline", "r3_duplicate"])
        self.assertEqual(quorum_res["refused"], [])
        self.assertEqual(quorum_res["pending"], [])
        deadline_res = evaluate_gather_multiple(
            invited,
            gather_replies[:2],
            eligible_voters=eligible_voters,
            quorum=gather_cfg["quorum"],
            elapsed_ms=gather_cfg["deadline_ms"],
            deadline_ms=gather_cfg["deadline_ms"],
        )
        self.assertEqual(deadline_res["status"], "deadline_incomplete")
        self.assertFalse(deadline_res["quorum_met"])
        self.assertEqual(deadline_res["approved"], ["r1_offline"])
        self.assertEqual(deadline_res["refused"], [])
        self.assertEqual(deadline_res["pending"], ["r3_duplicate"])
        refused_res = evaluate_gather_multiple(
            invited,
            [
                {"participant_id": "r1_offline", "profile_id": "prof-node-b",
                 "operation_key": "approve", "vote": "approve"},
                {"participant_id": "r3_duplicate", "profile_id": "prof-node-a",
                 "operation_key": "reject", "vote": "refuse"},
            ],
            eligible_voters=eligible_voters,
            quorum=gather_cfg["quorum"],
            elapsed_ms=1_000,
            deadline_ms=gather_cfg["deadline_ms"],
        )
        self.assertEqual(refused_res["status"], "waiting")
        self.assertEqual(refused_res["approved"], ["r1_offline"])
        self.assertEqual(refused_res["refused"], ["r3_duplicate"])
        self.assertEqual(refused_res["pending"], [])

        # Auto-reply limits: exact checks for consecutive cap, chain depth, cooldown, mention, pause.
        limits = data["auto_reply_limits"]
        ping_pong = [
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 0, "explicit_mention": True},
            {"sender": "orch-b", "recipient": "orch-a", "ts_ms": 6000, "explicit_mention": True},
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 12000, "explicit_mention": True},
        ]
        self.assertEqual(
            run_auto_reply_loop(limits, turns=ping_pong),
            limits["max_consecutive_agent_turns"],
        )

        # Chain depth == 4 reached across human turns resetting consecutive_agent only.
        deep_chain = [
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 0, "explicit_mention": True},
            {"sender": "orch-b", "recipient": "orch-a", "ts_ms": 6000, "explicit_mention": True},
            {"sender": "human", "recipient": "orch-a", "ts_ms": 7000},
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 12000, "explicit_mention": True},
            {"sender": "orch-b", "recipient": "orch-a", "ts_ms": 18000, "explicit_mention": True},
            {"sender": "human", "recipient": "orch-a", "ts_ms": 19000},
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 24000, "explicit_mention": True},
        ]
        self.assertEqual(
            run_auto_reply_loop(limits, turns=deep_chain),
            limits["max_chain_depth"],
        )

        # Directed pair cooldown blocks rapid a->b but permits b->a.
        cooldown_turns = [
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 0, "explicit_mention": True},
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 1000, "explicit_mention": True},
            {"sender": "orch-b", "recipient": "orch-a", "ts_ms": 1000, "explicit_mention": True},
        ]
        self.assertEqual(run_auto_reply_loop(limits, turns=cooldown_turns), 2)

        # Without explicit mention or assignment, agent does not wake.
        no_mention = [
            {"sender": "orch-a", "recipient": "orch-b", "ts_ms": 0, "explicit_mention": False}
        ]
        self.assertEqual(run_auto_reply_loop(limits, turns=no_mention), 0)

        paused_emitted = run_auto_reply_loop(
            limits,
            turns=ping_pong[:2],
            human_paused=True,
        )
        self.assertEqual(paused_emitted, 0)

    def test_a2a_v1_0_1_spec_sections_3_5_2_3_3_1_and_4_3(self) -> None:
        data = load_json("sharing_groups.json")
        spec = data["a2a_checked_spec"]
        self.assertEqual(spec["spec_version"], "v1.0.1")
        self.assertEqual(spec["negotiated_wire_version"], "1.0")
        self.assertEqual(set(spec["verified_sections"]), {"§3.3.1", "§3.5.2", "§3.6", "§4.3"})
        self.assertTrue(all(not m["grants_session_access"] for m in data["a2a_mapping"]))

        # §3.5.2: divergent field projections cannot share a single identical event stream.
        events = [{"seq": 10, "status": "ok", "sanitized_args": "secret-for-observer"}]
        viewers = [
            {"id": "v_rich", "allowed_fields": ["status", "sanitized_args"]},
            {"id": "v_weak", "allowed_fields": ["status"]},
        ]
        shared = subscribe_to_task_a2a(events, viewers, separate_views=False)
        self.assertFalse(shared["ok"])
        self.assertEqual(shared["streams"], {})

        isolated = subscribe_to_task_a2a(events, viewers, separate_views=True)
        self.assertTrue(isolated["ok"])
        self.assertIn("sanitized_args", isolated["streams"]["v_rich"][0])
        self.assertNotIn("sanitized_args", isolated["streams"]["v_weak"][0])
        self.assertNotIn("seq", isolated["streams"]["v_weak"][0])
        self.assertEqual(
            [e["viewer_seq"] for e in isolated["streams"]["v_rich"]],
            [e["viewer_seq"] for e in isolated["streams"]["v_weak"]],
        )

        # Cover all 7 a2a_edge_cases and ensure none mis-cites §3.6.
        self.assertEqual(len(data["a2a_edge_cases"]), 7)
        for item in data["a2a_edge_cases"]:
            self.assertNotEqual(item.get("section"), "§3.6", f"mis-cited §3.6 on {item['id']}")
        edge_map = {item["id"]: item for item in data["a2a_edge_cases"]}
        expected_actions = {
            "context_task_mismatch": "deny_first_then_reject_invalid_params_if_both_authorized",
            "continue_closed_task": "reject_or_new_task_explicit",
            "send_message_disconnect_no_idempotency": "reconcile_or_unknown_outcome",
            "send_message_disconnect_with_idempotency": "safe_retry_same_key",
            "webhook_replay": "dedup_and_recheck_auth",
            "divergent_observer_fields": "separate_view_or_reject_subscription",
            "agentcard_or_node_trust_only": "deny_session_credentials_budget",
        }
        self.assertEqual(set(edge_map.keys()), set(expected_actions.keys()))
        for edge_id, expected_action in expected_actions.items():
            self.assertEqual(edge_map[edge_id]["expected_action"], expected_action, edge_id)

        # GetTask / context_task_mismatch: deny before relation validation to prevent oracles.
        unauth_mismatch = resolve_a2a_task_access(
            context_id="ctx-a",
            task_id="task-b",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-b": "ctx-b"},
        )
        missing_external = resolve_a2a_task_access(
            context_id="ctx-a",
            task_id="task-missing",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-b": "ctx-b"},
        )
        auth_mismatch = resolve_a2a_task_access(
            context_id="ctx-a",
            task_id="task-b",
            authorized_contexts={"ctx-a"},
            authorized_tasks={"task-b"},
            task_to_context={"task-b": "ctx-b"},
        )
        owner_missing = resolve_a2a_task_access(
            context_id="ctx-a",
            task_id="task-missing",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-b": "ctx-b"},
            is_owner_profile=True,
        )
        owner_foreign_task = resolve_a2a_task_access(
            context_id="ctx-a",
            task_id="task-other",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-other": "ctx-other"},
            is_owner_profile=True,
        )
        owner_foreign_ctx_missing = resolve_a2a_task_access(
            context_id="ctx-other",
            task_id="task-missing",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-other": "ctx-other"},
            is_owner_profile=True,
        )
        owner_foreign_ctx_existing = resolve_a2a_task_access(
            context_id="ctx-other",
            task_id="task-other",
            authorized_contexts={"ctx-a"},
            authorized_tasks=set(),
            task_to_context={"task-other": "ctx-other"},
            is_owner_profile=True,
        )
        self.assertEqual(unauth_mismatch[:2], (False, -32001))
        self.assertEqual(missing_external[:2], (False, -32001))
        self.assertEqual(auth_mismatch[:2], (False, -32602))
        self.assertEqual(owner_missing[:2], (False, -32006))
        self.assertEqual(owner_foreign_task, owner_missing)
        self.assertEqual(owner_foreign_ctx_missing[:2], (False, -32001))
        self.assertEqual(owner_foreign_ctx_existing, owner_foreign_ctx_missing)

        # Replay simulation for §4.3 webhook delivery + current auth recheck.
        seen_deliveries: set[str] = set()
        effects = 0
        for delivery_key, authorized in (("wh-1", True), ("wh-1", True), ("wh-2", False)):
            if delivery_key in seen_deliveries or not authorized:
                continue
            seen_deliveries.add(delivery_key)
            effects += 1
        self.assertEqual(effects, 1)


if __name__ == "__main__":
    unittest.main()
