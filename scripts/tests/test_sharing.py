"""Stdlib behavioral and contract-grounding tests for Epic #32 sharing specs (#88, #95, #96)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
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


def evaluate_share_access(
    record: dict,
    grant: dict,
    *,
    now_ts: datetime,
    current_session_revision: int,
    current_grant_revision: int,
    owner_reachable: bool = True,
    client_supports_restrictions: bool = True,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int = 0,
    ambient_only: bool = False,
    caller_subject_id: str | None = None,
    caller_profile_id: str | None = None,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> tuple[bool, str]:
    if ambient_only:
        return False, "ambient_access_denied"
    if (
        not isinstance(caller_subject_id, str)
        or not caller_subject_id
        or not isinstance(caller_profile_id, str)
        or not caller_profile_id
    ):
        return False, "missing_caller_identity"
    if caller_subject_id != grant.get("subject_id"):
        return False, "wrong_caller_subject"
    if caller_profile_id != grant.get("profile_id"):
        return False, "wrong_caller_profile"
    if requested_purpose is not None and grant.get("purpose") != requested_purpose:
        return False, "purpose_mismatch"
    if not client_supports_restrictions or not grant.get("supports_mandatory_restrictions", False):
        return False, "mandatory_restriction_unsupported"
    if grant.get("deleted", False):
        return False, "grant_deleted"
    if grant.get("revoked", False):
        return False, "grant_revoked"
    if grant.get("parent_revoked", False):
        return False, "parent_grant_revoked"
    if revoked_grant_ids:
        own_ids = {
            gid for gid in (grant.get("grant_id"), grant.get("scope_id")) if gid is not None
        }
        if own_ids & revoked_grant_ids:
            return False, "grant_revoked"
        if any(gid in revoked_grant_ids for gid in grant.get("parent_grant_ids", ())):
            return False, "parent_grant_revoked"
    if revoked_in_epoch is not None and current_revocation_epoch >= revoked_in_epoch:
        return False, "revocation_survives_restore"
    if grant.get("mode") in ("live_grant", "pinned_version_ref") and not owner_reachable:
        return False, "owner_unreachable_fail_closed"
    grant_session_rev = grant.get("session_revision")
    if type(grant_session_rev) is not int or grant_session_rev != current_session_revision:
        return False, "stale_session_revision"
    grant_obj_rev = grant.get("grant_revision")
    if type(grant_obj_rev) is not int or grant_obj_rev != current_grant_revision:
        return False, "stale_grant_revision"
    owner_subject_id = grant.get("owner_subject_id")
    owner_profile_id = grant.get("owner_profile_id")
    is_owner = (
        owner_subject_id is not None
        and owner_profile_id is not None
        and grant.get("subject_id") == owner_subject_id
        and grant.get("profile_id") == owner_profile_id
    )
    requires_expiry = (not is_owner) or grant.get("mode") in (
        "static_sanitized_snapshot",
        "pinned_version_ref",
        "live_grant",
    )
    expires_at_dt: datetime | None = None
    if requires_expiry or "expires_at" in grant:
        expires_at_dt = _parse_required_iso(grant.get("expires_at"))
        if expires_at_dt is None:
            return False, "grant_expiry_missing_or_invalid"
        if now_ts >= expires_at_dt:
            return False, "grant_expired"
    live_from_dt: datetime | None = None
    start_seq = grant.get("start_seq")
    is_live_tail = grant.get("mode") == "live_grant" and bool(grant.get("allow_live_tail", False))
    if is_live_tail:
        live_from_dt = _parse_required_iso(grant.get("live_from_ts"))
        if live_from_dt is None:
            return False, "missing_live_from_ts"
        if type(start_seq) is not int or start_seq < 0:
            return False, "missing_live_start_seq"
        if expires_at_dt is None or live_from_dt >= expires_at_dt:
            return False, "invalid_live_window"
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
    max_ver = grant.get("max_data_version")
    if max_ver is not None and record["data_version"] > max_ver:
        return False, "version_exceeds_grant"
    return True, "allowed"


def project_record(record: dict, grant: dict) -> dict:
    allowed = set(grant["allowed_actions"])
    out: dict = {
        "record_id": record["record_id"],
        "ts": record["ts"],
        "kind": record["kind"],
        "data_version": record["data_version"],
        "verified_outcome": record["verified_outcome"],
        "restrictions": list(record["restrictions"]),
        "can_read_messages": "read_messages" in allowed,
        "can_read_summary": "read_summary" in allowed,
        "can_read_artifact": "read_artifact" in allowed,
        "can_use_in_llm": "use_in_llm" in allowed,
        "can_write_memory": "write_memory" in allowed,
        "can_execute_tool": "execute_tool" in allowed,
        "can_approve_action": "approve_action" in allowed,
        "can_forward": "forward" in allowed,
        "can_export": "export" in allowed,
    }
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


def compact_allowed(records: list[dict], grant: dict, *, now_ts: datetime) -> dict:
    can_summarize = "read_summary" in set(grant["allowed_actions"])
    included_ids: list[str] = []
    source_refs: list[dict] = []
    summary_parts: list[str] = []
    restrictions: set[str] = set()
    for rec in records:
        ok, _ = evaluate_share_access(
            rec,
            grant,
            now_ts=now_ts,
            current_session_revision=grant["session_revision"],
            current_grant_revision=grant["grant_revision"],
            caller_subject_id=grant.get("subject_id"),
            caller_profile_id=grant.get("profile_id"),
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
    switch_seq: int,
    current_audience_digest: str,
    current_session_revision: int,
    now_ts: datetime | None = None,
    new_preview_confirmed: bool = False,
) -> dict:
    if snapshot_grant.get("revoked") or snapshot_grant.get("deleted"):
        return {"ok": False, "error_code": -32001, "reason": "snapshot_grant_inactive"}
    if snapshot_grant.get("mode") != "static_sanitized_snapshot":
        return {"ok": False, "error_code": -32001, "reason": "invalid_snapshot_grant"}
    if now_ts is None:
        return {"ok": False, "error_code": -32001, "reason": "missing_now_ts"}
    snap_expires_dt = _parse_required_iso(snapshot_grant.get("expires_at"))
    if snap_expires_dt is None:
        return {"ok": False, "error_code": -32001, "reason": "snapshot_expiry_missing_or_invalid"}
    if now_ts >= snap_expires_dt:
        return {"ok": False, "error_code": -32001, "reason": "snapshot_expired"}
    if new_grant.get("revoked") or new_grant.get("deleted"):
        return {"ok": False, "error_code": -32001, "reason": "live_grant_inactive"}
    if new_grant is snapshot_grant or new_grant.get("scope_id") == snapshot_grant.get("scope_id"):
        return {"ok": False, "error_code": -32001, "reason": "must_use_separate_grant"}
    if new_grant.get("mode") != "live_grant" or not new_grant.get("allow_live_tail", False):
        return {"ok": False, "error_code": -32001, "reason": "invalid_live_grant"}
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
    if (
        type(switch_seq) is not int
        or switch_seq < 0
        or type(new_grant.get("start_seq")) is not int
        or new_grant.get("start_seq") != switch_seq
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
        "session_revision": live_sess,
        "grant_revision": live_g_rev,
        "last_seq": switch_seq,
        "viewer_seq": 0,
        "opaque_cursor": f"cur-{new_grant['scope_id']}-s{live_sess}-g{live_g_rev}-0",
    }
    return {"ok": True, "error_code": None, "cursor": new_cursor}


def check_surface_access(
    surface: str,
    record: dict,
    grant: dict,
    *,
    now_ts: datetime,
    current_session_revision: int,
    current_grant_revision: int,
    owner_reachable: bool = True,
    client_supports_restrictions: bool = True,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int = 0,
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
    if surface == "future_agent_context" and "use_in_llm" not in set(grant["allowed_actions"]):
        return False, "llm_use_denied"
    return True, "allowed"


def poll_with_cursor(
    cursor: dict,
    *,
    active_grant: dict,
    current_session_revision: int,
    current_grant_revision: int,
    pending_events: list[dict],
    now_ts: datetime,
    owner_reachable: bool = True,
    client_supports_restrictions: bool = True,
    revoked_in_epoch: int | None = None,
    current_revocation_epoch: int = 0,
    requested_purpose: str | None = None,
    revoked_grant_ids: set[str] | None = None,
) -> dict:
    parent_revoked = active_grant.get("parent_revoked", False) or bool(
        revoked_grant_ids
        and any(
            gid in revoked_grant_ids
            for gid in (
                active_grant.get("grant_id"),
                active_grant.get("scope_id"),
                *active_grant.get("parent_grant_ids", ()),
            )
            if gid is not None
        )
    )
    raw_last_seq = cursor.get("last_seq")
    raw_viewer_seq = cursor.get("viewer_seq")
    start_seq = active_grant.get("start_seq")
    grant_sess_rev = active_grant.get("session_revision")
    grant_obj_rev = active_grant.get("grant_revision")
    expires_at_dt = _parse_required_iso(active_grant.get("expires_at"))
    live_from_dt = _parse_required_iso(active_grant.get("live_from_ts"))
    expected_token = (
        f"cur-{active_grant.get('scope_id')}-s{grant_sess_rev}-g{grant_obj_rev}-{raw_viewer_seq}"
        if (type(grant_sess_rev) is int and type(grant_obj_rev) is int and type(raw_viewer_seq) is int)
        else None
    )
    if (
        not owner_reachable
        or not client_supports_restrictions
        or not active_grant.get("supports_mandatory_restrictions", False)
        or (revoked_in_epoch is not None and current_revocation_epoch >= revoked_in_epoch)
        or active_grant.get("revoked", False)
        or active_grant.get("deleted", False)
        or parent_revoked
        or (requested_purpose is not None and active_grant.get("purpose") != requested_purpose)
        or active_grant.get("mode") != "live_grant"
        or not active_grant.get("allow_live_tail", False)
        or "since_seq" in cursor
        or cursor.get("profile_id") != active_grant["profile_id"]
        or cursor.get("subject_id") != active_grant["subject_id"]
        or cursor.get("scope_id") != active_grant["scope_id"]
        or type(grant_sess_rev) is not int
        or grant_sess_rev != current_session_revision
        or type(grant_obj_rev) is not int
        or grant_obj_rev != current_grant_revision
        or type(cursor.get("session_revision")) is not int
        or cursor.get("session_revision") != grant_sess_rev
        or type(cursor.get("grant_revision")) is not int
        or cursor.get("grant_revision") != grant_obj_rev
        or type(raw_last_seq) is not int
        or raw_last_seq < 0
        or type(raw_viewer_seq) is not int
        or raw_viewer_seq < 0
        or type(start_seq) is not int
        or start_seq < 0
        or raw_last_seq < start_seq
        or expected_token is None
        or cursor.get("opaque_cursor") != expected_token
        or expires_at_dt is None
        or now_ts >= expires_at_dt
        or live_from_dt is None
        or live_from_dt >= expires_at_dt
    ):
        return {"ok": False, "error_code": -32001, "events": []}
    viewer_seq = raw_viewer_seq
    last_internal = raw_last_seq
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
            caller_subject_id=cursor["subject_id"],
            caller_profile_id=cursor["profile_id"],
            requested_purpose=requested_purpose,
            revoked_grant_ids=revoked_grant_ids,
        )
        if not ok:
            continue
        viewer_seq += 1
        proj = project_record(ev, active_grant)
        proj["viewer_seq"] = viewer_seq
        events.append(proj)
    next_cursor = {
        "profile_id": active_grant["profile_id"],
        "subject_id": active_grant["subject_id"],
        "scope_id": active_grant["scope_id"],
        "session_revision": grant_sess_rev,
        "grant_revision": grant_obj_rev,
        "last_seq": last_internal,
        "viewer_seq": viewer_seq,
        "opaque_cursor": (
            f"cur-{active_grant['scope_id']}-s{grant_sess_rev}-g{grant_obj_rev}-{viewer_seq}"
        ),
    }
    return {"ok": True, "error_code": None, "events": events, "next_cursor": next_cursor}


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
    used_grants: set[str],
    authenticated_agent_id: str | None = None,
    authenticated_run_id: str | None = None,
    revoked_grant_ids: set[str] | None = None,
    required_approvers: tuple[str, ...] | set[str] | None = None,
) -> tuple[bool, str]:
    if not assignment_open:
        return False, "assignment_closed"
    if requires_verifier_b:
        return False, "verifier_b_required"
    if grant.get("revoked", False) or (
        revoked_grant_ids is not None and grant.get("grant_id") in revoked_grant_ids
    ):
        return False, "direct_reply_revoked"
    if grant.get("deleted", False):
        return False, "direct_reply_deleted"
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
    if reply.get("route_revision") != grant["route_revision"]:
        return False, "stale_route_revision"
    if reply.get("result_kind") != grant["result_kind"]:
        return False, "wrong_result_kind"
    if now_ts >= parse_iso_utc(grant["expires_at"]):
        return False, "direct_reply_expired"
    # Consume one-shot grant only after all instance, route, TTL, and kind checks pass.
    if grant["grant_id"] in used_grants:
        return False, "direct_reply_already_used"
    used_grants.add(grant["grant_id"])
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
        self.executions = 0
        self.debits = 0
        self.settlements = 0

    @staticmethod
    def _canonical(payload: dict) -> str:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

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
        param_format_version: str = "v1",
        caller_authorized: bool = True,
        external_uncertain: bool = False,
        now_epoch_s: int | None = None,
        receipt_ttl_s: int | None = None,
        is_retry: bool = False,
        operation_created_at_s: int | None = None,
    ) -> dict:
        scope = (owner_id, profile_id, method)
        key = (owner_id, profile_id, method, operation_key)
        encoded = self._canonical(payload)
        existing = self._records.get(key)
        if existing is not None:
            if not caller_authorized:
                return {"status": "denied_redacted", "rpc_id": rpc_id, "result": None}
            if (
                existing["param_format_version"] != param_format_version
                or existing["payload"] != encoded
            ):
                return {"status": "conflict", "rpc_id": rpc_id, "result": None}
            if existing["expires_at_s"] is not None and (
                now_epoch_s is None or now_epoch_s >= existing["expires_at_s"]
            ):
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
            if existing["status"] == "settled":
                return {
                    "status": "settled",
                    "rpc_id": rpc_id,
                    "settled": True,
                    "reserve_held": False,
                    "result": existing["result"],
                }
            return {
                "status": "accepted_cached",
                "rpc_id": rpc_id,
                "result": existing["result"],
            }
        if not caller_authorized:
            return {"status": "denied_redacted", "rpc_id": rpc_id, "result": None}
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
        effective_created_s = (
            operation_created_at_s if operation_created_at_s is not None else now_epoch_s
        )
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
                "param_format_version": param_format_version,
                "payload": encoded,
                "created_at_s": effective_created_s,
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
            "param_format_version": param_format_version,
            "payload": encoded,
            "created_at_s": effective_created_s,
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
        caller_authorized: bool = True,
        confirmed_result: dict | None = None,
    ) -> dict:
        # ADR-0009: late confirmation settles the original operation once without
        # restoring revoked authority or returning results to unauthorized callers.
        key = (owner_id, profile_id, method, operation_key)
        existing = self._records.get(key)
        if existing is None:
            return {
                "status": "denied_redacted" if not caller_authorized else "unknown_outcome",
                "settled": False,
                "reserve_held": True,
                "authority_restored": False,
                "result": None,
            }
        if not existing["settled"]:
            existing["settled"] = True
            existing["reserve_held"] = False
            existing["status"] = "settled"
            if confirmed_result is not None:
                existing["result"] = confirmed_result
            self.settlements += 1
        if not caller_authorized:
            return {
                "status": "denied_redacted",
                "settled": True,
                "reserve_held": False,
                "authority_restored": False,
                "result": None,
            }
        return {
            "status": existing["status"],
            "settled": True,
            "reserve_held": False,
            "authority_restored": False,
            "result": existing["result"],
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
    pub_seq = scenario["publish_seq"]
    all_fields = set(scenario["public_fields"]) | set(scenario["restricted_fields"])
    channel_events = [
        {"_internal_seq": pub_seq - 1, "fields": {f: f"pre-{f}" for f in scenario["public_fields"]}},
        {"_internal_seq": pub_seq, "fields": {f: f"val-{f}" for f in all_fields}},
        {"_internal_seq": pub_seq + 1, "fields": {f: f"post-{f}" for f in scenario["public_fields"]}},
    ]
    seen_voters: set[str] = set()
    seen_vote_keys: set[str] = set()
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
        gap_events: list[dict] = []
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
            if seq == pub_seq and p["removed_before_read"]:
                gap_events.append(projected)

        viewer_seqs = [ev["viewer_seq"] for ev in visible_events]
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
                    "membership_state": "removed",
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
            # Deduplicate both by participant identity and operation_key.
            if pid in seen_voters or op_key in seen_vote_keys:
                continue
            seen_voters.add(pid)
            seen_vote_keys.add(op_key)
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
        )
        ok_at_exp, reason_at_exp = evaluate_share_access(
            {**dummy, "ts": "2026-12-22T11:00:00Z"},
            observer,
            now_ts=parse_iso_utc("2026-12-22T23:59:59Z"),
            current_session_revision=observer["session_revision"],
            current_grant_revision=observer["grant_revision"],
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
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
            )
            self.assertFalse(miss_ok, expected_reason)
            self.assertEqual(miss_reason, expected_reason)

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
            self.assertTrue(owner_view[allowed_flag], allowed_flag)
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
        )
        ok_obs_priv, reason_obs_priv = evaluate_share_access(
            non_secret_personal,
            observer,
            now_ts=now_ok,
            current_session_revision=1,
            current_grant_revision=1,
            caller_subject_id=observer["subject_id"],
            caller_profile_id=observer["profile_id"],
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
            )
            self.assertTrue(owner_vis_ok, f"owner should read {hidden_rec.get('visibility')!r}")

        compacted = compact_allowed(records, observer, now_ts=now_ok)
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
        exec_compacted = compact_allowed(records, executor, now_ts=now_ok)
        self.assertFalse(exec_compacted["summary_visible"])
        self.assertEqual(exec_compacted["summary_text"], "")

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
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            now_ts=now_ok,
        )
        self.assertFalse(bad_mode["ok"])
        self.assertEqual(bad_mode["reason"], "invalid_snapshot_grant")
        bad_same = transition_snapshot_to_live(
            snap,
            new_grant=snap,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            now_ts=now_ok,
        )
        self.assertFalse(bad_same["ok"])
        bad_aud = transition_snapshot_to_live(
            snap,
            new_grant={**obs_live, "audience_digest": "aud-expanded"},
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            now_ts=now_ok,
            new_preview_confirmed=False,
        )
        self.assertFalse(bad_aud["ok"])
        self.assertEqual(bad_aud["reason"], "audience_change_requires_preview")

        # transition_snapshot_to_live rejects missing/expired TTL, missing live_from_ts, missing restrictions, identity mismatch, stale rev, and start_seq mismatch.
        no_now_tr = transition_snapshot_to_live(
            snap,
            new_grant=obs_live,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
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
                switch_seq=trans["snapshot_seq_0"],
                current_audience_digest=obs_live["audience_digest"],
                current_session_revision=1,
                now_ts=now_ok,
                new_preview_confirmed=True,
            )
            self.assertFalse(bad_tr["ok"], expected_reason)
            self.assertEqual(bad_tr["reason"], expected_reason)

        switched = transition_snapshot_to_live(
            snap,
            new_grant=obs_live,
            switch_seq=trans["snapshot_seq_0"],
            current_audience_digest=obs_live["audience_digest"],
            current_session_revision=1,
            now_ts=now_ok,
        )
        self.assertTrue(switched["ok"])
        # Old snapshot grant cannot poll live stream.
        old_snap_poll = poll_with_cursor(
            switched["cursor"],
            active_grant=snap,
            current_session_revision=snap["session_revision"],
            current_grant_revision=snap["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
        )
        self.assertFalse(old_snap_poll["ok"])
        self.assertEqual(old_snap_poll["error_code"], -32001)

        # Bare or mixed since_seq is rejected on shared/filtered streams even with scope_id.
        for bad_seq_cursor in (
            {"since_seq": 20},
            {**rev_case["cursor_after_batch_1"], "since_seq": 20},
        ):
            bare_poll = poll_with_cursor(
                bad_seq_cursor,
                active_grant=obs_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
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
        for bad_cur in (
            {**rev_case["cursor_after_batch_1"], "opaque_cursor": "cur-forged"},
            {k: v for k, v in rev_case["cursor_after_batch_1"].items() if k != "opaque_cursor"},
            {
                **rev_case["cursor_after_batch_1"],
                "last_seq": 0,
                "viewer_seq": 0,
                "opaque_cursor": "cur-share-88-obs-live-s1-g1-0",
            },
            {
                **rev_case["cursor_after_batch_1"],
                "last_seq": 19,
                "viewer_seq": 0,
                "opaque_cursor": "cur-share-88-obs-live-s1-g1-0",
            },
        ):
            bad_cur_poll = poll_with_cursor(
                bad_cur,
                active_grant=obs_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending_with_hist,
                now_ts=now_ok,
            )
            self.assertFalse(bad_cur_poll["ok"], str(bad_cur))
            self.assertEqual(bad_cur_poll["error_code"], -32001)
            self.assertEqual(bad_cur_poll["events"], [])

        # live_grant with allow_live_tail=False cannot poll live tail.
        no_tail_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant={**obs_live, "allow_live_tail": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
        )
        self.assertFalse(no_tail_poll["ok"])
        self.assertEqual(no_tail_poll["error_code"], -32001)

        # Valid live poll filters out secret + T2_PROPOSED without exposing raw seq/next_seq gap.
        before = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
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
        # Unmodified N-1 client ignores opaque_cursor and sends mapped_dto["next_seq"] as since_seq -> -32001.
        n1_page2 = poll_with_cursor(
            {"since_seq": mapped_dto["next_seq"]},
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
        )
        self.assertFalse(n1_page2["ok"])
        self.assertEqual(n1_page2["error_code"], -32001)
        self.assertEqual(n1_page2["events"], [])

        # Active grant expiry and missing/None expires_at or live_from_ts block poll immediately.
        expired_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant={**obs_live, "revoked": False},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=parse_iso_utc("2026-12-22T23:59:59Z"),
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
                active_grant=bad_live_poll_grant,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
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
                active_grant=bad_rev_grant,
                current_session_revision=cur_sess,
                current_grant_revision=cur_grant,
                pending_events=pending,
                now_ts=now_ok,
            )
            self.assertFalse(rev_mismatch_poll["ok"])
            self.assertEqual(rev_mismatch_poll["error_code"], -32001)

        # Individual grant revoke bumps ONLY grant_revision, leaves session_revision and other grants intact.
        after_revoke = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant={**obs_live, "revoked": True},
            current_session_revision=rev_case["session_revision_unchanged"],
            current_grant_revision=rev_case["revoked_at_grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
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
            active_grant={**obs_live, "revoked": False},
            current_session_revision=rev_case["session_revision_unchanged"],
            current_grant_revision=rev_case["revoked_at_grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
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
            active_grant={**obs_live, "deleted": True},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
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
            active_grant=aba_grant_r3,
            current_session_revision=aba["returned_session_revision"],
            current_grant_revision=aba["grant_revision_unchanged"],
            pending_events=pending,
            now_ts=now_ok,
        )
        self.assertFalse(aba_poll["ok"])
        self.assertEqual(aba_poll["error_code"], aba["expected_error_code"])
        fresh_aba_cursor = {
            "profile_id": aba_grant_r3["profile_id"],
            "subject_id": aba_grant_r3["subject_id"],
            "scope_id": aba_grant_r3["scope_id"],
            "session_revision": aba["returned_session_revision"],
            "grant_revision": aba["grant_revision_unchanged"],
            "last_seq": aba_grant_r3["start_seq"],
            "viewer_seq": 0,
            "opaque_cursor": "cur-share-88-obs-live-s3-g1-0",
        }
        aba_fresh_poll = poll_with_cursor(
            fresh_aba_cursor,
            active_grant=aba_grant_r3,
            current_session_revision=aba["returned_session_revision"],
            current_grant_revision=aba["grant_revision_unchanged"],
            pending_events=pending,
            now_ts=now_ok,
        )
        self.assertTrue(aba_fresh_poll["ok"])
        self.assertEqual(len(aba_fresh_poll["events"]), 1)

        # Wrong profile, subject, or scope_id must fail closed.
        for field in ("profile_id", "subject_id", "scope_id"):
            bad_cursor = {**rev_case["cursor_after_batch_1"], field: "intruder"}
            res = poll_with_cursor(
                bad_cursor,
                active_grant={**obs_live, "revoked": False},
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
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
            owner_reachable=offline_live_cfg["owner_reachable"],
            caller_subject_id=obs_live["subject_id"],
            caller_profile_id=obs_live["profile_id"],
        )
        offline_pin_ok, offline_pin_reason = evaluate_share_access(
            rec,
            obs,
            now_ts=now_ok,
            current_session_revision=obs["session_revision"],
            current_grant_revision=obs["grant_revision"],
            owner_reachable=offline_pin_cfg["owner_reachable"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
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
            client_supports_restrictions=n1_cfg["client_supports_mandatory_restrictions"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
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
            )
            self.assertFalse(bad_ok)
            self.assertEqual(bad_reason, n1_cfg["expected_reason"])
        for bad_live in ({**obs_live, "supports_mandatory_restrictions": False}, obs_live_no_flag):
            bad_poll = poll_with_cursor(
                rev_case["cursor_after_batch_1"],
                active_grant=bad_live,
                current_session_revision=obs_live["session_revision"],
                current_grant_revision=obs_live["grant_revision"],
                pending_events=pending,
                now_ts=now_ok,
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
            current_revocation_epoch=restore["current_revocation_epoch"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
        )
        self.assertFalse(res_ok)
        self.assertEqual(res_reason, "revocation_survives_restore")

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
            current_revocation_epoch=relogin["current_revocation_epoch"],
            caller_subject_id=obs["subject_id"],
            caller_profile_id=obs["profile_id"],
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
        )
        self.assertFalse(parent_flag_ok)
        self.assertEqual(parent_flag_reason, "parent_grant_revoked")
        parent_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant={**obs_live, "parent_grant_ids": ["root-live-1"]},
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            revoked_grant_ids={"root-live-1"},
        )
        self.assertFalse(parent_poll["ok"])
        self.assertEqual(parent_poll["error_code"], -32001)
        purpose_poll = poll_with_cursor(
            rev_case["cursor_after_batch_1"],
            active_grant=obs_live,
            current_session_revision=obs_live["session_revision"],
            current_grant_revision=obs_live["grant_revision"],
            pending_events=pending,
            now_ts=now_ok,
            requested_purpose="wrong_purpose",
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


class TestIssue95Delegation(unittest.TestCase):
    def test_720_permutations_464_236_20_vs_464_256_0(self) -> None:
        cfg = load_json("sharing_delegation.json")["permutation_model"]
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
        }
        # Mandatory verifier B blocks direct reply without consuming grant.
        used: set[str] = set()
        man_ok, man_reason = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=True,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        self.assertFalse(man_ok)
        self.assertEqual(man_reason, "verifier_b_required")
        self.assertEqual(used, set())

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
            authenticated_agent_id=direct["from_agent_id"],
            authenticated_run_id=direct["from_run_id"],
        )
        self.assertFalse(no_resp_ok)
        self.assertEqual(no_resp_reason, "missing_bilateral_approval")
        self.assertEqual(used, set())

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
            authenticated_agent_id="agent-worker-c-02",
            authenticated_run_id=direct["from_run_id"],
        )
        new_run_same_agent = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            authenticated_agent_id=direct["from_agent_id"],
            authenticated_run_id="run-95-c-02",
        )
        missing_auth = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
        )
        wrong_grant = validate_direct_reply(
            {**valid_reply, "grant_id": "drg-other"},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        unbound_grant = validate_direct_reply(
            valid_reply,
            {k: v for k, v in direct.items() if k != "from_run_id"},
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        self.assertEqual(spoof_same_name, (False, "wrong_executor_instance"))
        self.assertEqual(new_run_same_agent, (False, "wrong_executor_instance"))
        self.assertEqual(missing_auth, (False, "wrong_executor_instance"))
        self.assertEqual(wrong_grant, (False, "wrong_grant_id"))
        self.assertEqual(unbound_grant, (False, "missing_instance_binding"))
        self.assertEqual(used, set())

        # Expired TTL and wrong result_kind are rejected before consuming one-shot grant.
        exp_ok, exp_reason = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=parse_iso_utc(direct["expires_at"]),
            used_grants=used,
            **auth_kwargs,
        )
        kind_ok, kind_reason = validate_direct_reply(
            {**valid_reply, "result_kind": "unverified_draft"},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        cont_ok, cont_reason = validate_direct_reply(
            {**valid_reply, "continue_dialogue": True},
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        self.assertFalse(exp_ok)
        self.assertEqual(exp_reason, "direct_reply_expired")
        self.assertFalse(kind_ok)
        self.assertEqual(kind_reason, "wrong_result_kind")
        self.assertFalse(cont_ok)
        self.assertEqual(cont_reason, "scope_violation")
        self.assertEqual(used, set())

        # Valid one-shot direct reply succeeds once and rejects replay.
        ok1, reason1 = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        ok2, reason2 = validate_direct_reply(
            valid_reply,
            direct,
            assignment_open=True,
            requires_verifier_b=False,
            now_ts=now_ok,
            used_grants=used,
            **auth_kwargs,
        )
        self.assertTrue(ok1, reason1)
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
        store = ReceiptStore()

        first = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=crash["initial_rpc_id"],
            payload=crash["normalized_payload"],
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
        )
        self.assertEqual(retry_ok["status"], "accepted_cached")
        self.assertEqual((store.executions, store.debits), (1, 1))

        # Mutated parameters or param_format_version under the same operation_key conflict (ADR-0007).
        retry_conflict = store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key=crash["operation_key"],
            rpc_id=12,
            payload=crash["mutated_payload"],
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
            param_format_version=crash["mutated_param_format_version"],
        )
        self.assertEqual(
            retry_fmt_conflict["status"],
            crash["expected_after_crash_retry"]["same_key_changed_param_format_version"]["status"],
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
        )
        u2 = ext.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            rpc_id=2,
            payload={"assignment_id": "asgn-ext", "amount": 100},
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
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000,
            receipt_ttl_s=ttl,
        )
        e2_no_time = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=2,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=None,
        )
        e2 = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=3,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl,
        )
        e2_unauth = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=4,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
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
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 1,
            is_retry=True,
        )
        e3_old_ts = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=6,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=1_000,
        )
        e3_no_ts = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=7,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=None,
        )
        e3_no_ts_with_now = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=8,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=None,
            is_retry=False,
        )
        e3_unauth = exp_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="assignment.create",
            operation_key="op-exp-1",
            rpc_id=9,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            caller_authorized=False,
            is_retry=True,
            now_epoch_s=1_000 + ttl + 1,
        )
        for miss in (e3_retry, e3_old_ts, e3_no_ts, e3_no_ts_with_now):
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
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 1,
            operation_created_at_s=1_000 + ttl + 1,
            receipt_ttl_s=ttl,
        )
        self.assertEqual(e4_fresh["status"], "accepted")
        self.assertEqual((exp_store.executions, exp_store.debits), (2, 2))

        # Unsettled unknown_outcome records survive evict_expired past receipt_ttl until reconciled.
        uncertain_ttl_store = ReceiptStore()
        ut1 = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=1,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            external_uncertain=True,
            now_epoch_s=1_000,
            receipt_ttl_s=ttl,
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
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 10,
        )
        ut_retry = uncertain_ttl_store.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            rpc_id=3,
            payload=crash["normalized_payload"],
            param_format_version=crash["param_format_version"],
            now_epoch_s=1_000 + ttl + 10,
        )
        self.assertEqual(ut_conflict["status"], "conflict")
        self.assertEqual(ut_retry["status"], "unknown_outcome")
        self.assertTrue(ut_retry["reserve_held"])
        ut_settled = uncertain_ttl_store.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-ttl",
            caller_authorized=True,
        )
        self.assertEqual(ut_settled["status"], "settled")
        self.assertFalse(ut_settled["reserve_held"])
        self.assertEqual(
            (uncertain_ttl_store.executions, uncertain_ttl_store.debits, uncertain_ttl_store.settlements),
            (1, 1, 1),
        )
        self.assertEqual(uncertain_ttl_store.evict_expired(now_epoch_s=1_000 + ttl + 10), 1)

        # Late reliable confirmation after revoke settles exactly once without restoring rights (ADR-0009).
        late_cfg = crash["expected_after_crash_retry"]["late_confirm_after_revoke"]
        auth_late_cfg = crash["expected_after_crash_retry"]["authorized_retry_after_late_confirm"]
        lc1 = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            caller_authorized=False,
        )
        lc2 = ext.reconcile_late_confirm(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-1",
            caller_authorized=False,
        )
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
        for lc in (lc1, lc2):
            self.assertEqual(lc["status"], late_cfg["status"])
            self.assertEqual(lc["settled"], late_cfg["settled"])
            self.assertEqual(lc["reserve_held"], late_cfg["reserve_held"])
            self.assertEqual(lc["authority_restored"], late_cfg["authority_restored"])
            self.assertIsNone(lc["result"])
        self.assertEqual(post_retry["status"], "denied_redacted")
        self.assertIsNone(post_retry["result"])
        self.assertEqual(auth_post_retry["status"], auth_late_cfg["status"])
        self.assertNotEqual(auth_post_retry["status"], "accepted_cached")
        self.assertEqual(auth_post_retry["settled"], auth_late_cfg["settled"])
        self.assertEqual(auth_post_retry["reserve_held"], auth_late_cfg["reserve_held"])
        self.assertIsNone(auth_post_retry["result"])
        self.assertEqual((ext.executions, ext.debits, ext.settlements), (1, 1, 1))

        # When late confirmation records confirmed_result, only authorized retry sees it.
        ext2 = ReceiptStore()
        ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=1,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            external_uncertain=True,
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
        unauth_after = ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=2,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            caller_authorized=False,
        )
        auth_after = ext2.submit(
            owner_id="owner-alice",
            profile_id="prof-a",
            method="external.charge",
            operation_key="op-ext-2",
            rpc_id=3,
            payload={"assignment_id": "asgn-ext-2", "amount": 200},
            caller_authorized=True,
        )
        self.assertEqual(lc_conf["status"], "denied_redacted")
        self.assertIsNone(lc_conf["result"])
        self.assertEqual(unauth_after["status"], "denied_redacted")
        self.assertIsNone(unauth_after["result"])
        self.assertEqual(auth_after["status"], "settled")
        self.assertEqual(auth_after["result"], confirmed)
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
        perm_res = deliver_group_report(perm_scenario)["participants"]["r2_removed"]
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
        self.assertEqual(admin_by_id["r2_removed"]["membership_state"], "removed")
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
