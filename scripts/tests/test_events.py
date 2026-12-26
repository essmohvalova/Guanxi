"""Stdlib behavioral tests for Guanxi #32 events slice: #89 [P0] and #98 [P1].

IMPORTANT: TestMemoryAccessP0 exercises an in-memory Python MemoryPort stand-in over
synthetic JSON fixtures. It is NOT a SQLCipher/sqlite-vec integration test, NOT the 50K
vector latency benchmark (#36/#112), and NOT the A-MAC-Lite utility suite (#38).
TestWakeSubscriptionsP1 exercises a synthetic reference state machine for #98 [P1]; it
does NOT implement a production scheduler, live provider calls, or analytics storage.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone, tzinfo
import hashlib
import json
from pathlib import Path
import re
import secrets
import unicodedata
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIX_MEM = ROOT / "fixtures" / "epic32" / "events_memory_access.json"
FIX_WAKE = ROOT / "fixtures" / "epic32" / "events_wake_subscriptions.json"

MAX_SAFE_JS_INT = 9_007_199_254_740_991
_UNSET = object()
SOURCE_NOT_FOUND_MESSAGE = "source not found"

ERR_INVALID_PARAMS = -32602
ERR_POLICY_DENIED = -32001
ERR_GOVERNOR_PAUSED = -32002
ERR_FENCING_CONFLICT = -32003
ERR_BANK_CARD_DENY = -32005
ERR_NOT_FOUND = -32006
ERR_IDEMPOTENCY_CONFLICT = -32008

_EST = timedelta(hours=-5)
_EDT = timedelta(hours=-4)
_DST_DELTA = timedelta(hours=1)
_ZERO_DELTA = timedelta(0)


class _AmericaNewYorkTz(tzinfo):
    """Portable stdlib US Eastern (post-2007 DST rules) tzinfo with no tzdata dependency.

    Transitions: 2nd Sunday of March 02:00 EST -> 03:00 EDT (07:00 UTC);
    1st Sunday of November 02:00 EDT -> 01:00 EST (06:00 UTC).
    """

    @staticmethod
    def _nth_sunday(year: int, month: int, n: int) -> int:
        first_weekday = date(year, month, 1).weekday()  # Mon=0 .. Sun=6
        first_sunday = 1 + (6 - first_weekday) % 7
        return first_sunday + 7 * (n - 1)

    @classmethod
    def _transition_days(cls, year: int) -> tuple[int, int]:
        if year < 2007:
            raise ValueError("test _AmericaNewYorkTz models post-2007 US DST rules only")
        return cls._nth_sunday(year, 3, 2), cls._nth_sunday(year, 11, 1)

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        if dt is None:
            return None
        spring_day, fall_day = self._transition_days(dt.year)
        local = dt.replace(tzinfo=None)
        spring_start = datetime(dt.year, 3, spring_day, 2, 0)
        spring_end = datetime(dt.year, 3, spring_day, 3, 0)
        fall_start = datetime(dt.year, 11, fall_day, 1, 0)
        fall_end = datetime(dt.year, 11, fall_day, 2, 0)
        if local < spring_start or local >= fall_end:
            return _EST
        if spring_end <= local < fall_start:
            return _EDT
        if spring_start <= local < spring_end:
            return _EST if dt.fold == 0 else _EDT
        return _EDT if dt.fold == 0 else _EST

    def dst(self, dt: datetime | None) -> timedelta | None:
        if dt is None:
            return None
        return _DST_DELTA if self.utcoffset(dt) == _EDT else _ZERO_DELTA

    def tzname(self, dt: datetime | None) -> str | None:
        if dt is None:
            return None
        return "EDT" if self.utcoffset(dt) == _EDT else "EST"

    def fromutc(self, dt: datetime) -> datetime:
        if dt.tzinfo is not self:
            raise ValueError("fromutc: dt.tzinfo is not self")
        spring_day, fall_day = self._transition_days(dt.year)
        utc_naive = dt.replace(tzinfo=None)
        start_utc = datetime(dt.year, 3, spring_day, 7, 0)
        end_utc = datetime(dt.year, 11, fall_day, 6, 0)
        if start_utc <= utc_naive < end_utc:
            local = utc_naive + _EDT
            return local.replace(tzinfo=self, fold=0)
        local = utc_naive + _EST
        fold = 1 if end_utc <= utc_naive < end_utc + _DST_DELTA else 0
        return local.replace(tzinfo=self, fold=fold)


def _compute_archive_sha256(archive: dict[str, object]) -> str:
    payload = {
        "archive_id": archive["archive_id"],
        "owner_user_id": archive.get("owner_user_id"),
        "profile_id": archive.get("profile_id"),
        "min_ts_ms": archive["min_ts_ms"],
        "max_ts_ms": archive["max_ts_ms"],
        "entries": archive["entries"],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_hex(raw)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_digest(payload: dict[str, object]) -> str:
    excluded = {"jsonrpc", "id", "operation_key", "connection_id", "attempt"}
    cleaned = {k: v for k, v in payload.items() if k not in excluded}
    raw = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_hex(raw)


def _luhn_valid(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _contains_synthetic_secret(text: str) -> bool:
    for match in re.finditer(r"(?:\d[ -]?){13,19}", text):
        digits = re.sub(r"[ -]", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return True
    if re.search(r"\b(?:cvv|cvc|csc)\s*[:=]\s*\d{3,4}\b", text, re.IGNORECASE):
        return True
    if re.search(r"(?:^|[^A-Za-z0-9])(?:sk_test_|ghp_)[A-Za-z0-9_]{12,}\b", text):
        return True
    if re.search(
        r"(?:^|[^A-Za-z0-9])Authorization\s*:\s*Bearer\s+[A-Za-z0-9\-._~+/]{8,}={0,2}(?![A-Za-z0-9\-._~+/=])",
        text,
        re.IGNORECASE,
    ):
        return True
    return False


@dataclass(frozen=True)
class TrustedChannel:
    owner_user_id: str | None
    profile_id: str | None
    subject_id: str | None
    role: str | None
    peer_trust_scope: str = "owner_local_only"
    project_ids: tuple[str, ...] = ()
    session_id: str | None = None
    metadata_available: bool = True
    cedar_raw_decision: str = "allow"
    cedar_diagnostics_errors: tuple[str, ...] = ()


@dataclass
class StandInError(Exception):
    code: int
    message: str
    receipt_state: str | None = None


@dataclass
class MemoryRecord:
    memory_id: str
    owner_user_id: str
    profile_id: str
    project_id: str | None
    session_id: str | None
    visibility: str
    tier: str
    decay_class: str
    content: str
    content_sha256: str
    source_ref: str
    data_version: int
    proposal_version: int
    permission_revision: int
    embedding_score: float
    index_state: str = "searchable"
    confirmed_by_subject_id: str | None = None
    inbox_item_id: str | None = None
    tombstoned: bool = False


@dataclass
class ShareGrant:
    share_id: str
    memory_id: str
    owner_user_id: str
    owner_profile_id: str
    recipient_subject_id: str
    recipient_session_id: str
    sanitized_fragment: str
    allow_llm_inject: bool
    allow_forward: bool
    allow_export: bool
    allow_source_disclosure: bool
    include_history: bool
    auto_index: bool
    permission_revision: int
    expires_at_ms: int
    revoked_at_ms: int | None = None
    data_version: int = 0
    scope_id: str | None = None


class MemoryPortStandIn:
    """Reference in-memory #89 boundary stand-in (NOT a real SQLCipher/sqlite-vec store)."""

    def __init__(self, data: dict[str, object]) -> None:
        self.governor_paused = False
        self.profile_owners: dict[str, str] = {
            "profile-alice": "owner-alice",
            "profile-other": "owner-eve",
        }
        if isinstance(data.get("profile_owners"), dict):
            self.profile_owners = {
                str(k): str(v) for k, v in data["profile_owners"].items()
            }
        self.profile_revisions: dict[tuple[str, str], int] = {
            ("owner-alice", "profile-alice"): 2,
            ("owner-eve", "profile-other"): 2,
        }
        self.view_epochs: dict[tuple[str, str], int] = {
            ("owner-alice", "profile-alice"): 1,
            ("owner-eve", "profile-other"): 1,
        }
        self.tombstone_epoch = 0
        self.embed_calls = 0
        self.network_calls = 0
        self.memories: dict[tuple[str, str, str], MemoryRecord] = {}
        self.shares: dict[str, ShareGrant] = {}
        self.receipts: dict[tuple[str, str, str, str], tuple[str, int, str, dict[str, object]]] = {}
        self.tombstones_by_id: dict[tuple[str, str, str], str] = {}
        self.tombstones_by_hash: set[tuple[str, str, str]] = set()
        self.query_cache: dict[
            tuple[str, str, str, str, str, tuple[str, ...], int, str],
            tuple[int, list[tuple[str, int, str]]],
        ] = {}
        self.events: list[dict[str, object]] = []
        self.projection_handles: dict[str, dict[str, object]] = {}
        self.projection_cards: dict[str, dict[str, object]] = {}
        self.session_project: dict[tuple[str, str, str], str | None] = {
            ("owner-alice", "profile-alice", "sess-1"): "proj-alpha",
            ("owner-alice", "profile-alice", "sess-2"): "proj-alpha",
            ("owner-alice", "profile-alice", "sess-beta-1"): "proj-beta",
            ("owner-eve", "profile-other", "sess-eve-1"): None,
        }
        self.archived_sessions: set[tuple[str, str, str]] = set()
        self.deleted_sessions: set[tuple[str, str, str]] = set()
        self._local_l4_put_confirmations: dict[tuple[str, str, str, str, str, str], str] = {}
        self.inbox_decisions: dict[str, dict[str, object]] = {}

        for raw in data["memories"]:  # type: ignore[index]
            rec = MemoryRecord(
                memory_id=raw["memory_id"],
                owner_user_id=raw["owner_user_id"],
                profile_id=raw["profile_id"],
                project_id=raw["project_id"],
                session_id=raw["session_id"],
                visibility=raw["visibility"],
                tier=raw["tier"],
                decay_class=raw["decay_class"],
                content=raw["content"],
                content_sha256=_sha256_hex(raw["content"]),
                source_ref=raw["source_ref"],
                data_version=raw["data_version"],
                proposal_version=raw.get("proposal_version", 1),
                permission_revision=raw["permission_revision"],
                embedding_score=raw["embedding_score_vs_shared_query"],
                inbox_item_id=raw.get("inbox_item_id"),
            )
            self.memories[(rec.owner_user_id, rec.profile_id, rec.memory_id)] = rec

        for raw in data["shares"]:  # type: ignore[index]
            self.shares[raw["share_id"]] = ShareGrant(
                share_id=raw["share_id"],
                memory_id=raw["memory_id"],
                owner_user_id=raw["owner_user_id"],
                owner_profile_id=raw["owner_profile_id"],
                recipient_subject_id=raw["recipient_subject_id"],
                recipient_session_id=raw["recipient_session_id"],
                sanitized_fragment=raw["sanitized_fragment"],
                allow_llm_inject=raw["allow_llm_inject"],
                allow_forward=raw["allow_forward"],
                allow_export=raw["allow_export"],
                allow_source_disclosure=raw["allow_source_disclosure"],
                include_history=raw["include_history"],
                auto_index=raw["auto_index"],
                permission_revision=raw["permission_revision"],
                expires_at_ms=raw["expires_at_ms"],
                revoked_at_ms=raw["revoked_at_ms"],
                data_version=raw.get("data_version", 0),
                scope_id=raw.get("scope_id"),
            )

    def _require_trusted(self, ch: TrustedChannel) -> None:
        if not ch.metadata_available:
            raise StandInError(ERR_POLICY_DENIED, "permission metadata unavailable")
        if ch.cedar_raw_decision != "allow" or ch.cedar_diagnostics_errors:
            raise StandInError(ERR_POLICY_DENIED, "cedar fail-closed on diagnostics error")
        if not ch.owner_user_id or not ch.profile_id or not ch.subject_id or not ch.role:
            raise StandInError(ERR_POLICY_DENIED, "missing trusted channel identity")
        if not isinstance(ch.role, str) or ch.role not in {"human", "planner", "executor", "verifier"}:
            raise StandInError(ERR_POLICY_DENIED, "unknown trusted role")
        if ch.peer_trust_scope != "owner_local_only":
            raise StandInError(ERR_POLICY_DENIED, "guest peer blocked by OwnerLocalOnly")
        if self.profile_owners.get(ch.profile_id) != ch.owner_user_id:
            raise StandInError(ERR_POLICY_DENIED, "profile owner binding mismatch")

    def _is_trusted_owner(self, ch: TrustedChannel) -> bool:
        """Return True iff the trusted channel represents the profile's actual owner.

        Role `human` alone never proves ownership: delegates or members carrying
        role=`human` with a different `subject_id` (or mismatched profile owner)
        are denied owner privileges across every operation.
        """
        return (
            ch.role == "human"
            and ch.peer_trust_scope == "owner_local_only"
            and bool(ch.owner_user_id)
            and bool(ch.profile_id)
            and self.profile_owners.get(ch.profile_id or "") == ch.owner_user_id
            and ch.subject_id == ch.owner_user_id
        )

    def _resolve_l4_put_scope(self, ch: TrustedChannel) -> tuple[str | None, int]:
        skey = (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "")
        if skey not in self.session_project:
            raise StandInError(ERR_POLICY_DENIED, "unknown session for L4 confirmation")
        if skey in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted")
        if skey in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        project_id = self.session_project[skey]
        if project_id is not None and project_id not in ch.project_ids:
            raise StandInError(ERR_POLICY_DENIED, "session project not authorized on channel")
        return project_id, self._get_profile_rev(ch.owner_user_id, ch.profile_id)

    def _local_l4_put_binding_digest(
        self,
        ch: TrustedChannel,
        *,
        project_id: str | None,
        permission_revision: int,
        memory_id: str | None,
        tier: str,
        decay_class: str,
        content: str,
        operation_key: str,
    ) -> str:
        raw = json.dumps(
            {
                "operation": "memory.put",
                "owner_user_id": ch.owner_user_id,
                "profile_id": ch.profile_id,
                "subject_id": ch.subject_id,
                "session_id": ch.session_id,
                "project_id": project_id,
                "project_ids": sorted(set(ch.project_ids)),
                "permission_revision": permission_revision,
                "memory_id": memory_id,
                "tier": tier,
                "decay_class": decay_class,
                "content": content,
                "operation_key": operation_key,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return _sha256_hex(raw)

    def record_local_l4_put_confirmation(
        self,
        ch: TrustedChannel,
        *,
        memory_id: str,
        tier: str,
        decay_class: str,
        content: str,
        operation_key: str,
    ) -> None:
        """Record a verified local L4 owner confirmation for one exact memory.put.

        This models a server-side SecureUI/L4 decision fact bound to exact parameters,
        session, project, project_ids, and permission_revision (not a client-supplied
        flag on `put`).
        """
        self._require_trusted(ch)
        if not self._is_trusted_owner(ch):
            raise StandInError(ERR_POLICY_DENIED, "L4 confirmation requires trusted profile owner")
        project_id, permission_revision = self._resolve_l4_put_scope(ch)
        binding = self._local_l4_put_binding_digest(
            ch,
            project_id=project_id,
            permission_revision=permission_revision,
            memory_id=memory_id,
            tier=tier,
            decay_class=decay_class,
            content=content,
            operation_key=operation_key,
        )
        key = (
            ch.owner_user_id or "",
            ch.profile_id or "",
            ch.subject_id or "",
            ch.session_id or "",
            project_id or "",
            operation_key,
        )
        self._local_l4_put_confirmations[key] = binding

    def record_verified_inbox_decision(
        self,
        ch: TrustedChannel,
        *,
        inbox_item_id: str,
        memory_id: str,
        proposal_version: int,
        content_sha256: str,
        decision: str = "approve",
        expires_at_ms: int = 1766576400000,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        """Record a verified local owner inbox decision (#91) for T2 confirmation.

        Stand-in model only (separate from legacy v0.9.0 MockEngine and production runtime):
        agents and non-owner humans cannot record decisions or directly confirm T2.
        """
        self._require_trusted(ch)
        if not self._is_trusted_owner(ch):
            raise StandInError(ERR_POLICY_DENIED, "only trusted profile owner may decide inbox items")
        skey = (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "")
        if skey in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted", receipt_state="absent")
        if skey in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        if not isinstance(inbox_item_id, str) or not inbox_item_id.strip():
            raise StandInError(ERR_INVALID_PARAMS, "inbox_item_id must be a non-empty string")
        if decision not in {"approve", "reject"}:
            raise StandInError(ERR_INVALID_PARAMS, "decision must be approve or reject")
        if (
            isinstance(proposal_version, bool)
            or not isinstance(proposal_version, int)
            or proposal_version <= 0
            or not isinstance(content_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", content_sha256)
        ):
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "trusted non-empty T2 card binding required")
        if isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int) or now_ms >= expires_at_ms:
            raise StandInError(ERR_POLICY_DENIED, "inbox decision expired")
        mkey = (ch.owner_user_id or "", ch.profile_id or "", memory_id)
        rec = self.memories.get(mkey)
        if (
            rec is None
            or rec.tombstoned
            or mkey in self.tombstones_by_id
            or (rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions)
        ):
            raise StandInError(ERR_NOT_FOUND, "memory not found", receipt_state="absent")
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        if rec.tier != "T2_PROPOSED":
            raise StandInError(ERR_INVALID_PARAMS, "only T2_PROPOSED entries can be confirmed")
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        if rec.permission_revision != prof_rev:
            raise StandInError(ERR_POLICY_DENIED, "stale permission revision")
        if (
            rec.inbox_item_id != inbox_item_id
            or rec.proposal_version != proposal_version
            or rec.content_sha256 != content_sha256
        ):
            raise StandInError(
                ERR_IDEMPOTENCY_CONFLICT,
                "proposal version, content digest, or inbox_item_id mismatch",
            )
        if inbox_item_id in self.inbox_decisions:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "inbox decision already recorded")
        record: dict[str, object] = {
            "inbox_item_id": inbox_item_id,
            "owner_user_id": ch.owner_user_id,
            "profile_id": ch.profile_id,
            "approver_subject_id": ch.subject_id,
            "decided_in_session_id": ch.session_id,
            "memory_id": memory_id,
            "proposal_version": proposal_version,
            "content_sha256": content_sha256,
            "permission_revision": prof_rev,
            "decision": decision,
            "expires_at_ms": expires_at_ms,
            "consumed": False,
            "consumed_operation_key": None,
            "source": "verified_owner_inbox_decision",
        }
        self.inbox_decisions[inbox_item_id] = record
        return dict(record)

    def _screen_dlp_before_embed(self, text: str) -> None:
        if _contains_synthetic_secret(text):
            raise StandInError(ERR_BANK_CARD_DENY, "local DLP denied before embedding/network")

    def _get_profile_rev(self, owner_user_id: str | None, profile_id: str | None) -> int:
        return self.profile_revisions.get((owner_user_id or "", profile_id or ""), 0)

    def _bump_profile_rev(self, owner_user_id: str | None, profile_id: str | None) -> int:
        key = (owner_user_id or "", profile_id or "")
        next_rev = self.profile_revisions.get(key, 0) + 1
        self.profile_revisions[key] = next_rev
        return next_rev

    def _get_view_epoch(self, owner_user_id: str | None, profile_id: str | None) -> int:
        return self.view_epochs.get((owner_user_id or "", profile_id or ""), 0)

    def _bump_view_epoch(self, owner_user_id: str | None, profile_id: str | None) -> int:
        key = (owner_user_id or "", profile_id or "")
        next_epoch = self.view_epochs.get(key, 0) + 1
        self.view_epochs[key] = next_epoch
        return next_epoch

    @staticmethod
    def _channel_scope_id(ch: TrustedChannel) -> str:
        return ",".join(sorted(set(ch.project_ids)))

    def _require_owned_session(self, ch: TrustedChannel, session_id: str) -> tuple[str, str, str]:
        if not self._is_trusted_owner(ch):
            raise StandInError(ERR_POLICY_DENIED, "only owner manages session")
        skey = (ch.owner_user_id or "", ch.profile_id or "", session_id)
        if skey not in self.session_project or skey in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session not found")
        return skey

    def _allows_record_scope(self, ch: TrustedChannel, rec: MemoryRecord) -> bool:
        if ch.owner_user_id != rec.owner_user_id or ch.profile_id != rec.profile_id:
            return False
        if rec.visibility not in {"personal", "session_only", "project_restricted"}:
            return False
        if rec.visibility == "session_only" and ch.session_id != rec.session_id:
            return False
        if rec.visibility == "project_restricted" and (
            rec.project_id is None or rec.project_id not in ch.project_ids
        ):
            return False
        return True

    @staticmethod
    def _record_scope_id(rec: MemoryRecord) -> str:
        if rec.visibility == "session_only":
            return rec.session_id or ""
        if rec.visibility == "project_restricted":
            return rec.project_id or ""
        return rec.session_id or rec.project_id or ""

    def _active_share(
        self,
        ch: TrustedChannel,
        rec: MemoryRecord,
        now_ms: int,
        *,
        require_llm_inject: bool = False,
        require_source_disclosure: bool = False,
    ) -> ShareGrant | None:
        prof_rev = self._get_profile_rev(rec.owner_user_id, rec.profile_id)
        scope_id = self._record_scope_id(rec)
        for sh in self.shares.values():
            if (
                sh.memory_id != rec.memory_id
                or sh.owner_user_id != rec.owner_user_id
                or sh.owner_profile_id != rec.profile_id
                or sh.recipient_subject_id != ch.subject_id
                or sh.recipient_session_id != ch.session_id
                or sh.scope_id != scope_id
                or sh.data_version != rec.data_version
                or sh.permission_revision != prof_rev
                or rec.permission_revision != prof_rev
                or sh.revoked_at_ms is not None
                or now_ms >= sh.expires_at_ms
            ):
                continue
            if require_llm_inject and not sh.allow_llm_inject:
                continue
            if require_source_disclosure and not sh.allow_source_disclosure:
                continue
            return sh
        return None

    @staticmethod
    def _source_not_found() -> StandInError:
        return StandInError(ERR_NOT_FOUND, SOURCE_NOT_FOUND_MESSAGE, receipt_state="absent")

    def _is_visible(self, ch: TrustedChannel, rec: MemoryRecord, now_ms: int) -> tuple[bool, str | None]:
        if rec.tombstoned or rec.index_state != "searchable":
            return False, None
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions:
            return False, None
        if rec.tier == "T2_PROPOSED":
            return False, None
        # Scope is checked before the human branch: LLM prompt delivery and warmed-cache
        # revalidation must not expose session_only/project_restricted records outside the
        # channel's current scope. Separate owner UI/source reads live in get_source.
        if not self._allows_record_scope(ch, rec):
            return False, None
        if (
            ch.owner_user_id == rec.owner_user_id
            and ch.profile_id == rec.profile_id
            and self._is_trusted_owner(ch)
        ):
            return True, rec.content
        sh = self._active_share(ch, rec, now_ms, require_llm_inject=True)
        if sh is not None:
            return True, sh.sanitized_fragment
        return False, None

    def _visible_text_for_dedup(self, ch: TrustedChannel, rec: MemoryRecord, now_ms: int) -> str | None:
        is_owner = self._is_trusted_owner(ch)
        ok, visible_text = self._is_visible(ch, rec, now_ms)
        if ok and visible_text is not None:
            if not is_owner or rec.session_id in {ch.session_id, None}:
                return visible_text
        if (
            is_owner
            and ch.owner_user_id == rec.owner_user_id
            and ch.profile_id == rec.profile_id
            and rec.session_id == ch.session_id
            and self._allows_record_scope(ch, rec)
            and not rec.tombstoned
            and (rec.owner_user_id, rec.profile_id, rec.memory_id) not in self.tombstones_by_id
            and rec.index_state == "pending_index"
            and rec.tier != "T2_PROPOSED"
            and (rec.session_id is None or (rec.owner_user_id, rec.profile_id, rec.session_id) not in self.deleted_sessions)
        ):
            return rec.content
        return None

    def _check_replay_acl(self, ch: TrustedChannel, rec: MemoryRecord, now_ms: int) -> None:
        if rec.owner_user_id != ch.owner_user_id or rec.profile_id != ch.profile_id:
            raise StandInError(ERR_NOT_FOUND, "not found", receipt_state="absent")
        is_owner = self._is_trusted_owner(ch)
        if (
            rec.tombstoned
            or rec.index_state == "tombstoned"
            or (rec.owner_user_id, rec.profile_id, rec.memory_id) in self.tombstones_by_id
        ):
            msg = "memory_id is tombstoned and cannot be resurrected" if is_owner else "access denied"
            raise StandInError(ERR_POLICY_DENIED, msg)
        skey = (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "")
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted")
        if not is_owner:
            if skey in self.deleted_sessions:
                raise StandInError(ERR_NOT_FOUND, "session deleted")
            if skey in self.archived_sessions:
                raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
            prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
            if (
                rec.tier == "T2_PROPOSED"
                and rec.session_id == ch.session_id
                and rec.permission_revision == prof_rev
            ):
                return
            if not self._is_visible(ch, rec, now_ms)[0]:
                raise StandInError(ERR_POLICY_DENIED, "access denied")

    def _can_access_receipt_target(
        self,
        ch: TrustedChannel,
        rec: MemoryRecord,
        now_ms: int,
        *,
        receipt_subject_id: str | None = None,
    ) -> bool:
        if rec.owner_user_id != ch.owner_user_id or rec.profile_id != ch.profile_id:
            return False
        if (
            rec.tombstoned
            or rec.index_state == "tombstoned"
            or (rec.owner_user_id, rec.profile_id, rec.memory_id) in self.tombstones_by_id
        ):
            return False
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions:
            return False
        if self._is_trusted_owner(ch):
            return True
        if (
            receipt_subject_id is not None
            and ch.subject_id == receipt_subject_id
            and rec.session_id == ch.session_id
            and rec.tier == "T2_PROPOSED"
            and rec.index_state in {"pending_index", "searchable"}
            and rec.permission_revision == self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        ):
            return True
        ok, _text = self._is_visible(ch, rec, now_ms)
        return ok

    def _mint_memory_id(self, owner_user_id: str | None, profile_id: str | None) -> str:
        owner = owner_user_id or ""
        profile = profile_id or ""
        while True:
            candidate = "mem-srv-" + secrets.token_hex(12)
            if (
                (owner, profile, candidate) not in self.memories
                and (owner, profile, candidate) not in self.tombstones_by_id
            ):
                return candidate

    def put(
        self,
        ch: TrustedChannel,
        *,
        memory_id: str | None = None,
        tier: str,
        decay_class: str,
        content: str,
        operation_key: str,
        params_schema_version: int = 1,
        client_confirmed_by: str | None = None,
        client_profile_id: str | None = None,
        index_immediately: bool = True,
        remote_embedder: bool = False,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        self._require_trusted(ch)
        # DLP runs before governor_paused, embedding, and network (matches memory.rs).
        self._screen_dlp_before_embed(content)
        if self.governor_paused:
            raise StandInError(ERR_GOVERNOR_PAUSED, "PAUSE ALL active")
        skey = (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "")
        if skey in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted")
        if skey in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        if client_confirmed_by is not None:
            # Matches crates/guanxid/src/engine/memory.rs: INVALID_PARAMS (-32602).
            raise StandInError(ERR_INVALID_PARAMS, "confirmed_by must be omitted on memory.put")
        # Ignore client_profile_id; scope strictly by trusted channel.
        _ = client_profile_id
        if not isinstance(tier, str) or tier not in {"T0", "T1", "T2_HYPOTHESIS", "T2_PROPOSED", "T2_CONFIRMED"}:
            raise StandInError(ERR_POLICY_DENIED, "unknown memory tier")
        if tier == "T2_CONFIRMED":
            raise StandInError(ERR_POLICY_DENIED, "direct T2_CONFIRMED denied")
        if not isinstance(decay_class, str) or decay_class not in {"episodic", "semantic", "procedural", "pinned_hard"}:
            raise StandInError(ERR_INVALID_PARAMS, "unknown memory decay_class")
        is_owner = self._is_trusted_owner(ch)
        if not is_owner and (tier in {"T0", "T1"} or decay_class == "pinned_hard"):
            raise StandInError(ERR_POLICY_DENIED, "agent cannot set T0/T1/PINNED_HARD")
        effective_tier = "T2_PROPOSED" if tier == "T2_HYPOTHESIS" else tier
        if not is_owner:
            # Agents and non-owner humans never select server memory IDs: explicit IDs are rejected
            # before any lookup, identically for existing and unknown IDs, so existence is not an oracle.
            if memory_id is not None:
                raise StandInError(ERR_POLICY_DENIED, "agent cannot choose memory_id")
            server_generated_id = True
        else:
            if not isinstance(memory_id, str) or not memory_id:
                raise StandInError(ERR_INVALID_PARAMS, "memory_id must be a non-empty string")
            server_generated_id = False

        if is_owner and (effective_tier == "T0" or decay_class == "pinned_hard"):
            project_id, permission_revision = self._resolve_l4_put_scope(ch)
            approval_key = (
                ch.owner_user_id or "",
                ch.profile_id or "",
                ch.subject_id or "",
                ch.session_id or "",
                project_id or "",
                operation_key,
            )
            expected_binding = self._local_l4_put_binding_digest(
                ch,
                project_id=project_id,
                permission_revision=permission_revision,
                memory_id=memory_id,
                tier=tier,
                decay_class=decay_class,
                content=content,
                operation_key=operation_key,
            )
            if self._local_l4_put_confirmations.get(approval_key) != expected_binding:
                raise StandInError(
                    ERR_POLICY_DENIED,
                    "local L4 owner confirmation required for T0/PINNED_HARD",
                )

        digest = _canonical_digest(
            {
                "memory_id": memory_id,
                "tier": effective_tier,
                "decay_class": decay_class,
                "content": content,
            }
        )
        rk = (ch.owner_user_id or "", ch.profile_id or "", "memory.put", operation_key)
        if rk in self.receipts:
            creator_subject_id, prev_ver, prev_digest, prev_res = self.receipts[rk]
            if creator_subject_id != ch.subject_id:
                raise StandInError(ERR_POLICY_DENIED, "access denied")
            prev_mid = str(prev_res["memory_id"])
            prev_mkey = (ch.owner_user_id or "", ch.profile_id or "", prev_mid)
            if prev_mkey in self.tombstones_by_id:
                msg = "memory_id is tombstoned and cannot be resurrected" if is_owner else "access denied"
                raise StandInError(ERR_POLICY_DENIED, msg)
            prev_rec = self.memories.get(prev_mkey)
            if prev_rec is None:
                raise StandInError(ERR_POLICY_DENIED, "revoked before receipt delivery")
            self._check_replay_acl(ch, prev_rec, now_ms)
            if prev_ver != params_schema_version or prev_digest != digest:
                raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "idempotency conflict")
            return {**prev_res, "replayed": True}

        if server_generated_id:
            memory_id = self._mint_memory_id(ch.owner_user_id, ch.profile_id)
        # Scope records and tombstones by (owner_user_id, profile_id, memory_id) so foreign profiles
        # never observe collisions; ADR-0007 receipt uniqueness is (owner, profile, method, operation_key).
        mkey = (ch.owner_user_id or "", ch.profile_id or "", memory_id)
        existing = self.memories.get(mkey)
        if existing is not None:
            if existing.tombstoned:
                msg = "memory_id is tombstoned and cannot be resurrected" if is_owner else "access denied"
                raise StandInError(ERR_POLICY_DENIED, msg)
            if not is_owner:
                raise StandInError(ERR_POLICY_DENIED, "access denied")
            raise StandInError(ERR_INVALID_PARAMS, "memory_id already exists")
        if mkey in self.tombstones_by_id:
            msg = "memory_id is tombstoned and cannot be resurrected" if is_owner else "access denied"
            raise StandInError(ERR_POLICY_DENIED, msg)

        # Distinct operation_key: check semantic duplicate strictly over caller-visible non-quarantined entries.
        semantic_dup = any(
            (vis := self._visible_text_for_dedup(ch, r, now_ms)) is not None
            and vis.lower() == content.lower()
            for r in self.memories.values()
        )
        self.embed_calls += 1
        if remote_embedder:
            self.network_calls += 1
        rec = MemoryRecord(
            memory_id=memory_id,
            owner_user_id=ch.owner_user_id or "",
            profile_id=ch.profile_id or "",
            project_id=self.session_project.get(skey),
            session_id=ch.session_id,
            visibility="personal",
            tier=effective_tier,
            decay_class=decay_class,
            content=content,
            content_sha256=_sha256_hex(content),
            source_ref="put/local",
            data_version=1,
            proposal_version=1,
            permission_revision=self._get_profile_rev(ch.owner_user_id, ch.profile_id),
            embedding_score=0.5,
            index_state="searchable" if index_immediately else "pending_index",
        )
        self.memories[mkey] = rec
        res = {
            "memory_id": memory_id,
            "tier": effective_tier,
            "quarantined": effective_tier == "T2_PROPOSED",
            "index_state": rec.index_state,
            "semantic_duplicate_candidate": semantic_dup,
            "replayed": False,
        }
        self.receipts[rk] = (ch.subject_id or "", params_schema_version, digest, res)
        return res

    def get_receipt(
        self,
        ch: TrustedChannel,
        *,
        method: str,
        operation_key: str,
        target_memory_id: str | None = None,
        params_schema_version: int | None = None,
        request_digest: str | None = None,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        self._require_trusted(ch)
        if (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "") in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "not found", receipt_state="absent")
        rk = (ch.owner_user_id or "", ch.profile_id or "", method, operation_key)
        if rk not in self.receipts:
            # Never probe memories/tombstones by arbitrary target_memory_id before finding caller's receipt.
            raise StandInError(ERR_NOT_FOUND, "not found", receipt_state="absent")
        creator_subject_id, prev_ver, prev_digest, res = self.receipts[rk]
        if creator_subject_id != ch.subject_id:
            raise StandInError(ERR_NOT_FOUND, "not found", receipt_state="absent")
        res_mid = res.get("memory_id")
        if target_memory_id is not None and (res_mid is None or str(res_mid) != target_memory_id):
            raise StandInError(ERR_NOT_FOUND, "not found", receipt_state="absent")
        if res_mid is not None:
            rec = self.memories.get((ch.owner_user_id or "", ch.profile_id or "", str(res_mid)))
            if rec is None or not self._can_access_receipt_target(
                ch, rec, now_ms, receipt_subject_id=creator_subject_id
            ):
                raise StandInError(ERR_POLICY_DENIED, "revoked before receipt delivery", receipt_state=None)
        if (params_schema_version is not None and prev_ver != params_schema_version) or (
            request_digest is not None and prev_digest != request_digest
        ):
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "receipt schema version or request digest mismatch")
        return {"receipt_state": "committed", "result": res}

    def query_prompt(
        self,
        ch: TrustedChannel,
        *,
        query: str,
        limit: int = 10,
        now_ms: int = 1766490500000,
        revoke_before_deliver: str | None = None,
        use_cache: bool = False,
        remote_embedder: bool = False,
    ) -> list[dict[str, object]]:
        self._require_trusted(ch)
        self._screen_dlp_before_embed(query)
        if self.governor_paused:
            raise StandInError(ERR_GOVERNOR_PAUSED, "PAUSE ALL active")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise StandInError(ERR_INVALID_PARAMS, "limit must be a non-negative integer")
        if (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "") in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted")
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        cache_key = (
            ch.owner_user_id or "",
            ch.profile_id or "",
            ch.subject_id or "",
            ch.role or "",
            ch.session_id or "",
            tuple(sorted(set(ch.project_ids))),
            limit,
            query.strip().lower(),
        )
        if use_cache and cache_key in self.query_cache:
            cached_rev, cached_items = self.query_cache[cache_key]
            if cached_rev == prof_rev:
                # Re-check every item before returning cached value.
                verified: list[dict[str, object]] = []
                cache_still_current = True
                for cached_mid, cached_dv, cached_text in cached_items:
                    rec = self.memories.get((ch.owner_user_id or "", ch.profile_id or "", cached_mid))
                    if rec is None or rec.data_version != cached_dv:
                        cache_still_current = False
                        break
                    ok, text = self._is_visible(ch, rec, now_ms)
                    if not ok or text is None:
                        continue
                    if text != cached_text:
                        cache_still_current = False
                        break
                    verified.append({"memory_id": rec.memory_id, "text": text})
                if cache_still_current:
                    return verified

        self.embed_calls += 1
        if remote_embedder:
            self.network_calls += 1
        # Pre-top-K ACL filter: unauthorized higher-scoring records NEVER crowd out authorized ones.
        eligible: list[tuple[float, MemoryRecord, str]] = []
        for rec in self.memories.values():
            ok, text = self._is_visible(ch, rec, now_ms)
            if ok and text is not None:
                eligible.append((rec.embedding_score, rec, text))
        eligible.sort(key=lambda pair: (-pair[0], pair[1].memory_id))
        selected = eligible[:limit]

        if revoke_before_deliver is not None:
            sh = self.shares.get(revoke_before_deliver)
            if sh is not None:
                sh.revoked_at_ms = now_ms
                prof_rev = self._bump_profile_rev(sh.owner_user_id, sh.owner_profile_id)
            else:
                prof_rev = self._bump_profile_rev(ch.owner_user_id, ch.profile_id)

        # Re-check ACL immediately before delivery.
        out: list[dict[str, object]] = []
        cache_items: list[tuple[str, int, str]] = []
        for _score, rec, _text in selected:
            ok, text = self._is_visible(ch, rec, now_ms)
            if ok and text is not None:
                out.append({"memory_id": rec.memory_id, "text": text})
                cache_items.append((rec.memory_id, rec.data_version, text))
        self.query_cache[cache_key] = (prof_rev, cache_items)
        return out

    def get_source(self, ch: TrustedChannel, *, memory_id: str, now_ms: int = 1766490500000) -> str:
        self._require_trusted(ch)
        if (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "") in self.deleted_sessions:
            raise self._source_not_found()
        rec = self.memories.get((ch.owner_user_id or "", ch.profile_id or "", memory_id))
        if rec is None:
            raise self._source_not_found()
        if rec.tombstoned or rec.index_state != "searchable":
            raise self._source_not_found()
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions:
            raise self._source_not_found()
        # Quarantine T2_PROPOSED is never disclosed through the common source API, even to the owner.
        if rec.tier == "T2_PROPOSED":
            raise self._source_not_found()
        if (
            ch.owner_user_id == rec.owner_user_id
            and ch.profile_id == rec.profile_id
            and self._is_trusted_owner(ch)
        ):
            return rec.source_ref
        if not self._allows_record_scope(ch, rec):
            raise self._source_not_found()
        # Explicit source disclosure is independent of allow_llm_inject, but the grant is still
        # bound to owner/profile/subject/session/scope/data_version/permission_revision/expiry.
        if self._active_share(ch, rec, now_ms, require_source_disclosure=True) is not None:
            return rec.source_ref
        if self._active_share(ch, rec, now_ms, require_llm_inject=True) is not None:
            raise StandInError(ERR_POLICY_DENIED, "source disclosure requires separate grant")
        raise self._source_not_found()

    def share_action(
        self,
        ch: TrustedChannel,
        *,
        share_id: str,
        action: str,
        now_ms: int = 1766490500000,
    ) -> None:
        self._require_trusted(ch)
        sh = self.shares.get(share_id)
        if (
            sh is None
            or sh.owner_user_id != ch.owner_user_id
            or sh.owner_profile_id != ch.profile_id
            or sh.recipient_subject_id != ch.subject_id
            or sh.recipient_session_id != ch.session_id
        ):
            raise StandInError(ERR_NOT_FOUND, "share not found")
        rec = self.memories.get((sh.owner_user_id, sh.owner_profile_id, sh.memory_id))
        if (
            rec is None
            or not self._allows_record_scope(ch, rec)
            or sh.revoked_at_ms is not None
            or now_ms >= sh.expires_at_ms
            or sh.permission_revision != self._get_profile_rev(ch.owner_user_id, ch.profile_id)
            or sh.data_version != rec.data_version
            or sh.scope_id != self._record_scope_id(rec)
            or rec.permission_revision != self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        ):
            raise StandInError(ERR_POLICY_DENIED, "share revoked, expired, or stale revision")
        allowed = {
            "forward": sh.allow_forward,
            "export": sh.allow_export,
            "history": sh.include_history,
            "auto_index": sh.auto_index,
        }.get(action, False)
        if not allowed:
            raise StandInError(ERR_POLICY_DENIED, f"share action {action} denied")

    def confirm_t2(
        self,
        ch: TrustedChannel,
        *,
        memory_id: str,
        proposal_version: int,
        content_sha256: str,
        operation_key: str,
        inbox_item_id: str | None = None,
        params_schema_version: int = 1,
        client_confirmed_by: str | None = None,
        from_agui_event: bool = False,
        from_compaction: bool = False,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        self._require_trusted(ch)
        if (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "") in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "memory not found", receipt_state="absent")
        if from_agui_event or from_compaction:
            raise StandInError(ERR_POLICY_DENIED, "foreign event or compaction cannot confirm T2")
        if not self._is_trusted_owner(ch):
            raise StandInError(ERR_POLICY_DENIED, "only trusted profile owner may confirm T2")
        if client_confirmed_by is not None and client_confirmed_by != ch.subject_id:
            raise StandInError(ERR_POLICY_DENIED, "spoofed confirmed_by does not match channel")
        mkey = (ch.owner_user_id or "", ch.profile_id or "", memory_id)
        rec = self.memories.get(mkey)
        if (
            rec is None
            or rec.tombstoned
            or mkey in self.tombstones_by_id
            or (rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions)
        ):
            raise StandInError(ERR_NOT_FOUND, "memory not found", receipt_state="absent")
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        digest = _canonical_digest(
            {
                "memory_id": memory_id,
                "proposal_version": proposal_version,
                "content_sha256": content_sha256,
                "inbox_item_id": inbox_item_id,
            }
        )
        rk = (ch.owner_user_id or "", ch.profile_id or "", "memory.confirm_t2", operation_key)
        if rk in self.receipts:
            creator_subject_id, prev_ver, prev_digest, prev_res = self.receipts[rk]
            if creator_subject_id != ch.subject_id:
                raise StandInError(ERR_POLICY_DENIED, "access denied")
            prev_mid = str(prev_res["memory_id"])
            prev_rec = self.memories.get((ch.owner_user_id or "", ch.profile_id or "", prev_mid))
            if prev_rec is None or not self._can_access_receipt_target(
                ch, prev_rec, now_ms, receipt_subject_id=creator_subject_id
            ):
                raise StandInError(ERR_NOT_FOUND, "memory not found", receipt_state="absent")
            if prev_rec.permission_revision != prof_rev:
                raise StandInError(ERR_POLICY_DENIED, "stale permission revision")
            if prev_ver != params_schema_version or prev_digest != digest:
                raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "confirm_t2 idempotency conflict")
            return {**prev_res, "replayed": True}
        if rec.tier != "T2_PROPOSED":
            raise StandInError(ERR_INVALID_PARAMS, "only T2_PROPOSED entries can be confirmed")
        if (
            not isinstance(inbox_item_id, str)
            or not inbox_item_id.strip()
            or isinstance(proposal_version, bool)
            or not isinstance(proposal_version, int)
            or proposal_version <= 0
            or not isinstance(content_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", content_sha256)
        ):
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "trusted non-empty T2 card binding required")
        if rec.permission_revision != prof_rev:
            raise StandInError(ERR_POLICY_DENIED, "stale permission revision")
        if (
            rec.proposal_version != proposal_version
            or rec.content_sha256 != content_sha256
            or rec.inbox_item_id != inbox_item_id
        ):
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "proposal version, content digest, or inbox_item_id mismatch")
        dec = self.inbox_decisions.get(inbox_item_id)
        if dec is None:
            raise StandInError(ERR_POLICY_DENIED, "verified owner inbox decision required for confirm_t2")
        if (
            dec.get("source") != "verified_owner_inbox_decision"
            or dec.get("owner_user_id") != ch.owner_user_id
            or dec.get("profile_id") != ch.profile_id
            or dec.get("approver_subject_id") != ch.subject_id
            or dec.get("decision") != "approve"
        ):
            raise StandInError(ERR_POLICY_DENIED, "verified owner inbox approval required for confirm_t2")
        dec_exp = dec.get("expires_at_ms")
        if isinstance(dec_exp, bool) or not isinstance(dec_exp, int) or now_ms >= dec_exp:
            raise StandInError(ERR_POLICY_DENIED, "inbox decision expired")
        if dec.get("permission_revision") != prof_rev:
            raise StandInError(ERR_POLICY_DENIED, "stale inbox decision permission revision")
        if (
            dec.get("memory_id") != rec.memory_id
            or dec.get("proposal_version") != proposal_version
            or dec.get("content_sha256") != content_sha256
        ):
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "inbox decision binding mismatch")
        if dec.get("consumed") is True:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "inbox decision already consumed")
        dec["consumed"] = True
        dec["consumed_operation_key"] = operation_key
        rec.tier = "T2_CONFIRMED"
        rec.confirmed_by_subject_id = ch.subject_id
        rec.data_version += 1
        res = {
            "memory_id": rec.memory_id,
            "tier": rec.tier,
            "confirmed_by_subject_id": rec.confirmed_by_subject_id,
            "data_version": rec.data_version,
            "replayed": False,
        }
        self.receipts[rk] = (ch.subject_id or "", params_schema_version, digest, res)
        return res

    def archive_session(self, ch: TrustedChannel, *, session_id: str) -> None:
        self._require_trusted(ch)
        skey = self._require_owned_session(ch, session_id)
        self.archived_sessions.add(skey)

    def move_session(self, ch: TrustedChannel, *, session_id: str, target_project_id: str) -> int:
        self._require_trusted(ch)
        skey = self._require_owned_session(ch, session_id)
        if skey in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        self.session_project[skey] = target_project_id
        new_rev = self._bump_profile_rev(skey[0], skey[1])
        self._bump_view_epoch(skey[0], skey[1])
        # Existing shares keep old revision and do not resurrect on A -> B -> A.
        self.events.append(
            {
                "owner_user_id": skey[0],
                "profile_id": skey[1],
                "session_id": session_id,
                "project_id": target_project_id,
                "permission_revision": new_rev,
            }
        )
        return new_rev

    def delete_session(self, ch: TrustedChannel, *, session_id: str, now_ms: int) -> None:
        self._require_trusted(ch)
        skey = self._require_owned_session(ch, session_id)
        self.deleted_sessions.add(skey)
        owned_ids: set[str] = set()
        for r in self.memories.values():
            if r.session_id == session_id and r.owner_user_id == skey[0] and r.profile_id == skey[1]:
                owned_ids.add(r.memory_id)
                mkey = (r.owner_user_id, r.profile_id, r.memory_id)
                if not r.tombstoned:
                    self.tombstone_epoch += 1
                    r.tombstoned = True
                    r.index_state = "tombstoned"
                self.tombstones_by_id[mkey] = r.content_sha256
                self.tombstones_by_hash.add((r.owner_user_id, r.profile_id, r.content_sha256))
        for sh in self.shares.values():
            if sh.memory_id in owned_ids and sh.owner_user_id == skey[0] and sh.owner_profile_id == skey[1]:
                sh.revoked_at_ms = now_ms
        self._bump_profile_rev(skey[0], skey[1])
        self._bump_view_epoch(skey[0], skey[1])

    @staticmethod
    def _projection_target_key(ev: dict[str, object]) -> tuple[str, str] | None:
        if ev.get("memory_id") is not None:
            return ("memory", str(ev["memory_id"]))
        if ev.get("card_id") is not None:
            return ("card", str(ev["card_id"]))
        return None

    def _projection_item_for_event(
        self,
        ch: TrustedChannel,
        ev: dict[str, object],
        *,
        now_ms: int,
        prof_rev: int,
        view_epoch: int,
    ) -> tuple[tuple[str, str], dict[str, object]] | None:
        # Events are server-side records, but authorization never relies on event flags alone:
        # require an explicit current recipient (subject + session) and either a real visible
        # object with current grant/expiry/revocation/version or a trusted separately authorized
        # visible card. Membership/project_id/revision matches are not sufficient.
        if (
            ev.get("owner_user_id") != ch.owner_user_id
            or ev.get("profile_id") != ch.profile_id
            or ev.get("permission_revision") != prof_rev
            or ev.get("hidden")
            or ev.get("revoked")
            or ev.get("recipient_subject_id") != ch.subject_id
            or ev.get("recipient_session_id") != ch.session_id
        ):
            return None
        target = self._projection_target_key(ev)
        if target is None:
            return None
        kind, target_id = target
        if kind == "memory":
            rec = self.memories.get((ch.owner_user_id or "", ch.profile_id or "", target_id))
            if rec is None or rec.permission_revision != prof_rev:
                return None
            ok, _text = self._is_visible(ch, rec, now_ms)
            if not ok:
                return None
            item: dict[str, object] = {"memory_id": rec.memory_id}
            if rec.session_id is not None:
                item["session_id"] = rec.session_id
            if rec.project_id is not None:
                item["project_id"] = rec.project_id
            return target, item

        card = self.projection_cards.get(target_id)
        if not isinstance(card, dict):
            return None
        expires_at_ms = card.get("expires_at_ms")
        if (
            card.get("authorized") is not True
            or card.get("owner_user_id") != ch.owner_user_id
            or card.get("profile_id") != ch.profile_id
            or card.get("recipient_subject_id") != ch.subject_id
            or card.get("recipient_session_id") != ch.session_id
            or card.get("permission_revision") != prof_rev
            or card.get("view_epoch") != view_epoch
            or card.get("revoked_at_ms") is not None
            or isinstance(expires_at_ms, bool)
            or not isinstance(expires_at_ms, int)
            or now_ms >= expires_at_ms
        ):
            return None
        card_project = card.get("project_id")
        if card_project is not None and card_project not in ch.project_ids:
            return None
        item = {}
        for key in ("memory_id", "session_id", "project_id"):
            if card.get(key) is not None:
                item[key] = card[key]
        if not item:
            return None
        return target, item

    def _current_projection_snapshot(
        self,
        ch: TrustedChannel,
        *,
        now_ms: int,
        prof_rev: int,
        view_epoch: int,
        start_position: int = 0,
    ) -> list[dict[str, object]]:
        # Both resets and incremental windows resolve targets in reverse so a later
        # hidden/revoked event suppresses an earlier visible event in the same window.
        seen_targets: set[tuple[str | None, str | None, tuple[str, str]]] = set()
        snapshot_reversed: list[dict[str, object]] = []
        for ev in reversed(self.events[start_position:]):
            target = self._projection_target_key(ev)
            if target is None:
                continue
            if (
                ev.get("owner_user_id") != ch.owner_user_id
                or ev.get("profile_id") != ch.profile_id
                or ev.get("permission_revision") != prof_rev
                or ev.get("recipient_subject_id") != ch.subject_id
                or ev.get("recipient_session_id") != ch.session_id
            ):
                continue
            resolved_key = (ch.subject_id, ch.session_id, target)
            if resolved_key in seen_targets:
                continue
            if ev.get("hidden") or ev.get("revoked"):
                seen_targets.add(resolved_key)
                continue
            projected = self._projection_item_for_event(
                ch,
                ev,
                now_ms=now_ms,
                prof_rev=prof_rev,
                view_epoch=view_epoch,
            )
            if projected is not None:
                seen_targets.add(resolved_key)
                snapshot_reversed.append(projected[1])
        snapshot_reversed.reverse()
        return snapshot_reversed

    def _mint_filtered_projection_handle(self, binding: dict[str, object], position: int) -> str:
        # Opaque capability: independent random handle, no position/binding encoded in the token.
        while True:
            token = "fh-" + secrets.token_urlsafe(24)
            if token not in self.projection_handles:
                break
        self.projection_handles[token] = {"binding": dict(binding), "position": position}
        return token

    def poll_filtered_projection(
        self,
        ch: TrustedChannel,
        *,
        opaque_cursor: str | None = None,
        since_seq: object = _UNSET,
        cursor_floor: object = _UNSET,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        self._require_trusted(ch)
        if (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "") in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "projection not found", receipt_state="absent")
        if since_seq is not _UNSET:
            raise StandInError(ERR_POLICY_DENIED, "raw since_seq is not accepted for filtered projections")
        if cursor_floor is not _UNSET:
            raise StandInError(ERR_POLICY_DENIED, "raw cursor_floor is not accepted for filtered projections")
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        view_epoch = self._get_view_epoch(ch.owner_user_id, ch.profile_id)
        scope_id = self._channel_scope_id(ch)
        binding: dict[str, object] = {
            "owner_user_id": ch.owner_user_id or "",
            "profile_id": ch.profile_id or "",
            "subject_id": ch.subject_id or "",
            "session_id": ch.session_id or "",
            "scope_id": scope_id,
            "permission_revision": prof_rev,
            "view_epoch": view_epoch,
        }
        handle = self.projection_handles.get(opaque_cursor) if isinstance(opaque_cursor, str) else None
        reset_required = False
        start_position: int | None
        if opaque_cursor is None:
            start_position = None
        elif handle is not None and handle.get("binding") == binding:
            candidate = int(handle["position"])
            if candidate > len(self.events):
                start_position = None
                reset_required = True
            else:
                start_position = candidate
        else:
            start_position = None
            reset_required = True

        items = self._current_projection_snapshot(
            ch,
            now_ms=now_ms,
            prof_rev=prof_rev,
            view_epoch=view_epoch,
            start_position=0 if start_position is None else start_position,
        )
        new_cursor = self._mint_filtered_projection_handle(binding, len(self.events))
        return {
            "projection": "filtered",
            "reset_required": reset_required,
            "items": items,
            "opaque_cursor": new_cursor,
        }

    def decide_update_cas(
        self,
        ch: TrustedChannel,
        *,
        memory_id: str,
        expected_data_version: int,
        new_content: str,
        operation_key: str,
        l4_approved: bool = False,
        now_ms: int = 1766490500000,
    ) -> dict[str, object]:
        """Pure CAS decision example for #89; it never mutates records or stores receipts.

        Full memory.update (transactional apply, operation_key receipt replay before mutation,
        and archive/share side effects) remains a #35 runtime task.
        """
        self._require_trusted(ch)
        self._screen_dlp_before_embed(new_content)
        if self.governor_paused:
            raise StandInError(ERR_GOVERNOR_PAUSED, "PAUSE ALL active")
        if not self._is_trusted_owner(ch):
            # No edit right: fail before lookup for existing and unknown IDs alike.
            raise StandInError(ERR_POLICY_DENIED, "edit requires trusted profile owner")
        skey = (ch.owner_user_id or "", ch.profile_id or "", ch.session_id or "")
        if skey in self.deleted_sessions:
            raise StandInError(ERR_NOT_FOUND, "session deleted")
        if skey in self.archived_sessions:
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        mkey = (ch.owner_user_id or "", ch.profile_id or "", memory_id)
        rec = self.memories.get(mkey)
        if (
            rec is None
            or rec.tombstoned
            or rec.index_state == "tombstoned"
            or mkey in self.tombstones_by_id
            or (
                rec.session_id is not None
                and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.deleted_sessions
            )
        ):
            raise StandInError(ERR_NOT_FOUND, "memory not found", receipt_state="absent")
        if rec.session_id is not None and (rec.owner_user_id, rec.profile_id, rec.session_id) in self.archived_sessions:
            # Archive is read-only regardless of which session the caller uses.
            raise StandInError(ERR_POLICY_DENIED, "archived session is read-only")
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        if rec.permission_revision != prof_rev:
            raise StandInError(ERR_POLICY_DENIED, "stale permission revision")
        if (rec.tier == "T0" or rec.decay_class == "pinned_hard") and not l4_approved:
            raise StandInError(ERR_POLICY_DENIED, "L4 approval required for rules")
        if isinstance(expected_data_version, bool) or not isinstance(expected_data_version, int):
            raise StandInError(ERR_INVALID_PARAMS, "expected_data_version must be an integer")
        if expected_data_version != rec.data_version:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "stale data_version")
        return {
            "decision": "allow",
            "mutation_performed": False,
            "boundary": "pure_cas_decision_no_mutation_or_receipt_apply",
            "memory_id": rec.memory_id,
            "expected_data_version": rec.data_version,
            "next_data_version": rec.data_version + 1,
            "content_sha256": _sha256_hex(new_content),
            "operation_key": operation_key,
        }

    def delete_l4(
        self,
        ch: TrustedChannel,
        *,
        memory_id: str,
        l4_approved: bool,
        now_ms: int = 1766490600000,
    ) -> None:
        self._require_trusted(ch)
        if not self._is_trusted_owner(ch) or not l4_approved:
            raise StandInError(ERR_POLICY_DENIED, "L4 approval required for delete")
        mkey = (ch.owner_user_id or "", ch.profile_id or "", memory_id)
        rec = self.memories.get(mkey)
        if rec is None:
            raise StandInError(ERR_NOT_FOUND, "memory not found")
        self.tombstone_epoch += 1
        rec.tombstoned = True
        rec.index_state = "tombstoned"
        self.tombstones_by_id[mkey] = rec.content_sha256
        self.tombstones_by_hash.add((rec.owner_user_id, rec.profile_id, rec.content_sha256))
        for sh in self.shares.values():
            if (
                sh.memory_id == rec.memory_id
                and sh.owner_user_id == rec.owner_user_id
                and sh.owner_profile_id == rec.profile_id
                and sh.revoked_at_ms is None
            ):
                sh.revoked_at_ms = now_ms
        self._bump_profile_rev(ch.owner_user_id, ch.profile_id)
        self._bump_view_epoch(ch.owner_user_id, ch.profile_id)

    def restore_archive(
        self,
        ch: TrustedChannel,
        *,
        archive: dict[str, object],
        provided_sha256: str,
        l4_approved: bool,
    ) -> dict[str, int]:
        self._require_trusted(ch)
        if not self._is_trusted_owner(ch) or not l4_approved:
            raise StandInError(ERR_POLICY_DENIED, "L4 approval required for archive restore")
        if not re.fullmatch(r"[0-9a-f]{64}", provided_sha256):
            raise StandInError(ERR_INVALID_PARAMS, "ColdArchiveIndexEntry.sha256 must be 64 lowercase hex chars")
        if provided_sha256 != _compute_archive_sha256(archive):
            raise StandInError(ERR_POLICY_DENIED, "archive sha256 integrity mismatch")
        if (
            archive.get("owner_user_id") != ch.owner_user_id
            or archive.get("profile_id") != ch.profile_id
        ):
            raise StandInError(ERR_POLICY_DENIED, "archive missing or mismatched owner/profile")
        entries = archive["entries"]  # type: ignore[index]
        prof_rev = self._get_profile_rev(ch.owner_user_id, ch.profile_id)
        allowed_tiers = {"T0", "T1", "T2_PROPOSED", "T2_CONFIRMED", "T2_HYPOTHESIS"}
        allowed_decay = {"episodic", "semantic", "procedural", "pinned_hard"}
        allowed_visibility = {"personal", "session_only", "project_restricted"}
        allowed_index_states = {"pending_index", "searchable", "revoked", "tombstoned"}
        for entry in entries:
            entry_session = entry.get("session_id")
            if entry_session is not None and (not isinstance(entry_session, str) or not entry_session):
                raise StandInError(ERR_INVALID_PARAMS, "archive entry session_id must be a non-empty string")
        restored = 0
        blocked_tombstone = 0
        blocked_foreign_owner = 0
        blocked_existing_live = 0
        staged: dict[tuple[str, str, str], MemoryRecord] = {}
        for entry in entries:
            if entry.get("owner_user_id") != ch.owner_user_id or entry.get("profile_id") != ch.profile_id:
                blocked_foreign_owner += 1
                continue
            mid = entry["memory_id"]
            content = entry.get("content")
            if not isinstance(mid, str) or not mid or not isinstance(content, str):
                raise StandInError(ERR_INVALID_PARAMS, "archive entry memory_id and content must be valid strings")
            entry_session = entry.get("session_id")
            raw_index_state = entry.get("index_state")
            if raw_index_state is not None and raw_index_state not in allowed_index_states:
                raise StandInError(ERR_INVALID_PARAMS, "archive entry has invalid index_state")
            digest = _sha256_hex(content)
            mkey = (ch.owner_user_id or "", ch.profile_id or "", mid)
            existing = self.memories.get(mkey)
            if (
                mkey in self.tombstones_by_id
                or (ch.owner_user_id or "", ch.profile_id or "", digest) in self.tombstones_by_hash
                or (existing is not None and existing.tombstoned)
                or raw_index_state == "tombstoned"
                or (
                    entry_session is not None
                    and (ch.owner_user_id or "", ch.profile_id or "", entry_session) in self.deleted_sessions
                )
            ):
                blocked_tombstone += 1
                continue
            if existing is not None or mkey in staged:
                blocked_existing_live += 1
                continue
            # Screen DLP and validate source quarantine/ACL metadata atomically before committing any entry.
            self._screen_dlp_before_embed(content)
            raw_project = entry.get("project_id")
            if raw_project is not None and (not isinstance(raw_project, str) or not raw_project):
                raise StandInError(ERR_INVALID_PARAMS, "archive entry project_id must be a non-empty string")
            raw_tier = entry.get("tier")
            if raw_tier is None:
                # Fail-closed: missing tier stays quarantined in T2_PROPOSED until confirmed.
                effective_tier = "T2_PROPOSED"
            elif raw_tier in allowed_tiers:
                effective_tier = "T2_PROPOSED" if raw_tier == "T2_HYPOTHESIS" else raw_tier
            else:
                raise StandInError(ERR_INVALID_PARAMS, "archive entry has invalid tier")
            raw_decay = entry.get("decay_class")
            if raw_decay is None:
                effective_decay = "episodic"
            elif raw_decay in allowed_decay:
                effective_decay = raw_decay
            else:
                raise StandInError(ERR_INVALID_PARAMS, "archive entry has invalid decay_class")
            raw_visibility = entry.get("visibility")
            if raw_visibility is None:
                if raw_project is not None:
                    effective_visibility = "project_restricted"
                elif entry_session is not None:
                    effective_visibility = "session_only"
                else:
                    effective_visibility = "personal"
            elif raw_visibility in allowed_visibility:
                effective_visibility = raw_visibility
            else:
                raise StandInError(ERR_POLICY_DENIED, "archive entry has invalid visibility")
            if effective_visibility == "project_restricted" and raw_project is None:
                raise StandInError(ERR_POLICY_DENIED, "project_restricted archive entry requires project_id")
            if effective_visibility == "session_only" and entry_session is None:
                raise StandInError(ERR_POLICY_DENIED, "session_only archive entry requires session_id")
            raw_data_ver = entry.get("data_version")
            if raw_data_ver is None:
                data_version = 0
            else:
                parsed_dv = _non_neg_int(raw_data_ver)
                if parsed_dv is None:
                    raise StandInError(ERR_INVALID_PARAMS, "archive entry data_version must be non-negative int")
                data_version = parsed_dv
            raw_perm_rev = entry.get("permission_revision")
            if raw_perm_rev is None:
                perm_rev = 0
            else:
                parsed_pr = _non_neg_int(raw_perm_rev)
                if parsed_pr is None:
                    raise StandInError(ERR_INVALID_PARAMS, "archive entry permission_revision must be non-negative int")
                if parsed_pr > prof_rev:
                    raise StandInError(
                        ERR_POLICY_DENIED,
                        "archive entry permission_revision is ahead of current profile revision",
                    )
                perm_rev = parsed_pr
            raw_prop_ver = entry.get("proposal_version")
            if raw_prop_ver is None:
                prop_ver = 1
            else:
                parsed_pv = _non_neg_int(raw_prop_ver)
                if parsed_pv is None or parsed_pv < 1:
                    raise StandInError(ERR_INVALID_PARAMS, "archive entry proposal_version must be positive int")
                prop_ver = parsed_pv
            raw_source_ref = entry.get("source_ref")
            if raw_source_ref is None:
                source_ref = f"archive:{archive['archive_id']}"
            elif isinstance(raw_source_ref, str) and raw_source_ref:
                source_ref = raw_source_ref
            else:
                raise StandInError(ERR_INVALID_PARAMS, "archive entry source_ref must be a non-empty string")
            raw_inbox_id = entry.get("inbox_item_id")
            if raw_inbox_id is not None and (not isinstance(raw_inbox_id, str) or not raw_inbox_id):
                raise StandInError(ERR_INVALID_PARAMS, "archive entry inbox_item_id must be a non-empty string")
            # Never restore directly to searchable; require re-index & ACL check (revoked stays revoked).
            effective_index_state = "revoked" if raw_index_state == "revoked" else "pending_index"
            staged[mkey] = MemoryRecord(
                memory_id=mid,
                owner_user_id=entry["owner_user_id"],
                profile_id=entry["profile_id"],
                project_id=raw_project,
                session_id=entry_session,
                visibility=effective_visibility,
                tier=effective_tier,
                decay_class=effective_decay,
                content=content,
                content_sha256=digest,
                source_ref=source_ref,
                data_version=data_version,
                proposal_version=prop_ver,
                permission_revision=perm_rev,
                embedding_score=0.4,
                index_state=effective_index_state,
                inbox_item_id=raw_inbox_id,
            )
            restored += 1
        self.memories.update(staged)
        return {
            "restored": restored,
            "blocked_by_tombstone": blocked_tombstone,
            "blocked_foreign_owner": blocked_foreign_owner,
            "blocked_existing_live": blocked_existing_live,
        }


def _make_channel(raw: dict[str, object], **overrides: object) -> TrustedChannel:
    base = dict(
        owner_user_id=raw["owner_user_id"],
        profile_id=raw["profile_id"],
        subject_id=raw["subject_id"],
        role=raw["role"],
        peer_trust_scope=raw["peer_trust_scope"],
        project_ids=tuple(raw["project_ids"]),  # type: ignore[arg-type]
        session_id=raw["session_id"],
    )
    base.update(overrides)
    return TrustedChannel(**base)  # type: ignore[arg-type]


_RPC_ERROR_MATRIX_BASELINE = {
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
_RPC_ERROR_MATRIX_EXTENDED = {
    **_RPC_ERROR_MATRIX_BASELINE,
    "IDEMPOTENCY_CONFLICT": -32008,
}
_RPC_REPLAY_CONSTS = {
    "RPC_REPLAY_V1_CAPABILITY": "rpc_replay_v1",
    "OPERATION_GET_RECEIPT_METHOD": "operation.get_receipt",
}
_RUST_STRING_OR_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_RPC_ERROR_CONST_RE = re.compile(
    r"(?m)^\s*pub\s+const\s+([A-Z][A-Z0-9_]*)\s*:\s*Self\s*=\s*Self\(\s*(-?\d+)\s*\)\s*;"
)
_RPC_REPLAY_CONST_RE = re.compile(
    r"(?m)^\s*pub\s+const\s+([A-Z][A-Z0-9_]*)\s*:\s*&\s*(?:'static\s+)?str\s*=\s*\"([^\"]*)\"\s*;"
)
_RPC_REPLAY_USE_RE = re.compile(r"(?m)^\s*pub\s+use\s+(?:self::)?replay::([^;]+);")


def _strip_rust_comments(source: str) -> str:
    return _RUST_STRING_OR_COMMENT_RE.sub(
        lambda m: m.group(0) if m.group(0).startswith('"') else "", source
    )


def _parse_rpc_error_consts(source: str) -> list[tuple[str, int]]:
    return [
        (name, int(code))
        for name, code in _RPC_ERROR_CONST_RE.findall(_strip_rust_comments(source))
    ]


def _parse_replay_consts(source: str) -> list[tuple[str, str]]:
    return _RPC_REPLAY_CONST_RE.findall(_strip_rust_comments(source))


def _parse_replay_reexports(source: str) -> list[str]:
    names: list[str] = []
    for raw in _RPC_REPLAY_USE_RE.findall(_strip_rust_comments(source)):
        item = raw.strip()
        if item == "*":
            names.extend(_RPC_REPLAY_CONSTS)
        elif item.startswith("{") and item.endswith("}"):
            names.extend(part.strip() for part in item[1:-1].split(",") if part.strip())
        else:
            names.append(item)
    return names


def _check_rpc_error_contract(rpc_source: str, replay_source: str | None) -> str:
    pairs = _parse_rpc_error_consts(rpc_source)
    ordered = sorted(pairs)
    if ordered == sorted(_RPC_ERROR_MATRIX_BASELINE.items()):
        variant = "baseline"
    elif ordered == sorted(_RPC_ERROR_MATRIX_EXTENDED.items()):
        variant = "extended"
    else:
        raise AssertionError(f"unsupported RpcErrorCode Self constant matrix: {pairs!r}")

    direct_replay = [
        pair
        for pair in _parse_replay_consts(rpc_source)
        if pair[0] in _RPC_REPLAY_CONSTS
    ]
    if direct_replay:
        raise AssertionError("replay constants must be declared in replay.rs, not rpc/mod.rs")
    replay_consts = [
        pair
        for pair in (_parse_replay_consts(replay_source) if replay_source is not None else [])
        if pair[0] in _RPC_REPLAY_CONSTS
    ]
    reexports = _parse_replay_reexports(rpc_source)
    replay_consts_ok = sorted(replay_consts) == sorted(_RPC_REPLAY_CONSTS.items())
    reexports_ok = all(
        reexports.count(name) == 1 for name in _RPC_REPLAY_CONSTS
    )
    if variant == "baseline":
        if replay_source is not None or replay_consts or reexports:
            raise AssertionError("replay extension markers present without IDEMPOTENCY_CONFLICT -32008")
    elif replay_source is None or not replay_consts_ok or not reexports_ok:
        raise AssertionError(
            "IDEMPOTENCY_CONFLICT -32008 requires replay constants in replay.rs and both re-exports"
        )
    return variant


class TestMemoryAccessP0(unittest.TestCase):
    """P0 (#89): memory isolation, trusted channel, DLP pre-embed, pre-top-K, T2, L4 tombstone."""

    def setUp(self) -> None:
        self.data = json.loads(FIX_MEM.read_text(encoding="utf-8"))
        self.ids = self.data["identities"]
        self.alice = _make_channel(self.ids["alice_owner"])
        self.exec_a = _make_channel(self.ids["alice_executor"])
        self.bob = _make_channel(self.ids["bob_member_s2"])
        self.carol = _make_channel(self.ids["carol_beta"])
        self.eve = _make_channel(self.ids["eve_other_profile"])
        self.guest = _make_channel(self.ids["guest_peer"])
        self.store = MemoryPortStandIn(self.data)

    def test_contract_sources_match_v09_baseline_and_proposed_gaps(self) -> None:
        mem_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "memory_otel.rs").read_text(encoding="utf-8")
        lib_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs").read_text(encoding="utf-8")
        rpc_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "mod.rs").read_text(encoding="utf-8")
        methods_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs").read_text(encoding="utf-8")

        self.assertIn("pub const MAX_ACTIVE_VECTORS: usize = 50_000;", mem_rs)
        self.assertIn("pub const ACTR_TAU_ZERO_SECS: u64 = 3_600;", mem_rs)
        self.assertIn("!matches!(self, MemoryTier::T2Proposed)", mem_rs)
        self.assertIn('pub const SCHEMA_NAMESPACE: &str = "guanxi.v1";', lib_rs)
        self.assertIn("pub const MAX_SAFE_JS_INT: u64 = 9_007_199_254_740_991;", lib_rs)

        replay_path = ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "replay.rs"
        replay_rs = replay_path.read_text(encoding="utf-8") if replay_path.exists() else None
        self.assertIn(_check_rpc_error_contract(rpc_rs, replay_rs), {"baseline", "extended"})

        found_methods = set(re.findall(r'=> \("([a-z0-9_.]+)",\s*read_only:\s*(?:true|false)\)', methods_rs))
        self.assertEqual(len(found_methods), 21)
        for m in self.data["contract_baseline"]["implemented_methods"]:
            self.assertIn(m, found_methods)
        for m in self.data["contract_baseline"]["proposed_methods_for_35"]:
            self.assertNotIn(m, found_methods)
        receipt_baseline = self.data["contract_baseline"]["operation_get_receipt_baseline"]
        self.assertEqual(receipt_baseline["min_issue"], 97)
        self.assertEqual(receipt_baseline["before_issue"], 35)
        self.assertFalse(receipt_baseline["implemented_in_v090"])

    def test_rpc_error_contract_rejects_alias_partial_and_duplicate_declarations(self) -> None:
        baseline_rpc = "\n".join(
            f"pub const {name}: Self = Self({code});"
            for name, code in sorted(_RPC_ERROR_MATRIX_BASELINE.items())
        )
        replay_rs = "\n".join(
            f'pub const {name}: &str = "{value}";'
            for name, value in sorted(_RPC_REPLAY_CONSTS.items())
        )
        reexport = "pub use replay::{OPERATION_GET_RECEIPT_METHOD, RPC_REPLAY_V1_CAPABILITY};"
        extended_rpc = (
            baseline_rpc
            + "\npub const IDEMPOTENCY_CONFLICT: Self = Self(-32008);\n"
            + reexport
        )
        code_only_rpc = (
            baseline_rpc + "\npub const IDEMPOTENCY_CONFLICT: Self = Self(-32008);\n"
        )
        multiline_reexport = (
            "pub use replay::{\n"
            "    canonicalize_replay_params_json,\n"
            "    canonicalize_replay_request_payload,\n"
            "    is_clean_rpc_method_name,\n"
            "    validate_operation_get_receipt_params_shape,\n"
            "    OperationReceiptPort,\n"
            "    VersionCapabilitiesResponse,\n"
            "    MAX_OPERATION_KEY_LEN,\n"
            "    MAX_RPC_METHOD_LEN,\n"
            "    MIN_OPERATION_KEY_LEN,\n"
            "    OPERATION_GET_RECEIPT_METHOD,\n"
            "    REPLAY_MINIMAL_MUTATING_METHODS,\n"
            "    RPC_REPLAY_V1_CAPABILITY,\n"
            "};"
        )
        expanded_replay_rs = (
            'pub const UNRELATED_REPLAY_MARKER: &str = "ignored";\n'
            + replay_rs
            + "\npub const MIN_OPERATION_KEY_LEN: usize = 1;"
        )
        expanded_rpc = code_only_rpc + "\n" + multiline_reexport

        self.assertEqual(_check_rpc_error_contract(baseline_rpc, None), "baseline")
        self.assertEqual(_check_rpc_error_contract(extended_rpc, replay_rs), "extended")
        self.assertEqual(
            _check_rpc_error_contract(expanded_rpc, expanded_replay_rs),
            "extended",
        )
        self.assertEqual(
            _check_rpc_error_contract(
                baseline_rpc + "\n// pub const IDEMPOTENCY_CONFLICT: Self = Self(-32008);\n",
                None,
            ),
            "baseline",
        )

        partial_replay = "\n".join(
            line
            for line in replay_rs.splitlines()
            if "RPC_REPLAY_V1_CAPABILITY" not in line
        )
        cases = [
            (
                "alias for -32008",
                extended_rpc.replace("IDEMPOTENCY_CONFLICT", "IDEMP_ALIAS"),
                replay_rs,
            ),
            (
                "IDEMPOTENCY_CONFLICT with wrong code",
                extended_rpc.replace("Self(-32008)", "Self(-32001)"),
                replay_rs,
            ),
            (
                "duplicate error declaration",
                extended_rpc + "\npub const IDEMPOTENCY_CONFLICT: Self = Self(-32008);\n",
                replay_rs,
            ),
            (
                "replay constants without error code",
                baseline_rpc + "\n" + reexport,
                replay_rs,
            ),
            (
                "error code without replay constants",
                code_only_rpc,
                None,
            ),
            (
                "error code with missing capability constant",
                code_only_rpc + "\n" + reexport,
                partial_replay,
            ),
            (
                "error code with partial re-export",
                code_only_rpc + "\npub use replay::RPC_REPLAY_V1_CAPABILITY;\n",
                replay_rs,
            ),
            (
                "duplicate replay re-export",
                expanded_rpc + "\npub use replay::RPC_REPLAY_V1_CAPABILITY;\n",
                expanded_replay_rs,
            ),
            (
                "duplicate replay constant declaration",
                extended_rpc,
                replay_rs
                + '\npub const OPERATION_GET_RECEIPT_METHOD: &str = "operation.get_receipt";\n',
            ),
        ]
        for label, rpc_source, replay_source in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    _check_rpc_error_contract(rpc_source, replay_source)

    def test_trusted_channel_cedar_diagnostics_guest_and_cross_profile_oracles(self) -> None:
        bad_ctx = _make_channel(self.ids["alice_owner"], profile_id=None)
        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(bad_ctx, query="")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        cedar_err = _make_channel(
            self.ids["alice_owner"],
            cedar_raw_decision="allow",
            cedar_diagnostics_errors=("missing attribute project_id",),
        )
        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(cedar_err, query="fitness")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        meta_down = _make_channel(self.ids["alice_owner"], metadata_available=False)
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(meta_down, method="memory.put", operation_key="op-missing")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(ctx.exception.receipt_state)

        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(self.guest, query="")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Arbitrary target_memory_id without a matching caller receipt never leaks existence (-32006).
        for probe_mid in ("mem-personal-01", "mem-t2-hyp-01", "mem-proj-01", "mem-does-not-exist"):
            with self.assertRaises(StandInError) as ctx:
                self.store.get_receipt(
                    self.bob,
                    method="memory.put",
                    operation_key="op-missing",
                    target_memory_id=probe_mid,
                )
            self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
            self.assertEqual(ctx.exception.receipt_state, "absent")

        # Own committed receipt whose target is later tombstoned -> -32001 WITHOUT receipt_state oracle.
        bob_put = self.store.put(
            self.bob,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="Bob note to revoke",
            operation_key="op-bob-rev",
        )
        bob_mid = str(bob_put["memory_id"])
        self.assertTrue(bob_mid.startswith("mem-srv-"))
        # Cannot use own valid operation_key to probe another memory_id inside the profile.
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(
                self.bob,
                method="memory.put",
                operation_key="op-bob-rev",
                target_memory_id="mem-personal-01",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        rev_store = MemoryPortStandIn(self.data)
        rev_put = rev_store.put(
            self.bob,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="Bob note to tombstone",
            operation_key="op-bob-rev",
        )
        rev_mid = str(rev_put["memory_id"])
        rev_store.delete_l4(self.alice, memory_id=rev_mid, l4_approved=True)
        with self.assertRaises(StandInError) as ctx:
            rev_store.get_receipt(
                self.bob,
                method="memory.put",
                operation_key="op-bob-rev",
                target_memory_id=rev_mid,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(ctx.exception.receipt_state)

        # Foreign profile lookup -> -32006 with receipt_state="absent".
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(
                self.eve,
                method="memory.put",
                operation_key="op-bob-rev",
                target_memory_id=bob_mid,
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")

        # Agent-selected IDs are rejected identically before lookup for existing and unknown IDs.
        memories_before = set(self.store.memories)
        receipts_before = set(self.store.receipts)
        explicit_id_messages: list[str] = []
        for idx, explicit_id in enumerate(("mem-proj-01", "mem-agent-unknown-id")):
            with self.assertRaises(StandInError) as ctx:
                self.store.put(
                    self.bob,
                    memory_id=explicit_id,
                    tier="T2_HYPOTHESIS",
                    decay_class="episodic",
                    content=f"Agent explicit ID attempt {idx}",
                    operation_key=f"op-agent-explicit-{idx}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            explicit_id_messages.append(ctx.exception.message)
        self.assertEqual(len(set(explicit_id_messages)), 1)
        self.assertEqual(set(self.store.memories), memories_before)
        self.assertEqual(set(self.store.receipts), receipts_before)

    def test_dlp_blocks_before_embedding_and_network_with_no_false_positive(self) -> None:
        dlp = self.data["dlp_samples"]
        untrusted = _make_channel(self.ids["alice_owner"], profile_id=None)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                untrusted,
                memory_id="mem-untrusted-secret",
                tier="T1",
                decay_class="semantic",
                content=dlp["blocked_note_pan"],
                operation_key="op-untrusted-dlp",
                remote_embedder=True,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(untrusted, query=dlp["blocked_query_cvv"], remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(self.store.embed_calls, 0)
        self.assertEqual(self.store.network_calls, 0)
        self.store.governor_paused = True
        for bad_text in (dlp["blocked_note_pan"], dlp["blocked_note_token"]):
            with self.assertRaises(StandInError) as ctx:
                self.store.put(
                    self.alice,
                    memory_id="mem-bad",
                    tier="T1",
                    decay_class="semantic",
                    content=bad_text,
                    operation_key="op-bad-dlp",
                    remote_embedder=True,
                )
            self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
        with self.assertRaises(StandInError) as ctx:
            self.store.decide_update_cas(
                self.alice,
                memory_id="mem-proj-01",
                expected_data_version=1,
                new_content=dlp["blocked_note_pan"],
                operation_key="op-update-dlp",
            )
        self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
        with self.assertRaises(StandInError) as ctx:
            self.store.decide_update_cas(
                untrusted,
                memory_id="mem-proj-01",
                expected_data_version=1,
                new_content=dlp["blocked_note_pan"],
                operation_key="op-update-untrusted",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.store.governor_paused = False

        memories_before = set(self.store.memories)
        receipts_before = set(self.store.receipts)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-bad-token-unpaused",
                tier="T1",
                decay_class="semantic",
                content=dlp["blocked_note_token"],
                operation_key="op-bad-token-unpaused",
                remote_embedder=True,
            )
        self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
        self.assertEqual(set(self.store.memories), memories_before)
        self.assertEqual(set(self.store.receipts), receipts_before)
        self.assertEqual((self.store.embed_calls, self.store.network_calls), (0, 0))

        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(self.alice, query=dlp["blocked_query_cvv"], remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
        self.assertEqual(self.store.embed_calls, 0)
        self.assertEqual(self.store.network_calls, 0)

        # pan.rs and company must NOT trigger false-positive BANK_CARD_DENY.
        ack = self.store.put(
            self.alice,
            memory_id="mem-safe-filename",
            tier="T1",
            decay_class="semantic",
            content=dlp["allowed_note_filenames"],
            operation_key="op-safe-1",
            remote_embedder=True,
        )
        self.assertEqual(ack["memory_id"], "mem-safe-filename")
        self.assertEqual(self.store.embed_calls, 1)
        self.assertEqual(self.store.network_calls, 1)

    def test_query_prompt_pause_after_trusted_and_dlp_blocks_cache_embed_and_network(self) -> None:
        store = MemoryPortStandIn(self.data)
        bob = _make_channel(self.ids["bob_member_s2"])
        dlp = self.data["dlp_samples"]

        # Warm cache through the normal path with one embed/network call recorded.
        warm = store.query_prompt(bob, query="fitness", limit=1, use_cache=True, remote_embedder=True)
        self.assertEqual([item["memory_id"] for item in warm], ["mem-proj-01"])
        self.assertEqual((store.embed_calls, store.network_calls), (1, 1))

        store.governor_paused = True
        # Warm cache hit must fail with PAUSE before returning cached items or calling embedder.
        with self.assertRaises(StandInError) as ctx:
            store.query_prompt(bob, query="fitness", limit=1, use_cache=True, remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_GOVERNOR_PAUSED)
        self.assertEqual((store.embed_calls, store.network_calls), (1, 1))

        # Cold path (cache miss) also fails before embedding/network and without caching.
        with self.assertRaises(StandInError) as ctx:
            store.query_prompt(bob, query="cold query", limit=1, use_cache=True, remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_GOVERNOR_PAUSED)
        self.assertEqual((store.embed_calls, store.network_calls), (1, 1))

        # DLP keeps priority over PAUSE for secret query text; trusted check remains first.
        with self.assertRaises(StandInError) as ctx:
            store.query_prompt(bob, query=dlp["blocked_query_cvv"], remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
        untrusted = _make_channel(self.ids["alice_owner"], profile_id=None)
        with self.assertRaises(StandInError) as ctx:
            store.query_prompt(untrusted, query=dlp["blocked_query_cvv"], remote_embedder=True)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((store.embed_calls, store.network_calls), (1, 1))

        # Positive control: after resume warm cache serves without new calls; cold miss costs one.
        store.governor_paused = False
        warm_again = store.query_prompt(bob, query="fitness", limit=1, use_cache=True, remote_embedder=True)
        self.assertEqual([item["memory_id"] for item in warm_again], ["mem-proj-01"])
        self.assertEqual((store.embed_calls, store.network_calls), (1, 1))
        cold_ok = store.query_prompt(bob, query="cold query", limit=1, use_cache=True, remote_embedder=True)
        self.assertEqual([item["memory_id"] for item in cold_ok], ["mem-proj-01"])
        self.assertEqual((store.embed_calls, store.network_calls), (2, 2))

    def test_pre_top_k_empty_query_source_probe_fragment_bounds_and_cache_revocation(self) -> None:
        # Rank 1 (0.99) is unauthorized mem-personal-01; rank 2 (0.80) is authorized share-mem-01.
        results = self.store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)
        self.assertEqual([r["memory_id"] for r in results], ["mem-proj-01"])
        self.assertEqual(results[0]["text"], "Check architecture fitness before contract merge.")

        # Empty query never dumps private notes or T2_PROPOSED; negative/bool limit rejected.
        empty_bob = self.store.query_prompt(self.bob, query="   ", limit=10)
        self.assertEqual([r["memory_id"] for r in empty_bob], ["mem-proj-01"])
        self.assertEqual(self.store.query_prompt(self.eve, query=""), [])
        self.assertEqual(self.store.query_prompt(self.bob, query="fitness", limit=0), [])
        for bad_limit in (-1, True):
            with self.assertRaises(StandInError) as ctx:
                self.store.query_prompt(self.bob, query="fitness", limit=bad_limit)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        # Known-ID source probes fail closed (including active allow_source_disclosure grant
        # when recipient_session_id mismatches or target record is tombstoned).
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.eve, memory_id="mem-personal-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        src_share = self.store.shares["share-mem-01"]
        src_share.allow_source_disclosure = True
        bob_wrong_sess = _make_channel(self.ids["bob_member_s2"], session_id="sess-other")
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(bob_wrong_sess, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].tombstoned = True
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].tombstoned = False
        self.assertEqual(self.store.get_source(self.bob, memory_id="mem-proj-01"), "sess-1/msg-2/res-2")
        src_share.allow_source_disclosure = False

        # Fragment grant does not permit history, auto_index, forward, or export.
        for forbidden in ("forward", "export", "history", "auto_index"):
            with self.assertRaises(StandInError) as ctx:
                self.store.share_action(self.bob, share_id="share-mem-01", action=forbidden)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # share_action enforces recipient_session_id, expiry, revocation, and profile permission_revision.
        bob_other_sess = _make_channel(self.ids["bob_member_s2"], session_id="sess-other")
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(bob_other_sess, share_id="share-mem-01", action="forward")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(self.bob, share_id="share-mem-01", action="forward", now_ms=1766576400001)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.store.shares["share-mem-01"].revoked_at_ms = 1766490400000
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(self.bob, share_id="share-mem-01", action="forward")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.store.shares["share-mem-01"].revoked_at_ms = None
        alice_key = ("owner-alice", "profile-alice")
        orig_rev = self.store.profile_revisions[alice_key]
        self.store.profile_revisions[alice_key] = orig_rev + 1
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(self.bob, share_id="share-mem-01", action="forward")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.store.profile_revisions[alice_key] = orig_rev
        # Grant actions also re-check the recipient's current project/session ACL.
        self.store.shares["share-mem-01"].allow_forward = True
        bob_no_proj = _make_channel(self.ids["bob_member_s2"], project_ids=())
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(bob_no_proj, share_id="share-mem-01", action="forward")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(
            self.store.share_action(self.bob, share_id="share-mem-01", action="forward")
        )
        self.store.shares["share-mem-01"].allow_forward = False

        # Cache key isolates session_id and limit (warm cache for sess-2/limit=1 must not serve sess-other).
        self.assertEqual(self.store.query_prompt(bob_other_sess, query="fitness", limit=1, use_cache=True), [])
        self.assertEqual(
            [r["memory_id"] for r in self.store.query_prompt(self.alice, query="fitness", limit=1, use_cache=True)],
            ["mem-personal-01"],
        )
        self.assertEqual(
            len(self.store.query_prompt(self.alice, query="fitness", limit=10, use_cache=True)),
            4,
        )
        # Visibility enforces session_only and project_restricted even if a matching ShareGrant exists.
        self.assertEqual(self.store.query_prompt(self.carol, query=""), [])
        self.store.shares["share-beta-blocked"] = ShareGrant(
            share_id="share-beta-blocked",
            memory_id="mem-proj-01",
            owner_user_id="owner-alice",
            owner_profile_id="profile-alice",
            recipient_subject_id="member-carol",
            recipient_session_id="sess-beta-1",
            sanitized_fragment="should stay hidden from proj-beta",
            allow_llm_inject=True,
            allow_forward=False,
            allow_export=False,
            allow_source_disclosure=False,
            include_history=False,
            auto_index=False,
            permission_revision=2,
            expires_at_ms=1766576400000,
            data_version=1,
            scope_id="proj-alpha",
        )
        self.store.shares["share-sess-blocked"] = ShareGrant(
            share_id="share-sess-blocked",
            memory_id="mem-session-01",
            owner_user_id="owner-alice",
            owner_profile_id="profile-alice",
            recipient_subject_id="member-bob",
            recipient_session_id="sess-2",
            sanitized_fragment="should stay hidden from sess-2",
            allow_llm_inject=True,
            allow_forward=False,
            allow_export=False,
            allow_source_disclosure=False,
            include_history=False,
            auto_index=False,
            permission_revision=2,
            expires_at_ms=1766576400000,
            data_version=1,
            scope_id="sess-1",
        )
        self.assertEqual(self.store.query_prompt(self.carol, query=""), [])
        self.assertEqual([r["memory_id"] for r in self.store.query_prompt(self.bob, query="")], ["mem-proj-01"])
        del self.store.shares["share-beta-blocked"]
        del self.store.shares["share-sess-blocked"]

        # alice_executor (same owner/profile, non-human) cannot read personal/T2_PROPOSED or source.
        self.assertEqual(self.store.query_prompt(self.exec_a, query=""), [])
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.exec_a, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        with self.assertRaises(StandInError) as ctx:
            self.store.move_session(self.exec_a, session_id="sess-1", target_project_id="proj-beta")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.delete_session(self.exec_a, session_id="sess-1", now_ms=1766490600000)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Pre-warmed cache hit at same permission_revision MUST still suppress item revoked later.
        self.store.shares["share-mem-01"].revoked_at_ms = 1766490500000
        cached_after_item_revoke = self.store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)
        self.assertEqual(cached_after_item_revoke, [])
        self.store.shares["share-mem-01"].revoked_at_ms = None

        # Revocation between fetch and delivery suppresses output AND invalidates cached result.
        during_revoke = self.store.query_prompt(
            self.bob,
            query="fitness",
            limit=1,
            revoke_before_deliver="share-mem-01",
            use_cache=False,
        )
        self.assertEqual(during_revoke, [])
        from_cache = self.store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)
        self.assertEqual(from_cache, [])

    def test_move_a_b_a_cursor_invalidation_and_delete_session(self) -> None:
        # Cross-profile owner checks for session lifecycle operations and L4 delete.
        with self.assertRaises(StandInError) as ctx:
            self.store.archive_session(self.eve, session_id="sess-1")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.move_session(self.eve, session_id="sess-1", target_project_id="proj-beta")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.delete_session(self.eve, session_id="sess-1", now_ms=1766490600000)
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.delete_l4(self.eve, memory_id="mem-proj-01", l4_approved=True)
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

        # session.archive on an unrevoked share keeps Bob's snapshot readable while blocking writes.
        arch_store = MemoryPortStandIn(self.data)
        arch_store.archive_session(self.alice, session_id="sess-1")
        rev_before_move = arch_store._get_profile_rev("owner-alice", "profile-alice")
        view_epoch_before_move = arch_store._get_view_epoch("owner-alice", "profile-alice")
        events_before_move = list(arch_store.events)
        with self.assertRaises(StandInError) as ctx:
            arch_store.move_session(self.alice, session_id="sess-1", target_project_id="proj-beta")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(arch_store._get_profile_rev("owner-alice", "profile-alice"), rev_before_move)
        self.assertEqual(arch_store._get_view_epoch("owner-alice", "profile-alice"), view_epoch_before_move)
        self.assertEqual(arch_store.events, events_before_move)
        self.assertEqual(
            arch_store.session_project[("owner-alice", "profile-alice", "sess-1")],
            "proj-alpha",
        )
        with self.assertRaises(StandInError) as ctx:
            arch_store.put(
                self.alice,
                memory_id="mem-after-archive",
                tier="T1",
                decay_class="semantic",
                content="Write into archived session",
                operation_key="op-arch-1",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual([r["memory_id"] for r in arch_store.query_prompt(self.bob, query="fitness")], ["mem-proj-01"])
        self.assertIn("mem-proj-01", [r["memory_id"] for r in arch_store.query_prompt(self.alice, query="fitness")])

        # Deleting archived S1 revokes active shares and closes S1 against new owner put/query_prompt/get_source.
        arch_store.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        self.assertIsNotNone(arch_store.shares["share-mem-01"].revoked_at_ms)
        self.assertEqual(arch_store.query_prompt(self.bob, query="fitness"), [])
        with self.assertRaises(StandInError) as ctx:
            arch_store.get_source(self.alice, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            arch_store.put(
                self.alice,
                memory_id="mem-after-delete",
                tier="T1",
                decay_class="semantic",
                content="Write into deleted session",
                operation_key="op-del-1",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            arch_store.query_prompt(self.alice, query="fitness")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

        # Move S1: A -> B -> A invalidates the old opaque cursor; no proj-alpha event is granted
        # merely for project membership after the grant revision becomes stale.
        def add_projection_event(
            store: MemoryPortStandIn,
            *,
            memory_id: str | None = None,
            card_id: str | None = None,
            revision: int = 2,
            recipient_subject_id: str = "member-bob",
            recipient_session_id: str = "sess-2",
        ) -> None:
            event: dict[str, object] = {
                "owner_user_id": "owner-alice",
                "profile_id": "profile-alice",
                "session_id": "sess-1",
                "project_id": "proj-alpha",
                "permission_revision": revision,
                "recipient_subject_id": recipient_subject_id,
                "recipient_session_id": recipient_session_id,
            }
            if memory_id is not None:
                event["memory_id"] = memory_id
            if card_id is not None:
                event["card_id"] = card_id
            store.events.append(event)

        add_projection_event(self.store, memory_id="mem-proj-01")
        page_before = self.store.poll_filtered_projection(self.bob)
        self.assertFalse(page_before["reset_required"])
        self.assertEqual(
            [item["memory_id"] for item in page_before["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )
        bob_rev2_cursor = str(page_before["opaque_cursor"])
        rev_b = self.store.move_session(self.alice, session_id="sess-1", target_project_id="proj-beta")
        rev_a2 = self.store.move_session(self.alice, session_id="sess-1", target_project_id="proj-alpha")
        self.assertGreater(rev_b, 2)
        self.assertGreater(rev_a2, rev_b)

        # Stale cursor after A -> B -> A resets to an empty current snapshot: no old proj-alpha
        # history and no proj-beta leaks; response has no public seq/counters.
        stale = self.store.poll_filtered_projection(self.bob, opaque_cursor=bob_rev2_cursor)
        self.assertTrue(stale["reset_required"])
        self.assertEqual(stale["items"], [])
        self.assertEqual(
            set(stale.keys()), {"projection", "reset_required", "items", "opaque_cursor"}
        )

        # Only an explicitly authorized current card is projected after A -> B -> A, not history.
        self.store.projection_cards["card-aba-current"] = {
            "authorized": True,
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "recipient_subject_id": "member-bob",
            "recipient_session_id": "sess-2",
            "permission_revision": rev_a2,
            "view_epoch": 3,
            "expires_at_ms": 1766576400000,
            "revoked_at_ms": None,
            "memory_id": "mem-current-proj-alpha",
            "session_id": "sess-1",
            "project_id": "proj-alpha",
        }
        add_projection_event(self.store, card_id="card-aba-current", revision=rev_a2)
        stale_current = self.store.poll_filtered_projection(
            self.bob, opaque_cursor=bob_rev2_cursor
        )
        self.assertTrue(stale_current["reset_required"])
        self.assertEqual(
            [item["memory_id"] for item in stale_current["items"]],  # type: ignore[index]
            ["mem-current-proj-alpha"],
        )

        # Fresh bound cursor continues from the current snapshot without replaying older items.
        self.store.projection_cards["card-aba-next"] = {
            "authorized": True,
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "recipient_subject_id": "member-bob",
            "recipient_session_id": "sess-2",
            "permission_revision": rev_a2,
            "view_epoch": 3,
            "expires_at_ms": 1766576400000,
            "revoked_at_ms": None,
            "memory_id": "mem-current-next",
            "session_id": "sess-1",
            "project_id": "proj-alpha",
        }
        add_projection_event(self.store, card_id="card-aba-next", revision=rev_a2)
        fresh = self.store.poll_filtered_projection(
            self.bob, opaque_cursor=str(stale_current["opaque_cursor"])
        )
        self.assertFalse(fresh["reset_required"])
        self.assertEqual(
            [item["memory_id"] for item in fresh["items"]],  # type: ignore[index]
            ["mem-current-next"],
        )

        # Cursor bound to (profile_id, subject_id, scope_id, session_id, revision, view_epoch)
        # rejects reuse even at the same permission revision.
        exec_reuse = self.store.poll_filtered_projection(
            self.exec_a, opaque_cursor=str(fresh["opaque_cursor"])
        )
        self.assertTrue(exec_reuse["reset_required"])
        self.assertEqual(exec_reuse["items"], [])
        bob_wider_scope = _make_channel(self.ids["bob_member_s2"], project_ids=("proj-alpha", "proj-beta"))
        scope_reuse = self.store.poll_filtered_projection(
            bob_wider_scope, opaque_cursor=str(fresh["opaque_cursor"])
        )
        self.assertTrue(scope_reuse["reset_required"])
        self.assertEqual(
            [item["memory_id"] for item in scope_reuse["items"]],  # type: ignore[index]
            ["mem-current-proj-alpha", "mem-current-next"],
        )

        # Foreign profile sharing the same project name "proj-alpha" and rev=2 rejects Bob's cursor and sees no Alice events.
        eve_same_proj = _make_channel(self.ids["eve_other_profile"], project_ids=("proj-alpha",))
        eve_cross = self.store.poll_filtered_projection(
            eve_same_proj, opaque_cursor=bob_rev2_cursor
        )
        self.assertTrue(eve_cross["reset_required"])
        self.assertEqual(eve_cross["items"], [])
        eve_poll = self.store.poll_filtered_projection(eve_same_proj)
        self.assertFalse(eve_poll["reset_required"])
        self.assertEqual(eve_poll["items"], [])
        self.assertNotIn("permission_revision", eve_poll)

        # share-mem-01 does NOT resurrect on A -> B -> A even BEFORE delete_session.
        self.assertEqual(self.store.query_prompt(self.bob, query="fitness"), [])

        # Deleting S1 revokes active shares, closes S1, and keeps audit history.
        self.store.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        self.assertIsNotNone(self.store.shares["share-mem-01"].revoked_at_ms)
        self.assertEqual(self.store.query_prompt(self.bob, query="fitness"), [])
        with self.assertRaises(StandInError) as ctx:
            self.store.query_prompt(self.alice, query="fitness")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

    def test_t0_t1_pinned_hard_roles_and_t2_confirmation_without_compaction_bypass(self) -> None:
        for bad_tier, bad_decay in (("T0", "semantic"), ("T1", "semantic"), ("T2_HYPOTHESIS", "pinned_hard"), ("T2_CONFIRMED", "episodic")):
            with self.assertRaises(StandInError) as ctx:
                self.store.put(
                    self.exec_a,
                    memory_id="mem-esc",
                    tier=bad_tier,
                    decay_class=bad_decay,
                    content="Agent attempt",
                    operation_key=f"op-{bad_tier}-{bad_decay}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Unknown tier/role and direct T2_CONFIRMED fail before embedding or writing.
        embed_before_invalid = self.store.embed_calls
        memories_before_invalid = set(self.store.memories)
        receipts_before_invalid = set(self.store.receipts)
        for bad_tier in ("T2_CONFIRMED", "T2_UNKNOWN", "not-a-tier"):
            with self.assertRaises(StandInError) as ctx:
                self.store.put(
                    self.exec_a,
                    memory_id=None,
                    tier=bad_tier,
                    decay_class="episodic",
                    content=f"Agent invalid tier {bad_tier}",
                    operation_key=f"op-invalid-tier-{bad_tier}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        unknown_role = _make_channel(self.ids["alice_executor"], role="unknown-role")
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                unknown_role,
                memory_id=None,
                tier="T2_HYPOTHESIS",
                decay_class="episodic",
                content="Agent unknown role",
                operation_key="op-invalid-role",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(self.store.embed_calls, embed_before_invalid)
        self.assertEqual(set(self.store.memories), memories_before_invalid)
        self.assertEqual(set(self.store.receipts), receipts_before_invalid)

        # put with client_confirmed_by matches memory.rs INVALID_PARAMS (-32602).
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-spoof-put",
                tier="T1",
                decay_class="semantic",
                content="Attempt confirmed_by on put",
                operation_key="op-spoof-put",
                client_confirmed_by="owner-alice",
            )
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        # T2_HYPOTHESIS lands in T2_PROPOSED and stays invisible to query_prompt.
        put_contract = self.data["agent_put_server_id_contract_for_35"]
        self.assertEqual(put_contract["agent_memory_id_input"], None)
        self.assertEqual(put_contract["agent_explicit_memory_id_error"], ERR_POLICY_DENIED)
        self.assertTrue(put_contract["explicit_id_rejected_before_lookup"])
        self.assertTrue(put_contract["owner_explicit_memory_id_required"])
        self.assertTrue(put_contract["server_generated_id_unique_within_profile"])
        ack = self.store.put(
            self.exec_a,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="New hypothesis note",
            operation_key="op-hyp-1",
            client_profile_id="profile-other",
            index_immediately=False,
        )
        self.assertEqual(ack["tier"], "T2_PROPOSED")
        self.assertTrue(ack["quarantined"])
        hyp_mid = str(ack["memory_id"])
        self.assertTrue(hyp_mid.startswith(put_contract["server_generated_id_prefix"]))
        self.assertNotIn(hyp_mid, [r["memory_id"] for r in self.store.query_prompt(self.alice, query="")])
        # Creator reads own T2_PROPOSED/pending_index receipt while permission_revision is current.
        exec_receipt = self.store.get_receipt(self.exec_a, method="memory.put", operation_key="op-hyp-1")
        self.assertEqual(exec_receipt["receipt_state"], "committed")
        self.assertEqual(exec_receipt["result"]["memory_id"], hyp_mid)  # type: ignore[index]

        rec = self.store.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
        for kwargs in (
            dict(ch=self.exec_a, proposal_version=1, content_sha256=rec.content_sha256, inbox_item_id="inbox-t2-01", operation_key="op-c-bad1"),
            dict(ch=self.alice, proposal_version=1, content_sha256=rec.content_sha256, inbox_item_id="inbox-t2-01", operation_key="op-c-bad2", client_confirmed_by="spoofed"),
            dict(ch=self.alice, proposal_version=1, content_sha256=rec.content_sha256, inbox_item_id="inbox-t2-01", operation_key="op-c-bad3", from_agui_event=True),
            dict(ch=self.alice, proposal_version=1, content_sha256=rec.content_sha256, inbox_item_id="inbox-t2-01", operation_key="op-c-bad4", from_compaction=True),
        ):
            with self.assertRaises(StandInError) as ctx:
                self.store.confirm_t2(memory_id=rec.memory_id, **kwargs)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Non-T2_PROPOSED entry cannot be confirmed.
        t1_rec = self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")]
        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=t1_rec.memory_id,
                proposal_version=1,
                content_sha256=t1_rec.content_sha256,
                operation_key="op-c-t1",
            )
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        # Missing or mismatched inbox_item_id and archived/deleted session block confirm_t2.
        for bad_inbox in (None, "inbox-wrong"):
            with self.assertRaises(StandInError) as ctx:
                self.store.confirm_t2(
                    self.alice,
                    memory_id=rec.memory_id,
                    proposal_version=1,
                    content_sha256=rec.content_sha256,
                    inbox_item_id=bad_inbox,
                    operation_key=f"op-c-inbox-{bad_inbox}",
                )
            self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
        sess_c_store = MemoryPortStandIn(self.data)
        sess_c_store.archive_session(self.alice, session_id="sess-1")
        with self.assertRaises(StandInError) as ctx:
            sess_c_store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=1,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-arch",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        sess_c_store.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        with self.assertRaises(StandInError) as ctx:
            sess_c_store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=1,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-del",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=2,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-ver",
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)

        # Without a verified owner inbox decision, even the owner with valid inbox_item_id fails closed.
        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=1,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-no-decision",
                client_confirmed_by="owner-alice",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((rec.tier, rec.data_version), ("T2_PROPOSED", 1))

        self.store.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            decision="approve",
        )
        confirmed = self.store.confirm_t2(
            self.alice,
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-c-ok",
            client_confirmed_by="owner-alice",
        )
        self.assertEqual(confirmed["tier"], "T2_CONFIRMED")
        self.assertEqual(confirmed["confirmed_by_subject_id"], "owner-alice")
        self.assertFalse(confirmed["replayed"])
        self.assertIn("mem-t2-hyp-01", [r["memory_id"] for r in self.store.query_prompt(self.alice, query="")])

        # Operation replay is idempotent; altered params under same operation_key conflict.
        replayed = self.store.confirm_t2(
            self.alice,
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-c-ok",
            client_confirmed_by="owner-alice",
        )
        self.assertTrue(replayed["replayed"])
        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=2,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-ok",
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)

        # Replay op-hyp-1 works before delete_l4; ADR-0007 uniqueness blocks another subject reusing op-hyp-1.
        hyp_replay = self.store.put(
            self.exec_a,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="New hypothesis note",
            operation_key="op-hyp-1",
            client_profile_id="profile-other",
        )
        self.assertTrue(hyp_replay["replayed"])
        self.assertEqual(hyp_replay["memory_id"], hyp_mid)
        memories_before_bob = set(self.store.memories)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.bob,
                memory_id=None,
                tier="T2_HYPOTHESIS",
                decay_class="episodic",
                content="New hypothesis note",
                operation_key="op-hyp-1",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.bob,
                memory_id=None,
                tier="T2_HYPOTHESIS",
                decay_class="episodic",
                content="Bob own note",
                operation_key="op-hyp-1",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(set(self.store.memories), memories_before_bob)

        # Tombstoned T2_PROPOSED cannot be confirmed or replayed via op-hyp-1 / op-c-ok / get_receipt.
        self.store.delete_l4(self.alice, memory_id=hyp_mid, l4_approved=True)
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(self.exec_a, method="memory.put", operation_key="op-hyp-1")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(ctx.exception.receipt_state)
        hyp_rec = self.store.memories[("owner-alice", "profile-alice", hyp_mid)]
        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=hyp_rec.memory_id,
                proposal_version=1,
                content_sha256=hyp_rec.content_sha256,
                operation_key="op-c-tomb",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.exec_a,
                memory_id=None,
                tier="T2_HYPOTHESIS",
                decay_class="episodic",
                content="New hypothesis note",
                operation_key="op-hyp-1",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.store.delete_l4(self.alice, memory_id=rec.memory_id, l4_approved=True)
        with self.assertRaises(StandInError) as ctx:
            self.store.confirm_t2(
                self.alice,
                memory_id=rec.memory_id,
                proposal_version=1,
                content_sha256=rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-c-ok",
                client_confirmed_by="owner-alice",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

    def test_put_pinned_hard_requires_local_trusted_l4_bound_to_exact_params(self) -> None:
        store = MemoryPortStandIn(self.data)
        alice = self.alice
        exec_ch = self.exec_a
        remote_ch = self.guest
        system_ch = _make_channel(self.ids["alice_owner"], role="system")
        params: dict[str, str] = {
            "memory_id": "mem-l4-pin-01",
            "tier": "T1",
            "decay_class": "pinned_hard",
            "content": "Owner pinned rule with local L4 approval",
            "operation_key": "op-l4-pin-1",
        }

        def state_snapshot() -> tuple[object, ...]:
            return (
                store.embed_calls,
                store.network_calls,
                set(store.memories),
                {k: (v[0], v[1], v[2], dict(v[3])) for k, v in store.receipts.items()},
            )

        before = state_snapshot()
        with self.assertRaises(StandInError) as ctx:
            store.put(alice, remote_embedder=True, **params)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(state_snapshot(), before)

        # Agent, remote peer, and fictional IPC role=system cannot register local L4 fact.
        for bad_ch in (exec_ch, remote_ch, system_ch):
            with self.assertRaises(StandInError) as ctx:
                store.record_local_l4_put_confirmation(bad_ch, **params)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(store._local_l4_put_confirmations, {})
        for bad_ch in (exec_ch, system_ch):
            with self.assertRaises(StandInError) as ctx:
                store.put(bad_ch, remote_embedder=True, **params)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(state_snapshot(), before)

        # Non-canonical or unknown decay_class values cannot bypass role or L4 checks.
        for bad_decay in ("PINNED_HARD", "pinned_hard ", "unknown", None):
            for caller, mid, tier in (
                (exec_ch, None, "T2_HYPOTHESIS"),
                (alice, "mem-l4-bad-decay", "T1"),
            ):
                with self.assertRaises(StandInError) as ctx:
                    store.put(
                        caller,
                        memory_id=mid,
                        tier=tier,
                        decay_class=bad_decay,  # type: ignore[arg-type]
                        content="Invalid decay_class attempt",
                        operation_key=f"op-bad-decay-{caller.role}-{bad_decay!r}",
                        remote_embedder=True,
                    )
                self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)
                self.assertEqual(state_snapshot(), before)

        # Verified local owner L4 fact bound to exact operation parameters.
        store.record_local_l4_put_confirmation(alice, **params)
        self.assertEqual(len(store._local_l4_put_confirmations), 1)

        tampered_params = (
            {**params, "content": "Tampered pinned rule text"},
            {**params, "memory_id": "mem-l4-pin-other"},
            {**params, "tier": "T0"},
            {**params, "operation_key": "op-l4-pin-other"},
        )
        for bad in tampered_params:
            with self.assertRaises(StandInError) as ctx:
                store.put(alice, remote_embedder=True, **bad)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            self.assertEqual(state_snapshot(), before)

        # Confirmation for non-pinned parameters cannot be escalated to PINNED_HARD.
        semantic_params: dict[str, str] = {
            **params,
            "memory_id": "mem-l4-sem-01",
            "decay_class": "semantic",
            "content": "Owner semantic note without pinning",
            "operation_key": "op-l4-sem-1",
        }
        store.record_local_l4_put_confirmation(alice, **semantic_params)
        with self.assertRaises(StandInError) as ctx:
            store.put(alice, remote_embedder=True, **{**semantic_params, "decay_class": "pinned_hard"})
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(state_snapshot(), before)

        # Positive local control: exact approved params commit once with embedding/network.
        ack = store.put(alice, remote_embedder=True, **params)
        self.assertEqual(ack["memory_id"], "mem-l4-pin-01")
        self.assertEqual(ack["tier"], "T1")
        self.assertFalse(ack["replayed"])
        pinned = store.memories[("owner-alice", "profile-alice", "mem-l4-pin-01")]
        self.assertEqual(
            (pinned.tier, pinned.decay_class, pinned.content),
            ("T1", "pinned_hard", params["content"]),
        )
        self.assertEqual((store.embed_calls, store.network_calls), (before[0] + 1, before[1] + 1))

        # T0 also requires the local L4 fact and succeeds for exact approved params.
        t0_params: dict[str, str] = {
            **params,
            "memory_id": "mem-l4-t0-01",
            "tier": "T0",
            "content": "Owner T0 rule with local L4 approval",
            "operation_key": "op-l4-t0-1",
        }
        store.record_local_l4_put_confirmation(alice, **t0_params)
        t0_ack = store.put(alice, **t0_params)
        self.assertEqual((t0_ack["memory_id"], t0_ack["tier"]), ("mem-l4-t0-01", "T0"))
        t0_rec = store.memories[("owner-alice", "profile-alice", "mem-l4-t0-01")]
        self.assertEqual((t0_rec.tier, t0_rec.decay_class), ("T0", "pinned_hard"))

        # (2) L4 confirmation binds session_id, project_id, project_ids, and permission_revision.
        scoped = MemoryPortStandIn(self.data)
        alice_beta_sess = replace(alice, session_id="sess-beta-1")
        alice_sess2 = replace(alice, session_id="sess-2")
        alice_narrow_proj = replace(alice, project_ids=("proj-beta",))
        alice_unknown_sess = replace(alice, session_id="sess-unknown")
        delegate = replace(alice, subject_id="owner-alice-delegate")
        bob_human = replace(self.bob, role="human")

        def scoped_snapshot() -> tuple[object, ...]:
            return (
                scoped.embed_calls,
                scoped.network_calls,
                set(scoped.memories),
                {k: (v[0], v[1], v[2], dict(v[3])) for k, v in scoped.receipts.items()},
            )

        for label, tier, decay, mid, op_key in (
            ("pinned_hard", "T1", "pinned_hard", "mem-l4-scope-pin", "op-l4-scope-pin"),
            ("T0", "T0", "semantic", "mem-l4-scope-t0", "op-l4-scope-t0"),
        ):
            with self.subTest(l4_scope=label):
                scoped_params: dict[str, str] = {
                    "memory_id": mid,
                    "tier": tier,
                    "decay_class": decay,
                    "content": f"Scoped L4 approval in sess-1 for {label}",
                    "operation_key": op_key,
                }
                scoped.record_local_l4_put_confirmation(alice, **scoped_params)
                before_scope = scoped_snapshot()
                for bad_caller in (
                    alice_beta_sess,
                    alice_sess2,
                    alice_narrow_proj,
                    alice_unknown_sess,
                    delegate,
                    bob_human,
                ):
                    with self.assertRaises(StandInError) as ctx:
                        scoped.put(bad_caller, remote_embedder=True, **scoped_params)
                    self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
                    self.assertEqual(scoped_snapshot(), before_scope)
                for bad_rec_caller in (delegate, bob_human, alice_unknown_sess, alice_narrow_proj):
                    with self.assertRaises(StandInError) as ctx:
                        scoped.record_local_l4_put_confirmation(bad_rec_caller, **scoped_params)
                    self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
                    self.assertEqual(scoped_snapshot(), before_scope)

        # Moving sess-1 across projects (even A -> B -> A) invalidates the earlier L4 consent.
        move_store = MemoryPortStandIn(self.data)
        move_params: dict[str, str] = {
            "memory_id": "mem-l4-after-aba",
            "tier": "T0",
            "decay_class": "pinned_hard",
            "content": "L4 consent before A->B->A",
            "operation_key": "op-l4-aba",
        }
        move_store.record_local_l4_put_confirmation(alice, **move_params)
        move_store.move_session(alice, session_id="sess-1", target_project_id="proj-beta")
        with self.assertRaises(StandInError) as ctx:
            move_store.put(alice, remote_embedder=True, **move_params)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        move_store.move_session(alice, session_id="sess-1", target_project_id="proj-alpha")
        with self.assertRaises(StandInError) as ctx:
            move_store.put(alice, remote_embedder=True, **move_params)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((move_store.embed_calls, move_store.network_calls), (0, 0))
        self.assertNotIn(("owner-alice", "profile-alice", "mem-l4-after-aba"), move_store.memories)

        # Positive control: explicit L4 consent in sess-beta-1 commits only in sess-beta-1.
        beta_params: dict[str, str] = {
            "memory_id": "mem-l4-beta-ok",
            "tier": "T0",
            "decay_class": "pinned_hard",
            "content": "Owner L4 consent recorded directly in proj-beta",
            "operation_key": "op-l4-beta-ok",
        }
        scoped.record_local_l4_put_confirmation(alice_beta_sess, **beta_params)
        with self.assertRaises(StandInError) as ctx:
            scoped.put(alice, remote_embedder=True, **beta_params)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        beta_ack = scoped.put(alice_beta_sess, remote_embedder=True, **beta_params)
        self.assertEqual((beta_ack["memory_id"], beta_ack["tier"]), ("mem-l4-beta-ok", "T0"))
        beta_rec = scoped.memories[("owner-alice", "profile-alice", "mem-l4-beta-ok")]
        self.assertEqual((beta_rec.session_id, beta_rec.project_id), ("sess-beta-1", "proj-beta"))

    def test_idempotency_vs_semantic_dup_pending_index_and_l4_archive_tombstone(self) -> None:
        first = self.store.put(
            self.alice,
            memory_id="mem-pending-01",
            tier="T1",
            decay_class="semantic",
            content="Pending visibility note",
            operation_key="op-idem-1",
            index_immediately=False,
        )
        self.assertFalse(first["replayed"])
        self.assertNotIn("mem-pending-01", [r["memory_id"] for r in self.store.query_prompt(self.alice, query="")])

        replay = self.store.put(
            self.alice,
            memory_id="mem-pending-01",
            tier="T1",
            decay_class="semantic",
            content="Pending visibility note",
            operation_key="op-idem-1",
            index_immediately=False,
        )
        self.assertTrue(replay["replayed"])

        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-pending-01",
                tier="T1",
                decay_class="semantic",
                content="Tampered content",
                operation_key="op-idem-1",
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)

        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-pending-01",
                tier="T1",
                decay_class="semantic",
                content="Pending visibility note",
                operation_key="op-idem-1",
                params_schema_version=2,
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)

        # Positive get_receipt returns committed result and checks schema version & request_digest.
        expected_digest = _canonical_digest(
            {
                "memory_id": "mem-pending-01",
                "tier": "T1",
                "decay_class": "semantic",
                "content": "Pending visibility note",
            }
        )
        receipt = self.store.get_receipt(
            self.alice,
            method="memory.put",
            operation_key="op-idem-1",
            params_schema_version=1,
            request_digest=expected_digest,
        )
        self.assertEqual(receipt["receipt_state"], "committed")
        self.assertEqual(receipt["result"]["memory_id"], "mem-pending-01")  # type: ignore[index]
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(
                self.alice,
                method="memory.put",
                operation_key="op-idem-1",
                params_schema_version=2,
                request_digest=expected_digest,
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(
                self.alice,
                method="memory.put",
                operation_key="op-idem-1",
                params_schema_version=1,
                request_digest="f" * 64,
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)

        # Intra-profile cross-subject receipt lookup cannot see Alice's op-idem-1 receipt.
        with self.assertRaises(StandInError) as ctx:
            self.store.get_receipt(self.bob, method="memory.put", operation_key="op-idem-1")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")

        # Uniqueness is per (owner, profile, memory_id): own duplicate fails, foreign profile stays isolated.
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-proj-01",
                tier="T1",
                decay_class="semantic",
                content="Overwrite own entry",
                operation_key="op-overwrite-own",
            )
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)
        live_iso = MemoryPortStandIn(self.data)
        eve_same_id = live_iso.put(
            self.eve,
            memory_id="mem-proj-01",
            tier="T1",
            decay_class="semantic",
            content="Eve isolated entry",
            operation_key="op-overwrite-foreign",
        )
        self.assertFalse(eve_same_id["replayed"])
        self.assertEqual(
            live_iso.memories[("owner-alice", "profile-alice", "mem-proj-01")].content,
            "Run architecture fitness check before merging contract changes",
        )

        # Semantic duplicate candidate never leaks private, quarantined, or unshared raw entries.
        private_text = self.store.memories[("owner-alice", "profile-alice", "mem-personal-01")].content
        quarantined_text = self.store.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")].content
        raw_proj_text = self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].content
        shared_fragment = self.store.shares["share-mem-01"].sanitized_fragment
        generated_probe_ids: set[str] = set()
        for idx, (caller, probe_text) in enumerate(
            (
                (self.exec_a, private_text),
                (self.exec_a, quarantined_text),
                (self.bob, private_text),
                (self.bob, quarantined_text),
                (self.bob, raw_proj_text),
            ),
            start=1,
        ):
            probe = self.store.put(
                caller,
                memory_id=None,
                tier="T2_HYPOTHESIS",
                decay_class="episodic",
                content=probe_text,
                operation_key=f"op-probe-{idx}",
            )
            self.assertFalse(probe["semantic_duplicate_candidate"], f"leaked existence for probe {idx}")
            probe_mid = str(probe["memory_id"])
            self.assertTrue(probe_mid.startswith("mem-srv-"))
            self.assertIn(("owner-alice", "profile-alice", probe_mid), self.store.memories)
            generated_probe_ids.add(probe_mid)
        self.assertEqual(len(generated_probe_ids), 5)
        bob_shared_dup = self.store.put(
            self.bob,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content=shared_fragment,
            operation_key="op-probe-shared",
        )
        self.assertTrue(str(bob_shared_dup["memory_id"]).startswith("mem-srv-"))
        self.assertTrue(bob_shared_dup["semantic_duplicate_candidate"])

        sem_dup = self.store.put(
            self.alice,
            memory_id="mem-pending-02",
            tier="T1",
            decay_class="semantic",
            content="pending visibility note",
            operation_key="op-idem-2",
        )
        self.assertTrue(sem_dup["semantic_duplicate_candidate"])

        # L4 delete blocks archive resurrection AND direct put resurrection with distinct operation_key.
        with self.assertRaises(StandInError) as ctx:
            self.store.delete_l4(self.alice, memory_id="mem-proj-01", l4_approved=False)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.delete_l4(self.exec_a, memory_id="mem-proj-01", l4_approved=True)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        self.store.delete_l4(self.alice, memory_id="mem-proj-01", l4_approved=True)
        self.assertIsNotNone(self.store.shares["share-mem-01"].revoked_at_ms)
        self.assertEqual(self.store.query_prompt(self.bob, query="fitness"), [])
        with self.assertRaises(StandInError) as ctx:
            self.store.share_action(self.bob, share_id="share-mem-01", action="forward")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-proj-01",
                tier="T1",
                decay_class="semantic",
                content="Attempt to resurrect tombstoned ID",
                operation_key="op-resurrect-1",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        # Foreign profile remains completely isolated from Alice's tombstoned ID.
        eve_after_tomb = self.store.put(
            self.eve,
            memory_id="mem-proj-01",
            tier="T1",
            decay_class="semantic",
            content="Foreign isolated write with same ID",
            operation_key="op-resurrect-eve",
        )
        self.assertFalse(eve_after_tomb["replayed"])
        self.assertTrue(self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].tombstoned)
        snapshot = self.data["archive_snapshot"]
        valid_sha = _compute_archive_sha256(snapshot)
        with self.assertRaises(StandInError) as ctx:
            self.store.restore_archive(self.alice, archive=snapshot, provided_sha256="deadbeef", l4_approved=True)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)
        with self.assertRaises(StandInError) as ctx:
            self.store.restore_archive(self.alice, archive=snapshot, provided_sha256="0" * 64, l4_approved=True)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        with self.assertRaises(StandInError) as ctx:
            self.store.restore_archive(self.eve, archive=snapshot, provided_sha256=valid_sha, l4_approved=True)
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        outcome = self.store.restore_archive(
            self.alice,
            archive=snapshot,
            provided_sha256=valid_sha,
            l4_approved=True,
        )
        self.assertEqual(
            outcome,
            {"restored": 1, "blocked_by_tombstone": 2, "blocked_foreign_owner": 1, "blocked_existing_live": 0},
        )
        self.assertTrue(self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].tombstoned)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-proj-01-copy"), self.store.memories)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-eve-archive-01"), self.store.memories)
        self.assertIn(("owner-alice", "profile-alice", "mem-clean-archive-01"), self.store.memories)
        eve_archive = {
            "archive_id": "arch-eve-synthetic",
            "owner_user_id": "owner-eve",
            "profile_id": "profile-other",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-clean-archive-01",
                    "owner_user_id": "owner-eve",
                    "profile_id": "profile-other",
                    "content": "Eve archive note reusing same memory_id",
                }
            ],
        }
        eve_outcome = self.store.restore_archive(
            self.eve,
            archive=eve_archive,
            provided_sha256=_compute_archive_sha256(eve_archive),
            l4_approved=True,
        )
        self.assertEqual(
            eve_outcome,
            {"restored": 1, "blocked_by_tombstone": 0, "blocked_foreign_owner": 0, "blocked_existing_live": 0},
        )

        # Missing/None owner_user_id or profile_id in archive manifest fails closed (-32001).
        for missing_key in ("owner_user_id", "profile_id"):
            for bad_archive in (
                {k: v for k, v in eve_archive.items() if k != missing_key},
                {**eve_archive, missing_key: None},
            ):
                with self.assertRaises(StandInError) as ctx:
                    self.store.restore_archive(
                        self.eve,
                        archive=bad_archive,
                        provided_sha256=_compute_archive_sha256(bad_archive),
                        l4_approved=True,
                    )
                self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # restore_archive must not overwrite live T0/PINNED_HARD, T2_PROPOSED, or project_restricted records.
        live_arch = MemoryPortStandIn(self.data)
        live_arch.memories[("owner-alice", "profile-alice", "mem-proj-01")].data_version = 3
        conflict_archive = {
            "archive_id": "arch-conflict-synthetic",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-pinned-01",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Downgraded pinned rule",
                },
                {
                    "memory_id": "mem-t2-hyp-01",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Promoted unconfirmed hypothesis",
                },
                {
                    "memory_id": "mem-proj-01",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Stale project copy",
                },
            ],
        }
        conflict_outcome = live_arch.restore_archive(
            self.alice,
            archive=conflict_archive,
            provided_sha256=_compute_archive_sha256(conflict_archive),
            l4_approved=True,
        )
        self.assertEqual(
            conflict_outcome,
            {"restored": 0, "blocked_by_tombstone": 0, "blocked_foreign_owner": 0, "blocked_existing_live": 3},
        )
        pinned_after = live_arch.memories[("owner-alice", "profile-alice", "mem-pinned-01")]
        self.assertEqual((pinned_after.tier, pinned_after.decay_class), ("T0", "pinned_hard"))
        t2_after = live_arch.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
        self.assertEqual((t2_after.tier, t2_after.project_id), ("T2_PROPOSED", "proj-alpha"))
        proj_after = live_arch.memories[("owner-alice", "profile-alice", "mem-proj-01")]
        self.assertEqual(
            (proj_after.project_id, proj_after.session_id, proj_after.visibility, proj_after.data_version),
            ("proj-alpha", "sess-1", "project_restricted", 3),
        )
        self.assertEqual(proj_after.content, "Run architecture fitness check before merging contract changes")

        # delete_session writes tombstones and blocks resurrection by memory_id, content hash, or deleted session_id.
        del_content = live_arch.memories[("owner-alice", "profile-alice", "mem-personal-01")].content
        live_arch.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        self.assertIn(("owner-alice", "profile-alice", "mem-personal-01"), live_arch.tombstones_by_id)
        del_archive = {
            "archive_id": "arch-deleted-session-synthetic",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-personal-01",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Modified text under deleted session memory_id",
                },
                {
                    "memory_id": "mem-personal-copy",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": del_content,
                },
                {
                    "memory_id": "mem-sess1-orphan",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "session_id": "sess-1",
                    "content": "Brand new note tagged with deleted session",
                },
                {
                    "memory_id": "mem-post-del-clean",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Unrelated clean archived summary",
                },
            ],
        }
        del_outcome = live_arch.restore_archive(
            self.alice,
            archive=del_archive,
            provided_sha256=_compute_archive_sha256(del_archive),
            l4_approved=True,
        )
        self.assertEqual(
            del_outcome,
            {"restored": 1, "blocked_by_tombstone": 3, "blocked_foreign_owner": 0, "blocked_existing_live": 0},
        )
        self.assertTrue(live_arch.memories[("owner-alice", "profile-alice", "mem-personal-01")].tombstoned)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-personal-copy"), live_arch.memories)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-sess1-orphan"), live_arch.memories)
        self.assertIn(("owner-alice", "profile-alice", "mem-post-del-clean"), live_arch.memories)

        # Evicted/missing restore preserves T2_PROPOSED quarantine and project_restricted ACL,
        # starts in pending_index, and rejects DLP secrets atomically with zero partial restores.
        evicted_store = MemoryPortStandIn(self.data)
        evicted_archive = {
            "archive_id": "arch-evicted-acl-synthetic",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-evicted-t2",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "project_id": "proj-alpha",
                    "session_id": "sess-1",
                    "visibility": "project_restricted",
                    "tier": "T2_PROPOSED",
                    "decay_class": "procedural",
                    "index_state": "searchable",
                    "content": "Evicted unconfirmed hypothesis",
                },
                {
                    "memory_id": "mem-evicted-proj",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "project_id": "proj-alpha",
                    "session_id": "sess-1",
                    "visibility": "project_restricted",
                    "tier": "T1",
                    "decay_class": "procedural",
                    "index_state": "searchable",
                    "content": "Evicted project restricted record",
                },
                {
                    "memory_id": "mem-evicted-default",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Evicted entry without tier or index_state",
                },
                {
                    "memory_id": "mem-evicted-tomb-state",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "index_state": "tombstoned",
                    "content": "Already tombstoned inside archive metadata",
                },
            ],
        }
        ev_out = evicted_store.restore_archive(
            self.alice,
            archive=evicted_archive,
            provided_sha256=_compute_archive_sha256(evicted_archive),
            l4_approved=True,
        )
        self.assertEqual(
            ev_out,
            {"restored": 3, "blocked_by_tombstone": 1, "blocked_foreign_owner": 0, "blocked_existing_live": 0},
        )
        ev_t2 = evicted_store.memories[("owner-alice", "profile-alice", "mem-evicted-t2")]
        self.assertEqual(
            (ev_t2.tier, ev_t2.visibility, ev_t2.project_id, ev_t2.decay_class, ev_t2.index_state),
            ("T2_PROPOSED", "project_restricted", "proj-alpha", "procedural", "pending_index"),
        )
        ev_proj = evicted_store.memories[("owner-alice", "profile-alice", "mem-evicted-proj")]
        self.assertEqual(
            (ev_proj.tier, ev_proj.visibility, ev_proj.project_id, ev_proj.decay_class, ev_proj.index_state),
            ("T1", "project_restricted", "proj-alpha", "procedural", "pending_index"),
        )
        ev_def = evicted_store.memories[("owner-alice", "profile-alice", "mem-evicted-default")]
        self.assertEqual((ev_def.tier, ev_def.index_state, ev_def.data_version, ev_def.permission_revision), ("T2_PROPOSED", "pending_index", 0, 0))
        self.assertNotIn(("owner-alice", "profile-alice", "mem-evicted-tomb-state"), evicted_store.memories)
        # Even if re-indexed to searchable, T2_PROPOSED stays hidden from owner and project_restricted from carol/bob.
        ev_t2.index_state = "searchable"
        ev_proj.index_state = "searchable"
        self.assertNotIn("mem-evicted-t2", [r["memory_id"] for r in evicted_store.query_prompt(self.alice, query="")])
        self.assertEqual(evicted_store.query_prompt(self.carol, query=""), [])
        self.assertNotIn("mem-evicted-proj", [r["memory_id"] for r in evicted_store.query_prompt(self.bob, query="")])

        bad_scope_archive = {
            "archive_id": "arch-bad-scope",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-proj-no-id",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "visibility": "project_restricted",
                    "content": "Missing project_id must fail closed",
                }
            ],
        }
        with self.assertRaises(StandInError) as ctx:
            evicted_store.restore_archive(
                self.alice,
                archive=bad_scope_archive,
                provided_sha256=_compute_archive_sha256(bad_scope_archive),
                l4_approved=True,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-proj-no-id"), evicted_store.memories)

        future_rev_archive = {
            "archive_id": "arch-future-permission-revision",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-before-future-rev",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Clean entry before future revision",
                },
                {
                    "memory_id": "mem-ahead-permission-rev",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "content": "Entry with permission revision from the future",
                    "permission_revision": 3,
                },
            ],
        }
        memories_before_future = set(evicted_store.memories)
        with self.assertRaises(StandInError) as ctx:
            evicted_store.restore_archive(
                self.alice,
                archive=future_rev_archive,
                provided_sha256=_compute_archive_sha256(future_rev_archive),
                l4_approved=True,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(set(evicted_store.memories), memories_before_future)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-before-future-rev"), evicted_store.memories)
        self.assertNotIn(("owner-alice", "profile-alice", "mem-ahead-permission-rev"), evicted_store.memories)

        dlp = self.data["dlp_samples"]
        for bad_idx, secret_text in enumerate((dlp["blocked_note_pan"], dlp["blocked_query_cvv"]), start=1):
            dlp_archive = {
                "archive_id": f"arch-dlp-{bad_idx}",
                "owner_user_id": "owner-alice",
                "profile_id": "profile-alice",
                "min_ts_ms": 1766480000000,
                "max_ts_ms": 1766495000000,
                "entries": [
                    {
                        "memory_id": f"mem-clean-before-dlp-{bad_idx}",
                        "owner_user_id": "owner-alice",
                        "profile_id": "profile-alice",
                        "content": "Clean entry that must not partially commit",
                    },
                    {
                        "memory_id": f"mem-dlp-secret-{bad_idx}",
                        "owner_user_id": "owner-alice",
                        "profile_id": "profile-alice",
                        "content": secret_text,
                    },
                ],
            }
            with self.assertRaises(StandInError) as ctx:
                evicted_store.restore_archive(
                    self.alice,
                    archive=dlp_archive,
                    provided_sha256=_compute_archive_sha256(dlp_archive),
                    l4_approved=True,
                )
            self.assertEqual(ctx.exception.code, ERR_BANK_CARD_DENY)
            self.assertNotIn(("owner-alice", "profile-alice", f"mem-clean-before-dlp-{bad_idx}"), evicted_store.memories)
            self.assertNotIn(("owner-alice", "profile-alice", f"mem-dlp-secret-{bad_idx}"), evicted_store.memories)

    def test_get_source_fail_closed_matrix_and_grant_binding(self) -> None:
        def absent_error(
            store: MemoryPortStandIn,
            ch: TrustedChannel,
            memory_id: str,
            now_ms: int = 1766490500000,
        ) -> str:
            with self.assertRaises(StandInError) as ctx:
                store.get_source(ch, memory_id=memory_id, now_ms=now_ms)
            self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
            self.assertEqual(ctx.exception.receipt_state, "absent")
            return ctx.exception.message

        baseline = absent_error(self.store, self.bob, "mem-does-not-exist")
        self.assertEqual(baseline, SOURCE_NOT_FOUND_MESSAGE)
        self.assertNotIn("sess-", baseline)

        # Every invisible object for Bob / foreign profile / agent without rights must be
        # indistinguishable from an unknown memory_id: same -32006 message and receipt_state.
        for mid in ("mem-personal-01", "mem-session-01", "mem-t2-hyp-01"):
            self.assertEqual(absent_error(self.store, self.bob, mid), baseline)
        self.assertEqual(absent_error(self.store, self.eve, "mem-personal-01"), baseline)
        self.assertEqual(absent_error(self.store, self.eve, "mem-proj-01"), baseline)
        self.assertEqual(absent_error(self.store, self.exec_a, "mem-proj-01"), baseline)
        bob_wrong_sess = _make_channel(self.ids["bob_member_s2"], session_id="sess-other")
        self.assertEqual(absent_error(self.store, bob_wrong_sess, "mem-proj-01"), baseline)
        bob_beta = _make_channel(self.ids["bob_member_s2"], project_ids=("proj-beta",))
        self.assertEqual(absent_error(self.store, bob_beta, "mem-proj-01"), baseline)
        self.assertEqual(
            absent_error(self.store, self.bob, "mem-proj-01", now_ms=1766576400000),
            baseline,
        )

        no_grant = MemoryPortStandIn(self.data)
        no_grant.shares.clear()
        self.assertEqual(absent_error(no_grant, self.bob, "mem-proj-01"), baseline)

        revoked = MemoryPortStandIn(self.data)
        revoked.shares["share-mem-01"].revoked_at_ms = 1766490400000
        self.assertEqual(absent_error(revoked, self.bob, "mem-proj-01"), baseline)

        stale = MemoryPortStandIn(self.data)
        stale._bump_profile_rev("owner-alice", "profile-alice")
        self.assertEqual(absent_error(stale, self.bob, "mem-proj-01"), baseline)

        stale_scope = MemoryPortStandIn(self.data)
        stale_scope.shares["share-mem-01"].scope_id = "proj-beta"
        self.assertEqual(absent_error(stale_scope, self.bob, "mem-proj-01"), baseline)

        pending = MemoryPortStandIn(self.data)
        pending.memories[("owner-alice", "profile-alice", "mem-proj-01")].index_state = "pending_index"
        self.assertEqual(absent_error(pending, self.bob, "mem-proj-01"), baseline)
        self.assertEqual(absent_error(pending, self.alice, "mem-proj-01"), baseline)

        tomb = MemoryPortStandIn(self.data)
        tomb.delete_l4(self.alice, memory_id="mem-proj-01", l4_approved=True)
        self.assertEqual(absent_error(tomb, self.bob, "mem-proj-01"), baseline)
        self.assertEqual(absent_error(tomb, self.alice, "mem-proj-01"), baseline)

        deleted = MemoryPortStandIn(self.data)
        deleted.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        self.assertEqual(absent_error(deleted, self.bob, "mem-proj-01"), baseline)
        self.assertEqual(absent_error(deleted, self.alice, "mem-proj-01"), baseline)

        # Visible sanitized fragment without source permission is the only -32001 case.
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(ctx.exception.message, "source disclosure requires separate grant")
        self.assertIsNone(ctx.exception.receipt_state)

        # Explicit source disclosure is independent of allow_llm_inject.
        share = self.store.shares["share-mem-01"]
        share.allow_source_disclosure = True
        share.allow_llm_inject = False
        self.assertEqual(self.store.query_prompt(self.bob, query="fitness"), [])
        self.assertEqual(self.store.get_source(self.bob, memory_id="mem-proj-01"), "sess-1/msg-2/res-2")
        share.allow_llm_inject = True

        # Owner has separate access to own visible non-quarantined sources; T2_PROPOSED stays hidden.
        self.assertEqual(self.store.get_source(self.alice, memory_id="mem-proj-01"), "sess-1/msg-2/res-2")
        self.assertEqual(self.store.get_source(self.alice, memory_id="mem-pinned-01"), "policy/l4/rule-1")
        self.assertEqual(self.store.get_source(self.alice, memory_id="mem-personal-01"), "sess-1/msg-1/res-1")
        self.assertEqual(absent_error(self.store, self.alice, "mem-t2-hyp-01"), baseline)

        # data_version change invalidates both delivery and warmed cache.
        cached_store = MemoryPortStandIn(self.data)
        self.assertEqual(
            [r["memory_id"] for r in cached_store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)],
            ["mem-proj-01"],
        )
        cached_store.memories[("owner-alice", "profile-alice", "mem-proj-01")].data_version += 1
        self.assertEqual(cached_store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True), [])
        self.assertEqual(absent_error(cached_store, self.bob, "mem-proj-01"), baseline)

        # permission_revision change invalidates share and cache as well.
        rev_store = MemoryPortStandIn(self.data)
        rev_store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)
        rev_store._bump_profile_rev("owner-alice", "profile-alice")
        self.assertEqual(rev_store.query_prompt(self.bob, query="fitness", limit=1, use_cache=True), [])
        self.assertEqual(absent_error(rev_store, self.bob, "mem-proj-01"), baseline)

    def test_deleted_caller_session_blocks_source_confirm_and_projection_with_live_sess2_control(self) -> None:
        store = MemoryPortStandIn(self.data)
        alice_s1 = self.alice
        alice_s2 = _make_channel(self.ids["alice_owner"], session_id="sess-2")
        bob_s2 = self.bob

        store.delete_session(alice_s1, session_id="sess-1", now_ms=1766490600000)
        prof_rev = store._get_profile_rev("owner-alice", "profile-alice")
        self.assertEqual(prof_rev, 3)
        self.assertIn(("owner-alice", "profile-alice", "sess-1"), store.deleted_sessions)

        # Live sess-2 data created after S1 deletion.
        store.put(
            alice_s2,
            memory_id="mem-live-s2",
            tier="T1",
            decay_class="semantic",
            content="Live session two source note",
            operation_key="op-live-s2-note",
        )
        store.put(
            alice_s2,
            memory_id="mem-t2-live-s2",
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="Live session two hypothesis",
            operation_key="op-live-s2-t2",
        )
        live_t2 = store.memories[("owner-alice", "profile-alice", "mem-t2-live-s2")]
        live_t2.inbox_item_id = "inbox-live-s2"
        self.assertEqual((live_t2.session_id, live_t2.tier), ("sess-2", "T2_PROPOSED"))

        with self.assertRaises(StandInError) as missing_src:
            store.get_source(alice_s2, memory_id="mem-does-not-exist")
        self.assertEqual(missing_src.exception.code, ERR_NOT_FOUND)
        self.assertEqual(missing_src.exception.receipt_state, "absent")
        baseline_src_msg = missing_src.exception.message

        # Deleted caller context sess-1 is rejected before owner-UI/source lookup or leak,
        # even for other live records that would otherwise be readable.
        for live_id in ("mem-pinned-01", "mem-live-s2"):
            with self.assertRaises(StandInError) as ctx:
                store.get_source(alice_s1, memory_id=live_id)
            self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
            self.assertEqual(ctx.exception.receipt_state, "absent")
            self.assertEqual(ctx.exception.message, baseline_src_msg)

        # Live sess-2 source requests still follow current rights.
        self.assertEqual(store.get_source(alice_s2, memory_id="mem-live-s2"), "put/local")
        self.assertEqual(store.get_source(alice_s2, memory_id="mem-pinned-01"), "policy/l4/rule-1")
        with self.assertRaises(StandInError) as ctx:
            store.get_source(bob_s2, memory_id="mem-live-s2")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        self.assertEqual(ctx.exception.message, baseline_src_msg)

        with self.assertRaises(StandInError) as missing_confirm:
            store.confirm_t2(
                alice_s2,
                memory_id="mem-does-not-exist",
                proposal_version=1,
                content_sha256="0" * 64,
                inbox_item_id="inbox-missing",
                operation_key="op-missing-confirm",
            )
        self.assertEqual(missing_confirm.exception.code, ERR_NOT_FOUND)
        self.assertEqual(missing_confirm.exception.receipt_state, "absent")
        baseline_confirm_msg = missing_confirm.exception.message

        t2_state_before = (
            live_t2.tier,
            live_t2.data_version,
            live_t2.confirmed_by_subject_id,
            live_t2.permission_revision,
        )
        receipts_before = {
            key: (val[0], val[1], val[2], dict(val[3]))
            for key, val in store.receipts.items()
        }
        # Live sess-2 but non-owner role: current rights deny confirmation.
        with self.assertRaises(StandInError) as ctx:
            store.confirm_t2(
                bob_s2,
                memory_id=live_t2.memory_id,
                proposal_version=1,
                content_sha256=live_t2.content_sha256,
                inbox_item_id="inbox-live-s2",
                operation_key="op-live-confirm-agent",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Deleted caller sess-1 cannot confirm a live sess-2 proposal or write a receipt.
        with self.assertRaises(StandInError) as ctx:
            store.confirm_t2(
                alice_s1,
                memory_id=live_t2.memory_id,
                proposal_version=1,
                content_sha256=live_t2.content_sha256,
                inbox_item_id="inbox-live-s2",
                operation_key="op-live-confirm-deleted",
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        self.assertEqual(ctx.exception.message, baseline_confirm_msg)
        self.assertEqual(
            (
                live_t2.tier,
                live_t2.data_version,
                live_t2.confirmed_by_subject_id,
                live_t2.permission_revision,
            ),
            t2_state_before,
        )
        self.assertEqual(
            {key: (val[0], val[1], val[2], dict(val[3])) for key, val in store.receipts.items()},
            receipts_before,
        )

        # Live sess-2 owner confirmation requires a verified owner inbox decision; deleted sess-1 cannot decide.
        with self.assertRaises(StandInError) as ctx:
            store.record_verified_inbox_decision(
                alice_s1,
                inbox_item_id="inbox-live-s2",
                memory_id=live_t2.memory_id,
                proposal_version=1,
                content_sha256=live_t2.content_sha256,
            )
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        store.record_verified_inbox_decision(
            alice_s2,
            inbox_item_id="inbox-live-s2",
            memory_id=live_t2.memory_id,
            proposal_version=1,
            content_sha256=live_t2.content_sha256,
        )
        confirmed = store.confirm_t2(
            alice_s2,
            memory_id=live_t2.memory_id,
            proposal_version=1,
            content_sha256=live_t2.content_sha256,
            inbox_item_id="inbox-live-s2",
            operation_key="op-live-confirm-ok",
        )
        self.assertEqual(confirmed["tier"], "T2_CONFIRMED")
        self.assertEqual(confirmed["confirmed_by_subject_id"], "owner-alice")
        self.assertFalse(confirmed["replayed"])
        self.assertEqual(live_t2.tier, "T2_CONFIRMED")

        for recipient_session in ("sess-1", "sess-2"):
            store.events.append(
                {
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "session_id": "sess-2",
                    "project_id": "proj-alpha",
                    "permission_revision": prof_rev,
                    "recipient_subject_id": "owner-alice",
                    "recipient_session_id": recipient_session,
                    "memory_id": "mem-live-s2",
                }
            )

        # Deleted caller sess-1 gets no snapshot, cursor, or projection handle.
        self.assertEqual(len(store.projection_handles), 0)
        with self.assertRaises(StandInError) as ctx:
            store.poll_filtered_projection(alice_s1)
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        self.assertEqual(len(store.projection_handles), 0)

        # Live sess-2 gets the authorized current item and cursor.
        live_page = store.poll_filtered_projection(alice_s2)
        self.assertFalse(live_page["reset_required"])
        self.assertEqual([item["memory_id"] for item in live_page["items"]], ["mem-live-s2"])  # type: ignore[index]
        live_cursor = str(live_page["opaque_cursor"])
        handles_after_live = len(store.projection_handles)
        self.assertEqual(handles_after_live, 1)

        # Even with a live issued cursor, deleted caller sess-1 is denied without minting another.
        with self.assertRaises(StandInError) as ctx:
            store.poll_filtered_projection(alice_s1, opaque_cursor=live_cursor)
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        self.assertEqual(len(store.projection_handles), handles_after_live)

        # Live sess-2 with different subject still filters by current recipient rights.
        bob_page = store.poll_filtered_projection(bob_s2)
        self.assertFalse(bob_page["reset_required"])
        self.assertEqual(bob_page["items"], [])

    def test_human_owner_prompt_scope_in_cold_and_warmed_cache_with_separate_ui_source_read(self) -> None:
        alice_sess1 = _make_channel(self.ids["alice_owner"], session_id="sess-1")
        alice_sess2 = _make_channel(self.ids["alice_owner"], session_id="sess-2")
        alice_beta_only = _make_channel(self.ids["alice_owner"], project_ids=("proj-beta",))
        alice_no_projects = _make_channel(self.ids["alice_owner"], project_ids=())

        session_text = self.store.memories[("owner-alice", "profile-alice", "mem-session-01")].content
        project_text = self.store.memories[("owner-alice", "profile-alice", "mem-proj-01")].content

        def call(
            ch: TrustedChannel,
            *,
            query: str = "fitness",
            limit: int = 10,
            use_cache: bool = False,
        ) -> tuple[list[str], str]:
            items = self.store.query_prompt(ch, query=query, limit=limit, use_cache=use_cache)
            return [str(item["memory_id"]) for item in items], "\n".join(str(item["text"]) for item in items)

        # Allowed owner control: matching session + project scope still gets session_only and
        # project_restricted entries, and the call warms sess-1 cache.
        allowed_ids, allowed_text = call(alice_sess1, use_cache=True)
        self.assertEqual(
            set(allowed_ids),
            {"mem-personal-01", "mem-session-01", "mem-proj-01", "mem-pinned-01"},
        )
        self.assertIn(session_text, allowed_text)
        self.assertIn(project_text, allowed_text)

        # Neighbor session: scope check runs before the human branch on cold query and on the
        # warmed cache hit; hidden mem-session-01 (0.85) must not crowd mem-proj-01 (0.80) out of top-2.
        cold_ids, cold_text = call(alice_sess2, limit=2, use_cache=True)
        self.assertEqual(cold_ids, ["mem-personal-01", "mem-proj-01"])
        self.assertNotIn("mem-session-01", cold_ids)
        self.assertNotIn(session_text, cold_text)
        embeds_after_cold = self.store.embed_calls
        warm_ids, warm_text = call(alice_sess2, limit=2, use_cache=True)
        self.assertEqual(warm_ids, cold_ids)
        self.assertNotIn("mem-session-01", warm_ids)
        self.assertNotIn(session_text, warm_text)
        self.assertEqual(self.store.embed_calls, embeds_after_cold)

        # Project scope: channel without proj-alpha never receives project_restricted text/ID,
        # including warmed cache; limit=3 keeps mem-pinned-01 instead of hidden mem-proj-01.
        beta_ids, beta_text = call(alice_beta_only, limit=3, use_cache=True)
        self.assertEqual(beta_ids, ["mem-personal-01", "mem-session-01", "mem-pinned-01"])
        self.assertNotIn("mem-proj-01", beta_ids)
        self.assertNotIn(project_text, beta_text)
        embeds_after_beta = self.store.embed_calls
        self.assertEqual(call(alice_beta_only, limit=3, use_cache=True), (beta_ids, beta_text))
        self.assertEqual(self.store.embed_calls, embeds_after_beta)
        empty_ids, empty_text = call(alice_no_projects, use_cache=True)
        self.assertEqual(empty_ids, ["mem-personal-01", "mem-session-01", "mem-pinned-01"])
        self.assertNotIn("mem-proj-01", empty_ids)
        self.assertNotIn(project_text, empty_text)

        # Cache traversal re-checks scope even at the same permission_revision/data_version.
        scoped_cache = MemoryPortStandIn(self.data)
        scoped_cache.query_prompt(alice_sess1, query="fitness", limit=2, use_cache=True)
        scoped_cache.memories[("owner-alice", "profile-alice", "mem-session-01")].session_id = "sess-2"
        embeds_before_cached_recheck = scoped_cache.embed_calls
        cached_scope_filtered = scoped_cache.query_prompt(
            alice_sess1, query="fitness", limit=2, use_cache=True
        )
        self.assertEqual([r["memory_id"] for r in cached_scope_filtered], ["mem-personal-01"])
        self.assertNotIn(
            session_text,
            "\n".join(str(r["text"]) for r in cached_scope_filtered),
        )
        self.assertEqual(scoped_cache.embed_calls, embeds_before_cached_recheck)

        # Project-area change invalidates Bob's warmed cache and share: live S2 prompt is []
        # and explicit source request fails closed as absent (-32006).
        moved = MemoryPortStandIn(self.data)
        self.assertEqual(
            [r["memory_id"] for r in moved.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)],
            ["mem-proj-01"],
        )
        moved.move_session(self.alice, session_id="sess-1", target_project_id="proj-beta")
        self.assertEqual(moved.query_prompt(self.bob, query="fitness", limit=1, use_cache=True), [])
        with self.assertRaises(StandInError) as ctx:
            moved.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")

        # Explicit management UI/get_source owner privilege is separate from LLM delivery:
        # own visible non-quarantined source remains readable outside prompt scope, while
        # quarantine stays hidden (-32006 absent) for every role including owner.
        self.assertEqual(self.store.get_source(alice_sess2, memory_id="mem-session-01"), "sess-1/msg-4/res-4")
        self.assertEqual(self.store.get_source(alice_beta_only, memory_id="mem-proj-01"), "sess-1/msg-2/res-2")
        with self.assertRaises(StandInError) as ctx:
            self.store.get_source(alice_sess2, memory_id="mem-t2-hyp-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")

        # S1 deletion: live neighbor S2 query_prompt returns [] cold and from warmed cache,
        # direct get_source on the hidden record is -32006 absent, deleted S1 context denied.
        deleted = MemoryPortStandIn(self.data)
        self.assertEqual(
            [r["memory_id"] for r in deleted.query_prompt(self.bob, query="fitness", limit=1, use_cache=True)],
            ["mem-proj-01"],
        )
        deleted.delete_session(self.alice, session_id="sess-1", now_ms=1766490600000)
        self.assertEqual(deleted.query_prompt(self.bob, query="fitness", limit=1, use_cache=True), [])
        self.assertEqual(deleted.query_prompt(self.bob, query="fitness", limit=1, use_cache=True), [])
        with self.assertRaises(StandInError) as ctx:
            deleted.get_source(self.bob, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(ctx.exception.receipt_state, "absent")
        with self.assertRaises(StandInError) as ctx:
            deleted.query_prompt(self.alice, query="fitness", use_cache=True)
        self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)

    def test_filtered_projection_opaque_cursor_binding_and_refusals(self) -> None:
        spec = self.data["filtered_projection_contract_for_35"]
        self.assertFalse(spec["old_rpc_extended"])
        self.assertEqual(spec["request_dto"]["wire_fields"], ["opaque_cursor"])
        self.assertEqual(spec["request_dto"]["forbidden_request_fields"], ["since_seq", "cursor_floor"])
        self.assertEqual(spec["request_dto"]["raw_since_seq_error"], ERR_POLICY_DENIED)
        self.assertEqual(spec["request_dto"]["raw_cursor_floor_error"], ERR_POLICY_DENIED)
        self.assertTrue(spec["request_dto"]["raw_since_seq_always_rejected_even_with_opaque_cursor"])
        allowed_response = set(spec["response_dto"]["allowed_fields"])
        forbidden_response = set(spec["response_dto"]["forbidden_fields"])
        forbidden_item = set(spec["response_dto"]["item_forbidden_fields"])
        self.assertEqual(
            set(spec["server_handle_binding"]),
            {
                "owner_user_id",
                "profile_id",
                "subject_id",
                "session_id",
                "scope_id",
                "permission_revision",
                "view_epoch",
            },
        )
        self.assertTrue(spec["cursor_floor_internal_only"])
        auth_spec = spec["event_authorization"]
        self.assertTrue(auth_spec["explicit_recipient_required"])
        self.assertTrue(auth_spec["real_object_visibility_checked"])
        self.assertTrue(auth_spec["trusted_separately_authorized_card_allowed"])
        self.assertTrue(auth_spec["absence_of_hidden_or_revoked_not_sufficient"])
        self.assertTrue(auth_spec["reset_snapshot_current_only"])
        self.assertTrue(auth_spec["membership_alone_denied"])
        self.assertFalse(spec["opaque_cursor_token"]["encodes_position"])
        self.assertTrue(spec["opaque_cursor_token"]["server_side_binding_only"])
        self.assertFalse(spec["internal_server_cursor"]["wire_field"])

        def add_event(
            store: MemoryPortStandIn,
            *,
            memory_id: str | None = None,
            card_id: str | None = None,
            object_session_id: str = "sess-1",
            project_id: str = "proj-alpha",
            revision: int = 2,
            recipient_subject_id: str = "member-bob",
            recipient_session_id: str = "sess-2",
            **extra: object,
        ) -> None:
            event: dict[str, object] = {
                "owner_user_id": "owner-alice",
                "profile_id": "profile-alice",
                "session_id": object_session_id,
                "project_id": project_id,
                "permission_revision": revision,
                "recipient_subject_id": recipient_subject_id,
                "recipient_session_id": recipient_session_id,
            }
            if memory_id is not None:
                event["memory_id"] = memory_id
            if card_id is not None:
                event["card_id"] = card_id
            event.update(extra)
            store.events.append(event)

        def add_card(
            store: MemoryPortStandIn,
            card_id: str,
            *,
            memory_id: str,
            revision: int = 2,
            view_epoch: int = 1,
            recipient_subject_id: str = "member-bob",
            recipient_session_id: str = "sess-2",
            project_id: str = "proj-alpha",
            session_id: str = "sess-1",
            authorized: bool = True,
            revoked_at_ms: int | None = None,
            expires_at_ms: int = 1766576400000,
        ) -> None:
            store.projection_cards[card_id] = {
                "authorized": authorized,
                "owner_user_id": "owner-alice",
                "profile_id": "profile-alice",
                "recipient_subject_id": recipient_subject_id,
                "recipient_session_id": recipient_session_id,
                "permission_revision": revision,
                "view_epoch": view_epoch,
                "expires_at_ms": expires_at_ms,
                "revoked_at_ms": revoked_at_ms,
                "memory_id": memory_id,
                "session_id": session_id,
                "project_id": project_id,
            }

        def assert_dto(page: dict[str, object]) -> None:
            self.assertEqual(set(page.keys()), allowed_response)
            self.assertFalse(set(page.keys()) & forbidden_response)
            for item in page["items"]:  # type: ignore[union-attr]
                self.assertFalse(set(item.keys()) & forbidden_item)
            self.assertIsInstance(page["opaque_cursor"], str)
            self.assertFalse(str(page["opaque_cursor"]).isdigit())

        # Real visible object path: mem-proj-01 is visible to Bob only through the current share.
        add_event(self.store, memory_id="mem-proj-01")
        # Membership / same profile / revision / session_change alone never authorize other objects.
        add_event(self.store, memory_id="mem-personal-01")
        add_event(self.store, memory_id="mem-session-01")
        add_event(self.store, memory_id="mem-proj-01", recipient_subject_id="member-carol")
        self.store.events.append(
            {
                "owner_user_id": "owner-alice",
                "profile_id": "profile-alice",
                "session_id": "sess-1",
                "project_id": "proj-alpha",
                "memory_id": "mem-proj-01",
                "permission_revision": 2,
            }
        )
        add_event(self.store, memory_id="ev-does-not-exist")

        page1 = self.store.poll_filtered_projection(self.bob)
        assert_dto(page1)
        self.assertFalse(page1["reset_required"])
        self.assertEqual([i["memory_id"] for i in page1["items"]], ["mem-proj-01"])  # type: ignore[index]

        add_card(self.store, "card-s2-2", memory_id="card-m2")
        add_event(self.store, card_id="card-s2-2")
        page2 = self.store.poll_filtered_projection(self.bob, opaque_cursor=page1["opaque_cursor"])
        assert_dto(page2)
        self.assertFalse(page2["reset_required"])
        self.assertEqual([i["memory_id"] for i in page2["items"]], ["card-m2"])  # type: ignore[index]
        self.assertNotEqual(page2["opaque_cursor"], page1["opaque_cursor"])

        add_card(
            self.store,
            "card-revoked",
            memory_id="card-revoked-m",
            revoked_at_ms=1766490400000,
        )
        add_event(self.store, card_id="card-revoked")
        page3 = self.store.poll_filtered_projection(self.bob, opaque_cursor=page2["opaque_cursor"])
        assert_dto(page3)
        self.assertFalse(page3["reset_required"])
        self.assertEqual(page3["items"], [])

        add_card(self.store, "card-s2-3", memory_id="card-m3")
        add_event(self.store, card_id="card-s2-3")
        page4 = self.store.poll_filtered_projection(self.bob, opaque_cursor=page3["opaque_cursor"])
        assert_dto(page4)
        self.assertFalse(page4["reset_required"])
        self.assertEqual([i["memory_id"] for i in page4["items"]], ["card-m3"])  # type: ignore[index]

        # Raw since_seq (including 0 and None) is always -32001 even with a valid opaque_cursor.
        handles_before = len(self.store.projection_handles)
        for since_value in (0, 1, 5, None):
            for cursor in (None, page4["opaque_cursor"]):
                with self.assertRaises(StandInError) as ctx:
                    self.store.poll_filtered_projection(
                        self.bob,
                        opaque_cursor=cursor,  # type: ignore[arg-type]
                        since_seq=since_value,
                    )
                self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
                self.assertEqual(ctx.exception.message, "raw since_seq is not accepted for filtered projections")
        for cursor in (None, page4["opaque_cursor"]):
            with self.assertRaises(StandInError) as ctx:
                self.store.poll_filtered_projection(
                    self.bob,
                    opaque_cursor=cursor,  # type: ignore[arg-type]
                    cursor_floor=0,
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            self.assertEqual(ctx.exception.message, "raw cursor_floor is not accepted for filtered projections")
        self.assertEqual(len(self.store.projection_handles), handles_before)

        # Foreign cursor / unknown cursor resets to a fresh authorized snapshot without old history.
        eve_page = self.store.poll_filtered_projection(self.eve, opaque_cursor=page4["opaque_cursor"])  # type: ignore[arg-type]
        assert_dto(eve_page)
        self.assertTrue(eve_page["reset_required"])
        self.assertEqual(eve_page["items"], [])

        fresh_page = self.store.poll_filtered_projection(self.bob, opaque_cursor="fh-unknown")
        assert_dto(fresh_page)
        self.assertTrue(fresh_page["reset_required"])
        self.assertEqual(
            [i["memory_id"] for i in fresh_page["items"]],  # type: ignore[index]
            ["mem-proj-01", "card-m2", "card-m3"],
        )

        # Session change resets binding and never leaks private/session-only records.
        bob_sess1 = _make_channel(self.ids["bob_member_s2"], session_id="sess-1")
        add_event(
            self.store,
            memory_id="mem-session-01",
            recipient_session_id="sess-1",
        )
        add_event(
            self.store,
            memory_id="ev-s1-private",
            recipient_session_id="sess-1",
        )
        sess_page = self.store.poll_filtered_projection(bob_sess1, opaque_cursor=page4["opaque_cursor"])  # type: ignore[arg-type]
        assert_dto(sess_page)
        self.assertTrue(sess_page["reset_required"])
        self.assertEqual(sess_page["items"], [])

        # Grant expiry, revocation, and permission_revision/version staleness are re-checked on read.
        grant_store = MemoryPortStandIn(self.data)
        add_event(grant_store, memory_id="mem-proj-01")
        self.assertEqual(
            [i["memory_id"] for i in grant_store.poll_filtered_projection(
                self.bob, now_ms=1766576399999
            )["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )
        expired_page = grant_store.poll_filtered_projection(self.bob, now_ms=1766576400000)
        assert_dto(expired_page)
        self.assertEqual(expired_page["items"], [])

        revoke_store = MemoryPortStandIn(self.data)
        add_event(revoke_store, memory_id="mem-proj-01")
        rev_page = revoke_store.poll_filtered_projection(self.bob)
        self.assertEqual(
            [i["memory_id"] for i in rev_page["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )
        revoke_store.shares["share-mem-01"].revoked_at_ms = 1766490400000
        add_event(revoke_store, memory_id="mem-proj-01")
        revoked_page = revoke_store.poll_filtered_projection(
            self.bob, opaque_cursor=rev_page["opaque_cursor"]  # type: ignore[arg-type]
        )
        assert_dto(revoked_page)
        self.assertFalse(revoked_page["reset_required"])
        self.assertEqual(revoked_page["items"], [])

        # A -> B -> A and stale revision require a fresh authorized snapshot with no old history.
        aba = MemoryPortStandIn(self.data)
        add_event(aba, memory_id="mem-proj-01")
        aba_pre = aba.poll_filtered_projection(self.bob)
        assert_dto(aba_pre)
        self.assertFalse(aba_pre["reset_required"])
        self.assertEqual(
            [i["memory_id"] for i in aba_pre["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )
        rev_b = aba.move_session(self.alice, session_id="sess-1", target_project_id="proj-beta")
        rev_a2 = aba.move_session(self.alice, session_id="sess-1", target_project_id="proj-alpha")
        self.assertGreater(rev_a2, rev_b)
        add_card(
            aba,
            "card-aba-current",
            memory_id="card-aba-current-m",
            revision=rev_a2,
            view_epoch=3,
        )
        add_event(aba, card_id="card-aba-current", revision=rev_a2)
        aba_after = aba.poll_filtered_projection(self.bob, opaque_cursor=aba_pre["opaque_cursor"])
        assert_dto(aba_after)
        self.assertTrue(aba_after["reset_required"])
        self.assertEqual(
            [i["memory_id"] for i in aba_after["items"]],  # type: ignore[index]
            ["card-aba-current-m"],
        )
        add_card(
            aba,
            "card-aba-next",
            memory_id="card-aba-next-m",
            revision=rev_a2,
            view_epoch=3,
        )
        add_event(aba, card_id="card-aba-next", revision=rev_a2)
        aba_next = aba.poll_filtered_projection(self.bob, opaque_cursor=aba_after["opaque_cursor"])
        assert_dto(aba_next)
        self.assertFalse(aba_next["reset_required"])
        self.assertEqual(
            [i["memory_id"] for i in aba_next["items"]],  # type: ignore[index]
            ["card-aba-next-m"],
        )

        stale_epoch = MemoryPortStandIn(self.data)
        add_event(stale_epoch, memory_id="mem-proj-01")
        ep_page = stale_epoch.poll_filtered_projection(self.bob)
        self.assertEqual(
            [i["memory_id"] for i in ep_page["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )
        stale_epoch._bump_view_epoch("owner-alice", "profile-alice")
        ep_reset = stale_epoch.poll_filtered_projection(
            self.bob, opaque_cursor=ep_page["opaque_cursor"]  # type: ignore[arg-type]
        )
        assert_dto(ep_reset)
        self.assertTrue(ep_reset["reset_required"])
        self.assertEqual(
            [i["memory_id"] for i in ep_reset["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )

        stale_rev = MemoryPortStandIn(self.data)
        add_event(stale_rev, memory_id="mem-proj-01")
        sr_page = stale_rev.poll_filtered_projection(self.bob)
        stale_rev._bump_profile_rev("owner-alice", "profile-alice")
        sr_reset = stale_rev.poll_filtered_projection(
            self.bob, opaque_cursor=sr_page["opaque_cursor"]  # type: ignore[arg-type]
        )
        assert_dto(sr_reset)
        self.assertTrue(sr_reset["reset_required"])
        self.assertEqual(sr_reset["items"], [])

    def test_confirm_t2_card_binding_stale_revision_and_put_replay_missing_target(self) -> None:
        ack = self.store.put(
            self.exec_a,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="Put hypothesis without inbox card",
            operation_key="op-hyp-put-card",
        )
        self.assertEqual(ack["tier"], "T2_PROPOSED")
        rec = self.store.memories[("owner-alice", "profile-alice", str(ack["memory_id"]))]
        self.assertIsNone(rec.inbox_item_id)
        receipts_before = len(self.store.receipts)
        for idx, bad_inbox in enumerate((None, "", "   ")):
            with self.assertRaises(StandInError) as ctx:
                self.store.confirm_t2(
                    self.alice,
                    memory_id=rec.memory_id,
                    proposal_version=1,
                    content_sha256=rec.content_sha256,
                    inbox_item_id=bad_inbox,
                    operation_key=f"op-confirm-empty-{idx}",
                )
            self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
        self.assertEqual(rec.tier, "T2_PROPOSED")
        self.assertEqual(rec.data_version, 1)
        self.assertEqual(len(self.store.receipts), receipts_before)

        # Negative A -> B -> A: stale permission_revision blocks confirmation before mutation.
        aba = MemoryPortStandIn(self.data)
        aba_rec = aba.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
        rev_b = aba.move_session(self.alice, session_id="sess-1", target_project_id="proj-beta")
        rev_a2 = aba.move_session(self.alice, session_id="sess-1", target_project_id="proj-alpha")
        self.assertGreater(rev_a2, rev_b)
        self.assertNotEqual(aba_rec.permission_revision, aba._get_profile_rev("owner-alice", "profile-alice"))
        aba_receipts = len(aba.receipts)
        with self.assertRaises(StandInError) as ctx:
            aba.confirm_t2(
                self.alice,
                memory_id=aba_rec.memory_id,
                proposal_version=1,
                content_sha256=aba_rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-confirm-aba",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(aba_rec.tier, "T2_PROPOSED")
        self.assertEqual(aba_rec.data_version, 1)
        self.assertIsNone(aba_rec.confirmed_by_subject_id)
        self.assertEqual(len(aba.receipts), aba_receipts)

        # put replay with missing prev_rec and no tombstone fails closed before digest comparison.
        ghost = MemoryPortStandIn(self.data)
        first = ghost.put(
            self.alice,
            memory_id="mem-ghost-01",
            tier="T1",
            decay_class="semantic",
            content="Ghost record",
            operation_key="op-ghost-01",
            index_immediately=False,
        )
        self.assertFalse(first["replayed"])
        ghost_key = ("owner-alice", "profile-alice", "mem-ghost-01")
        del ghost.memories[ghost_key]
        self.assertNotIn(ghost_key, ghost.tombstones_by_id)
        embed_before = ghost.embed_calls
        receipts_snapshot = {
            k: (v[0], v[1], v[2], dict(v[3])) for k, v in ghost.receipts.items()
        }
        for bad_content, schema_version in (
            ("Ghost record", 1),
            ("Tampered ghost record", 1),
            ("Ghost record", 2),
        ):
            with self.assertRaises(StandInError) as ctx:
                ghost.put(
                    self.alice,
                    memory_id="mem-ghost-01",
                    tier="T1",
                    decay_class="semantic",
                    content=bad_content,
                    operation_key="op-ghost-01",
                    params_schema_version=schema_version,
                    index_immediately=False,
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            self.assertIsNone(ctx.exception.receipt_state)
        self.assertNotIn(ghost_key, ghost.memories)
        self.assertEqual(ghost.embed_calls, embed_before)
        self.assertEqual(
            {k: (v[0], v[1], v[2], dict(v[3])) for k, v in ghost.receipts.items()},
            receipts_snapshot,
        )
        with self.assertRaises(StandInError) as ctx:
            ghost.get_receipt(self.alice, method="memory.put", operation_key="op-ghost-01")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(ctx.exception.receipt_state)

    def test_receipt_creator_subject_binding_all_roles_put_get_and_confirm_replay(self) -> None:
        # Bob (executor, member-bob) creates T2 under generated server ID with a fresh op key.
        bob_key = "op-x"
        bob_content = "Bob T2 proposal for creator binding"
        bob_ack = self.store.put(
            self.bob,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content=bob_content,
            operation_key=bob_key,
        )
        bob_mid = str(bob_ack["memory_id"])
        self.assertTrue(bob_mid.startswith("mem-srv-"))
        embed_after_create = self.store.embed_calls
        memories_snapshot = {
            key: (rec.tier, rec.content, rec.data_version, rec.tombstoned)
            for key, rec in self.store.memories.items()
        }
        receipts_snapshot = {
            key: (val[0], val[1], val[2], dict(val[3]))
            for key, val in self.store.receipts.items()
        }

        # Alice is another subject of the same (owner, profile); receipt lookup is indistinguishable
        # from an absent operation_key: -32006 with receipt_state="absent" (same message).
        with self.assertRaises(StandInError) as absent_ctx:
            self.store.get_receipt(
                self.alice,
                method="memory.put",
                operation_key="op-absent-baseline",
                target_memory_id=bob_mid,
            )
        self.assertEqual(absent_ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(absent_ctx.exception.receipt_state, "absent")
        for target in (None, bob_mid, "mem-personal-01"):
            with self.assertRaises(StandInError) as ctx:
                self.store.get_receipt(
                    self.alice,
                    method="memory.put",
                    operation_key=bob_key,
                    target_memory_id=target,
                )
            self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
            self.assertEqual(ctx.exception.receipt_state, "absent")
            self.assertEqual(ctx.exception.message, absent_ctx.exception.message)

        # Alice's put with explicit ID and Bob's operation_key is -32001 before digest comparison.
        with self.assertRaises(StandInError) as ctx:
            self.store.put(
                self.alice,
                memory_id="mem-alice-op-x",
                tier="T1",
                decay_class="semantic",
                content="Alice colliding payload with a different digest",
                operation_key=bob_key,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(self.store.embed_calls, embed_after_create)
        self.assertEqual(
            {
                key: (rec.tier, rec.content, rec.data_version, rec.tombstoned)
                for key, rec in self.store.memories.items()
            },
            memories_snapshot,
        )
        self.assertEqual(
            {
                key: (val[0], val[1], val[2], dict(val[3]))
                for key, val in self.store.receipts.items()
            },
            receipts_snapshot,
        )

        # The original creator can still replay and read the receipt without re-embedding.
        bob_replay = self.store.put(
            self.bob,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content=bob_content,
            operation_key=bob_key,
        )
        self.assertTrue(bob_replay["replayed"])
        self.assertEqual(bob_replay["memory_id"], bob_mid)
        self.assertEqual(self.store.embed_calls, embed_after_create)
        bob_receipt = self.store.get_receipt(self.bob, method="memory.put", operation_key=bob_key)
        self.assertEqual(bob_receipt["receipt_state"], "committed")

        # confirm_t2 replay enforces the same creator subject binding for all roles.
        rec = self.store.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
        self.store.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
        )
        confirmed = self.store.confirm_t2(
            self.alice,
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-confirm-creator",
        )
        self.assertFalse(confirmed["replayed"])
        confirmed_state = (rec.tier, rec.data_version, rec.confirmed_by_subject_id)
        receipts_after_confirm = {
            key: (val[0], val[1], val[2], dict(val[3]))
            for key, val in self.store.receipts.items()
        }
        other_human = _make_channel(self.ids["alice_owner"], subject_id="owner-alice-delegate")
        for bad_proposal in (1, 2):
            with self.assertRaises(StandInError) as ctx:
                self.store.confirm_t2(
                    other_human,
                    memory_id=rec.memory_id,
                    proposal_version=bad_proposal,
                    content_sha256=rec.content_sha256,
                    inbox_item_id="inbox-t2-01",
                    operation_key="op-confirm-creator",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((rec.tier, rec.data_version, rec.confirmed_by_subject_id), confirmed_state)
        self.assertEqual(
            {
                key: (val[0], val[1], val[2], dict(val[3]))
                for key, val in self.store.receipts.items()
            },
            receipts_after_confirm,
        )
        replay_confirm = self.store.confirm_t2(
            self.alice,
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-confirm-creator",
        )
        self.assertTrue(replay_confirm["replayed"])
        self.assertEqual(replay_confirm["confirmed_by_subject_id"], "owner-alice")

    def test_memory_update_cas_examples_from_fixture(self) -> None:
        contract = self.data["memory_update_cas_contract_for_35"]
        self.assertTrue(contract["decision_only"])
        self.assertFalse(contract["mutates_records"])
        self.assertFalse(contract["operation_receipt_replay_implemented"])
        examples = self.data["memory_update_cas_examples"]
        self.assertGreaterEqual(len(examples), 5)
        self.assertTrue(any(case["expected"]["ok"] for case in examples))
        self.assertTrue(any(not case["expected"]["ok"] for case in examples))

        def assert_source_rights_unchanged(store: MemoryPortStandIn) -> None:
            with self.assertRaises(StandInError) as bob_ctx:
                store.get_source(self.bob, memory_id="mem-proj-01")
            self.assertEqual(bob_ctx.exception.code, ERR_POLICY_DENIED)
            self.assertIsNone(bob_ctx.exception.receipt_state)
            for hidden_id in ("mem-does-not-exist-update", "mem-personal-01"):
                with self.assertRaises(StandInError) as hidden_ctx:
                    store.get_source(self.bob, memory_id=hidden_id)
                self.assertEqual(hidden_ctx.exception.code, ERR_NOT_FOUND)
                self.assertEqual(hidden_ctx.exception.receipt_state, "absent")

        for idx, case in enumerate(examples):
            store = MemoryPortStandIn(self.data)
            ch = _make_channel(self.ids[case["actor"]])
            expected = case["expected"]
            before = {
                key: (rec.content, rec.data_version, rec.tier, rec.content_sha256)
                for key, rec in store.memories.items()
            }
            assert_source_rights_unchanged(store)
            if expected["ok"]:
                result = store.decide_update_cas(
                    ch,
                    memory_id=case["memory_id"],
                    expected_data_version=case["expected_data_version"],
                    new_content=case["new_content"],
                    operation_key=f"op-update-{idx}",
                    l4_approved=case["l4_approved"],
                )
                self.assertEqual(result["decision"], "allow")
                self.assertEqual(result["next_data_version"], expected["data_version"])
                self.assertFalse(result["mutation_performed"])
                self.assertEqual(
                    result["boundary"],
                    "pure_cas_decision_no_mutation_or_receipt_apply",
                )
                self.assertEqual(store.receipts, {})
                rec = store.memories[(ch.owner_user_id or "", ch.profile_id or "", case["memory_id"])]
                self.assertEqual(rec.data_version, case["expected_data_version"])
                self.assertNotEqual(rec.content, case["new_content"])
                after = {
                    key: (item.content, item.data_version, item.tier, item.content_sha256)
                    for key, item in store.memories.items()
                }
                self.assertEqual(after, before)
                assert_source_rights_unchanged(store)
                # Simulate the real #35 apply: the next data_version invalidates Bob's old grant.
                rec.data_version = result["next_data_version"]
                with self.assertRaises(StandInError) as ctx:
                    store.get_source(self.bob, memory_id="mem-proj-01")
                self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
                self.assertEqual(ctx.exception.receipt_state, "absent")
            else:
                with self.assertRaises(StandInError) as ctx:
                    store.decide_update_cas(
                        ch,
                        memory_id=case["memory_id"],
                        expected_data_version=case["expected_data_version"],
                        new_content=case["new_content"],
                        operation_key=f"op-update-{idx}",
                        l4_approved=case["l4_approved"],
                    )
                self.assertEqual(ctx.exception.code, expected["error_code"])
                if "receipt_state" in expected:
                    self.assertEqual(ctx.exception.receipt_state, expected["receipt_state"])
                after = {
                    key: (rec.content, rec.data_version, rec.tier, rec.content_sha256)
                    for key, rec in store.memories.items()
                }
                self.assertEqual(after, before)
                self.assertEqual(store.receipts, {})
                assert_source_rights_unchanged(store)

        # Non-human callers get -32001 before lookup for both existing and unknown IDs.
        oracle_store = MemoryPortStandIn(self.data)
        for actor in ("bob_member_s2", "alice_executor"):
            actor_ch = _make_channel(self.ids[actor])
            for memory_id in ("mem-proj-01", "mem-does-not-exist"):
                with self.assertRaises(StandInError) as ctx:
                    oracle_store.decide_update_cas(
                        actor_ch,
                        memory_id=memory_id,
                        expected_data_version=1,
                        new_content="Attempt edit",
                        operation_key=f"op-oracle-{actor}-{memory_id}",
                        l4_approved=True,
                    )
                self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(oracle_store.receipts, {})

        # Archive guard checks the target record's session even from another caller session.
        archive_store = MemoryPortStandIn(self.data)
        archive_store.archive_session(self.alice, session_id="sess-1")
        alice_other_session = _make_channel(self.ids["alice_owner"], session_id="sess-2")
        before_archive = {
            key: (rec.content, rec.data_version)
            for key, rec in archive_store.memories.items()
        }
        with self.assertRaises(StandInError) as ctx:
            archive_store.decide_update_cas(
                alice_other_session,
                memory_id="mem-proj-01",
                expected_data_version=1,
                new_content="Update archived target from another session",
                operation_key="op-archived-target",
                l4_approved=True,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(
            {key: (rec.content, rec.data_version) for key, rec in archive_store.memories.items()},
            before_archive,
        )

    def test_pending_index_dedup_enforces_record_scope(self) -> None:
        pending_content = "Scoped pending archive note for dedup check"
        archive = {
            "archive_id": "arch-pending-scope-dedup",
            "owner_user_id": "owner-alice",
            "profile_id": "profile-alice",
            "min_ts_ms": 1766480000000,
            "max_ts_ms": 1766495000000,
            "entries": [
                {
                    "memory_id": "mem-pending-proj-alpha",
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "project_id": "proj-alpha",
                    "session_id": "sess-1",
                    "visibility": "project_restricted",
                    "tier": "T1",
                    "decay_class": "semantic",
                    "index_state": "pending_index",
                    "content": pending_content,
                }
            ],
        }
        digest = _compute_archive_sha256(archive)

        def restore_pending(store: MemoryPortStandIn) -> None:
            outcome = store.restore_archive(
                self.alice,
                archive=archive,
                provided_sha256=digest,
                l4_approved=True,
            )
            self.assertEqual(
                outcome,
                {
                    "restored": 1,
                    "blocked_by_tombstone": 0,
                    "blocked_foreign_owner": 0,
                    "blocked_existing_live": 0,
                },
            )
            rec = store.memories[("owner-alice", "profile-alice", "mem-pending-proj-alpha")]
            self.assertEqual(
                (rec.visibility, rec.project_id, rec.session_id, rec.tier, rec.index_state),
                ("project_restricted", "proj-alpha", "sess-1", "T1", "pending_index"),
            )

        # Out-of-scope caller in same session (proj-beta only) must not observe a match.
        store_probe = MemoryPortStandIn(self.data)
        restore_pending(store_probe)
        alice_beta = _make_channel(
            self.ids["alice_owner"],
            session_id="sess-1",
            project_ids=("proj-beta",),
        )
        out_of_scope_put = store_probe.put(
            alice_beta,
            memory_id="mem-dedup-beta-probe",
            tier="T1",
            decay_class="semantic",
            content=pending_content.upper(),
            operation_key="op-dedup-beta-probe",
            index_immediately=False,
        )
        self.assertFalse(out_of_scope_put["semantic_duplicate_candidate"])

        # Positive control on a fresh store: in-scope caller (proj-alpha) still matches.
        store_ctrl = MemoryPortStandIn(self.data)
        restore_pending(store_ctrl)
        alice_alpha = _make_channel(
            self.ids["alice_owner"],
            session_id="sess-1",
            project_ids=("proj-alpha",),
        )
        in_scope_put = store_ctrl.put(
            alice_alpha,
            memory_id="mem-dedup-alpha-control",
            tier="T1",
            decay_class="semantic",
            content=pending_content.upper(),
            operation_key="op-dedup-alpha-control",
            index_immediately=False,
        )
        self.assertTrue(in_scope_put["semantic_duplicate_candidate"])

    def test_deleted_caller_session_blocks_get_receipt_without_existence_oracle(self) -> None:
        store = MemoryPortStandIn(self.data)
        alice_s1 = self.alice
        alice_s2 = _make_channel(self.ids["alice_owner"], session_id="sess-2")

        s1_put = store.put(
            alice_s1,
            memory_id="mem-rcpt-s1",
            tier="T1",
            decay_class="semantic",
            content="Session one receipt note",
            operation_key="op-s1",
        )
        s2_put = store.put(
            alice_s2,
            memory_id="mem-rcpt-s2",
            tier="T1",
            decay_class="semantic",
            content="Session two receipt note",
            operation_key="op-s2",
        )
        self.assertEqual(s1_put["memory_id"], "mem-rcpt-s1")
        self.assertEqual(s2_put["memory_id"], "mem-rcpt-s2")

        store.delete_session(alice_s1, session_id="sess-1", now_ms=1766490600000)

        with self.assertRaises(StandInError) as absent_ctx:
            store.get_receipt(alice_s2, method="memory.put", operation_key="op-missing")
        self.assertEqual(absent_ctx.exception.code, ERR_NOT_FOUND)
        self.assertEqual(absent_ctx.exception.receipt_state, "absent")
        baseline_msg = absent_ctx.exception.message

        # Deleted caller sess-1 gets -32006 / absent for live op-s2, deleted op-s1, and missing key.
        for op_key in ("op-s2", "op-s1", "op-missing"):
            with self.assertRaises(StandInError) as ctx:
                store.get_receipt(alice_s1, method="memory.put", operation_key=op_key)
            self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
            self.assertEqual(ctx.exception.receipt_state, "absent")
            self.assertEqual(ctx.exception.message, baseline_msg)

        # Positive control: live sess-2 still reads its own committed receipt.
        live_receipt = store.get_receipt(alice_s2, method="memory.put", operation_key="op-s2")
        self.assertEqual(live_receipt["receipt_state"], "committed")
        self.assertEqual(live_receipt["result"]["memory_id"], "mem-rcpt-s2")  # type: ignore[index]

        # Live sess-2 querying deleted sess-1's receipt remains fail-closed (-32001, None).
        with self.assertRaises(StandInError) as ctx:
            store.get_receipt(alice_s2, method="memory.put", operation_key="op-s1")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertIsNone(ctx.exception.receipt_state)

    def test_projection_snapshot_does_not_resurrect_hidden_or_revoked_event(self) -> None:
        def make_event(
            *,
            memory_id: str | None = None,
            card_id: str | None = None,
            owner_user_id: str = "owner-alice",
            profile_id: str = "profile-alice",
            recipient_subject_id: str = "member-bob",
            recipient_session_id: str = "sess-2",
            permission_revision: int = 2,
            **extra: object,
        ) -> dict[str, object]:
            event: dict[str, object] = {
                "owner_user_id": owner_user_id,
                "profile_id": profile_id,
                "session_id": "sess-1",
                "project_id": "proj-alpha",
                "permission_revision": permission_revision,
                "recipient_subject_id": recipient_subject_id,
                "recipient_session_id": recipient_session_id,
            }
            if memory_id is not None:
                event["memory_id"] = memory_id
            if card_id is not None:
                event["card_id"] = card_id
            event.update(extra)
            return event

        for flag in ("hidden", "revoked"):
            with self.subTest(target="memory", flag=flag):
                store = MemoryPortStandIn(self.data)
                store.events.append(make_event(memory_id="mem-proj-01"))
                before = store.poll_filtered_projection(self.bob)
                self.assertFalse(before["reset_required"])
                self.assertEqual(
                    [item["memory_id"] for item in before["items"]],  # type: ignore[index]
                    ["mem-proj-01"],
                )
                store.events.append(make_event(memory_id="mem-proj-01", **{flag: True}))
                self.assertIsNone(store.shares["share-mem-01"].revoked_at_ms)

                incremental = store.poll_filtered_projection(
                    self.bob, opaque_cursor=str(before["opaque_cursor"])
                )
                self.assertFalse(incremental["reset_required"])
                self.assertEqual(incremental["items"], [])

                initial = store.poll_filtered_projection(self.bob)
                self.assertFalse(initial["reset_required"])
                self.assertEqual(initial["items"], [])

                unknown = store.poll_filtered_projection(self.bob, opaque_cursor="fh-unknown")
                self.assertTrue(unknown["reset_required"])
                self.assertEqual(unknown["items"], [])

                store._bump_view_epoch("owner-alice", "profile-alice")
                stale = store.poll_filtered_projection(
                    self.bob, opaque_cursor=str(before["opaque_cursor"])
                )
                self.assertTrue(stale["reset_required"])
                self.assertEqual(stale["items"], [])

        for flag in ("hidden", "revoked"):
            with self.subTest(target="card", flag=flag):
                store = MemoryPortStandIn(self.data)
                store.projection_cards["card-hide-01"] = {
                    "authorized": True,
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "recipient_subject_id": "member-bob",
                    "recipient_session_id": "sess-2",
                    "permission_revision": 2,
                    "view_epoch": 1,
                    "expires_at_ms": 1766576400000,
                    "revoked_at_ms": None,
                    "memory_id": "card-hide-m1",
                    "session_id": "sess-1",
                    "project_id": "proj-alpha",
                }
                store.events.append(make_event(card_id="card-hide-01"))
                before = store.poll_filtered_projection(self.bob)
                self.assertEqual(
                    [item["memory_id"] for item in before["items"]],  # type: ignore[index]
                    ["card-hide-m1"],
                )
                store.events.append(make_event(card_id="card-hide-01", **{flag: True}))
                self.assertIsNone(store.projection_cards["card-hide-01"]["revoked_at_ms"])

                incremental = store.poll_filtered_projection(
                    self.bob, opaque_cursor=str(before["opaque_cursor"])
                )
                self.assertFalse(incremental["reset_required"])
                self.assertEqual(incremental["items"], [])

                initial = store.poll_filtered_projection(self.bob)
                self.assertFalse(initial["reset_required"])
                self.assertEqual(initial["items"], [])

                unknown = store.poll_filtered_projection(self.bob, opaque_cursor="fh-unknown")
                self.assertTrue(unknown["reset_required"])
                self.assertEqual(unknown["items"], [])

        # Incremental delta window containing both a visible event and a later hide/revoke
        # for the same target and recipient must suppress the earlier visible event.
        for flag in ("hidden", "revoked"):
            with self.subTest(target="memory", same_window=flag):
                store = MemoryPortStandIn(self.data)
                cursor0 = str(store.poll_filtered_projection(self.bob)["opaque_cursor"])
                store.events.append(make_event(memory_id="mem-proj-01"))
                store.events.append(make_event(memory_id="mem-proj-01", **{flag: True}))
                delta = store.poll_filtered_projection(self.bob, opaque_cursor=cursor0)
                self.assertFalse(delta["reset_required"])
                self.assertEqual(delta["items"], [])
            with self.subTest(target="card", same_window=flag):
                store = MemoryPortStandIn(self.data)
                store.projection_cards["card-hide-01"] = {
                    "authorized": True,
                    "owner_user_id": "owner-alice",
                    "profile_id": "profile-alice",
                    "recipient_subject_id": "member-bob",
                    "recipient_session_id": "sess-2",
                    "permission_revision": 2,
                    "view_epoch": 1,
                    "expires_at_ms": 1766576400000,
                    "revoked_at_ms": None,
                    "memory_id": "card-hide-m1",
                    "session_id": "sess-1",
                    "project_id": "proj-alpha",
                }
                cursor0 = str(store.poll_filtered_projection(self.bob)["opaque_cursor"])
                store.events.append(make_event(card_id="card-hide-01"))
                store.events.append(make_event(card_id="card-hide-01", **{flag: True}))
                delta = store.poll_filtered_projection(self.bob, opaque_cursor=cursor0)
                self.assertFalse(delta["reset_required"])
                self.assertEqual(delta["items"], [])
        with self.subTest(target="memory", same_window="foreign_hide_ignored"):
            store = MemoryPortStandIn(self.data)
            cursor0 = str(store.poll_filtered_projection(self.bob)["opaque_cursor"])
            store.events.append(make_event(memory_id="mem-proj-01"))
            store.events.append(
                make_event(
                    memory_id="mem-proj-01",
                    recipient_subject_id="member-carol",
                    hidden=True,
                    revoked=True,
                )
            )
            delta = store.poll_filtered_projection(self.bob, opaque_cursor=cursor0)
            self.assertFalse(delta["reset_required"])
            self.assertEqual(
                [item["memory_id"] for item in delta["items"]],  # type: ignore[index]
                ["mem-proj-01"],
            )

        # Foreign recipient/session/owner/profile/revision hide/revoke events never suppress Bob.
        iso_store = MemoryPortStandIn(self.data)
        iso_store.events.append(make_event(memory_id="mem-proj-01"))
        iso_store.events.extend(
            [
                make_event(
                    memory_id="mem-proj-01",
                    recipient_subject_id="member-carol",
                    hidden=True,
                    revoked=True,
                ),
                make_event(
                    memory_id="mem-proj-01",
                    recipient_session_id="sess-1",
                    hidden=True,
                    revoked=True,
                ),
                make_event(
                    memory_id="mem-proj-01",
                    permission_revision=1,
                    hidden=True,
                    revoked=True,
                ),
                make_event(
                    memory_id="mem-proj-01",
                    owner_user_id="owner-eve",
                    profile_id="profile-other",
                    hidden=True,
                    revoked=True,
                ),
            ]
        )
        for cursor in (None, "fh-unknown"):
            page = iso_store.poll_filtered_projection(self.bob, opaque_cursor=cursor)
            self.assertEqual(page["reset_required"], cursor is not None)
            self.assertEqual(
                [item["memory_id"] for item in page["items"]],  # type: ignore[index]
                ["mem-proj-01"],
            )

        # A newer visible event for the same recipient and target supersedes an earlier hidden one.
        iso_store.events.append(make_event(memory_id="mem-proj-01", hidden=True))
        self.assertEqual(iso_store.poll_filtered_projection(self.bob)["items"], [])
        iso_store.events.append(make_event(memory_id="mem-proj-01"))
        reemitted = iso_store.poll_filtered_projection(self.bob)
        self.assertEqual(
            [item["memory_id"] for item in reemitted["items"]],  # type: ignore[index]
            ["mem-proj-01"],
        )

    def test_trusted_owner_required_not_role_human_alone(self) -> None:
        store = MemoryPortStandIn(self.data)
        bob_human = replace(self.bob, role="human")
        delegate = replace(self.alice, subject_id="owner-alice-delegate")
        spoofed_owner = replace(self.eve, profile_id="profile-alice")

        # Role="human" never escalates member-bob or owner-alice-delegate to profile owner.
        bob_prompt = store.query_prompt(bob_human, query="")
        bob_ids = [str(item["memory_id"]) for item in bob_prompt]
        self.assertEqual(bob_ids, ["mem-proj-01"])
        self.assertNotIn("mem-personal-01", bob_ids)
        self.assertNotIn("mem-pinned-01", bob_ids)
        self.assertEqual(
            bob_prompt[0]["text"],
            store.shares["share-mem-01"].sanitized_fragment,
        )
        self.assertEqual(store.query_prompt(delegate, query=""), [])

        # Same-session bob_human without a matching share gets nothing.
        self.assertEqual(
            store.query_prompt(replace(bob_human, session_id="sess-1"), query=""),
            [],
        )

        # Spoofed (owner_user_id, profile_id) mismatch fails closed at _require_trusted.
        with self.assertRaises(StandInError) as ctx:
            store.query_prompt(spoofed_owner, query="")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Non-owner human cannot read owner sources for personal/pinned records.
        for caller in (bob_human, delegate):
            for mid in ("mem-personal-01", "mem-pinned-01"):
                with self.assertRaises(StandInError) as ctx:
                    store.get_source(caller, memory_id=mid)
                self.assertEqual(ctx.exception.code, ERR_NOT_FOUND)
                self.assertEqual(ctx.exception.receipt_state, "absent")
        with self.assertRaises(StandInError) as ctx:
            store.get_source(bob_human, memory_id="mem-proj-01")
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Non-owner human cannot self-confirm a fresh mem-t2-hyp-01 even with valid inbox_item_id
        # and even AFTER the actual owner approves it in inbox.
        rec = store.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
        store.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=rec.memory_id,
            proposal_version=1,
            content_sha256=rec.content_sha256,
            decision="approve",
        )
        for idx, caller in enumerate((delegate, bob_human, self.exec_a)):
            with self.assertRaises(StandInError) as ctx:
                store.confirm_t2(
                    caller,
                    memory_id=rec.memory_id,
                    proposal_version=1,
                    content_sha256=rec.content_sha256,
                    inbox_item_id="inbox-t2-01",
                    operation_key=f"op-non-owner-confirm-{idx}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(rec.tier, "T2_PROPOSED")
        self.assertIsNone(rec.confirmed_by_subject_id)
        self.assertEqual(store.inbox_decisions["inbox-t2-01"]["consumed"], False)

        # Non-owner human denied owner-only mutations, inbox decisions, and session lifecycle.
        for caller in (delegate, bob_human):
            with self.assertRaises(StandInError) as ctx:
                store.record_verified_inbox_decision(
                    caller,
                    inbox_item_id="inbox-t2-forged",
                    memory_id=rec.memory_id,
                    proposal_version=1,
                    content_sha256=rec.content_sha256,
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.put(
                    caller,
                    memory_id="mem-deleg-t1",
                    tier="T1",
                    decay_class="semantic",
                    content="Non-owner human write",
                    operation_key=f"op-deleg-t1-{caller.subject_id}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.put(
                    caller,
                    memory_id="mem-deleg-explicit",
                    tier="T2_HYPOTHESIS",
                    decay_class="episodic",
                    content="Non-owner explicit ID",
                    operation_key=f"op-deleg-exp-{caller.subject_id}",
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.decide_update_cas(
                    caller,
                    memory_id="mem-proj-01",
                    expected_data_version=1,
                    new_content="Non-owner edit",
                    operation_key=f"op-deleg-upd-{caller.subject_id}",
                    l4_approved=True,
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.delete_l4(caller, memory_id="mem-proj-01", l4_approved=True)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            snapshot = self.data["archive_snapshot"]
            with self.assertRaises(StandInError) as ctx:
                store.restore_archive(
                    caller,
                    archive=snapshot,
                    provided_sha256=_compute_archive_sha256(snapshot),
                    l4_approved=True,
                )
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.archive_session(caller, session_id="sess-1")
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.move_session(caller, session_id="sess-1", target_project_id="proj-beta")
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
            with self.assertRaises(StandInError) as ctx:
                store.delete_session(caller, session_id="sess-1", now_ms=1766490600000)
            self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)

        # Dedup check via T2_HYPOTHESIS does not leak owner pending_index records to non-owner human.
        pending_content = "Owner-only pending secret note for delegate dedup"
        store.put(
            self.alice,
            memory_id="mem-owner-pending-secret",
            tier="T1",
            decay_class="semantic",
            content=pending_content,
            operation_key="op-owner-pending-secret",
            index_immediately=False,
        )
        delegate_probe = store.put(
            delegate,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content=pending_content,
            operation_key="op-delegate-dedup-probe",
        )
        self.assertFalse(delegate_probe["semantic_duplicate_candidate"])

    def test_confirm_t2_requires_verified_single_use_owner_inbox_decision(self) -> None:
        # Separation metadata documents legacy mock vs S1 stand-in vs planned production runtime.
        sep = self.data["contract_baseline"]["model_separation"]
        self.assertIn("MockEngine", sep["legacy_mock"])
        self.assertIn("test_events.py", sep["s1_stand_in"])
        self.assertIn("#35", sep["production_runtime"])

        t2_contract = self.data["t2_inbox_confirmation_contract"]
        self.assertFalse(t2_contract["direct_agent_confirmation_allowed"])
        self.assertTrue(t2_contract["requires_verified_owner_inbox_decision"])
        self.assertTrue(t2_contract["single_use_decision"])

        def fresh_store() -> tuple[MemoryPortStandIn, MemoryRecord]:
            s = MemoryPortStandIn(self.data)
            r = s.memories[("owner-alice", "profile-alice", "mem-t2-hyp-01")]
            return s, r

        # 1. Missing inbox decision fails closed even for trusted owner.
        s1, r1 = fresh_store()
        with self.assertRaises(StandInError) as ctx:
            s1.confirm_t2(
                self.alice,
                memory_id=r1.memory_id,
                proposal_version=1,
                content_sha256=r1.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-miss-dec",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((r1.tier, r1.data_version), ("T2_PROPOSED", 1))
        self.assertEqual(s1.receipts, {})

        # 2. Rejected inbox decision fails closed.
        s2, r2 = fresh_store()
        s2.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=r2.memory_id,
            proposal_version=1,
            content_sha256=r2.content_sha256,
            decision="reject",
        )
        with self.assertRaises(StandInError) as ctx:
            s2.confirm_t2(
                self.alice,
                memory_id=r2.memory_id,
                proposal_version=1,
                content_sha256=r2.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-rej-dec",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((r2.tier, r2.data_version), ("T2_PROPOSED", 1))

        # 3. Expired inbox decision fails closed.
        s3, r3 = fresh_store()
        s3.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=r3.memory_id,
            proposal_version=1,
            content_sha256=r3.content_sha256,
            decision="approve",
            expires_at_ms=1766490600000,
            now_ms=1766490500000,
        )
        with self.assertRaises(StandInError) as ctx:
            s3.confirm_t2(
                self.alice,
                memory_id=r3.memory_id,
                proposal_version=1,
                content_sha256=r3.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-exp-dec",
                now_ms=1766490600000,
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((r3.tier, r3.data_version), ("T2_PROPOSED", 1))

        # 4. Stale permission_revision on inbox decision fails closed.
        s4, r4 = fresh_store()
        s4.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=r4.memory_id,
            proposal_version=1,
            content_sha256=r4.content_sha256,
            decision="approve",
        )
        s4._bump_profile_rev("owner-alice", "profile-alice")
        r4.permission_revision = s4._get_profile_rev("owner-alice", "profile-alice")
        with self.assertRaises(StandInError) as ctx:
            s4.confirm_t2(
                self.alice,
                memory_id=r4.memory_id,
                proposal_version=1,
                content_sha256=r4.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-stale-dec",
            )
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual((r4.tier, r4.data_version), ("T2_PROPOSED", 1))

        # 5. Valid owner approval works once; consumed decision cannot confirm a different record.
        s5, r5 = fresh_store()
        s5.record_verified_inbox_decision(
            self.alice,
            inbox_item_id="inbox-t2-01",
            memory_id=r5.memory_id,
            proposal_version=1,
            content_sha256=r5.content_sha256,
            decision="approve",
        )
        ack = s5.confirm_t2(
            self.alice,
            memory_id=r5.memory_id,
            proposal_version=1,
            content_sha256=r5.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-valid-dec",
        )
        self.assertEqual((ack["tier"], ack["replayed"]), ("T2_CONFIRMED", False))
        self.assertTrue(s5.inbox_decisions["inbox-t2-01"]["consumed"])
        replayed = s5.confirm_t2(
            self.alice,
            memory_id=r5.memory_id,
            proposal_version=1,
            content_sha256=r5.content_sha256,
            inbox_item_id="inbox-t2-01",
            operation_key="op-valid-dec",
        )
        self.assertTrue(replayed["replayed"])
        # Reusing the same consumed inbox_item_id on another fresh T2_PROPOSED entry conflicts (-32008).
        other_put = s5.put(
            self.exec_a,
            memory_id=None,
            tier="T2_HYPOTHESIS",
            decay_class="episodic",
            content="Second hypothesis reusing consumed inbox card",
            operation_key="op-second-hyp",
        )
        other_rec = s5.memories[("owner-alice", "profile-alice", str(other_put["memory_id"]))]
        other_rec.inbox_item_id = "inbox-t2-01"
        s5.inbox_decisions["inbox-t2-01"]["memory_id"] = other_rec.memory_id
        s5.inbox_decisions["inbox-t2-01"]["content_sha256"] = other_rec.content_sha256
        with self.assertRaises(StandInError) as ctx:
            s5.confirm_t2(
                self.alice,
                memory_id=other_rec.memory_id,
                proposal_version=1,
                content_sha256=other_rec.content_sha256,
                inbox_item_id="inbox-t2-01",
                operation_key="op-reuse-consumed",
            )
        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
        self.assertEqual(other_rec.tier, "T2_PROPOSED")


@dataclass
class WakeState:
    wait_id: str
    cursor_floor: int
    permission_revision: int
    expires_at_ms: int
    fencing_epoch: int
    state: str = "armed"
    outcome: str | None = None
    wakeups_dispatched: int = 0
    parked_by_governor: bool = False
    pause_epoch_seen: int | None = None
    card_closed: bool = False
    card_reopened: bool = False
    user_approved: bool = False
    seen_wakeup_keys: set[str] = field(default_factory=set)
    topic: str | None = None
    expected_sources: tuple[str, ...] = ()
    received_sources: set[str] = field(default_factory=set)
    task_state: str = "active"
    reserved_budget: int = 0
    llm_calls: int = 0
    input_tokens_triggered: int = 0
    output_tokens_triggered: int = 0
    local_timer_checks: int = 0
    schedule_version: int = 1
    parked_event: dict[str, object] | None = None


class WakeEngineStandIn:
    """Synthetic #98 [P1] reference state machine for wait/schedule/KV accounting."""

    def __init__(self, *, governor_paused: bool = False, pause_epoch: int = 0) -> None:
        self.governor_paused = governor_paused
        self.pause_epoch = pause_epoch
        self.fencing_epoch = 1
        self.permission_revision = 2
        self.current_schedule_version = 1
        self.budget_remaining = 10_000
        self.inbox: list[dict[str, object]] = []
        self.waits: dict[str, WakeState] = {}
        self.outbox: dict[str, dict[str, object]] = {}

    def _prewake_gate(
        self,
        wait: WakeState,
        *,
        now_ms: int,
        required_budget: int,
        outbox_rev: int | None = None,
        allow_closed_outcome: bool = False,
        is_timeout_transition: bool = False,
    ) -> str | None:
        # Order matches docs/architecture/wake-subscriptions.md §4:
        # (1) state / schedule_version / expiry -> (2) PAUSE ALL -> (3) task / rights -> (4) BudgetEnvelope.
        if allow_closed_outcome:
            if wait.state not in {"completed_answered", "completed_timed_out"}:
                return "already_closed"
        elif wait.state != "armed":
            return "already_closed"
        if wait.schedule_version != self.current_schedule_version:
            if wait.state == "armed":
                wait.state = "cancelled"
            return "stale_schedule_version"
        if not is_timeout_transition and (
            (not allow_closed_outcome and now_ms >= wait.expires_at_ms)
            or (wait.state == "completed_answered" and now_ms >= wait.expires_at_ms)
        ):
            if wait.state == "armed":
                wait.state = "cancelled"
            return "expired"
        if self.governor_paused:
            wait.parked_by_governor = True
            wait.pause_epoch_seen = self.pause_epoch
            return "parked_by_governor"
        if wait.task_state in {"completed", "cancelled"}:
            if wait.state == "armed":
                wait.state = "cancelled"
            return "task_closed"
        if wait.permission_revision != self.permission_revision or (
            outbox_rev is not None and outbox_rev != self.permission_revision
        ):
            if wait.state == "armed":
                wait.state = "cancelled"
            return "revoked"
        if self.budget_remaining <= 0 or (required_budget > 0 and self.budget_remaining < required_budget):
            if wait.state == "armed":
                wait.state = "cancelled"
            return "budget_exhausted"
        return None

    @staticmethod
    def _validate_reserved_budget(reserved_budget: object) -> int:
        if isinstance(reserved_budget, bool) or not isinstance(reserved_budget, int) or reserved_budget < 0:
            raise StandInError(ERR_INVALID_PARAMS, "reserved_budget must be a non-negative integer")
        return reserved_budget

    def _save_parked_event(
        self,
        wait: WakeState,
        *,
        wakeup_key: str,
        source_id: str | None,
        topic: str | None,
        filter_match: bool,
        reserved_budget: int,
        outbox_rev: int | None,
        event_kind: str = "answer",
        min_reserved_budget: int = 0,
    ) -> str:
        req_budget = self._validate_reserved_budget(reserved_budget)
        floor_budget = self._validate_reserved_budget(min_reserved_budget)
        if wait.parked_event is not None:
            saved = wait.parked_event
            if saved["wakeup_key"] == wakeup_key:
                if (
                    saved["event_kind"] != event_kind
                    or saved["source_id"] != source_id
                    or saved["topic"] != topic
                    or saved["filter_match"] != filter_match
                    or saved["requested_reserved_budget"] != req_budget
                    or saved["outbox_rev"] != outbox_rev
                ):
                    raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "parked event payload mismatch")
                return "parked_by_governor"
            # Preserve the originally parked event and its held reserve until resume.
            return "parked_by_governor"
        held = max(wait.reserved_budget, req_budget, floor_budget)
        wait.reserved_budget = held
        wait.parked_by_governor = True
        wait.pause_epoch_seen = self.pause_epoch
        wait.parked_event = {
            "event_kind": event_kind,
            "wakeup_key": wakeup_key,
            "source_id": source_id,
            "topic": topic,
            "filter_match": filter_match,
            "requested_reserved_budget": req_budget,
            "reserved_budget": held,
            "outbox_rev": outbox_rev,
            "pause_epoch": self.pause_epoch,
            "fencing_epoch": self.fencing_epoch,
        }
        return "parked_by_governor"

    def _inspect_outbox(
        self,
        wait: WakeState,
        *,
        epoch: int,
        requested_budget: int = 0,
        outbox_rev: int | None = None,
        allow_confirmed_stale_epoch: bool = False,
    ) -> tuple[dict[str, object] | None, str | None, int, int, int | None]:
        """Validate wait/outbox fencing epoch, delivery_state, reserve, and revision."""
        if epoch != self.fencing_epoch:
            raise StandInError(ERR_FENCING_CONFLICT, "stale fencing epoch")
        entry = self.outbox.get(wait.wait_id)
        delivery_state: str | None = None
        if entry is not None:
            raw_state = entry.get("delivery_state")
            if raw_state not in {"not_sent", "maybe_sent", "acked"}:
                raise StandInError(ERR_INVALID_PARAMS, "invalid outbox delivery_state")
            delivery_state = str(raw_state)
        stale_epoch = wait.fencing_epoch != self.fencing_epoch or (
            entry is not None and entry.get("attempt_epoch") != self.fencing_epoch
        )
        if stale_epoch and not (allow_confirmed_stale_epoch and delivery_state == "maybe_sent"):
            raise StandInError(ERR_FENCING_CONFLICT, "stale wait or outbox fencing epoch")
        entry_is_final_ack = self._is_final_outbox_ack(entry, delivery_state)
        entry_reserve = (
            self._validate_reserved_budget(entry["reserved_budget"])
            if entry is not None and not entry_is_final_ack
            else 0
        )
        entry_rev: int | None = None
        if entry is not None and not entry_is_final_ack and "permission_revision" in entry:
            raw_rev = entry["permission_revision"]
            if isinstance(raw_rev, bool) or not isinstance(raw_rev, int) or raw_rev < 0:
                raise StandInError(ERR_INVALID_PARAMS, "permission_revision must be a non-negative integer")
            entry_rev = raw_rev
        # Prefer any revoking revision so neither caller nor stale outbox entry can bypass revocation.
        if outbox_rev is not None and outbox_rev != self.permission_revision:
            eff_outbox_rev: int | None = outbox_rev
        elif entry_rev is not None:
            eff_outbox_rev = entry_rev
        else:
            eff_outbox_rev = outbox_rev
        required_budget = max(wait.reserved_budget, entry_reserve, requested_budget)
        return entry, delivery_state, entry_reserve, required_budget, eff_outbox_rev

    @staticmethod
    def _maybe_sent_dedup_active(entry: dict[str, object], *, now_ms: int) -> bool:
        window_end = entry.get("dedup_window_expires_at_ms")
        if window_end is None or isinstance(window_end, bool) or not isinstance(window_end, int):
            return False
        return bool(entry.get("recipient_dedup")) and now_ms < window_end

    @staticmethod
    def _is_final_outbox_ack(entry: dict[str, object] | None, delivery_state: str | None) -> bool:
        if entry is None or delivery_state != "acked":
            return False
        if entry.get("ack_scope") == "final" or bool(entry.get("dispatched")):
            return True
        return entry.get("ack_scope") != "message" and entry.get("outcome") != "awaiting_quorum"

    @staticmethod
    def _apply_outbox_outcome(
        entry: dict[str, object] | None,
        wait: WakeState,
        result: str,
        *,
        delivery_state: str | None = None,
        reconciled: bool = False,
        finalize: bool = False,
    ) -> None:
        if entry is None:
            return
        cur_state = delivery_state if delivery_state is not None else entry.get("delivery_state")
        if result in {"woken_answered", "woken_timed_out"}:
            if finalize or reconciled or cur_state in {"maybe_sent", "acked"}:
                entry["delivery_state"] = "acked"
                entry["ack_scope"] = "final"
                entry["dispatched"] = True
                entry["outcome"] = wait.outcome
                if reconciled:
                    entry["reconciled"] = True
            return
        if result == "awaiting_quorum":
            if reconciled or cur_state == "maybe_sent":
                entry["delivery_state"] = "acked"
                entry["ack_scope"] = "message"
                entry["outcome"] = result
                if reconciled:
                    entry["reconciled"] = True
            return
        if result in {
            "parked_by_governor",
            "filtered_out",
            "duplicate_suppressed",
            "not_expired",
            "already_closed",
            "already_acked",
        }:
            return
        entry["outcome"] = (
            "unknown" if (result == "held_unknown_reserve" or cur_state == "maybe_sent") else result
        )

    def _check_outbox_and_prewake(
        self,
        wait: WakeState,
        *,
        entry: dict[str, object] | None,
        delivery_state: str | None,
        entry_reserve: int,
        required_budget: int,
        req_budget: int,
        eff_outbox_rev: int | None,
        now_ms: int,
        wakeup_key: str,
        source_id: str | None,
        topic: str | None,
        filter_match: bool,
        event_kind: str = "answer",
        is_timeout_transition: bool = False,
        allow_closed_outcome: bool = False,
        allow_park_on_unknown_maybe_sent: bool = True,
    ) -> str | None:
        if (
            entry is not None
            and delivery_state == "maybe_sent"
            and not (allow_park_on_unknown_maybe_sent and self.governor_paused)
            and not self._maybe_sent_dedup_active(entry, now_ms=now_ms)
        ):
            # ADR-0007: never blindly retry maybe_sent; keep outcome unknown & hold reserve.
            wait.reserved_budget = max(wait.reserved_budget, entry_reserve)
            entry["outcome"] = "unknown"
            if not self.governor_paused:
                wait.parked_by_governor = False
                wait.parked_event = None
            return "held_unknown_reserve"
        gate = self._prewake_gate(
            wait,
            now_ms=now_ms,
            required_budget=required_budget,
            outbox_rev=eff_outbox_rev,
            allow_closed_outcome=allow_closed_outcome,
            is_timeout_transition=is_timeout_transition and (self.governor_paused or delivery_state != "maybe_sent"),
        )
        if gate is None:
            return None
        if gate == "parked_by_governor":
            return self._save_parked_event(
                wait,
                wakeup_key=wakeup_key,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                reserved_budget=req_budget,
                min_reserved_budget=entry_reserve,
                outbox_rev=eff_outbox_rev,
                event_kind=event_kind,
            )
        wait.parked_by_governor = False
        wait.parked_event = None
        if entry is not None:
            wait.reserved_budget = max(wait.reserved_budget, entry_reserve)
            entry["outcome"] = "unknown" if delivery_state == "maybe_sent" else gate
        return gate

    def unsubscribe(self, wait_id: str) -> bool:
        wait = self.waits[wait_id]
        if wait.state != "armed":
            return False
        wait.state = "cancelled"
        wait.outcome = "unsubscribed"
        wait.parked_by_governor = False
        wait.parked_event = None
        return True

    def record_outbox(
        self,
        wait_id: str,
        *,
        delivery_state: str,
        recipient_dedup: bool = False,
        dedup_window_expires_at_ms: int | None = None,
        reserved_budget: int = 100,
        permission_revision: int | None = None,
    ) -> None:
        self.outbox[wait_id] = {
            "delivery_state": delivery_state,
            "ack_scope": "final" if delivery_state == "acked" else None,
            "recipient_dedup": recipient_dedup,
            "dedup_window_expires_at_ms": dedup_window_expires_at_ms,
            "reserved_budget": reserved_budget,
            "permission_revision": self.permission_revision if permission_revision is None else permission_revision,
            "attempt_epoch": self.fencing_epoch,
            "reconciled": False,
            "dispatched": False,
            "outcome": None,
        }

    def recover_outbox(
        self,
        wait_id: str,
        *,
        now_ms: int,
        wakeup_key: str,
        epoch: int | None = None,
        recipient_confirmed: bool = False,
        source_id: str | None = None,
        topic: str | None = None,
        filter_match: bool = True,
    ) -> str:
        eff_epoch = self.fencing_epoch if epoch is None else epoch
        if wait_id not in self.outbox:
            raise KeyError(wait_id)
        wait = self.waits[wait_id]
        entry, state, entry_reserve, req_budget, outbox_rev = self._inspect_outbox(
            wait,
            epoch=eff_epoch,
            requested_budget=0,
            allow_confirmed_stale_epoch=recipient_confirmed,
        )
        assert entry is not None
        if self._is_final_outbox_ack(entry, state):
            return "already_acked"

        if state == "maybe_sent":
            if recipient_confirmed:
                # ADR-0007 / ADR-0009: late ACK closes wait without re-sending, new turn, or restoring rights.
                entry["delivery_state"] = "acked"
                entry["ack_scope"] = "final"
                entry["reconciled"] = True
                entry["recipient_confirmed"] = True
                entry["dispatched"] = True
                if wait.state == "armed":
                    wait.state = "completed_answered"
                    wait.outcome = wait.outcome or "settled_after_confirmation"
                elif wait.state in {"completed_answered", "completed_timed_out"} and wait.wakeups_dispatched == 0:
                    wait.outcome = "settled_after_confirmation"
                wait.seen_wakeup_keys.add(wakeup_key)
                wait.card_closed = True
                entry["outcome"] = wait.outcome or "settled_after_confirmation"
                return "reconciled_confirmed"
            if wait.state in {"completed_answered", "completed_timed_out"}:
                if entry["dispatched"] or wait.wakeups_dispatched >= 1:
                    return "duplicate_suppressed"
                gate = self._check_outbox_and_prewake(
                    wait,
                    entry=entry,
                    delivery_state=state,
                    entry_reserve=entry_reserve,
                    required_budget=req_budget,
                    req_budget=req_budget,
                    eff_outbox_rev=outbox_rev,
                    now_ms=now_ms,
                    wakeup_key=wakeup_key,
                    source_id=source_id,
                    topic=topic,
                    filter_match=filter_match,
                    allow_closed_outcome=True,
                    allow_park_on_unknown_maybe_sent=False,
                )
                if gate is not None:
                    return gate
                self._apply_outbox_outcome(
                    entry,
                    wait,
                    "woken_answered" if wait.state == "completed_answered" else "woken_timed_out",
                    delivery_state=state,
                    reconciled=True,
                )
                wait.seen_wakeup_keys.add(wakeup_key)
                wait.wakeups_dispatched += 1
                return "reconciled_with_dedup"
            gate = self._check_outbox_and_prewake(
                wait,
                entry=entry,
                delivery_state=state,
                entry_reserve=entry_reserve,
                required_budget=req_budget,
                req_budget=req_budget,
                eff_outbox_rev=outbox_rev,
                now_ms=now_ms,
                wakeup_key=wakeup_key,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                allow_park_on_unknown_maybe_sent=False,
            )
            if gate is not None:
                return gate
            res = self.deliver_answer(
                wait_id,
                wakeup_key=wakeup_key,
                epoch=eff_epoch,
                now_ms=now_ms,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                reserved_budget=req_budget,
                outbox_rev=outbox_rev,
            )
            self._apply_outbox_outcome(entry, wait, res, delivery_state=state, reconciled=True)
            if res == "woken_answered":
                return "reconciled_with_dedup"
            return res

        # delivery_state == "not_sent" or intermediate quorum message ACK:
        # handle both post-commit crash (already closed outcome) and armed wait.
        if wait.state in {"completed_answered", "completed_timed_out"}:
            gate = self._check_outbox_and_prewake(
                wait,
                entry=entry,
                delivery_state=state,
                entry_reserve=entry_reserve,
                required_budget=req_budget,
                req_budget=req_budget,
                eff_outbox_rev=outbox_rev,
                now_ms=now_ms,
                wakeup_key=wakeup_key,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                allow_closed_outcome=True,
                allow_park_on_unknown_maybe_sent=False,
            )
            if gate is not None:
                return gate
            if wait.wakeups_dispatched > 1:
                return "duplicate_suppressed"
            if wait.wakeups_dispatched == 1:
                # deliver_answer/trigger_timeout already committed the single wakeup; the crash
                # happened before the outbox marker. Reconcile to ack without a second wakeup.
                wait.seen_wakeup_keys.add(wakeup_key)
                self._apply_outbox_outcome(
                    entry,
                    wait,
                    "woken_answered" if wait.state == "completed_answered" else "woken_timed_out",
                    delivery_state=state,
                    finalize=True,
                )
                return "recovered_answered" if wait.state == "completed_answered" else "recovered_timed_out"
            if entry["dispatched"]:
                return "duplicate_suppressed"
            wait.seen_wakeup_keys.add(wakeup_key)
            wait.wakeups_dispatched += 1
            self._apply_outbox_outcome(
                entry,
                wait,
                "woken_answered" if wait.state == "completed_answered" else "woken_timed_out",
                delivery_state=state,
                finalize=True,
            )
            return "recovered_answered" if wait.state == "completed_answered" else "recovered_timed_out"

        if wait.state == "armed":
            res = self.deliver_answer(
                wait_id,
                wakeup_key=wakeup_key,
                epoch=eff_epoch,
                now_ms=now_ms,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                reserved_budget=req_budget,
                outbox_rev=outbox_rev,
            )
            self._apply_outbox_outcome(
                entry,
                wait,
                res,
                delivery_state=state,
                finalize=res in {"woken_answered", "woken_timed_out"},
            )
            return res

        entry["outcome"] = "already_closed"
        return "already_closed"

    def run_llm_turn(
        self,
        wait_id: str,
        *,
        input_tokens: int,
        output_tokens: int,
        now_ms: int = 0,
    ) -> bool:
        wait = self.waits[wait_id]
        entry = self.outbox.get(wait_id)
        if (
            isinstance(input_tokens, bool)
            or not isinstance(input_tokens, int)
            or input_tokens < 0
            or isinstance(output_tokens, bool)
            or not isinstance(output_tokens, int)
            or output_tokens < 0
        ):
            return False
        if (
            self.governor_paused
            or wait.state != "completed_answered"
            or wait.outcome != "answered"
            or now_ms >= wait.expires_at_ms
            or wait.fencing_epoch != self.fencing_epoch
            or wait.wakeups_dispatched != 1
            or (
                entry is not None
                and (
                    entry.get("delivery_state") != "acked"
                    or entry.get("outcome") == "unknown"
                    or not bool(entry.get("dispatched"))
                    or bool(entry.get("recipient_confirmed"))
                    or (
                        "permission_revision" in entry
                        and entry["permission_revision"] != self.permission_revision
                    )
                    or (
                        "attempt_epoch" in entry
                        and entry["attempt_epoch"] != self.fencing_epoch
                    )
                )
            )
        ):
            return False
        if (
            wait.schedule_version != self.current_schedule_version
            or wait.task_state in {"completed", "cancelled"}
            or wait.permission_revision != self.permission_revision
        ):
            return False
        reserves = [wait.reserved_budget]
        if entry is not None:
            reserves.append(entry.get("reserved_budget", 0))
        if any(
            isinstance(reserve, bool)
            or not isinstance(reserve, int)
            or reserve < 0
            for reserve in reserves
        ):
            return False
        required_budget = max(input_tokens + output_tokens, max(reserves))
        if (
            wait.llm_calls >= 1
            or self.budget_remaining <= 0
            or self.budget_remaining < required_budget
        ):
            return False
        self.budget_remaining -= input_tokens + output_tokens
        wait.llm_calls += 1
        wait.input_tokens_triggered += input_tokens
        wait.output_tokens_triggered += output_tokens
        return True

    def attempt_reopen_card(self, wait_id: str, *, human_initiated: bool, from_replay: bool) -> bool:
        wait = self.waits[wait_id]
        if from_replay or not human_initiated:
            return False
        if wait.card_closed:
            wait.card_reopened = True
            return True
        return False

    def approve_card(self, wait_id: str, *, from_agent_notification: bool, human_verified: bool) -> bool:
        wait = self.waits[wait_id]
        if from_agent_notification or not human_verified:
            return False
        wait.user_approved = True
        return True

    def register_wait_and_check_existing(self, wait: WakeState, *, now_ms: int = 0) -> None:
        existing = self.waits.get(wait.wait_id)
        if existing is not None:
            # Re-registration after restart must not replace a closed outcome or dedup set.
            existing.seen_wakeup_keys.update(wait.seen_wakeup_keys)
            wait = existing
            if wait.state != "armed":
                return
        else:
            # Register strictly BEFORE reading existing inbox events (no lost wakeup).
            self.waits[wait.wait_id] = wait
        if wait.state != "armed":
            return
        for msg in self.inbox:
            if int(msg["seq"]) <= wait.cursor_floor:
                continue
            if wait.topic is not None and msg.get("topic") != wait.topic:
                continue
            if not msg.get("filter_match", True):
                continue
            msg_rev = _non_neg_int(msg.get("permission_revision"))
            if msg_rev is None or msg_rev != wait.permission_revision:
                continue
            self.deliver_answer(
                wait.wait_id,
                wakeup_key=str(msg["wakeup_key"]),
                epoch=self.fencing_epoch,
                now_ms=now_ms,
                source_id=str(msg["source_id"]) if msg.get("source_id") is not None else None,
                topic=str(msg["topic"]) if msg.get("topic") is not None else None,
                filter_match=bool(msg.get("filter_match", True)),
            )
            if wait.state != "armed":
                break

    def tick_sleep(self, wait_id: str, *, now_ms: int) -> None:
        wait = self.waits[wait_id]
        wait.local_timer_checks += 1
        if wait.state == "armed" and now_ms >= wait.expires_at_ms:
            self.trigger_timeout(wait_id, now_ms=now_ms)

    def deliver_answer(
        self,
        wait_id: str,
        *,
        wakeup_key: str,
        epoch: int,
        now_ms: int,
        source_id: str | None = None,
        topic: str | None = None,
        filter_match: bool = True,
        reserved_budget: int = 0,
        outbox_rev: int | None = None,
    ) -> str:
        req_budget = self._validate_reserved_budget(reserved_budget)
        wait = self.waits[wait_id]
        entry, delivery_state, entry_reserve, required_budget, eff_outbox_rev = self._inspect_outbox(
            wait,
            epoch=epoch,
            requested_budget=req_budget,
            outbox_rev=outbox_rev,
        )
        if wakeup_key in wait.seen_wakeup_keys:
            return "duplicate_suppressed"
        if wait.state != "armed":
            # Never reopen a closed #91 card or wake a second turn.
            return "already_closed"
        if self._is_final_outbox_ack(entry, delivery_state):
            return "already_acked"
        if wait.topic is not None and topic != wait.topic:
            return "filtered_out"
        if not filter_match:
            return "filtered_out"
        if wait.expected_sources and (source_id is None or source_id not in wait.expected_sources):
            return "filtered_out"
        if wait.schedule_version != self.current_schedule_version:
            wait.state = "cancelled"
            wait.parked_by_governor = False
            wait.parked_event = None
            if entry is not None:
                wait.reserved_budget = max(wait.reserved_budget, entry_reserve)
                entry["outcome"] = "unknown" if delivery_state == "maybe_sent" else "stale_schedule_version"
            return "stale_schedule_version"
        if now_ms >= wait.expires_at_ms:
            return self.trigger_timeout(
                wait_id,
                now_ms=now_ms,
                epoch=epoch,
                reserved_budget=req_budget,
                outbox_rev=outbox_rev,
                wakeup_key=wakeup_key,
                source_id=source_id,
                topic=topic,
                filter_match=filter_match,
                event_kind="answer",
            )
        gate = self._check_outbox_and_prewake(
            wait,
            entry=entry,
            delivery_state=delivery_state,
            entry_reserve=entry_reserve,
            required_budget=required_budget,
            req_budget=req_budget,
            eff_outbox_rev=eff_outbox_rev,
            now_ms=now_ms,
            wakeup_key=wakeup_key,
            source_id=source_id,
            topic=topic,
            filter_match=filter_match,
            event_kind="answer",
        )
        if gate is not None:
            return gate
        wait.reserved_budget = required_budget
        wait.parked_by_governor = False
        wait.parked_event = None
        wait.seen_wakeup_keys.add(wakeup_key)
        if wait.expected_sources:
            wait.received_sources.add(str(source_id))
            if len(wait.received_sources) < len(set(wait.expected_sources)):
                self._apply_outbox_outcome(
                    entry,
                    wait,
                    "awaiting_quorum",
                    delivery_state=delivery_state,
                    reconciled=(delivery_state == "maybe_sent"),
                )
                return "awaiting_quorum"
        wait.state = "completed_answered"
        wait.outcome = "answered"
        wait.wakeups_dispatched += 1
        wait.card_closed = True
        self._apply_outbox_outcome(
            entry,
            wait,
            "woken_answered",
            delivery_state=delivery_state,
            reconciled=(delivery_state == "maybe_sent"),
        )
        return "woken_answered"

    def trigger_timeout(
        self,
        wait_id: str,
        *,
        now_ms: int,
        epoch: int | None = None,
        reserved_budget: int = 0,
        outbox_rev: int | None = None,
        wakeup_key: str | None = None,
        source_id: str | None = None,
        topic: str | None = None,
        filter_match: bool = True,
        event_kind: str = "timeout",
    ) -> str:
        req_budget = self._validate_reserved_budget(reserved_budget)
        if event_kind not in {"answer", "timeout"}:
            raise StandInError(ERR_INVALID_PARAMS, "invalid event_kind")
        wait = self.waits[wait_id]
        eff_epoch = self.fencing_epoch if epoch is None else epoch
        entry, delivery_state, entry_reserve, required_budget, eff_outbox_rev = self._inspect_outbox(
            wait,
            epoch=eff_epoch,
            requested_budget=req_budget,
            outbox_rev=outbox_rev,
        )
        if wait.state != "armed":
            return "already_closed"
        if self._is_final_outbox_ack(entry, delivery_state):
            return "already_acked"
        if now_ms < wait.expires_at_ms:
            return "not_expired"
        eff_key = f"timeout:{wait_id}" if wakeup_key is None else wakeup_key
        gate = self._check_outbox_and_prewake(
            wait,
            entry=entry,
            delivery_state=delivery_state,
            entry_reserve=entry_reserve,
            required_budget=required_budget,
            req_budget=req_budget,
            eff_outbox_rev=eff_outbox_rev,
            now_ms=now_ms,
            wakeup_key=eff_key,
            source_id=source_id,
            topic=topic,
            filter_match=filter_match,
            event_kind=event_kind,
            is_timeout_transition=True,
        )
        if gate is not None:
            return gate
        wait.reserved_budget = required_budget
        wait.parked_by_governor = False
        wait.parked_event = None
        wait.seen_wakeup_keys.add(eff_key)
        wait.state = "completed_timed_out"
        wait.outcome = "timed_out"
        wait.wakeups_dispatched += 1
        wait.card_closed = True
        self._apply_outbox_outcome(entry, wait, "woken_timed_out", delivery_state=delivery_state)
        return "woken_timed_out"

    def resume_parked(
        self,
        wait_id: str,
        *,
        expected_pause_epoch: int,
        now_ms: int,
        wakeup_key: str,
        source_id: object = _UNSET,
        topic: object = _UNSET,
        filter_match: object = _UNSET,
    ) -> str:
        if expected_pause_epoch != self.pause_epoch:
            raise StandInError(ERR_FENCING_CONFLICT, "pause_epoch mismatch")
        wait = self.waits[wait_id]
        saved = wait.parked_event
        if saved is None:
            if wakeup_key in wait.seen_wakeup_keys:
                return "duplicate_suppressed"
            if wait.state != "armed":
                return "already_closed"
            return "no_parked_event"
        entry = self.outbox.get(wait_id)
        active_outbox = entry is not None and not self._is_final_outbox_ack(
            entry,
            entry.get("delivery_state"),  # type: ignore[arg-type]
        )
        if (
            saved["pause_epoch"] != self.pause_epoch
            or saved["fencing_epoch"] != self.fencing_epoch
            or wait.fencing_epoch != self.fencing_epoch
            or (active_outbox and entry.get("attempt_epoch") != self.fencing_epoch)  # type: ignore[union-attr]
        ):
            raise StandInError(ERR_FENCING_CONFLICT, "stale parked event epoch")
        if saved["wakeup_key"] != wakeup_key:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "parked event wakeup_key mismatch")
        if source_id is not _UNSET and source_id != saved["source_id"]:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "parked event source_id mismatch")
        if topic is not _UNSET and topic != saved["topic"]:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "parked event topic mismatch")
        if filter_match is not _UNSET and filter_match != saved["filter_match"]:
            raise StandInError(ERR_IDEMPOTENCY_CONFLICT, "parked event filter_match mismatch")

        outbox_budget = 0
        saved_outbox_rev = saved["outbox_rev"]  # type: ignore[assignment]
        eff_entry_rev: int | None = saved_outbox_rev  # type: ignore[assignment]
        if active_outbox:
            _, _, outbox_budget, _, eff_entry_rev = self._inspect_outbox(
                wait,
                epoch=self.fencing_epoch,
                requested_budget=0,
                outbox_rev=saved_outbox_rev,  # type: ignore[arg-type]
            )
        wait.parked_event = None
        wait.parked_by_governor = False
        self.governor_paused = False
        saved_event_kind = str(saved["event_kind"])
        saved_reserved_budget = int(saved["reserved_budget"])  # type: ignore[arg-type]
        wait.reserved_budget = max(wait.reserved_budget, saved_reserved_budget)
        saved_source_id = saved["source_id"]  # type: ignore[assignment]
        saved_topic = saved["topic"]  # type: ignore[assignment]
        saved_filter_match = bool(saved["filter_match"])

        timeout_with_open_outbox = (
            active_outbox
            and saved_event_kind == "timeout"
            and entry["delivery_state"] != "maybe_sent"  # type: ignore[index]
            and wait.state == "armed"
        )
        if active_outbox and not timeout_with_open_outbox:
            if saved_outbox_rev is not None and int(saved_outbox_rev) != self.permission_revision:
                if wait.state == "armed":
                    wait.state = "cancelled"
                entry["outcome"] = "revoked"  # type: ignore[index]
                return "revoked"
            return self.recover_outbox(
                wait_id,
                now_ms=now_ms,
                wakeup_key=str(saved["wakeup_key"]),
                epoch=self.fencing_epoch,
                source_id=saved_source_id,  # type: ignore[arg-type]
                topic=saved_topic,  # type: ignore[arg-type]
                filter_match=saved_filter_match,
            )
        if saved_event_kind == "timeout":
            eff_outbox_rev = saved_outbox_rev
            eff_budget = saved_reserved_budget
            if timeout_with_open_outbox:
                if eff_entry_rev is not None and eff_entry_rev != self.permission_revision:
                    wait.state = "cancelled"
                    entry["outcome"] = "revoked"  # type: ignore[index]
                    return "revoked"
                eff_outbox_rev = eff_entry_rev
                eff_budget = max(saved_reserved_budget, outbox_budget)
            res = self.trigger_timeout(
                wait_id,
                now_ms=now_ms,
                epoch=self.fencing_epoch,
                reserved_budget=eff_budget,
                outbox_rev=eff_outbox_rev,  # type: ignore[arg-type]
                wakeup_key=str(saved["wakeup_key"]),
                source_id=saved_source_id,  # type: ignore[arg-type]
                topic=saved_topic,  # type: ignore[arg-type]
                filter_match=saved_filter_match,
                event_kind="timeout",
            )
            if timeout_with_open_outbox:
                self._apply_outbox_outcome(
                    entry,  # type: ignore[arg-type]
                    wait,
                    res,
                    delivery_state=entry["delivery_state"],  # type: ignore[arg-type,index]
                    finalize=(res == "woken_timed_out"),
                )
            return res
        return self.deliver_answer(
            wait_id,
            wakeup_key=str(saved["wakeup_key"]),
            epoch=self.fencing_epoch,
            now_ms=now_ms,
            source_id=saved_source_id,  # type: ignore[arg-type]
            topic=saved_topic,  # type: ignore[arg-type]
            filter_match=saved_filter_match,
            reserved_budget=saved_reserved_budget,
            outbox_rev=saved_outbox_rev,  # type: ignore[arg-type]
        )


def _resolve_dst_occurrences(
    local_dt: datetime,
    *,
    tz: tzinfo,
    dst_spring_forward_policy: str,
    dst_fall_back_policy: str,
) -> list[datetime]:
    dt0 = local_dt.replace(tzinfo=tz, fold=0)
    dt1 = local_dt.replace(tzinfo=tz, fold=1)
    rt0 = dt0.astimezone(timezone.utc).astimezone(tz)
    if rt0.replace(tzinfo=None) != local_dt:
        if dst_spring_forward_policy == "skip":
            return []
        if dst_spring_forward_policy == "shift_to_next_valid":
            return [rt0.astimezone(timezone.utc)]
        raise ValueError(f"unsupported dst_spring_forward_policy: {dst_spring_forward_policy}")
    if dt0.utcoffset() != dt1.utcoffset():
        u0 = dt0.astimezone(timezone.utc)
        u1 = dt1.astimezone(timezone.utc)
        if dst_fall_back_policy == "run_once_first_utc":
            return [min(u0, u1)]
        if dst_fall_back_policy == "run_once_second_utc":
            return [max(u0, u1)]
        if dst_fall_back_policy == "skip":
            return []
        raise ValueError(f"unsupported dst_fall_back_policy: {dst_fall_back_policy}")
    return [dt0.astimezone(timezone.utc)]


def _evaluate_schedule_catchup(
    missed_utc_ms: list[int],
    *,
    now_ms: int,
    catchup_window_ms: int,
    miss_policy: str,
    overlap_active: bool,
    overlap_policy: str,
    registered_version: int,
    current_version: int,
    revoked: bool,
    max_catchup_runs: int = 0,
    schedule_id: str = "sched-1",
    seen_run_ids: set[tuple[str, int, int]] | None = None,
    active_runs: int = 1,
    max_concurrent_runs: int = 1,
) -> dict[str, object]:
    if revoked:
        return {"runs": [], "reason": "revoked"}
    if registered_version != current_version:
        return {"runs": [], "reason": "stale_schedule_version"}
    if miss_policy not in {"skip", "run_latest_only", "bounded_catchup"}:
        return {
            "runs": [],
            "dropped_outside_window": 0,
            "dropped_future": 0,
            "dropped_duplicate": 0,
            "cancelled_active": False,
            "reason": "invalid_miss_policy",
        }
    if overlap_policy not in {
        "skip",
        "buffer_one",
        "buffer_all",
        "cancel_other",
        "terminate_other",
        "allow_all",
    }:
        return {"runs": [], "reason": "invalid_overlap_policy"}
    cancelled_active = False
    if overlap_active:
        if overlap_policy == "skip":
            return {"runs": [], "reason": "overlap_skipped"}
        cancelled_active = overlap_policy in {"cancel_other", "terminate_other"}

    known_runs = set() if seen_run_ids is None else set(seen_run_ids)
    dropped_future = 0
    dropped_outside = 0
    dropped_duplicate = 0
    in_window: list[int] = []
    for ts in missed_utc_ms:
        if ts > now_ms:
            dropped_future += 1
            continue
        if now_ms - ts > catchup_window_ms:
            dropped_outside += 1
            continue
        run_id = (schedule_id, registered_version, ts)
        if run_id in known_runs:
            dropped_duplicate += 1
            continue
        known_runs.add(run_id)
        in_window.append(ts)

    if overlap_active and overlap_policy == "allow_all":
        available_slots = max(0, max_concurrent_runs - max(0, active_runs))
        if available_slots == 0:
            return {
                "runs": [],
                "dropped_outside_window": dropped_outside,
                "dropped_future": dropped_future,
                "dropped_duplicate": dropped_duplicate,
                "dropped_over_cap": len(in_window),
                "cancelled_active": False,
                "reason": "overlap_concurrency_limit",
            }
    else:
        available_slots = None

    if overlap_active and overlap_policy == "buffer_one":
        return {
            "runs": [max(in_window)] if in_window else [],
            "dropped_outside_window": dropped_outside,
            "dropped_future": dropped_future,
            "dropped_duplicate": dropped_duplicate,
            "reason": "overlap_buffered_one",
        }
    if overlap_active and overlap_policy == "buffer_all":
        ordered = sorted(in_window)
        cap = max(0, max_catchup_runs)
        capped = ordered[-cap:] if cap > 0 else []
        return {
            "runs": capped,
            "dropped_outside_window": dropped_outside,
            "dropped_future": dropped_future,
            "dropped_duplicate": dropped_duplicate,
            "dropped_over_cap": max(0, len(ordered) - len(capped)),
            "reason": "overlap_buffered_all",
        }
    if miss_policy == "skip" or not in_window:
        return {
            "runs": [],
            "dropped_outside_window": dropped_outside,
            "dropped_future": dropped_future,
            "dropped_duplicate": dropped_duplicate,
            "cancelled_active": False,
            "reason": "skipped",
        }
    if miss_policy == "run_latest_only":
        if max_catchup_runs <= 0:
            return {
                "runs": [],
                "dropped_outside_window": dropped_outside,
                "dropped_future": dropped_future,
                "dropped_duplicate": dropped_duplicate,
                "dropped_over_cap": len(in_window),
                "cancelled_active": False,
                "reason": "capped_zero",
            }
        return {
            "runs": [max(in_window)],
            "dropped_outside_window": dropped_outside,
            "dropped_future": dropped_future,
            "dropped_duplicate": dropped_duplicate,
            "cancelled_active": cancelled_active,
            "reason": "coalesced_latest",
        }
    ordered = sorted(in_window)
    cap = max(0, max_catchup_runs)
    if available_slots is not None:
        cap = min(cap, available_slots)
    capped = ordered[-cap:] if cap > 0 else []
    return {
        "runs": capped,
        "dropped_outside_window": dropped_outside,
        "dropped_future": dropped_future,
        "dropped_duplicate": dropped_duplicate,
        "dropped_over_cap": max(0, len(ordered) - len(capped)),
        "cancelled_active": cancelled_active and bool(capped),
        "reason": "catchup",
    }


def _coalesce_burst(events: list[str], *, max_batch: int) -> dict[str, object]:
    return {
        "emitted_notifications": 1 if events else 0,
        "included_events": events[:max_batch],
        "coalesced_count": len(events),
        "overflow_count": max(0, len(events) - max_batch),
    }


def _non_neg_int(val: object) -> int | None:
    if val is None or isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


def _normalize_usage_complete(value: object) -> bool:
    """Convert wire OTel string ('true'/'false') or rollup bool to normalized bool."""
    if value is True:
        return True
    if isinstance(value, str):
        return value == "true"
    return False


def _require_wait_lifetime(definition: dict[str, object]) -> int:
    for key in ("expires_at_ms", "end_at_ms"):
        val = definition.get(key)
        if val is not None:
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{key} must be a positive integer")
            return val
    ceiling = definition.get("profile_max_wait_ms")
    if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling <= 0:
        raise StandInError(ERR_POLICY_DENIED, "missing_wait_ceiling")
    return ceiling


def _parse_kv_usage(case: dict[str, object]) -> dict[str, object]:
    provider = case["provider"]
    if provider == "claude_api":
        ttls = list(case["breakpoints_ttl"])  # type: ignore[arg-type]
        ranks = {"5m": 0, "1h": 1}
        if not ttls or len(ttls) > 4 or any(t not in ranks for t in ttls):
            return {"ordering_valid": False}
        if any(ranks[ttls[i]] < ranks[ttls[i + 1]] for i in range(len(ttls) - 1)):
            return {"ordering_valid": False}
        u = case["usage"]
        in_tok = _non_neg_int(u.get("input_tokens"))
        read_tok = _non_neg_int(u.get("cache_read_input_tokens"))
        create_tok = _non_neg_int(u.get("cache_creation_input_tokens"))
        if in_tok is None or read_tok is None or create_tok is None:
            return {
                "ordering_valid": True,
                "breakpoint_ttls": ttls,
                "prefix_ttl": ttls[0],
                "tail_ttl": ttls[-1],
                "total_input": None,
                "cache_read_ratio": None,
            }
        total = in_tok + read_tok + create_tok
        return {
            "ordering_valid": True,
            "breakpoint_ttls": ttls,
            "prefix_ttl": ttls[0],
            "tail_ttl": ttls[-1],
            "total_input": total,
            "cache_read_ratio": (read_tok / total) if total else None,
        }
    if provider == "deepseek_anthropic_messages":
        # Streaming rule: ONLY final message_delta.usage; never add message_start.usage.
        delta = case["message_delta_usage"]
        in_tok = _non_neg_int(delta.get("input_tokens"))
        read_tok = _non_neg_int(delta.get("cache_read_input_tokens"))
        create_tok = _non_neg_int(delta.get("cache_creation_input_tokens"))
        if in_tok is None or read_tok is None or create_tok is None:
            return {"effective_ttl": "unknown", "total_input": None, "cache_read_ratio": None}
        total = in_tok + read_tok + create_tok
        return {
            "effective_ttl": "unknown",
            "total_input": total,
            "cache_read_ratio": (read_tok / total) if total else None,
        }
    return {"effective_ttl": "unknown", "total_input": None, "cache_read_ratio": None}


def _otel_cache_read_ratio(rec: dict[str, object]) -> float | None:
    attrs = rec.get("attributes", {})
    if not _normalize_usage_complete(attrs.get("guanxi.v1.usage_complete")):
        # OtelRecordV1.cached_tokens is u64 (non-optional) and N-1 records may omit usage_complete.
        return None
    in_i = _non_neg_int(rec.get("input_tokens"))
    cached_i = _non_neg_int(rec.get("cached_tokens"))
    write_tok = attrs.get("guanxi.v1.cache_write_tokens")
    write_i = _non_neg_int(write_tok)
    if write_i is None and isinstance(write_tok, str) and re.fullmatch(r"[0-9]+", write_tok):
        write_i = int(write_tok)
    if in_i is None or cached_i is None or write_i is None:
        return None
    total = in_i + cached_i + write_i
    if total <= 0:
        return None
    return cached_i / total


def _validate_otel_v1(rec: dict[str, object]) -> bool:
    if rec.get("schema_namespace") != "guanxi.v1":
        return False
    ev = str(rec.get("event_name", ""))
    if ev.strip().lower().startswith("gen_ai.") or not ev.startswith("guanxi.v1.") or len(ev) <= len("guanxi.v1."):
        return False
    if any(ch.isspace() or unicodedata.category(ch) == "Cc" for ch in ev[len("guanxi.v1.") :]):
        return False
    attrs = rec.get("attributes", {})
    if any(k.strip().lower().startswith("gen_ai.") for k in attrs):
        return False
    ts = int(rec.get("timestamp_ms", -1))
    return 0 <= ts <= MAX_SAFE_JS_INT


def _rollup_task_usage(
    events: list[dict[str, object]],
    parent_task_id: str,
) -> dict[str, int | None]:
    in_subtree = {parent_task_id}
    changed = True
    while changed:
        changed = False
        for ev in events:
            if ev.get("parent_task_id") in in_subtree and ev.get("task_id") not in in_subtree:
                in_subtree.add(str(ev["task_id"]))
                changed = True
    seen: set[object] = set()
    direct = {"input_tokens_total": 0, "output_tokens": 0, "cost_usd_micros": 0}
    subtree = {"input_tokens_total": 0, "output_tokens": 0, "cost_usd_micros": 0}
    direct_unknown = False
    subtree_unknown = False
    for ev in events:
        if ev.get("task_id") not in in_subtree:
            continue
        usage_id = ev.get("usage_event_id")
        if usage_id in seen:
            continue
        seen.add(usage_id)
        values: dict[str, int] = {}
        complete = _normalize_usage_complete(ev.get("usage_complete"))
        if complete:
            for key in ("input_tokens_total", "output_tokens", "cost_usd_micros"):
                val = ev.get(key)
                if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                    complete = False
                    break
                values[key] = val
        is_direct = ev.get("task_id") == parent_task_id
        if not complete:
            subtree_unknown = True
            if is_direct:
                direct_unknown = True
            continue
        for key, val in values.items():
            subtree[key] += val
            if is_direct:
                direct[key] += val
    return {
        "parent_direct_input": None if direct_unknown else direct["input_tokens_total"],
        "parent_subtree_input": None if subtree_unknown else subtree["input_tokens_total"],
        "parent_direct_cost_micros": None if direct_unknown else direct["cost_usd_micros"],
        "parent_subtree_cost_micros": None if subtree_unknown else subtree["cost_usd_micros"],
    }


class TestWakeSubscriptionsP1(unittest.TestCase):
    """P1 (#98): 24h zero-LLM sleep, races + PAUSE ALL, DST/catchup/revoke, DeepSeek KV usage."""

    def setUp(self) -> None:
        self.data = json.loads(FIX_WAKE.read_text(encoding="utf-8"))

    def test_contract_sources_match_intake_governor_and_otel_v09(self) -> None:
        intake_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "intake.rs").read_text(encoding="utf-8")
        gov_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "governor.rs").read_text(encoding="utf-8")
        wire_rs = (ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "wire_shape.rs").read_text(encoding="utf-8")

        self.assertIn("pub const CONNECTOR_MAX_DAILY_TOKENS: u64 = 100_000;", intake_rs)
        for variant in ("Cron", "FileWatch", "Webhook", "LocalEvent"):
            self.assertIn(f"{variant} {{", intake_rs)
        for name, val in (
            ("GOVERNOR_GATE_SLA_MS", "50"),
            ("GOVERNOR_OS_THROTTLE_SLA_MS", "200"),
            ("GOVERNOR_DRAIN_SLA_MS", "1_000"),
            ("GOVERNOR_SIDECAR_GRACE_MS", "1_500"),
            ("GOVERNOR_TOTAL_PAUSE_SLA_MS", "2_000"),
        ):
            self.assertIn(f"pub const {name}: u64 = {val};", gov_rs)
        # governor.resume in v0.9.0 still rejects non-empty params via validate_no_params_shape.
        self.assertIn("RpcMethod::GovernorResume", wire_rs)
        self.assertIn("validate_no_params_shape(params)", wire_rs)

    def test_sleep_24h_with_restart_triggers_zero_llm_and_registers_before_read(self) -> None:
        scn = self.data["sleep_24h_scenario"]
        eng = WakeEngineStandIn()
        wait = WakeState(
            wait_id="wait-sleep-24h",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=scn["end_ms"] + 1,
            fencing_epoch=1,
        )
        eng.register_wait_and_check_existing(wait)

        t = scn["tick_interval_ms"]
        while t <= scn["end_ms"]:
            if t == scn["restart_at_ms"]:
                # Simulate restart preserving cursor and wait state without waking LLM.
                wait = WakeState(**{**wait.__dict__, "seen_wakeup_keys": set(wait.seen_wakeup_keys)})
                eng.waits[wait.wait_id] = wait
            eng.tick_sleep(wait.wait_id, now_ms=t)
            t += scn["tick_interval_ms"]

        self.assertEqual(wait.local_timer_checks, scn["expected_timer_checks"])
        self.assertEqual(wait.llm_calls, 0)
        self.assertEqual(wait.input_tokens_triggered, 0)
        self.assertEqual(wait.output_tokens_triggered, 0)
        self.assertEqual(wait.wakeups_dispatched, 0)

        # Register-before-read catches already-arrived inbox item and filters topic/filter/permission_revision.
        eng.inbox.append({"seq": 10, "wakeup_key": "wk-wrong-topic", "topic": "other.topic", "ts_ms": 100})
        eng.inbox.append({"seq": 11, "wakeup_key": "wk-filtered", "topic": "reviews.completed", "filter_match": False, "ts_ms": 101})
        eng.inbox.append({"seq": 12, "wakeup_key": "wk-old-rev", "topic": "reviews.completed", "permission_revision": 1, "ts_ms": 102})
        eng.inbox.append({"seq": 13, "wakeup_key": "wk-future-rev", "topic": "reviews.completed", "permission_revision": 3, "ts_ms": 103})
        eng.inbox.append({"seq": 14, "wakeup_key": "wk-missing-rev", "topic": "reviews.completed", "ts_ms": 104})
        eng.inbox.append({"seq": 15, "wakeup_key": "wk-none-rev", "topic": "reviews.completed", "permission_revision": None, "ts_ms": 105})
        eng.inbox.append({"seq": 16, "wakeup_key": "wk-early", "topic": "reviews.completed", "permission_revision": 2, "ts_ms": 106})
        early_wait = WakeState(
            wait_id="wait-early",
            cursor_floor=9,
            permission_revision=2,
            expires_at_ms=5_000,
            fencing_epoch=1,
            topic="reviews.completed",
        )
        eng.register_wait_and_check_existing(early_wait)
        self.assertEqual(early_wait.outcome, "answered")
        self.assertEqual(early_wait.wakeups_dispatched, 1)
        self.assertEqual(early_wait.seen_wakeup_keys, {"wk-early"})
        self.assertFalse(early_wait.user_approved)

        # Quorum wait (2 expected reviews) stays armed after 1 review and wakes once on the 2nd.
        eq = WakeEngineStandIn()
        wq = WakeState(
            wait_id="wait-quorum",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5_000,
            fencing_epoch=1,
            topic="reviews.completed",
            expected_sources=tuple(self.data["wait_definitions"]["one_shot_wait"]["expected_sources"]),
        )
        eq.register_wait_and_check_existing(wq)
        self.assertEqual(
            eq.deliver_answer("wait-quorum", wakeup_key="wk-r-bad", epoch=1, now_ms=100, source_id="stranger", topic="reviews.completed"),
            "filtered_out",
        )
        self.assertEqual(
            eq.deliver_answer("wait-quorum", wakeup_key="wk-r1", epoch=1, now_ms=101, source_id="review-1", topic="reviews.completed"),
            "awaiting_quorum",
        )
        self.assertEqual(wq.wakeups_dispatched, 0)
        self.assertEqual(
            eq.deliver_answer("wait-quorum", wakeup_key="wk-r1-dup", epoch=1, now_ms=102, source_id="review-1", topic="reviews.completed"),
            "awaiting_quorum",
        )
        self.assertEqual(
            eq.deliver_answer("wait-quorum", wakeup_key="wk-r2", epoch=1, now_ms=103, source_id="review-2", topic="reviews.completed"),
            "woken_answered",
        )
        self.assertEqual(wq.wakeups_dispatched, 1)

    def test_answer_timeout_races_pause_all_replay_and_fencing(self) -> None:
        # Order 1: answer wins, timeout and post-restart duplicate do not wake again or reopen card.
        e1 = WakeEngineStandIn()
        w1 = WakeState(wait_id="w1", cursor_floor=0, permission_revision=2, expires_at_ms=1000, fencing_epoch=1)
        e1.register_wait_and_check_existing(w1)
        self.assertEqual(e1.deliver_answer("w1", wakeup_key="wk-1", epoch=1, now_ms=200), "woken_answered")
        self.assertEqual(e1.trigger_timeout("w1", now_ms=1000), "already_closed")
        self.assertFalse(e1.unsubscribe("w1"))
        self.assertEqual(w1.state, "completed_answered")
        self.assertEqual(w1.outcome, "answered")
        # Simulate restart preserving persisted wait state before replaying wk-1.
        e1_restart = WakeEngineStandIn()
        w1_reloaded = WakeState(
            **{
                **w1.__dict__,
                "seen_wakeup_keys": set(w1.seen_wakeup_keys),
                "received_sources": set(w1.received_sources),
            }
        )
        e1_restart.waits[w1_reloaded.wait_id] = w1_reloaded
        self.assertEqual(e1_restart.deliver_answer("w1", wakeup_key="wk-1", epoch=1, now_ms=1001), "duplicate_suppressed")
        self.assertFalse(e1_restart.attempt_reopen_card("w1", human_initiated=False, from_replay=True))
        self.assertFalse(e1_restart.approve_card("w1", from_agent_notification=True, human_verified=False))
        self.assertEqual(w1_reloaded.wakeups_dispatched, 1)
        self.assertFalse(w1_reloaded.card_reopened)
        self.assertFalse(w1_reloaded.user_approved)
        # run_llm_turn re-checks permission_revision, task_state, and schedule_version.
        e1_restart.permission_revision = 3
        self.assertFalse(e1_restart.run_llm_turn("w1", input_tokens=300, output_tokens=120))
        e1_restart.permission_revision = 2
        w1_reloaded.task_state = "cancelled"
        self.assertFalse(e1_restart.run_llm_turn("w1", input_tokens=300, output_tokens=120))
        w1_reloaded.task_state = "active"
        e1_restart.current_schedule_version = 2
        self.assertFalse(e1_restart.run_llm_turn("w1", input_tokens=300, output_tokens=120))
        e1_restart.current_schedule_version = 1
        self.assertTrue(e1_restart.run_llm_turn("w1", input_tokens=300, output_tokens=120))
        self.assertFalse(e1_restart.run_llm_turn("w1", input_tokens=300, output_tokens=120))
        self.assertEqual(w1_reloaded.llm_calls, 1)
        self.assertEqual(w1_reloaded.input_tokens_triggered, 300)
        self.assertEqual(w1_reloaded.output_tokens_triggered, 120)
        self.assertTrue(e1_restart.approve_card("w1", from_agent_notification=False, human_verified=True))
        self.assertTrue(w1_reloaded.user_approved)

        # Order 2: timeout wins, late answer does not wake a second turn or reopen closed card.
        e2 = WakeEngineStandIn()
        w2 = WakeState(wait_id="w2", cursor_floor=0, permission_revision=2, expires_at_ms=1000, fencing_epoch=1)
        e2.register_wait_and_check_existing(w2)
        self.assertEqual(e2.trigger_timeout("w2", now_ms=1000), "woken_timed_out")
        self.assertEqual(e2.deliver_answer("w2", wakeup_key="wk-2", epoch=1, now_ms=1001), "already_closed")
        self.assertEqual(w2.wakeups_dispatched, 1)
        self.assertFalse(w2.card_reopened)

        # trigger_timeout enforces fencing_epoch, permission_revision, and budget_remaining.
        e_to = WakeEngineStandIn()
        w_to_rev = WakeState(wait_id="w-rev", cursor_floor=0, permission_revision=2, expires_at_ms=1000, fencing_epoch=1)
        e_to.register_wait_and_check_existing(w_to_rev)
        with self.assertRaises(StandInError) as ctx:
            e_to.trigger_timeout("w-rev", now_ms=1000, epoch=99)
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        e_to.permission_revision = 3
        self.assertEqual(e_to.trigger_timeout("w-rev", now_ms=1000), "revoked")
        self.assertEqual(w_to_rev.wakeups_dispatched, 0)
        w_to_bud = WakeState(wait_id="w-bud", cursor_floor=0, permission_revision=3, expires_at_ms=1000, fencing_epoch=1)
        e_to.register_wait_and_check_existing(w_to_bud)
        e_to.budget_remaining = 0
        self.assertEqual(e_to.trigger_timeout("w-bud", now_ms=1000), "budget_exhausted")
        self.assertEqual(w_to_bud.wakeups_dispatched, 0)

        # PAUSE ALL active: 0 LLM calls while paused, resumes cleanly with matching pause_epoch.
        e3 = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        w3 = WakeState(wait_id="w3", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        e3.register_wait_and_check_existing(w3)
        self.assertEqual(e3.deliver_answer("w3", wakeup_key="wk-3", epoch=1, now_ms=300), "parked_by_governor")
        self.assertFalse(e3.run_llm_turn("w3", input_tokens=100, output_tokens=50))
        self.assertEqual(w3.wakeups_dispatched, 0)
        self.assertEqual(w3.llm_calls, 0)
        with self.assertRaises(StandInError) as ctx:
            e3.resume_parked("w3", expected_pause_epoch=6, now_ms=400, wakeup_key="wk-3")
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        self.assertTrue(e3.governor_paused)
        self.assertEqual(e3.resume_parked("w3", expected_pause_epoch=7, now_ms=400, wakeup_key="wk-3"), "woken_answered")
        self.assertEqual(w3.wakeups_dispatched, 1)

        # Revoked, budget_exhausted, and expired during PAUSE ALL.
        e4 = WakeEngineStandIn(governor_paused=True, pause_epoch=9)
        w4 = WakeState(wait_id="w4", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        e4.register_wait_and_check_existing(w4)
        self.assertEqual(e4.deliver_answer("w4", wakeup_key="wk-4", epoch=1, now_ms=300), "parked_by_governor")
        e4.permission_revision = 3
        self.assertEqual(e4.resume_parked("w4", expected_pause_epoch=9, now_ms=400, wakeup_key="wk-4"), "revoked")
        self.assertEqual(w4.wakeups_dispatched, 0)

        e5 = WakeEngineStandIn(governor_paused=True, pause_epoch=10)
        w5 = WakeState(wait_id="w5", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        e5.register_wait_and_check_existing(w5)
        self.assertEqual(e5.deliver_answer("w5", wakeup_key="wk-5", epoch=1, now_ms=300), "parked_by_governor")
        e5.budget_remaining = 0
        self.assertEqual(e5.resume_parked("w5", expected_pause_epoch=10, now_ms=400, wakeup_key="wk-5"), "budget_exhausted")
        self.assertEqual(w5.wakeups_dispatched, 0)

        e6 = WakeEngineStandIn(governor_paused=True, pause_epoch=11)
        w6 = WakeState(wait_id="w6", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1)
        e6.register_wait_and_check_existing(w6)
        self.assertEqual(e6.deliver_answer("w6", wakeup_key="wk-6", epoch=1, now_ms=300), "parked_by_governor")
        self.assertEqual(e6.resume_parked("w6", expected_pause_epoch=11, now_ms=500, wakeup_key="wk-6"), "woken_timed_out")
        self.assertEqual(w6.outcome, "timed_out")

        # Outbox recovery (ADR-0007): armed not_sent, post-commit crash (already closed outcome),
        # timed_out ack, and maybe_sent dedup window / rights / pause / epoch / late confirmation.
        eo = WakeEngineStandIn()
        wo1 = WakeState(wait_id="wo-1", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wo2 = WakeState(wait_id="wo-2", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wo_pc_ans = WakeState(
            wait_id="wo-pc-ans",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        wo_pc_to = WakeState(
            wait_id="wo-pc-to",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=500,
            fencing_epoch=1,
            state="completed_timed_out",
            outcome="timed_out",
            card_closed=True,
        )
        wo_pc_ans_exp = WakeState(
            wait_id="wo-pc-ans-exp",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        wo_armed_to = WakeState(wait_id="wo-armed-to", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1)
        for ws in (wo1, wo2, wo_pc_ans, wo_pc_ans_exp, wo_pc_to, wo_armed_to):
            eo.register_wait_and_check_existing(ws)
        eo.record_outbox("wo-1", delivery_state="not_sent")
        eo.record_outbox("wo-2", delivery_state="maybe_sent", recipient_dedup=False)
        eo.record_outbox("wo-pc-ans", delivery_state="not_sent")
        eo.record_outbox("wo-pc-ans-exp", delivery_state="not_sent")
        eo.record_outbox("wo-pc-to", delivery_state="not_sent")
        eo.record_outbox("wo-armed-to", delivery_state="not_sent")
        self.assertEqual(eo.recover_outbox("wo-1", now_ms=200, wakeup_key="wk-o1"), "woken_answered")
        self.assertEqual(eo.outbox["wo-1"]["delivery_state"], "acked")
        self.assertEqual(eo.recover_outbox("wo-2", now_ms=200, wakeup_key="wk-o2"), "held_unknown_reserve")
        self.assertEqual(eo.outbox["wo-2"]["outcome"], "unknown")
        self.assertEqual(wo2.wakeups_dispatched, 0)
        budget_before_o2 = eo.budget_remaining
        self.assertFalse(eo.run_llm_turn("wo-2", input_tokens=10, output_tokens=10))
        self.assertFalse(eo.run_llm_turn("wo-pc-ans", input_tokens=10, output_tokens=10))
        self.assertEqual(eo.budget_remaining, budget_before_o2)
        self.assertEqual(eo.recover_outbox("wo-pc-ans", now_ms=4000, wakeup_key="wk-pc-a"), "recovered_answered")
        self.assertEqual(eo.outbox["wo-pc-ans"]["delivery_state"], "acked")
        self.assertEqual(wo_pc_ans.wakeups_dispatched, 1)
        self.assertEqual(eo.recover_outbox("wo-pc-ans", now_ms=4001, wakeup_key="wk-pc-a"), "already_acked")
        self.assertEqual(eo.recover_outbox("wo-pc-ans-exp", now_ms=6000, wakeup_key="wk-pc-ae"), "expired")
        self.assertNotEqual(eo.outbox["wo-pc-ans-exp"]["delivery_state"], "acked")
        self.assertEqual(wo_pc_ans_exp.wakeups_dispatched, 0)
        self.assertEqual(eo.recover_outbox("wo-pc-to", now_ms=600, wakeup_key="wk-pc-t"), "recovered_timed_out")
        self.assertEqual(eo.outbox["wo-pc-to"]["delivery_state"], "acked")
        self.assertEqual(wo_pc_to.wakeups_dispatched, 1)
        self.assertEqual(eo.recover_outbox("wo-armed-to", now_ms=600, wakeup_key="wk-a-to"), "woken_timed_out")
        self.assertEqual(eo.outbox["wo-armed-to"]["delivery_state"], "acked")

        # maybe_sent with recipient_dedup=True still enforces pre-wake order (1) expiry/version -> (2) PAUSE ALL -> (3) rights/task -> (4) budget.
        em = WakeEngineStandIn()
        wm_exp = WakeState(wait_id="wm-exp", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wm_wait_exp = WakeState(wait_id="wm-wait-exp", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wm_ver = WakeState(wait_id="wm-ver", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1, schedule_version=0)
        wm_rev = WakeState(wait_id="wm-rev", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wm_pause = WakeState(wait_id="wm-pause", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wm_ok = WakeState(wait_id="wm-ok", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wm_late = WakeState(wait_id="wm-late", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        for ws in (wm_exp, wm_wait_exp, wm_ver, wm_rev, wm_pause, wm_ok, wm_late):
            em.register_wait_and_check_existing(ws)
        em.record_outbox("wm-exp", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=500)
        em.record_outbox("wm-wait-exp", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=8000)
        em.record_outbox("wm-ver", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=8000)
        em.record_outbox("wm-rev", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        em.record_outbox("wm-pause", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        em.record_outbox("wm-ok", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        em.record_outbox("wm-late", delivery_state="maybe_sent", recipient_dedup=False)
        self.assertEqual(em.recover_outbox("wm-exp", now_ms=500, wakeup_key="wk-m1"), "held_unknown_reserve")
        self.assertNotEqual(em.outbox["wm-exp"]["delivery_state"], "acked")
        self.assertEqual(em.recover_outbox("wm-wait-exp", now_ms=6000, wakeup_key="wk-m-wexp"), "expired")
        self.assertNotEqual(em.outbox["wm-wait-exp"]["delivery_state"], "acked")
        self.assertEqual(wm_wait_exp.wakeups_dispatched, 0)
        em.governor_paused = True
        self.assertEqual(em.recover_outbox("wm-ver", now_ms=200, wakeup_key="wk-m-ver"), "stale_schedule_version")
        self.assertEqual(wm_ver.wakeups_dispatched, 0)
        em.governor_paused = False
        with self.assertRaises(StandInError) as ctx:
            em.recover_outbox("wm-ok", now_ms=200, wakeup_key="wk-m4", epoch=99)
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        self.assertNotEqual(em.outbox["wm-ok"]["delivery_state"], "acked")
        em.governor_paused = True
        self.assertEqual(em.recover_outbox("wm-pause", now_ms=200, wakeup_key="wk-m3"), "parked_by_governor")
        self.assertNotEqual(em.outbox["wm-pause"]["delivery_state"], "acked")
        em.governor_paused = False
        self.assertEqual(em.recover_outbox("wm-ok", now_ms=200, wakeup_key="wk-m4"), "reconciled_with_dedup")
        self.assertEqual(em.outbox["wm-ok"]["delivery_state"], "acked")
        self.assertEqual(wm_ok.wakeups_dispatched, 1)
        em.permission_revision = 3
        em.budget_remaining = 0
        self.assertEqual(em.recover_outbox("wm-rev", now_ms=200, wakeup_key="wk-m2"), "revoked")
        em.budget_remaining = 10_000
        self.assertNotEqual(em.outbox["wm-rev"]["delivery_state"], "acked")
        self.assertEqual(em.outbox["wm-rev"]["outcome"], "unknown")
        # Post-CAS completed_answered with maybe_sent/unknown must NOT run LLM turn even after permission_revision reverts.
        wm_pc_unk = WakeState(
            wait_id="wm-pc-unk",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        em.register_wait_and_check_existing(wm_pc_unk)
        em.record_outbox("wm-pc-unk", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000, permission_revision=2)
        self.assertEqual(em.recover_outbox("wm-pc-unk", now_ms=200, wakeup_key="wk-pc-unk"), "revoked")
        self.assertEqual(em.outbox["wm-pc-unk"]["outcome"], "unknown")
        em.permission_revision = 2
        budget_before_unk = em.budget_remaining
        self.assertFalse(em.run_llm_turn("wm-pc-unk", input_tokens=10, output_tokens=10))
        self.assertEqual(em.budget_remaining, budget_before_unk)
        em.permission_revision = 3
        self.assertEqual(em.recover_outbox("wm-late", now_ms=200, wakeup_key="wk-m5", recipient_confirmed=True), "reconciled_confirmed")
        self.assertEqual(em.outbox["wm-late"]["delivery_state"], "acked")
        self.assertEqual(wm_late.state, "completed_answered")
        self.assertEqual(wm_late.outcome, "settled_after_confirmation")
        self.assertTrue(wm_late.card_closed)
        self.assertEqual(wm_late.wakeups_dispatched, 0)
        self.assertEqual(em.deliver_answer("wm-late", wakeup_key="wk-m5-dup", epoch=1, now_ms=201), "already_closed")
        self.assertEqual(em.deliver_answer("wm-late", wakeup_key="wk-m5", epoch=1, now_ms=201), "duplicate_suppressed")
        self.assertEqual(em.trigger_timeout("wm-late", now_ms=5000), "already_closed")
        self.assertFalse(em.run_llm_turn("wm-late", input_tokens=10, output_tokens=10))
        wm_late_c = WakeState(wait_id="wm-late-c", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1, state="cancelled", outcome="unsubscribed")
        em.register_wait_and_check_existing(wm_late_c)
        em.record_outbox("wm-late-c", delivery_state="maybe_sent", recipient_dedup=False)
        self.assertEqual(em.recover_outbox("wm-late-c", now_ms=200, wakeup_key="wk-mc", recipient_confirmed=True), "reconciled_confirmed")
        self.assertEqual(wm_late_c.state, "cancelled")
        self.assertEqual(wm_late_c.wakeups_dispatched, 0)
        # Late recipient confirmation on already-closed completed_answered / completed_timed_out blocks a second LLM turn.
        wm_late_ans = WakeState(
            wait_id="wm-late-ans",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        wm_late_to = WakeState(
            wait_id="wm-late-to",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=500,
            fencing_epoch=1,
            state="completed_timed_out",
            outcome="timed_out",
            card_closed=True,
        )
        for ws in (wm_late_ans, wm_late_to):
            em.register_wait_and_check_existing(ws)
            em.record_outbox(ws.wait_id, delivery_state="maybe_sent", recipient_dedup=False)
        self.assertEqual(em.recover_outbox("wm-late-ans", now_ms=200, wakeup_key="wk-ma", recipient_confirmed=True), "reconciled_confirmed")
        self.assertEqual(em.outbox["wm-late-ans"]["delivery_state"], "acked")
        self.assertTrue(em.outbox["wm-late-ans"]["recipient_confirmed"])
        self.assertEqual(wm_late_ans.outcome, "settled_after_confirmation")
        self.assertEqual(wm_late_ans.wakeups_dispatched, 0)
        self.assertFalse(em.run_llm_turn("wm-late-ans", input_tokens=10, output_tokens=10))
        self.assertEqual(em.deliver_answer("wm-late-ans", wakeup_key="wk-ma-dup", epoch=1, now_ms=201), "already_closed")
        em_reloaded = WakeEngineStandIn()
        em_reloaded.waits["wm-late-ans"] = WakeState(
            **{
                **wm_late_ans.__dict__,
                "seen_wakeup_keys": set(wm_late_ans.seen_wakeup_keys),
                "received_sources": set(wm_late_ans.received_sources),
            }
        )
        self.assertFalse(em_reloaded.run_llm_turn("wm-late-ans", input_tokens=10, output_tokens=10))
        self.assertEqual(em.recover_outbox("wm-late-to", now_ms=600, wakeup_key="wk-mt", recipient_confirmed=True), "reconciled_confirmed")
        self.assertEqual(wm_late_to.outcome, "settled_after_confirmation")
        self.assertEqual(wm_late_to.wakeups_dispatched, 0)
        self.assertFalse(em.run_llm_turn("wm-late-to", input_tokens=10, output_tokens=10))

        # maybe_sent + recipient_dedup=True recovers post-CAS closed outcomes and enforces armed filters.
        wm_pc_m_ans = WakeState(
            wait_id="wm-pc-m-ans",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        wm_pc_m_to = WakeState(
            wait_id="wm-pc-m-to",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=500,
            fencing_epoch=1,
            state="completed_timed_out",
            outcome="timed_out",
            card_closed=True,
        )
        wm_filt = WakeState(
            wait_id="wm-filt",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            topic="reviews.completed",
            expected_sources=("review-1", "review-2"),
        )
        for ws in (wm_pc_m_ans, wm_pc_m_to, wm_filt):
            em.register_wait_and_check_existing(ws)
        em.permission_revision = 2
        em.record_outbox("wm-pc-m-ans", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        em.record_outbox("wm-pc-m-to", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        em.record_outbox("wm-filt", delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
        self.assertEqual(em.recover_outbox("wm-pc-m-ans", now_ms=200, wakeup_key="wk-pc-ma"), "reconciled_with_dedup")
        self.assertEqual(em.outbox["wm-pc-m-ans"]["delivery_state"], "acked")
        self.assertEqual(em.outbox["wm-pc-m-ans"]["outcome"], "answered")
        self.assertEqual(wm_pc_m_ans.wakeups_dispatched, 1)
        self.assertEqual(em.recover_outbox("wm-pc-m-to", now_ms=600, wakeup_key="wk-pc-mt"), "reconciled_with_dedup")
        self.assertEqual(em.outbox["wm-pc-m-to"]["delivery_state"], "acked")
        self.assertEqual(em.outbox["wm-pc-m-to"]["outcome"], "timed_out")
        self.assertEqual(wm_pc_m_to.wakeups_dispatched, 1)
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=200, wakeup_key="wk-f1", topic="other", source_id="review-1"), "filtered_out")
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=200, wakeup_key="wk-f2", topic="reviews.completed", source_id="review-1", filter_match=False), "filtered_out")
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=200, wakeup_key="wk-f3", topic="reviews.completed", source_id="stranger"), "filtered_out")
        self.assertEqual(wm_filt.state, "armed")
        self.assertEqual(wm_filt.wakeups_dispatched, 0)
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=200, wakeup_key="wk-f4", topic="reviews.completed", source_id="review-1"), "awaiting_quorum")
        self.assertEqual(wm_filt.state, "armed")
        self.assertEqual(wm_filt.wakeups_dispatched, 0)
        self.assertEqual(em.outbox["wm-filt"]["delivery_state"], "acked")
        self.assertEqual(em.outbox["wm-filt"]["ack_scope"], "message")
        self.assertFalse(em.outbox["wm-filt"]["dispatched"])
        self.assertEqual(em.outbox["wm-filt"]["outcome"], "awaiting_quorum")
        self.assertEqual(em.deliver_answer("wm-filt", wakeup_key="wk-f4", epoch=1, now_ms=201, topic="reviews.completed", source_id="review-1"), "duplicate_suppressed")
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=201, wakeup_key="wk-f4", topic="reviews.completed", source_id="review-1"), "duplicate_suppressed")
        self.assertEqual(em.outbox["wm-filt"]["outcome"], "awaiting_quorum")
        self.assertEqual(em.outbox["wm-filt"]["ack_scope"], "message")
        em.tick_sleep("wm-filt", now_ms=wm_filt.expires_at_ms)
        self.assertEqual(wm_filt.state, "completed_timed_out")
        self.assertEqual(wm_filt.outcome, "timed_out")
        self.assertEqual(wm_filt.wakeups_dispatched, 1)
        self.assertEqual(em.outbox["wm-filt"]["delivery_state"], "acked")
        self.assertEqual(em.outbox["wm-filt"]["ack_scope"], "final")
        self.assertTrue(em.outbox["wm-filt"]["dispatched"])
        self.assertEqual(em.outbox["wm-filt"]["outcome"], "timed_out")
        self.assertEqual(em.deliver_answer("wm-filt", wakeup_key="wk-f5", epoch=1, now_ms=wm_filt.expires_at_ms + 1, topic="reviews.completed", source_id="review-2"), "already_closed")
        self.assertEqual(em.recover_outbox("wm-filt", now_ms=wm_filt.expires_at_ms + 1, wakeup_key="wk-f5", topic="reviews.completed", source_id="review-2"), "already_acked")
        self.assertFalse(em.run_llm_turn("wm-filt", input_tokens=10, output_tokens=5, now_ms=wm_filt.expires_at_ms + 1))

        # Second quorum answer succeeds without overwriting outbox (both direct deliver_answer and recover_outbox).
        for q_id, via_recover in (("wm-filt-direct", False), ("wm-filt-recover", True)):
            with self.subTest(quorum_second_answer_via_recover=via_recover):
                wq = WakeState(
                    wait_id=q_id,
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=5000,
                    fencing_epoch=1,
                    topic="reviews.completed",
                    expected_sources=("review-1", "review-2"),
                )
                em.register_wait_and_check_existing(wq)
                em.record_outbox(q_id, delivery_state="maybe_sent", recipient_dedup=True, dedup_window_expires_at_ms=5000)
                self.assertEqual(em.recover_outbox(q_id, now_ms=200, wakeup_key=f"{q_id}-1", topic="reviews.completed", source_id="review-1"), "awaiting_quorum")
                self.assertEqual(em.outbox[q_id]["ack_scope"], "message")
                self.assertEqual(em.recover_outbox(q_id, now_ms=200, wakeup_key=f"{q_id}-bad", topic="other", source_id="review-2"), "filtered_out")
                self.assertEqual(em.outbox[q_id]["outcome"], "awaiting_quorum")
                res_q2 = (
                    em.recover_outbox(q_id, now_ms=201, wakeup_key=f"{q_id}-2", topic="reviews.completed", source_id="review-2")
                    if via_recover
                    else em.deliver_answer(q_id, wakeup_key=f"{q_id}-2", epoch=1, now_ms=201, topic="reviews.completed", source_id="review-2")
                )
                self.assertEqual(res_q2, "woken_answered")
                self.assertEqual(wq.state, "completed_answered")
                self.assertEqual(wq.wakeups_dispatched, 1)
                self.assertEqual(em.outbox[q_id]["delivery_state"], "acked")
                self.assertEqual(em.outbox[q_id]["ack_scope"], "final")
                self.assertTrue(em.outbox[q_id]["dispatched"])
                self.assertEqual(em.outbox[q_id]["outcome"], "answered")
                self.assertEqual(em.recover_outbox(q_id, now_ms=202, wakeup_key=f"{q_id}-2", topic="reviews.completed", source_id="review-2"), "already_acked")
                self.assertTrue(em.run_llm_turn(q_id, input_tokens=10, output_tokens=5, now_ms=203))
                self.assertFalse(em.run_llm_turn(q_id, input_tokens=10, output_tokens=5, now_ms=204))

        # resume_parked recovers a parked post-CAS closed not_sent wait instead of returning already_closed.
        ep = WakeEngineStandIn(governor_paused=True, pause_epoch=12)
        wp = WakeState(
            wait_id="wp",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        ep.register_wait_and_check_existing(wp)
        ep.record_outbox("wp", delivery_state="not_sent")
        self.assertEqual(ep.recover_outbox("wp", now_ms=200, wakeup_key="wk-p"), "parked_by_governor")
        self.assertEqual(ep.resume_parked("wp", expected_pause_epoch=12, now_ms=250, wakeup_key="wk-p"), "recovered_answered")
        self.assertEqual(ep.outbox["wp"]["delivery_state"], "acked")
        self.assertEqual(wp.wakeups_dispatched, 1)
        ep_q = WakeEngineStandIn(governor_paused=True, pause_epoch=13)
        wp_q = WakeState(
            wait_id="wp-q",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
            topic="reviews.completed",
            expected_sources=("review-1", "review-2"),
        )
        ep_q.register_wait_and_check_existing(wp_q)
        self.assertEqual(
            ep_q.deliver_answer("wp-q", wakeup_key="wk-pq1", epoch=1, now_ms=200, source_id="review-1", topic="reviews.completed"),
            "parked_by_governor",
        )
        self.assertEqual(
            ep_q.resume_parked("wp-q", expected_pause_epoch=13, now_ms=250, wakeup_key="wk-pq1", source_id="review-1", topic="reviews.completed"),
            "awaiting_quorum",
        )

        # task_state closed, unsubscribe, and reserve-size budget check (> 0 but < reserved_budget).
        eg = WakeEngineStandIn()
        wt_done = WakeState(wait_id="wt-done", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1, task_state="completed")
        wt_unsub = WakeState(wait_id="wt-unsub", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1)
        wt_res = WakeState(wait_id="wt-res", cursor_floor=0, permission_revision=2, expires_at_ms=5000, fencing_epoch=1, reserved_budget=100)
        for ws in (wt_done, wt_unsub, wt_res):
            eg.register_wait_and_check_existing(ws)
        self.assertEqual(eg.deliver_answer("wt-done", wakeup_key="wk-td", epoch=1, now_ms=100), "task_closed")
        eg.unsubscribe("wt-unsub")
        self.assertEqual(eg.deliver_answer("wt-unsub", wakeup_key="wk-tu", epoch=1, now_ms=100), "already_closed")
        eg.budget_remaining = 50
        self.assertEqual(eg.deliver_answer("wt-res", wakeup_key="wk-tr", epoch=1, now_ms=100), "budget_exhausted")
        self.assertEqual(wt_res.wakeups_dispatched, 0)

        # Stale node epoch after sleep handoff is rejected for both delivery and run_llm_turn.
        e3.fencing_epoch = 2
        budget_before_stale = e3.budget_remaining
        self.assertFalse(e3.run_llm_turn("w3", input_tokens=10, output_tokens=10))
        self.assertEqual(e3.budget_remaining, budget_before_stale)
        with self.assertRaises(StandInError) as ctx:
            e3.deliver_answer("w3", wakeup_key="wk-old", epoch=1, now_ms=500)
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)

    def test_stale_fencing_epoch_and_reserved_budget_fail_closed(self) -> None:
        # SleepHandoff: stale wait/outbox epoch blocks recovery even with current/None passed epoch.
        for delivery_state, wait_state, outcome in (
            ("not_sent", "armed", None),
            ("not_sent", "completed_answered", "answered"),
            ("maybe_sent", "armed", None),
        ):
            eng = WakeEngineStandIn()
            stale_wait = WakeState(
                wait_id="w-stale",
                cursor_floor=0,
                permission_revision=2,
                expires_at_ms=5000,
                fencing_epoch=1,
                state=wait_state,
                outcome=outcome,
                card_closed=wait_state != "armed",
            )
            eng.waits[stale_wait.wait_id] = stale_wait
            eng.record_outbox(stale_wait.wait_id, delivery_state=delivery_state)
            eng.fencing_epoch = 2
            for new_epoch in (2, None):
                with self.assertRaises(StandInError) as ctx:
                    eng.recover_outbox(
                        stale_wait.wait_id,
                        now_ms=200,
                        wakeup_key="wk-stale",
                        epoch=new_epoch,
                    )
                self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
                self.assertEqual(eng.outbox[stale_wait.wait_id]["delivery_state"], delivery_state)
                self.assertFalse(eng.outbox[stale_wait.wait_id]["dispatched"])
                self.assertEqual(stale_wait.wakeups_dispatched, 0)
                self.assertEqual(stale_wait.state, wait_state)

        # Stale outbox attempt_epoch is rejected even when wait and engine epochs are current.
        attempt_eng = WakeEngineStandIn()
        attempt_eng.fencing_epoch = 2
        attempt_wait = WakeState(
            wait_id="w-attempt",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=2,
            state="completed_answered",
            outcome="answered",
            card_closed=True,
        )
        attempt_eng.waits[attempt_wait.wait_id] = attempt_wait
        attempt_eng.outbox[attempt_wait.wait_id] = {
            "delivery_state": "not_sent",
            "recipient_dedup": False,
            "dedup_window_expires_at_ms": None,
            "reserved_budget": 100,
            "permission_revision": 2,
            "attempt_epoch": 1,
            "reconciled": False,
            "dispatched": False,
            "outcome": None,
        }
        with self.assertRaises(StandInError) as ctx:
            attempt_eng.recover_outbox(
                attempt_wait.wait_id,
                now_ms=200,
                wakeup_key="wk-attempt",
                epoch=2,
            )
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        self.assertNotEqual(attempt_eng.outbox[attempt_wait.wait_id]["delivery_state"], "acked")
        self.assertEqual(attempt_wait.wakeups_dispatched, 0)

        # Direct deliver_answer and trigger_timeout reject a stale wait even with current epoch.
        direct_eng = WakeEngineStandIn()
        direct_wait = WakeState(
            wait_id="w-direct",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=1000,
            fencing_epoch=1,
        )
        direct_eng.waits[direct_wait.wait_id] = direct_wait
        direct_eng.fencing_epoch = 2
        with self.assertRaises(StandInError) as ctx:
            direct_eng.deliver_answer("w-direct", wakeup_key="wk-direct", epoch=2, now_ms=200)
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        self.assertEqual(
            (direct_wait.state, direct_wait.wakeups_dispatched, direct_wait.seen_wakeup_keys),
            ("armed", 0, set()),
        )
        with self.assertRaises(StandInError) as ctx:
            direct_eng.trigger_timeout("w-direct", now_ms=1000, epoch=2)
        self.assertEqual(ctx.exception.code, ERR_FENCING_CONFLICT)
        self.assertEqual((direct_wait.state, direct_wait.wakeups_dispatched), ("armed", 0))

        # Safe separate recipient confirmation reconciliation still closes without a new turn.
        confirm_eng = WakeEngineStandIn()
        confirm_wait = WakeState(
            wait_id="w-confirm",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        confirm_eng.waits[confirm_wait.wait_id] = confirm_wait
        confirm_eng.record_outbox(confirm_wait.wait_id, delivery_state="maybe_sent", recipient_dedup=False)
        confirm_eng.fencing_epoch = 2
        self.assertEqual(
            confirm_eng.recover_outbox(
                confirm_wait.wait_id,
                now_ms=200,
                wakeup_key="wk-confirm",
                epoch=2,
                recipient_confirmed=True,
            ),
            "reconciled_confirmed",
        )
        self.assertEqual(confirm_eng.outbox[confirm_wait.wait_id]["delivery_state"], "acked")
        self.assertEqual(confirm_wait.state, "completed_answered")
        self.assertEqual(confirm_wait.outcome, "settled_after_confirmation")
        self.assertEqual(confirm_wait.wakeups_dispatched, 0)

        # Deliver_answer preserves reserve; run_llm_turn checks max(reserve, cost) and rejects
        # insufficient budget, invalid/negative tokens, and zero budget without spending.
        budget_eng = WakeEngineStandIn()
        budget_wait = WakeState(
            wait_id="w-budget",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        budget_eng.register_wait_and_check_existing(budget_wait)
        budget_eng.budget_remaining = 100
        self.assertEqual(
            budget_eng.deliver_answer(
                "w-budget",
                wakeup_key="wk-budget",
                epoch=1,
                now_ms=200,
                reserved_budget=100,
            ),
            "woken_answered",
        )
        self.assertEqual(budget_wait.reserved_budget, 100)
        budget_eng.budget_remaining = 50
        spend_before = (
            budget_eng.budget_remaining,
            budget_wait.llm_calls,
            budget_wait.input_tokens_triggered,
            budget_wait.output_tokens_triggered,
        )
        self.assertFalse(budget_eng.run_llm_turn("w-budget", input_tokens=10, output_tokens=5))
        self.assertEqual(
            (
                budget_eng.budget_remaining,
                budget_wait.llm_calls,
                budget_wait.input_tokens_triggered,
                budget_wait.output_tokens_triggered,
            ),
            spend_before,
        )
        budget_eng.budget_remaining = 1000
        for bad_in, bad_out in ((-1, 5), (10, -1), (True, 5), (10.0, 5)):
            self.assertFalse(
                budget_eng.run_llm_turn("w-budget", input_tokens=bad_in, output_tokens=bad_out)
            )
        self.assertEqual((budget_eng.budget_remaining, budget_wait.llm_calls), (1000, 0))
        budget_eng.budget_remaining = 0
        self.assertFalse(budget_eng.run_llm_turn("w-budget", input_tokens=0, output_tokens=0))
        self.assertEqual((budget_eng.budget_remaining, budget_wait.llm_calls), (0, 0))
        budget_eng.budget_remaining = 100
        self.assertTrue(budget_eng.run_llm_turn("w-budget", input_tokens=10, output_tokens=5))
        self.assertEqual(budget_eng.budget_remaining, 85)
        self.assertEqual(budget_wait.llm_calls, 1)

        # recover_outbox -> deliver_answer must not lose the outbox reserve.
        reserve_eng = WakeEngineStandIn()
        reserve_eng.budget_remaining = 100
        reserve_wait = WakeState(
            wait_id="w-reserve",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        reserve_eng.register_wait_and_check_existing(reserve_wait)
        reserve_eng.record_outbox("w-reserve", delivery_state="not_sent", reserved_budget=100)
        self.assertEqual(
            reserve_eng.recover_outbox("w-reserve", now_ms=200, wakeup_key="wk-reserve"),
            "woken_answered",
        )
        self.assertEqual(reserve_wait.reserved_budget, 100)
        reserve_eng.budget_remaining = 50
        self.assertFalse(reserve_eng.run_llm_turn("w-reserve", input_tokens=10, output_tokens=5))
        self.assertEqual((reserve_eng.budget_remaining, reserve_wait.llm_calls), (50, 0))

    def test_not_sent_recovery_after_closed_wakeup_reconciles_without_second_turn(self) -> None:
        eng = WakeEngineStandIn()
        wait = WakeState(
            wait_id="w-not-sent-ans",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        eng.register_wait_and_check_existing(wait)
        eng.record_outbox(wait.wait_id, delivery_state="not_sent")
        self.assertEqual(
            eng.deliver_answer(wait.wait_id, wakeup_key="wk-ns-a", epoch=1, now_ms=200),
            "woken_answered",
        )
        # Crash after deliver_answer committed the single wakeup and before the outbox marker.
        self.assertEqual(eng.outbox[wait.wait_id]["delivery_state"], "not_sent")
        self.assertFalse(eng.outbox[wait.wait_id]["dispatched"])
        self.assertEqual(wait.wakeups_dispatched, 1)

        # Pre-wake gate is still rechecked on recovery: revocation must not be bypassed.
        eng.permission_revision = 3
        self.assertEqual(
            eng.recover_outbox(wait.wait_id, now_ms=201, wakeup_key="wk-ns-a"),
            "revoked",
        )
        self.assertEqual(eng.outbox[wait.wait_id]["delivery_state"], "not_sent")
        self.assertFalse(eng.outbox[wait.wait_id]["dispatched"])
        budget_revoked = eng.budget_remaining
        self.assertFalse(eng.run_llm_turn(wait.wait_id, input_tokens=10, output_tokens=5, now_ms=202))
        self.assertEqual((wait.llm_calls, eng.budget_remaining), (0, budget_revoked))

        eng.permission_revision = 2
        self.assertEqual(
            eng.recover_outbox(wait.wait_id, now_ms=203, wakeup_key="wk-ns-a"),
            "recovered_answered",
        )
        self.assertEqual(eng.outbox[wait.wait_id]["delivery_state"], "acked")
        self.assertTrue(eng.outbox[wait.wait_id]["dispatched"])
        self.assertEqual(wait.wakeups_dispatched, 1)
        self.assertEqual(
            (wait.state, wait.outcome, wait.llm_calls),
            ("completed_answered", "answered", 0),
        )

        # Exactly one LLM turn is allowed for the answered outcome.
        budget_before_turn = eng.budget_remaining
        self.assertTrue(eng.run_llm_turn(wait.wait_id, input_tokens=300, output_tokens=120, now_ms=204))
        self.assertEqual(wait.llm_calls, 1)
        self.assertEqual(eng.budget_remaining, budget_before_turn - 420)
        self.assertFalse(eng.run_llm_turn(wait.wait_id, input_tokens=300, output_tokens=120, now_ms=205))
        self.assertEqual(wait.llm_calls, 1)

        # Restart replay: already_acked/duplicate suppression, no second wakeup or LLM turn.
        restart = WakeEngineStandIn()
        reloaded = WakeState(
            **{
                **wait.__dict__,
                "seen_wakeup_keys": set(wait.seen_wakeup_keys),
                "received_sources": set(wait.received_sources),
            }
        )
        restart.waits[reloaded.wait_id] = reloaded
        restart.outbox[reloaded.wait_id] = dict(eng.outbox[wait.wait_id])
        restart.budget_remaining = eng.budget_remaining
        self.assertEqual(
            restart.recover_outbox(reloaded.wait_id, now_ms=206, wakeup_key="wk-ns-a"),
            "already_acked",
        )
        self.assertEqual(
            restart.deliver_answer(reloaded.wait_id, wakeup_key="wk-ns-a", epoch=1, now_ms=207),
            "duplicate_suppressed",
        )
        self.assertEqual(reloaded.wakeups_dispatched, 1)
        budget_restart = restart.budget_remaining
        self.assertFalse(
            restart.run_llm_turn(reloaded.wait_id, input_tokens=10, output_tokens=5, now_ms=208)
        )
        self.assertEqual((reloaded.llm_calls, restart.budget_remaining), (1, budget_restart))

        # Timeout after the same pre-marker crash reconciles to acked and never starts an LLM turn.
        eng_to = WakeEngineStandIn()
        wait_to = WakeState(
            wait_id="w-not-sent-to",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=1000,
            fencing_epoch=1,
        )
        eng_to.register_wait_and_check_existing(wait_to)
        eng_to.record_outbox(wait_to.wait_id, delivery_state="not_sent")
        self.assertEqual(eng_to.trigger_timeout(wait_to.wait_id, now_ms=1000), "woken_timed_out")
        self.assertEqual(eng_to.outbox[wait_to.wait_id]["delivery_state"], "not_sent")
        self.assertFalse(eng_to.outbox[wait_to.wait_id]["dispatched"])
        self.assertEqual(wait_to.wakeups_dispatched, 1)
        self.assertEqual(
            eng_to.recover_outbox(wait_to.wait_id, now_ms=1001, wakeup_key="wk-ns-to"),
            "recovered_timed_out",
        )
        self.assertEqual(eng_to.outbox[wait_to.wait_id]["delivery_state"], "acked")
        self.assertTrue(eng_to.outbox[wait_to.wait_id]["dispatched"])
        self.assertEqual(wait_to.wakeups_dispatched, 1)
        budget_to = eng_to.budget_remaining
        self.assertFalse(eng_to.run_llm_turn(wait_to.wait_id, input_tokens=10, output_tokens=5, now_ms=1002))
        self.assertEqual((wait_to.llm_calls, eng_to.budget_remaining), (0, budget_to))

    def test_reregistration_expiry_and_timeout_do_not_trigger_second_turn_or_spend(self) -> None:
        # Re-registering a closed wait after restart never replaces its outcome/dedup.
        e = WakeEngineStandIn()
        w = WakeState(
            wait_id="w-rereg",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        e.register_wait_and_check_existing(w, now_ms=0)
        self.assertEqual(
            e.deliver_answer("w-rereg", wakeup_key="wk-1", epoch=1, now_ms=100),
            "woken_answered",
        )
        self.assertTrue(
            e.run_llm_turn("w-rereg", input_tokens=10, output_tokens=5, now_ms=200)
        )
        self.assertEqual((w.llm_calls, w.wakeups_dispatched), (1, 1))
        spend_after_first = (
            e.budget_remaining,
            w.llm_calls,
            w.input_tokens_triggered,
            w.output_tokens_triggered,
        )
        e.inbox.append(
            {
                "seq": 1,
                "wakeup_key": "wk-1",
                "ts_ms": 150,
                "permission_revision": 2,
            }
        )
        fresh = WakeState(
            wait_id="w-rereg",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        e.register_wait_and_check_existing(fresh, now_ms=300)
        self.assertIs(e.waits["w-rereg"], w)
        self.assertEqual(w.state, "completed_answered")
        self.assertEqual(w.wakeups_dispatched, 1)
        self.assertEqual(fresh.state, "armed")
        self.assertFalse(
            e.run_llm_turn("w-rereg", input_tokens=10, output_tokens=5, now_ms=400)
        )
        self.assertEqual(
            (
                e.budget_remaining,
                w.llm_calls,
                w.input_tokens_triggered,
                w.output_tokens_triggered,
            ),
            spend_after_first,
        )

        # Answered wait is now expired by the actual virtual clock: no LLM call or spend.
        e_exp = WakeEngineStandIn()
        w_exp = WakeState(
            wait_id="w-expired-answered",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=1000,
            fencing_epoch=1,
        )
        e_exp.register_wait_and_check_existing(w_exp, now_ms=0)
        self.assertEqual(
            e_exp.deliver_answer("w-expired-answered", wakeup_key="wk-ea", epoch=1, now_ms=200),
            "woken_answered",
        )
        budget_exp = e_exp.budget_remaining
        self.assertFalse(
            e_exp.run_llm_turn(
                "w-expired-answered",
                input_tokens=30,
                output_tokens=10,
                now_ms=1000,
            )
        )
        self.assertEqual(
            (w_exp.llm_calls, w_exp.input_tokens_triggered, w_exp.output_tokens_triggered),
            (0, 0, 0),
        )
        self.assertEqual(e_exp.budget_remaining, budget_exp)

        # Old inbox timestamp does not extend the wait when registration uses actual clock.
        e_old = WakeEngineStandIn()
        e_old.inbox.append(
            {
                "seq": 1,
                "wakeup_key": "wk-old-inbox",
                "ts_ms": 200,
                "permission_revision": 2,
                "topic": "reviews.completed",
            }
        )
        w_old = WakeState(
            wait_id="w-old-inbox",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=1000,
            fencing_epoch=1,
            topic="reviews.completed",
        )
        e_old.register_wait_and_check_existing(w_old, now_ms=1500)
        self.assertEqual(w_old.state, "completed_timed_out")
        budget_old = e_old.budget_remaining
        self.assertFalse(
            e_old.run_llm_turn("w-old-inbox", input_tokens=30, output_tokens=10, now_ms=1500)
        )
        self.assertEqual((w_old.llm_calls, w_old.input_tokens_triggered, w_old.output_tokens_triggered), (0, 0, 0))
        self.assertEqual(e_old.budget_remaining, budget_old)

        # A wait timeout itself closes the wait but never starts an LLM turn or spends tokens.
        e_to = WakeEngineStandIn()
        w_to = WakeState(
            wait_id="w-timeout",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=1000,
            fencing_epoch=1,
        )
        e_to.register_wait_and_check_existing(w_to, now_ms=0)
        self.assertEqual(e_to.trigger_timeout("w-timeout", now_ms=1000), "woken_timed_out")
        self.assertEqual(w_to.state, "completed_timed_out")
        budget_to = e_to.budget_remaining
        self.assertFalse(
            e_to.run_llm_turn("w-timeout", input_tokens=30, output_tokens=10, now_ms=1000)
        )
        self.assertEqual((w_to.llm_calls, w_to.input_tokens_triggered, w_to.output_tokens_triggered), (0, 0, 0))
        self.assertEqual(e_to.budget_remaining, budget_to)

    def test_dst_missed_schedule_anti_storm_version_bump_and_revocation(self) -> None:
        # Portable stdlib tzinfo: deterministic with PYTHONTZPATH="", python3 -S, and windows-latest.
        self.assertEqual(self.data["dst_cases"]["timezone"], "America/New_York")
        tz = _AmericaNewYorkTz()
        sf = self.data["dst_cases"]["spring_forward_nonexistent_local"]
        local_sf = datetime(sf["year"], sf["month"], sf["day"], sf["hour"], sf["minute"])
        naive_sf = local_sf.replace(tzinfo=tz)
        roundtrip_sf = naive_sf.astimezone(timezone.utc).astimezone(tz)
        self.assertNotEqual((roundtrip_sf.hour, roundtrip_sf.minute), (sf["hour"], sf["minute"]))
        self.assertEqual((roundtrip_sf.hour, roundtrip_sf.minute), (3, 30))
        self.assertEqual(roundtrip_sf.utcoffset(), _EDT)
        # Transition-hour boundaries around spring forward.
        self.assertEqual(datetime(2026, 3, 8, 1, 59, tzinfo=tz).utcoffset(), _EST)
        self.assertEqual(datetime(2026, 3, 8, 3, 0, tzinfo=tz).utcoffset(), _EDT)
        # DST policy evaluation: shift_to_next_valid vs skip.
        shifted_sf = _resolve_dst_occurrences(
            local_sf,
            tz=tz,
            dst_spring_forward_policy="shift_to_next_valid",
            dst_fall_back_policy="run_once_first_utc",
        )
        self.assertEqual(len(shifted_sf), 1)
        self.assertEqual(shifted_sf[0].astimezone(tz).replace(tzinfo=None), datetime(2026, 3, 8, 3, 30))
        self.assertEqual(
            _resolve_dst_occurrences(
                local_sf,
                tz=tz,
                dst_spring_forward_policy="skip",
                dst_fall_back_policy="run_once_first_utc",
            ),
            [],
        )

        fb = self.data["dst_cases"]["fall_back_ambiguous_local"]
        local_fb = datetime(fb["year"], fb["month"], fb["day"], fb["hour"], fb["minute"])
        fb_0 = local_fb.replace(tzinfo=tz, fold=0)
        fb_1 = local_fb.replace(tzinfo=tz, fold=1)
        self.assertNotEqual(fb_0.utcoffset(), fb_1.utcoffset())
        self.assertEqual(fb_0.utcoffset(), _EDT)
        self.assertEqual(fb_1.utcoffset(), _EST)
        self.assertEqual(datetime(2026, 11, 1, 0, 59, tzinfo=tz).utcoffset(), _EDT)
        self.assertEqual(datetime(2026, 11, 1, 2, 0, tzinfo=tz).utcoffset(), _EST)
        # Single scheduled_run_id uses fold=0 first UTC instant.
        self.assertLess(fb_0.astimezone(timezone.utc), fb_1.astimezone(timezone.utc))
        fb_runs = _resolve_dst_occurrences(
            local_fb,
            tz=tz,
            dst_spring_forward_policy="shift_to_next_valid",
            dst_fall_back_policy="run_once_first_utc",
        )
        self.assertEqual(fb_runs, [fb_0.astimezone(timezone.utc)])
        self.assertEqual(fb_runs[0].astimezone(tz).fold, 0)
        self.assertEqual(
            _resolve_dst_occurrences(
                local_fb,
                tz=tz,
                dst_spring_forward_policy="shift_to_next_valid",
                dst_fall_back_policy="skip",
            ),
            [],
        )

        missed = [1_000, 2_000, 3_601_000, 5_000_000, 6_000_000, 7_000_000]
        latest = _evaluate_schedule_catchup(
            missed,
            now_ms=6_100_000,
            catchup_window_ms=3_600_000,
            miss_policy="run_latest_only",
            overlap_active=False,
            overlap_policy="skip",
            registered_version=1,
            current_version=1,
            revoked=False,
            max_catchup_runs=3,
        )
        self.assertEqual(latest["runs"], [6_000_000])
        self.assertEqual(latest["dropped_outside_window"], 2)
        self.assertEqual(latest["dropped_future"], 1)

        bounded = _evaluate_schedule_catchup(
            missed,
            now_ms=6_100_000,
            catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup",
            overlap_active=False,
            overlap_policy="skip",
            registered_version=1,
            current_version=1,
            revoked=False,
            max_catchup_runs=2,
        )
        self.assertEqual(bounded["runs"], [5_000_000, 6_000_000])
        self.assertEqual(bounded["dropped_over_cap"], 1)
        self.assertEqual(bounded["dropped_future"], 1)

        revoked = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=False, overlap_policy="skip",
            registered_version=1, current_version=1, revoked=True,
        )
        self.assertEqual(revoked["runs"], [])
        self.assertEqual(revoked["reason"], "revoked")

        stale_ver = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=False, overlap_policy="skip",
            registered_version=1, current_version=2, revoked=False,
        )
        self.assertEqual(stale_ver["runs"], [])
        self.assertEqual(stale_ver["reason"], "stale_schedule_version")

        overlap = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=True, overlap_policy="skip",
            registered_version=1, current_version=1, revoked=False,
        )
        self.assertEqual(overlap["runs"], [])
        self.assertEqual(overlap["reason"], "overlap_skipped")

        buf_one = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=True, overlap_policy="buffer_one",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=3,
        )
        self.assertEqual(buf_one["runs"], [6_000_000])
        self.assertEqual(buf_one["reason"], "overlap_buffered_one")

        buf_all = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=True, overlap_policy="buffer_all",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=2,
        )
        self.assertEqual(buf_all["runs"], [5_000_000, 6_000_000])
        self.assertEqual(buf_all["reason"], "overlap_buffered_all")

        cancel_other = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=True, overlap_policy="cancel_other",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=3,
        )
        self.assertEqual(cancel_other["runs"], [6_000_000])
        self.assertTrue(cancel_other["cancelled_active"])
        terminate_other = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=True, overlap_policy="terminate_other",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=3,
        )
        self.assertEqual(terminate_other["runs"], [6_000_000])
        self.assertTrue(terminate_other["cancelled_active"])

        deduped = _evaluate_schedule_catchup(
            [5_000_000, 5_000_000, 6_000_000], now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=False, overlap_policy="skip",
            registered_version=1, current_version=1, revoked=False,
            seen_run_ids={("sched-1", 1, 6_000_000)},
            max_catchup_runs=3,
        )
        self.assertEqual(deduped["runs"], [5_000_000])
        self.assertEqual(deduped["dropped_duplicate"], 2)

        skip_policy = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="skip", overlap_active=True, overlap_policy="cancel_other",
            registered_version=1, current_version=1, revoked=False,
        )
        self.assertEqual(skip_policy["runs"], [])
        self.assertFalse(skip_policy["cancelled_active"])
        self.assertEqual(skip_policy["dropped_outside_window"], 2)
        self.assertEqual(skip_policy["dropped_future"], 1)
        zero_cap = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=True, overlap_policy="cancel_other",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=0,
        )
        self.assertEqual(zero_cap["runs"], [])
        self.assertFalse(zero_cap["cancelled_active"])
        self.assertEqual(zero_cap["dropped_over_cap"], 3)
        latest_zero_cap = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="run_latest_only", overlap_active=True, overlap_policy="cancel_other",
            registered_version=1, current_version=1, revoked=False, max_catchup_runs=0,
        )
        self.assertEqual(latest_zero_cap["runs"], [])
        self.assertFalse(latest_zero_cap["cancelled_active"])
        self.assertEqual(latest_zero_cap["dropped_over_cap"], 3)
        self.assertEqual(latest_zero_cap["reason"], "capped_zero")
        for ov_active, ov_pol in ((False, "skip"), (True, "cancel_other")):
            bad_miss = _evaluate_schedule_catchup(
                missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
                miss_policy="unknown_miss_policy", overlap_active=ov_active, overlap_policy=ov_pol,
                registered_version=1, current_version=1, revoked=False,
            )
            self.assertEqual(bad_miss["runs"], [])
            self.assertFalse(bad_miss["cancelled_active"])
            self.assertEqual(bad_miss["reason"], "invalid_miss_policy")

        allow_capped = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=True, overlap_policy="allow_all",
            registered_version=1, current_version=1, revoked=False,
            max_catchup_runs=3, active_runs=1, max_concurrent_runs=2,
        )
        self.assertEqual(allow_capped["runs"], [6_000_000])
        self.assertEqual(allow_capped["dropped_over_cap"], 2)
        allow_full = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=True, overlap_policy="allow_all",
            registered_version=1, current_version=1, revoked=False,
            max_catchup_runs=3, active_runs=2, max_concurrent_runs=2,
        )
        self.assertEqual(allow_full["runs"], [])
        self.assertEqual(allow_full["reason"], "overlap_concurrency_limit")

        # Fail-closed defaults: omitted max_catchup_runs=0 and max_concurrent_runs=1.
        default_capped = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=False, overlap_policy="skip",
            registered_version=1, current_version=1, revoked=False,
        )
        self.assertEqual(default_capped["runs"], [])
        default_concurrency = _evaluate_schedule_catchup(
            missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
            miss_policy="bounded_catchup", overlap_active=True, overlap_policy="allow_all",
            registered_version=1, current_version=1, revoked=False,
            max_catchup_runs=3, active_runs=1,
        )
        self.assertEqual(default_concurrency["runs"], [])
        self.assertEqual(default_concurrency["reason"], "overlap_concurrency_limit")

        # Unknown overlap_policy always fails closed before any run, even when overlap is inactive.
        for ov_active in (False, True):
            bad_overlap = _evaluate_schedule_catchup(
                missed, now_ms=6_100_000, catchup_window_ms=3_600_000,
                miss_policy="run_latest_only", overlap_active=ov_active,
                overlap_policy="unknown_overlap_policy",
                registered_version=1, current_version=1, revoked=False,
                max_catchup_runs=3, max_concurrent_runs=2,
            )
            self.assertEqual(bad_overlap["runs"], [])
            self.assertEqual(bad_overlap["reason"], "invalid_overlap_policy")

        # Every TriggerSpec wait definition uses tagged TriggerKind, max_budget, and bounded lifetime.
        cm = self.data["connector_manifest"]
        self.assertLessEqual(int(cm["daily_token_subquota"]), self.data["contract_baseline"]["connector_max_daily_tokens"])
        self.assertNotIn("connector_daily_subquota", self.data["wait_definitions"]["event_subscription"])
        expected_kind_fields = {
            "one_shot_wait": ("local_event", "topic"),
            "event_subscription": ("file_watch", "path_glob"),
            "cron_schedule": ("cron", "expression"),
        }
        self.assertFalse(self.data["cursor_floor_is_wire"])
        self.assertEqual(self.data["internal_server_only_fields"], ["cursor_floor"])
        for name, spec in self.data["wait_definitions"].items():
            budget = spec["max_budget"]
            for key in ("max_usd_micros", "max_tokens", "max_wall_time_ms", "max_steps"):
                self.assertGreater(int(budget[key]), 0, f"{name}.max_budget.{key}")
            kind_tag, kind_field = expected_kind_fields[name]
            self.assertIsInstance(spec["kind"], dict, f"{name}.kind must match tagged TriggerKind")
            self.assertEqual(spec["kind"]["kind"], kind_tag)
            self.assertIn(kind_field, spec["kind"])
            lifetime = _require_wait_lifetime(spec)
            self.assertGreater(lifetime, 0, f"{name} must specify an explicit lifetime or profile_max_wait_ms ceiling")
            trusted_fields = spec["trusted_server_fields"]
            for field in ("owner_user_id", "profile_id", "payer_subject_id", "permission_revision"):
                self.assertIn(field, trusted_fields)
                self.assertIn(field, spec)
            if name == "cron_schedule":
                self.assertIn("schedule_version", trusted_fields)

        # Missing profile_max_wait_ms without deadline/end must fail closed, never wait unbounded.
        ceiling_policy = self.data["wait_ceiling_policy"]
        self.assertTrue(ceiling_policy["reject_unbounded_wait"])
        self.assertEqual(ceiling_policy["missing_ceiling_error"], ERR_POLICY_DENIED)
        self.assertEqual(ceiling_policy["missing_ceiling_reason"], "missing_wait_ceiling")
        negative_wait = self.data["wait_ceiling_negative_example"]
        self.assertEqual(negative_wait["expected_error"], ERR_POLICY_DENIED)
        self.assertEqual(negative_wait["expected_reason"], "missing_wait_ceiling")
        with self.assertRaises(StandInError) as ctx:
            _require_wait_lifetime(negative_wait["definition"])
        self.assertEqual(ctx.exception.code, ERR_POLICY_DENIED)
        self.assertEqual(ctx.exception.message, "missing_wait_ceiling")

        # Anti-storm: 50 queued events coalesce into 1 bounded digest with coalesced_count == 50.
        max_batch = self.data["wait_definitions"]["event_subscription"]["max_batch"]
        burst = [f"ev-{i}" for i in range(50)]
        digest = _coalesce_burst(burst, max_batch=max_batch)
        self.assertEqual(digest["emitted_notifications"], 1)
        self.assertEqual(len(digest["included_events"]), 20)  # type: ignore[arg-type]
        self.assertEqual(digest["coalesced_count"], 50)
        self.assertEqual(digest["overflow_count"], 30)
        self.assertEqual(_coalesce_burst([], max_batch=max_batch)["emitted_notifications"], 0)
        self.assertFalse(self.data["wait_definitions"]["one_shot_wait"]["counts_toward_wall_time"])

    def test_kv_cache_usage_deepseek_300_700_otel_and_rollup(self) -> None:
        cases = self.data["kv_cache_usage_cases"]

        ds_case = cases["deepseek_stream_300_700"]
        # Ensure message_start and message_delta remain distinct so misreading start fails test.
        self.assertNotEqual(ds_case["message_start_usage"], ds_case["message_delta_usage"])
        ds = _parse_kv_usage(ds_case)
        self.assertEqual(ds["effective_ttl"], "unknown")
        self.assertEqual(ds["total_input"], 1000)
        self.assertAlmostEqual(float(ds["cache_read_ratio"]), 0.70, places=6)

        ds_missing_input = _parse_kv_usage(
            {
                "provider": "deepseek_anthropic_messages",
                "message_delta_usage": {"input_tokens": None, "cache_read_input_tokens": 700, "cache_creation_input_tokens": 0},
            }
        )
        self.assertIsNone(ds_missing_input["total_input"])
        self.assertIsNone(ds_missing_input["cache_read_ratio"])
        ds_missing_create = _parse_kv_usage(
            {
                "provider": "deepseek_anthropic_messages",
                "message_delta_usage": {"input_tokens": 300, "cache_read_input_tokens": 700, "cache_creation_input_tokens": None},
            }
        )
        self.assertIsNone(ds_missing_create["total_input"])
        self.assertIsNone(ds_missing_create["cache_read_ratio"])

        ds_missing = _parse_kv_usage(cases["deepseek_missing_cache_counter"])
        self.assertIsNone(ds_missing["total_input"])
        self.assertIsNone(ds_missing["cache_read_ratio"])
        self.assertEqual(ds_missing["effective_ttl"], "unknown")

        cl_ok = _parse_kv_usage(cases["claude_1h_then_5m_warm"])
        self.assertTrue(cl_ok["ordering_valid"])
        self.assertEqual(cl_ok["breakpoint_ttls"], ["1h", "5m"])
        self.assertEqual(cl_ok["prefix_ttl"], "1h")
        self.assertEqual(cl_ok["tail_ttl"], "5m")
        self.assertEqual(cl_ok["total_input"], 2520)
        self.assertAlmostEqual(float(cl_ok["cache_read_ratio"]), 2400 / 2520, places=6)

        cold = _parse_kv_usage(cases["claude_cold_start_1h_write"])
        self.assertTrue(cold["ordering_valid"])
        self.assertEqual(cold["total_input"], 1500)
        self.assertAlmostEqual(float(cold["cache_read_ratio"]), 0.0, places=6)
        self.assertGreater(cases["claude_cold_start_1h_write"]["usage"]["cache_creation_input_tokens"], 0)

        zero_den = _parse_kv_usage(cases["claude_zero_denominator"])
        self.assertEqual(zero_den["total_input"], 0)
        self.assertIsNone(zero_den["cache_read_ratio"])
        ds_zero_den = _parse_kv_usage(cases["deepseek_zero_denominator"])
        self.assertEqual(ds_zero_den["total_input"], 0)
        self.assertIsNone(ds_zero_den["cache_read_ratio"])
        self.assertEqual(ds_zero_den["effective_ttl"], "unknown")

        cl_bad = _parse_kv_usage(cases["claude_5m_before_1h_invalid"])
        self.assertFalse(cl_bad["ordering_valid"])
        self.assertFalse(_parse_kv_usage({"provider": "claude_api", "breakpoints_ttl": ["1h", "5m", "1h"]})["ordering_valid"])
        self.assertFalse(_parse_kv_usage({"provider": "claude_api", "breakpoints_ttl": ["5m", "5m", "1h"]})["ordering_valid"])
        self.assertFalse(_parse_kv_usage({"provider": "claude_api", "breakpoints_ttl": []})["ordering_valid"])
        self.assertFalse(_parse_kv_usage({"provider": "claude_api", "breakpoints_ttl": ["1h", "1h", "5m", "5m", "5m"]})["ordering_valid"])
        for bad_tok in (-1, True):
            ds_bad_tok = _parse_kv_usage(
                {
                    "provider": "deepseek_anthropic_messages",
                    "message_delta_usage": {"input_tokens": bad_tok, "cache_read_input_tokens": 700, "cache_creation_input_tokens": 0},
                }
            )
            self.assertIsNone(ds_bad_tok["total_input"])
            self.assertIsNone(ds_bad_tok["cache_read_ratio"])

        local = _parse_kv_usage(cases["local_mlx_missing_counter"])
        self.assertEqual(local["effective_ttl"], "unknown")
        self.assertIsNone(local["cache_read_ratio"])

        # Prefix reuse after revocation keeps only authorized segments (KV TTL never extends access).
        segments = [
            {"id": "sys-bp1", "authorized": True},
            {"id": "shared-doc", "authorized": False},
            {"id": "tail-after-revoked", "authorized": True},
        ]
        reusable_prefix = []
        for seg in segments:
            if not seg["authorized"]:
                break
            reusable_prefix.append(seg["id"])
        self.assertEqual(reusable_prefix, ["sys-bp1"])

        # OtelRecordV1 hygiene (cached_tokens > input_tokens allowed; zero gen_ai.*).
        sample = self.data["otel_sanitized_sample"]
        self.assertTrue(_validate_otel_v1(sample))
        self.assertIn("guanxi.v1.run_id", sample["attributes"])
        self.assertIn("guanxi.v1.cache_write_tokens", sample["attributes"])
        self.assertAlmostEqual(float(_otel_cache_read_ratio(sample)), 0.70, places=6)
        cold_otel = {
            **sample,
            "input_tokens": 500,
            "cached_tokens": 0,
            "attributes": {**sample["attributes"], "guanxi.v1.cache_write_tokens": "1000"},
        }
        self.assertEqual(_otel_cache_read_ratio(cold_otel), 0.0)
        zero_otel = {
            **sample,
            "input_tokens": 0,
            "cached_tokens": 0,
            "attributes": {**sample["attributes"], "guanxi.v1.cache_write_tokens": "0"},
        }
        self.assertIsNone(_otel_cache_read_ratio(zero_otel))
        incomplete = {
            **sample,
            "cached_tokens": 0,
            "attributes": {**sample["attributes"], "guanxi.v1.usage_complete": "false"},
        }
        self.assertIsNone(_otel_cache_read_ratio(incomplete))
        missing_complete = {
            **sample,
            "attributes": {k: v for k, v in sample["attributes"].items() if k != "guanxi.v1.usage_complete"},
        }
        self.assertIsNone(_otel_cache_read_ratio(missing_complete))
        missing_cache_write = {
            **sample,
            "attributes": {k: v for k, v in sample["attributes"].items() if k != "guanxi.v1.cache_write_tokens"},
        }
        self.assertIsNone(_otel_cache_read_ratio(missing_cache_write))
        for bad_write in ("not-a-number", "-5", True, 0.5, "0.5", "1_0"):
            self.assertIsNone(
                _otel_cache_read_ratio(
                    {**sample, "attributes": {**sample["attributes"], "guanxi.v1.cache_write_tokens": bad_write}}
                )
            )
        self.assertIsNone(_otel_cache_read_ratio({**sample, "input_tokens": -1}))
        self.assertIsNone(_otel_cache_read_ratio({**sample, "input_tokens": 300.9}))
        self.assertIsNone(_otel_cache_read_ratio({**sample, "cached_tokens": 700.5}))
        bad_otel = {**sample, "attributes": {**sample["attributes"], "gen_ai.system": "x"}}
        self.assertFalse(_validate_otel_v1(bad_otel))
        for ctrl in ("\x7f", "\x85", "\x9f"):
            self.assertFalse(_validate_otel_v1({**sample, "event_name": f"guanxi.v1.a{ctrl}b"}))

        # Rollup deduplicates repeated usage_event_id, splits direct vs subtree, and excludes unrelated tasks.
        rollup = self.data["rollup_sample"]
        events_with_unrelated = [
            *rollup["events"],
            {
                "usage_event_id": "ue-unrelated",
                "task_id": "task-unrelated-01",
                "parent_task_id": None,
                "input_tokens_total": 9999,
                "output_tokens": 500,
                "cost_usd_micros": 999,
            },
        ]
        parent_id = rollup["parent_task_id"]
        in_subtree = {parent_id}
        changed = True
        while changed:
            changed = False
            for ev in events_with_unrelated:
                if ev["parent_task_id"] in in_subtree and ev["task_id"] not in in_subtree:
                    in_subtree.add(ev["task_id"])
                    changed = True
        seen: set[str] = set()
        direct = 0
        subtree = 0
        cost = 0
        for ev in events_with_unrelated:
            if ev["task_id"] not in in_subtree:
                continue
            if ev["usage_event_id"] in seen:
                continue
            seen.add(ev["usage_event_id"])
            if ev["task_id"] == parent_id:
                direct += int(ev["input_tokens_total"])
            subtree += int(ev["input_tokens_total"])
            cost += int(ev["cost_usd_micros"])
        self.assertEqual(direct, rollup["expected_parent_direct_input"])
        self.assertEqual(subtree, rollup["expected_parent_subtree_input"])
        self.assertEqual(cost, rollup["expected_parent_subtree_cost_micros"])

        rollup_unknown = self.data["rollup_unknown_sample"]
        unknown_totals = _rollup_task_usage(rollup_unknown["events"], rollup_unknown["parent_task_id"])
        self.assertEqual(unknown_totals["parent_direct_input"], rollup_unknown["expected_parent_direct_input"])
        self.assertIsNone(unknown_totals["parent_subtree_input"])
        self.assertEqual(
            unknown_totals["parent_direct_cost_micros"],
            rollup_unknown["expected_parent_direct_cost_micros"],
        )
        self.assertIsNone(unknown_totals["parent_subtree_cost_micros"])
        self.assertEqual(unknown_totals["parent_subtree_input"], rollup_unknown["expected_parent_subtree_input"])
        self.assertEqual(
            unknown_totals["parent_subtree_cost_micros"],
            rollup_unknown["expected_parent_subtree_cost_micros"],
        )
        missing_complete_rollup = _rollup_task_usage(
            [
                {
                    "usage_event_id": "ue-missing-complete",
                    "task_id": "task-parent-missing",
                    "parent_task_id": None,
                    "input_tokens_total": 100,
                    "output_tokens": 10,
                    "cost_usd_micros": 5,
                }
            ],
            "task-parent-missing",
        )
        self.assertIsNone(missing_complete_rollup["parent_direct_input"])
        self.assertIsNone(missing_complete_rollup["parent_subtree_input"])

        # Wire OTel attributes carry usage_complete as string "true"/"false"; rollup uses
        # normalized bool. Conversion must not treat truthy "false" as true.
        for wire_value, normalized in (
            ("true", True),
            (True, True),
            ("false", False),
            ("False", False),
            ("1", False),
            ("", False),
            (None, False),
            (1, False),
        ):
            self.assertIs(_normalize_usage_complete(wire_value), normalized)
        wire_false_rollup = {**rollup["events"][0], "usage_complete": "false"}
        wire_false_totals = _rollup_task_usage([wire_false_rollup], parent_id)
        self.assertIsNone(wire_false_totals["parent_direct_input"])
        self.assertIsNone(wire_false_totals["parent_subtree_input"])
        wire_true_rollup = {**rollup["events"][0], "usage_complete": "true"}
        self.assertEqual(
            _rollup_task_usage([wire_true_rollup], parent_id)["parent_direct_input"],
            rollup["expected_parent_direct_input"],
        )

    def test_governor_park_retains_reserved_budget_and_restores_only_saved_event(self) -> None:
        contract = self.data["governor_park_recovery_contract"]
        self.assertTrue(contract["retains_reserved_budget_while_parked"])
        self.assertTrue(contract["restores_only_saved_parked_event"])
        self.assertTrue(contract["rejects_missing_parked_event"])
        self.assertTrue(contract["rejects_wakeup_key_or_payload_mismatch"])
        self.assertTrue(contract["rejects_pause_epoch_mismatch"])
        self.assertTrue(contract["suppresses_duplicate_after_resume"])
        self.assertEqual(contract["invalid_reserved_budget_error"], ERR_INVALID_PARAMS)

        # (3) Exact repro: governor_paused=True, pause_epoch=7, deliver_answer(reserved_budget=100)
        # must retain reserved_budget=100 while parked and fail resume when budget drops to 50.
        eng = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        wait = WakeState(
            wait_id="w-park-res",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        eng.register_wait_and_check_existing(wait)

        # Invalid reserved_budget fails closed without parking or mutating state on both entry points.
        for bad_reserve in (-1, True, 1.5):
            for entry_name, fn in (
                (
                    "deliver_answer",
                    lambda r=bad_reserve: eng.deliver_answer(
                        "w-park-res",
                        wakeup_key="wk-bad-res",
                        epoch=1,
                        now_ms=250,
                        reserved_budget=r,  # type: ignore[arg-type]
                    ),
                ),
                (
                    "trigger_timeout",
                    lambda r=bad_reserve: eng.trigger_timeout(
                        "w-park-res",
                        now_ms=5500,
                        reserved_budget=r,  # type: ignore[arg-type]
                    ),
                ),
            ):
                with self.subTest(entry=entry_name, bad_reserve=bad_reserve):
                    with self.assertRaises(StandInError) as ctx:
                        fn()
                    self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)
        self.assertFalse(wait.parked_by_governor)
        self.assertIsNone(wait.parked_event)
        self.assertEqual(wait.reserved_budget, 0)

        # Parameterized park/repeat/reserve-preservation checks across active filtered deliver_answer,
        # expired deliver_answer (delegates to trigger_timeout with event_kind="answer"), direct
        # trigger_timeout (with/without explicit wakeup_key and outbox), and recover_outbox(not_sent)
        # on expired armed and post-CAS closed waits.
        for (
            case_name,
            init_state,
            expires_at_ms,
            park_now_ms,
            entry_kind,
            explicit_key,
            expected_key,
            expected_kind,
            use_outbox,
            with_filter,
            expected_resume,
        ) in (
            ("deliver_active_filtered", "armed", 5000, 300, "deliver", True, "wk-park-case", "answer", False, True, "woken_answered"),
            ("deliver_expired", "armed", 500, 600, "deliver", True, "wk-park-case", "answer", False, False, "woken_timed_out"),
            ("timeout_expired_filtered", "armed", 500, 600, "timeout", False, "timeout:w-park-case", "timeout", False, True, "woken_timed_out"),
            ("timeout_explicit_key_outbox_filtered", "armed", 500, 600, "timeout", True, "wk-to-exp", "timeout", True, True, "woken_timed_out"),
            ("outbox_not_sent_expired", "armed", 500, 600, "outbox", True, "wk-park-case", "answer", True, False, "woken_timed_out"),
            ("outbox_not_sent_closed", "completed_answered", 5000, 200, "outbox", True, "wk-ob-closed", "answer", True, False, "recovered_answered"),
        ):
            for resume_budget, want_budget_fail in ((50, True), (100, False)):
                with self.subTest(case=case_name, resume_budget=resume_budget):
                    ep = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
                    wp = WakeState(
                        wait_id="w-park-case",
                        cursor_floor=0,
                        permission_revision=2,
                        expires_at_ms=expires_at_ms,
                        fencing_epoch=1,
                        state=init_state,
                        outcome="answered" if init_state == "completed_answered" else None,
                        card_closed=init_state != "armed",
                        topic="reviews.completed" if with_filter else None,
                        expected_sources=("review-1",) if with_filter else (),
                    )
                    ep.register_wait_and_check_existing(wp)
                    if use_outbox:
                        ep.record_outbox(wp.wait_id, delivery_state="not_sent", reserved_budget=100)
                    src = "review-1" if (with_filter and entry_kind == "deliver") else None
                    top = "reviews.completed" if (with_filter and entry_kind == "deliver") else None

                    def invoke(
                        e: WakeEngineStandIn = ep,
                        *,
                        key: str,
                        now_ms: int,
                        reserve: int,
                        mode: str = entry_kind,
                        pass_key: bool = explicit_key,
                        s: str | None = src,
                        t: str | None = top,
                    ) -> str:
                        if mode == "timeout":
                            kw = {"wakeup_key": key} if pass_key else {}
                            return e.trigger_timeout("w-park-case", now_ms=now_ms, reserved_budget=reserve, **kw)  # type: ignore[arg-type]
                        if mode == "outbox":
                            return e.recover_outbox("w-park-case", now_ms=now_ms, wakeup_key=key)
                        return e.deliver_answer(
                            "w-park-case",
                            wakeup_key=key,
                            epoch=1,
                            now_ms=now_ms,
                            source_id=s,
                            topic=t,
                            reserved_budget=reserve,
                        )

                    self.assertEqual(invoke(key=expected_key, now_ms=park_now_ms, reserve=100), "parked_by_governor")
                    self.assertEqual(wp.reserved_budget, 100)
                    self.assertTrue(wp.parked_by_governor)
                    self.assertIsNotNone(wp.parked_event)
                    self.assertEqual(wp.parked_event["wakeup_key"], expected_key)  # type: ignore[index]
                    self.assertEqual(wp.parked_event["event_kind"], expected_kind)  # type: ignore[index]
                    self.assertEqual(wp.parked_event["reserved_budget"], 100)  # type: ignore[index]

                    # Idempotent repeat with identical payload stays parked and preserves reserve.
                    self.assertEqual(invoke(key=expected_key, now_ms=park_now_ms + 10, reserve=100), "parked_by_governor")
                    if entry_kind == "timeout":
                        self.assertEqual(
                            ep.trigger_timeout("w-park-case", now_ms=park_now_ms + 15, reserved_budget=100, wakeup_key=expected_key),
                            "parked_by_governor",
                        )
                    self.assertEqual(wp.reserved_budget, 100)

                    # Same wakeup_key with changed reserve conflicts (-32008) without clearing pause/reserve.
                    if entry_kind != "outbox":
                        for bad_rep_reserve in (0, 200):
                            with self.assertRaises(StandInError) as ctx:
                                invoke(key=expected_key, now_ms=park_now_ms + 20, reserve=bad_rep_reserve)
                            self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
                            self.assertTrue(ep.governor_paused)
                            self.assertEqual(wp.reserved_budget, 100)

                    # Different wakeup_key does not overwrite saved event or held reserve.
                    self.assertEqual(
                        ep.deliver_answer(
                            "w-park-case",
                            wakeup_key="wk-other",
                            epoch=1,
                            now_ms=park_now_ms + 30,
                            reserved_budget=10,
                            source_id="review-1" if with_filter else None,
                            topic="reviews.completed" if with_filter else None,
                        ),
                        "parked_by_governor" if init_state == "armed" else "already_closed",
                    )
                    self.assertEqual(wp.parked_event["wakeup_key"], expected_key)  # type: ignore[index]
                    self.assertEqual(wp.reserved_budget, 100)

                    # Cross-kind replay with the same wakeup_key conflicts without mutating state.
                    if entry_kind != "outbox" and park_now_ms >= expires_at_ms:
                        with self.assertRaises(StandInError) as ctx:
                            if expected_kind == "answer":
                                ep.trigger_timeout("w-park-case", now_ms=park_now_ms + 35, reserved_budget=100, wakeup_key=expected_key)
                            else:
                                ep.deliver_answer(
                                    "w-park-case",
                                    wakeup_key=expected_key,
                                    epoch=1,
                                    now_ms=park_now_ms + 35,
                                    reserved_budget=100,
                                    source_id="review-1" if with_filter else None,
                                    topic="reviews.completed" if with_filter else None,
                                )
                        self.assertEqual(ctx.exception.code, ERR_IDEMPOTENCY_CONFLICT)
                        self.assertEqual(wp.reserved_budget, 100)

                    # Wrong pause_epoch, mismatched wakeup_key, or tampered fields fail closed.
                    bad_resumes: list[tuple[int, dict[str, object]]] = [
                        (ERR_FENCING_CONFLICT, dict(expected_pause_epoch=6, wakeup_key=expected_key)),
                        (ERR_IDEMPOTENCY_CONFLICT, dict(expected_pause_epoch=7, wakeup_key="wk-other")),
                    ]
                    if case_name == "deliver_active_filtered":
                        bad_resumes.extend(
                            [
                                (ERR_IDEMPOTENCY_CONFLICT, dict(expected_pause_epoch=7, wakeup_key=expected_key, source_id="review-2")),
                                (ERR_IDEMPOTENCY_CONFLICT, dict(expected_pause_epoch=7, wakeup_key=expected_key, topic="other.topic")),
                                (ERR_IDEMPOTENCY_CONFLICT, dict(expected_pause_epoch=7, wakeup_key=expected_key, filter_match=False)),
                            ]
                        )
                    for err_code, rkw in bad_resumes:
                        with self.assertRaises(StandInError) as ctx:
                            ep.resume_parked("w-park-case", now_ms=700, **rkw)  # type: ignore[arg-type]
                        self.assertEqual(ctx.exception.code, err_code)
                        self.assertTrue(ep.governor_paused)
                        self.assertIsNotNone(wp.parked_event)
                        self.assertEqual(wp.reserved_budget, 100)

                    ep.budget_remaining = resume_budget
                    res = ep.resume_parked("w-park-case", expected_pause_epoch=7, now_ms=700, wakeup_key=expected_key)
                    self.assertFalse(ep.governor_paused)
                    self.assertEqual(wp.reserved_budget, 100)
                    if want_budget_fail:
                        self.assertEqual(res, "budget_exhausted")
                        self.assertEqual(wp.wakeups_dispatched, 0)
                        self.assertEqual(wp.state, "cancelled" if init_state == "armed" else init_state)
                        self.assertFalse(ep.run_llm_turn("w-park-case", input_tokens=10, output_tokens=5, now_ms=700))
                        self.assertEqual(ep.budget_remaining, 50)
                        if use_outbox:
                            self.assertEqual(ep.outbox["w-park-case"]["delivery_state"], "not_sent")
                        self.assertEqual(
                            ep.resume_parked("w-park-case", expected_pause_epoch=7, now_ms=701, wakeup_key=expected_key),
                            "already_closed",
                        )
                    else:
                        self.assertEqual(res, expected_resume)
                        self.assertEqual(wp.wakeups_dispatched, 1)
                        self.assertEqual(
                            ep.resume_parked("w-park-case", expected_pause_epoch=7, now_ms=701, wakeup_key=expected_key),
                            "duplicate_suppressed",
                        )
                        if use_outbox:
                            self.assertEqual(ep.outbox["w-park-case"]["delivery_state"], "acked")
                            self.assertEqual(ep.recover_outbox("w-park-case", now_ms=701, wakeup_key=expected_key), "already_acked")
                        if expected_resume == "woken_timed_out":
                            self.assertEqual((wp.state, wp.outcome), ("completed_timed_out", "timed_out"))
                            if use_outbox:
                                self.assertEqual(ep.outbox["w-park-case"]["outcome"], "timed_out")
                            self.assertFalse(ep.run_llm_turn("w-park-case", input_tokens=10, output_tokens=5, now_ms=700))
                            self.assertEqual(ep.budget_remaining, 100)
                        else:
                            self.assertTrue(ep.run_llm_turn("w-park-case", input_tokens=10, output_tokens=5, now_ms=702))
                            self.assertEqual(ep.budget_remaining, 85)
                            self.assertEqual(wp.llm_calls, 1)

        # Timeout + outbox edge cases: stale outbox rev, outbox reserve > parked reserve,
        # maybe_sent (never auto-acked/woken_timed_out), and re-park across pause epochs after not_expired.
        eng_to_rev = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        w_to_rev = WakeState(wait_id="w-to-ob-rev", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1, topic="reviews.completed", expected_sources=("review-1",))
        eng_to_rev.register_wait_and_check_existing(w_to_rev)
        eng_to_rev.record_outbox("w-to-ob-rev", delivery_state="not_sent", reserved_budget=100, permission_revision=1)
        self.assertEqual(eng_to_rev.trigger_timeout("w-to-ob-rev", now_ms=600, reserved_budget=100), "parked_by_governor")
        self.assertEqual(eng_to_rev.resume_parked("w-to-ob-rev", expected_pause_epoch=7, now_ms=700, wakeup_key="timeout:w-to-ob-rev"), "revoked")
        self.assertEqual((w_to_rev.state, w_to_rev.wakeups_dispatched, eng_to_rev.outbox["w-to-ob-rev"]["delivery_state"], eng_to_rev.outbox["w-to-ob-rev"]["outcome"]), ("cancelled", 0, "not_sent", "revoked"))

        eng_to_bud = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        w_to_bud = WakeState(wait_id="w-to-ob-bud", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1, topic="reviews.completed", expected_sources=("review-1",))
        eng_to_bud.register_wait_and_check_existing(w_to_bud)
        eng_to_bud.record_outbox("w-to-ob-bud", delivery_state="not_sent", reserved_budget=100)
        self.assertEqual(eng_to_bud.trigger_timeout("w-to-ob-bud", now_ms=600, reserved_budget=50), "parked_by_governor")
        eng_to_bud.budget_remaining = 75
        self.assertEqual(eng_to_bud.resume_parked("w-to-ob-bud", expected_pause_epoch=7, now_ms=700, wakeup_key="timeout:w-to-ob-bud"), "budget_exhausted")
        self.assertEqual((w_to_bud.state, w_to_bud.wakeups_dispatched, eng_to_bud.outbox["w-to-ob-bud"]["delivery_state"]), ("cancelled", 0, "not_sent"))

        for dedup, window_end, want_res in ((False, None, "held_unknown_reserve"), (True, 5000, "expired")):
            with self.subTest(timeout_maybe_sent_dedup=dedup):
                eng_ms = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
                w_ms = WakeState(wait_id="w-to-ms", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1, topic="reviews.completed", expected_sources=("review-1",))
                eng_ms.register_wait_and_check_existing(w_ms)
                eng_ms.record_outbox("w-to-ms", delivery_state="maybe_sent", recipient_dedup=dedup, dedup_window_expires_at_ms=window_end, reserved_budget=100)
                self.assertEqual(eng_ms.trigger_timeout("w-to-ms", now_ms=600, reserved_budget=100), "parked_by_governor")
                self.assertEqual(eng_ms.resume_parked("w-to-ms", expected_pause_epoch=7, now_ms=700, wakeup_key="timeout:w-to-ms"), want_res)
                self.assertEqual((eng_ms.outbox["w-to-ms"]["delivery_state"], eng_ms.outbox["w-to-ms"]["outcome"], w_ms.wakeups_dispatched), ("maybe_sent", "unknown", 0))

        # Unpaused direct trigger_timeout / deliver_answer obey stored outbox state, reserve, and revision.
        for dedup, window_end, want_res, want_state in (
            (False, None, "held_unknown_reserve", "armed"),
            (True, 5000, "expired", "cancelled"),
        ):
            with self.subTest(unpaused_timeout_maybe_sent_dedup=dedup):
                eng_ms = WakeEngineStandIn(governor_paused=False)
                w_ms = WakeState(
                    wait_id="w-to-ms-unpaused",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                    topic="reviews.completed",
                    expected_sources=("review-1",),
                )
                eng_ms.register_wait_and_check_existing(w_ms)
                eng_ms.record_outbox(
                    "w-to-ms-unpaused",
                    delivery_state="maybe_sent",
                    recipient_dedup=dedup,
                    dedup_window_expires_at_ms=window_end,
                    reserved_budget=100,
                )
                self.assertEqual(eng_ms.trigger_timeout("w-to-ms-unpaused", now_ms=600), want_res)
                self.assertEqual(
                    (
                        eng_ms.outbox["w-to-ms-unpaused"]["delivery_state"],
                        eng_ms.outbox["w-to-ms-unpaused"]["outcome"],
                        w_ms.wakeups_dispatched,
                        w_ms.state,
                        w_ms.reserved_budget,
                    ),
                    ("maybe_sent", "unknown", 0, want_state, 100),
                )

        for dedup, window_end, want_res, want_ob_state, want_ob_outcome, want_dispatched in (
            (False, None, "held_unknown_reserve", "maybe_sent", "unknown", 0),
            (True, 5000, "woken_answered", "acked", "answered", 1),
        ):
            with self.subTest(unpaused_deliver_maybe_sent_dedup=dedup):
                eng_dm = WakeEngineStandIn(governor_paused=False)
                w_dm = WakeState(
                    wait_id="w-dl-ms-unpaused",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                )
                eng_dm.register_wait_and_check_existing(w_dm)
                eng_dm.record_outbox(
                    "w-dl-ms-unpaused",
                    delivery_state="maybe_sent",
                    recipient_dedup=dedup,
                    dedup_window_expires_at_ms=window_end,
                    reserved_budget=100,
                )
                self.assertEqual(
                    eng_dm.deliver_answer("w-dl-ms-unpaused", wakeup_key="wk-dl-ms", epoch=1, now_ms=200),
                    want_res,
                )
                self.assertEqual(
                    (
                        eng_dm.outbox["w-dl-ms-unpaused"]["delivery_state"],
                        eng_dm.outbox["w-dl-ms-unpaused"]["outcome"],
                        w_dm.wakeups_dispatched,
                        w_dm.reserved_budget,
                    ),
                    (want_ob_state, want_ob_outcome, want_dispatched, 100),
                )

        # Unpaused direct deliver_answer after deadline delegates to trigger_timeout and stays unknown on maybe_sent.
        for dedup, window_end, want_res in ((False, None, "held_unknown_reserve"), (True, 5000, "expired")):
            with self.subTest(unpaused_expired_deliver_maybe_sent_dedup=dedup):
                eng_dme = WakeEngineStandIn(governor_paused=False)
                w_dme = WakeState(
                    wait_id="w-dme",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                )
                eng_dme.register_wait_and_check_existing(w_dme)
                eng_dme.record_outbox(
                    "w-dme",
                    delivery_state="maybe_sent",
                    recipient_dedup=dedup,
                    dedup_window_expires_at_ms=window_end,
                    reserved_budget=100,
                )
                self.assertEqual(
                    eng_dme.deliver_answer("w-dme", wakeup_key="wk-dme", epoch=1, now_ms=600),
                    want_res,
                )
                self.assertEqual(
                    (eng_dme.outbox["w-dme"]["delivery_state"], eng_dme.outbox["w-dme"]["outcome"], w_dme.wakeups_dispatched, w_dme.reserved_budget),
                    ("maybe_sent", "unknown", 0, 100),
                )

        # Unpaused direct trigger_timeout / deliver_answer enforce stored not_sent reserve and revision without explicit args.
        for entry_kind in ("timeout", "deliver"):
            with self.subTest(unpaused_not_sent_reserve=entry_kind):
                eng_nr = WakeEngineStandIn(governor_paused=False)
                eng_nr.budget_remaining = 1
                w_nr = WakeState(
                    wait_id="w-nr",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                )
                eng_nr.register_wait_and_check_existing(w_nr)
                eng_nr.record_outbox("w-nr", delivery_state="not_sent", reserved_budget=100)
                res_nr = (
                    eng_nr.trigger_timeout("w-nr", now_ms=600)
                    if entry_kind == "timeout"
                    else eng_nr.deliver_answer("w-nr", wakeup_key="wk-nr", epoch=1, now_ms=200)
                )
                self.assertEqual(res_nr, "budget_exhausted")
                self.assertEqual(
                    (
                        w_nr.state,
                        w_nr.wakeups_dispatched,
                        w_nr.reserved_budget,
                        eng_nr.outbox["w-nr"]["delivery_state"],
                        eng_nr.outbox["w-nr"]["outcome"],
                    ),
                    ("cancelled", 0, 100, "not_sent", "budget_exhausted"),
                )

            with self.subTest(unpaused_not_sent_stale_rev=entry_kind):
                eng_rv = WakeEngineStandIn(governor_paused=False)
                w_rv = WakeState(
                    wait_id="w-rv",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                )
                eng_rv.register_wait_and_check_existing(w_rv)
                eng_rv.record_outbox("w-rv", delivery_state="not_sent", reserved_budget=100, permission_revision=1)
                res_rv = (
                    eng_rv.trigger_timeout("w-rv", now_ms=600)
                    if entry_kind == "timeout"
                    else eng_rv.deliver_answer("w-rv", wakeup_key="wk-rv", epoch=1, now_ms=200, outbox_rev=2)
                )
                self.assertEqual(res_rv, "revoked")
                self.assertEqual(
                    (
                        w_rv.state,
                        w_rv.wakeups_dispatched,
                        w_rv.reserved_budget,
                        eng_rv.outbox["w-rv"]["delivery_state"],
                        eng_rv.outbox["w-rv"]["outcome"],
                    ),
                    ("cancelled", 0, 100, "not_sent", "revoked"),
                )

            with self.subTest(unpaused_acked_direct=entry_kind):
                eng_ack = WakeEngineStandIn(governor_paused=False)
                w_ack = WakeState(
                    wait_id="w-ack",
                    cursor_floor=0,
                    permission_revision=2,
                    expires_at_ms=500,
                    fencing_epoch=1,
                )
                eng_ack.register_wait_and_check_existing(w_ack)
                eng_ack.record_outbox("w-ack", delivery_state="acked", reserved_budget=100)
                res_ack = (
                    eng_ack.trigger_timeout("w-ack", now_ms=600)
                    if entry_kind == "timeout"
                    else eng_ack.deliver_answer("w-ack", wakeup_key="wk-ack", epoch=1, now_ms=200)
                )
                self.assertEqual(res_ack, "already_acked")
                self.assertEqual(w_ack.wakeups_dispatched, 0)

        eng_rp = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        w_rp = WakeState(wait_id="w-repark", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1, topic="reviews.completed", expected_sources=("review-1",))
        eng_rp.register_wait_and_check_existing(w_rp)
        eng_rp.record_outbox("w-repark", delivery_state="not_sent", reserved_budget=100)
        self.assertEqual(eng_rp.trigger_timeout("w-repark", now_ms=600, reserved_budget=100), "parked_by_governor")
        self.assertEqual(eng_rp.resume_parked("w-repark", expected_pause_epoch=7, now_ms=400, wakeup_key="timeout:w-repark"), "not_expired")
        self.assertEqual((w_rp.state, w_rp.wakeups_dispatched, eng_rp.outbox["w-repark"]["delivery_state"]), ("armed", 0, "not_sent"))
        eng_rp.governor_paused = True
        eng_rp.pause_epoch = 8
        self.assertEqual(eng_rp.trigger_timeout("w-repark", now_ms=600, reserved_budget=100), "parked_by_governor")
        self.assertEqual((w_rp.parked_event["pause_epoch"], w_rp.parked_event["event_kind"], w_rp.reserved_budget), (8, "timeout", 100))  # type: ignore[index]
        self.assertEqual(eng_rp.resume_parked("w-repark", expected_pause_epoch=8, now_ms=700, wakeup_key="timeout:w-repark"), "woken_timed_out")
        self.assertEqual((w_rp.state, w_rp.wakeups_dispatched, eng_rp.outbox["w-repark"]["delivery_state"], eng_rp.outbox["w-repark"]["outcome"]), ("completed_timed_out", 1, "acked", "timed_out"))
        self.assertEqual(eng_rp.resume_parked("w-repark", expected_pause_epoch=8, now_ms=701, wakeup_key="timeout:w-repark"), "duplicate_suppressed")

        # Parked before deadline, repeated identically after deadline while still paused, then resumed expired.
        eng_cross = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        eng_cross.budget_remaining = 100
        wait_cross = WakeState(wait_id="w-cross", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1)
        eng_cross.register_wait_and_check_existing(wait_cross)
        self.assertEqual(eng_cross.deliver_answer("w-cross", wakeup_key="wk-cross", epoch=1, now_ms=300, reserved_budget=100), "parked_by_governor")
        self.assertEqual(eng_cross.deliver_answer("w-cross", wakeup_key="wk-cross", epoch=1, now_ms=600, reserved_budget=100), "parked_by_governor")
        self.assertEqual(wait_cross.reserved_budget, 100)
        self.assertEqual(eng_cross.resume_parked("w-cross", expected_pause_epoch=7, now_ms=700, wakeup_key="wk-cross"), "woken_timed_out")
        self.assertEqual((wait_cross.reserved_budget, wait_cross.wakeups_dispatched), (100, 1))

        # Direct trigger_timeout clears parked_by_governor/parked_event when a non-park gate denies.
        eng_rev = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        wait_rev = WakeState(wait_id="w-to-rev", cursor_floor=0, permission_revision=2, expires_at_ms=500, fencing_epoch=1)
        eng_rev.register_wait_and_check_existing(wait_rev)
        self.assertEqual(eng_rev.trigger_timeout("w-to-rev", now_ms=600, reserved_budget=100), "parked_by_governor")
        eng_rev.governor_paused = False
        eng_rev.permission_revision = 3
        self.assertEqual(eng_rev.trigger_timeout("w-to-rev", now_ms=600, reserved_budget=100), "revoked")
        self.assertFalse(wait_rev.parked_by_governor)
        self.assertIsNone(wait_rev.parked_event)

        # Fresh wait with no parked event refuses resume without unpausing or waking.
        eng_empty = WakeEngineStandIn(governor_paused=True, pause_epoch=7)
        wait_empty = WakeState(
            wait_id="w-empty-park",
            cursor_floor=0,
            permission_revision=2,
            expires_at_ms=5000,
            fencing_epoch=1,
        )
        eng_empty.register_wait_and_check_existing(wait_empty)
        self.assertEqual(
            eng_empty.resume_parked("w-empty-park", expected_pause_epoch=7, now_ms=400, wakeup_key="wk-never"),
            "no_parked_event",
        )
        self.assertTrue(eng_empty.governor_paused)
        self.assertEqual(wait_empty.wakeups_dispatched, 0)


if __name__ == "__main__":
    unittest.main()
