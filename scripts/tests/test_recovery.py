"""Stdlib invariant tests for Guanxi #87 profile recovery spec, fixtures, and contract alignment."""
from __future__ import annotations

import copy
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = str(ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import arch_fitness  # noqa: E402

FIXTURE_PATH = ROOT / "fixtures" / "epic32" / "recovery_scenarios.json"
SCHEMA_PATH = ROOT / "fixtures" / "schema" / "guanxi-contract-v0.9.schema.json"
DOC_PATH = ROOT / "docs" / "architecture" / "profile-recovery.md"
DOCS_README_PATH = ROOT / "docs" / "README.md"
LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
LOCAL_FILE_URI_RE = re.compile(r"file:/{3}")
PERSONAL_HOME_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9_.-]+")


ENVELOPE_FIELDS = (
    "generation_id",
    "build_kind",
    "built_at_ms",
    "contract_version",
    "db_schema_min",
    "db_schema_max",
    "build_metadata_version",
    "manifest",
)
ALLOWED_BUILD_KINDS = frozenset({"user_build", "builtin_safe"})
ALLOWLISTED_USER_OBJECT_FIELDS = frozenset({"user_objects"})


def is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def canonical_build_envelope_sha256(build: dict) -> str:
    envelope = {field: build.get(field) for field in ENVELOPE_FIELDS}
    payload = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def nearest_rank_percentile(samples: list[float], p_num: int, p_den: int = 100) -> float:
    if not samples:
        raise ValueError("percentile requires at least one observation")
    if (
        not is_strict_int(p_num)
        or not is_strict_int(p_den)
        or p_num <= 0
        or p_den <= 0
        or p_num > p_den
    ):
        raise ValueError("percentile ratio must satisfy 0 < p_num <= p_den")
    ordered = sorted(samples)
    # Exact integer ceiling for ceil(p * N) with 1-based indexing (no binary float drift).
    rank = (p_num * len(ordered) + p_den - 1) // p_den
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


def check_latency_threshold(
    samples: list[float],
    limit_ms: float,
    *,
    strict_lt: bool,
    statistic: str = "max",
) -> bool:
    if not samples or not all(math.isfinite(s) and s >= 0.0 for s in samples):
        return False
    if statistic == "max":
        value = max(samples)
    elif statistic == "p95":
        value = nearest_rank_percentile(samples, 95, 100)
    elif statistic == "p99":
        value = nearest_rank_percentile(samples, 99, 100)
    else:
        raise ValueError(f"unsupported latency statistic: {statistic}")
    return value < limit_ms if strict_lt else value <= limit_ms


def load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def parse_rust_u64_consts(path: Path) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    return {
        name: int(val.replace("_", ""))
        for name, val in re.findall(r"pub const ([A-Z0-9_]+): u64 = ([0-9_]+);", text)
    }


def parse_rpc_methods(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    block_match = re.search(r"define_rpc_methods!\s*\{(.*?)\}", text, re.DOTALL)
    if block_match is None:
        raise AssertionError("define_rpc_methods! block not found in methods.rs")
    return re.findall(r'=>\s*\("([a-z0-9_.]+)",\s*read_only:\s*(?:true|false)\)', block_match.group(1))


def load_schema_enums(schema: dict | None = None) -> tuple[frozenset[str], frozenset[str]]:
    if schema is None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    defs = schema["$defs"]
    return (
        frozenset(defs["EgressZone"]["enum"]),
        frozenset(defs["InstallScope"]["enum"]),
    )


def has_complete_build_metadata(
    manifest: dict,
    *,
    allowed_egress_zones: frozenset[str] | None = None,
    allowed_install_scopes: frozenset[str] | None = None,
) -> bool:
    if allowed_egress_zones is None or allowed_install_scopes is None:
        loaded_egress, loaded_scopes = load_schema_enums()
        if allowed_egress_zones is None:
            allowed_egress_zones = loaded_egress
        if allowed_install_scopes is None:
            allowed_install_scopes = loaded_scopes
    plugins = manifest.get("plugins")
    if not isinstance(plugins, list):
        return False
    seen_plugin_ids: set[str] = set()
    for plugin in plugins:
        if not isinstance(plugin, dict):
            return False
        plugin_id = plugin.get("plugin_id")
        if not isinstance(plugin_id, str) or not plugin_id or plugin_id in seen_plugin_ids:
            return False
        seen_plugin_ids.add(plugin_id)
        if not plugin.get("version"):
            return False
        scope = plugin.get("scope")
        if not isinstance(scope, str) or scope not in allowed_install_scopes:
            return False
        if not isinstance(plugin.get("sha256"), str) or not LOWER_SHA256_RE.match(plugin["sha256"]):
            return False
        if "capability_manifest" in plugin:
            return False
        decl = plugin.get("declared_permissions")
        if not isinstance(decl, dict):
            return False
        perms = decl.get("permissions")
        if not isinstance(perms, list) or not all(isinstance(p, str) and p for p in perms):
            return False
        egress_zone = decl.get("egress_zone")
        if not isinstance(egress_zone, str) or egress_zone not in allowed_egress_zones:
            return False
    deps = manifest.get("dependency_versions")
    if not isinstance(deps, dict) or not deps:
        return False
    for dep_info in deps.values():
        if not isinstance(dep_info, dict) or not dep_info.get("version"):
            return False
        lock_sha = dep_info.get("lock_sha256")
        if not isinstance(lock_sha, str) or not LOWER_SHA256_RE.match(lock_sha):
            return False
    return True


def compute_capability_diff(baseline_manifest: dict, candidate_manifest: dict) -> dict:
    base_plugins = {p["plugin_id"]: p for p in baseline_manifest["plugins"]}
    cand_plugins = {p["plugin_id"]: p for p in candidate_manifest["plugins"]}
    added_permissions: list[str] = []
    removed_permissions: list[str] = []
    changed_egress: list[str] = []
    # Local model detail: escalations to harness_self_evolution set requires_l4 on CapabilityDiff (v0.9 wire unchanged).
    changed_scopes: list[str] = []
    for pid, c_plug in sorted(cand_plugins.items()):
        c_decl = c_plug["declared_permissions"]
        c_perms = set(c_decl["permissions"])
        c_zone = c_decl["egress_zone"]
        c_scope = c_plug["scope"]
        if pid not in base_plugins:
            added_permissions.extend(f"{pid}:{perm}" for perm in sorted(c_perms))
            if c_zone != "zero_egress":
                changed_egress.append(f"{pid}:none->{c_zone}")
            if c_scope == "harness_self_evolution":
                changed_scopes.append(f"{pid}:none->{c_scope}")
        else:
            b_plug = base_plugins[pid]
            b_decl = b_plug["declared_permissions"]
            b_perms = set(b_decl["permissions"])
            b_zone = b_decl["egress_zone"]
            b_scope = b_plug["scope"]
            added_permissions.extend(f"{pid}:{perm}" for perm in sorted(c_perms - b_perms))
            removed_permissions.extend(f"{pid}:{perm}" for perm in sorted(b_perms - c_perms))
            if c_zone != b_zone:
                changed_egress.append(f"{pid}:{b_zone}->{c_zone}")
            if c_scope == "harness_self_evolution" and b_scope != "harness_self_evolution":
                changed_scopes.append(f"{pid}:{b_scope}->{c_scope}")
    for pid, b_plug in sorted(base_plugins.items()):
        if pid not in cand_plugins:
            b_perms = set(b_plug["declared_permissions"]["permissions"])
            removed_permissions.extend(f"{pid}:{perm}" for perm in sorted(b_perms))
    return {
        "added_permissions": added_permissions,
        "removed_permissions": removed_permissions,
        "changed_egress": changed_egress,
        "changed_scopes": changed_scopes,
        "requires_l4": bool(added_permissions or changed_egress or changed_scopes),
    }


def _envelope_is_pinned_and_intact(
    profile_id: str,
    build: dict,
    trusted_index: dict[tuple[str, str], dict[str, str | int]],
    pinned_envelope_digests: dict[tuple[str, str, str], str],
    *,
    revoked_digests: set[str] | frozenset[str] = frozenset(),
    current_index_version: int = 0,
) -> bool:
    if build.get("mixed_generation_files") or not build.get("offline_available") or not build.get("provenance_verified"):
        return False
    gen_id = build.get("generation_id")
    pinned_entry = trusted_index.get((profile_id, gen_id))
    if pinned_entry is None:
        return False
    pinned_digest = str(pinned_entry["digest_sha256"])
    build_digest = build.get("digest_sha256")
    if build_digest != pinned_digest or build_digest in revoked_digests or pinned_digest in revoked_digests:
        return False
    pinned_meta_ver = pinned_entry.get("build_metadata_version")
    build_meta_ver = build.get("build_metadata_version")
    if (
        not is_strict_int(pinned_meta_ver)
        or not is_strict_int(build_meta_ver)
        or build_meta_ver < 1
        or build_meta_ver != pinned_meta_ver
        or (current_index_version > 0 and build_meta_ver > current_index_version)
    ):
        return False
    if build.get("build_kind") not in ALLOWED_BUILD_KINDS or "slot_role" in build:
        return False
    if not isinstance(build.get("manifest"), dict) or not has_complete_build_metadata(build["manifest"]):
        return False
    if build.get("build_kind") == "builtin_safe" and build["manifest"]["plugins"]:
        return False
    expected_sha = pinned_envelope_digests.get((profile_id, gen_id, pinned_digest))
    return expected_sha is not None and canonical_build_envelope_sha256(build) == expected_sha


def verify_build_offline(
    profile: dict,
    build: dict,
    trusted_index: dict[tuple[str, str], dict[str, str | int]],
    pinned_envelope_digests: dict[tuple[str, str, str], str],
    *,
    global_revoked_build_digests: set[str] | frozenset[str] = frozenset(),
    baseline_build: dict | None = None,
    l4_approved: bool = False,
    current_index_version: int = 0,
    candidate_index_version: int = 0,
) -> tuple[bool, str]:
    profile_id = profile["profile_id"]
    gen_id = build["generation_id"]
    if candidate_index_version < current_index_version:
        return False, "metadata_rollback_rejected"
    if build.get("mixed_generation_files"):
        return False, "mixed_generation_files"
    if not build.get("offline_available"):
        return False, "offline_unavailable"
    if not build.get("provenance_verified"):
        return False, "unverified_provenance"
    pinned_entry = trusted_index.get((profile_id, gen_id))
    if pinned_entry is None:
        return False, "unpinned_artifact_digest"
    pinned_digest = str(pinned_entry["digest_sha256"])
    revoked = set(profile["revoked_build_digests"]) | set(global_revoked_build_digests)
    if build["digest_sha256"] in revoked or pinned_digest in revoked:
        return False, "revoked_version"
    if build["digest_sha256"] != pinned_digest:
        return False, "digest_mismatch"
    pinned_meta_ver = pinned_entry.get("build_metadata_version")
    build_meta_ver = build.get("build_metadata_version")
    if (
        not is_strict_int(pinned_meta_ver)
        or not is_strict_int(build_meta_ver)
        or build_meta_ver < 1
        or build_meta_ver != pinned_meta_ver
        or (current_index_version > 0 and build_meta_ver > current_index_version)
    ):
        return False, "metadata_version_mismatch"
    if build.get("contract_version") != profile["contract_version"]:
        return False, "incompatible_contract_version"
    if not has_complete_build_metadata(build["manifest"]):
        return False, "incomplete_build_metadata"
    actual_sha = canonical_build_envelope_sha256(build)
    expected_sha = pinned_envelope_digests.get((profile_id, gen_id, pinned_digest))
    if expected_sha is None:
        return False, "unpinned_artifact_digest"
    if actual_sha != expected_sha:
        return False, "corrupted_artifact"
    if build.get("build_kind") not in ALLOWED_BUILD_KINDS or "slot_role" in build:
        return False, "invalid_build_kind"
    if build.get("build_kind") == "builtin_safe" and build["manifest"]["plugins"]:
        return False, "builtin_safe_has_plugins"
    built_at = build.get("built_at_ms")
    if not is_strict_int(built_at) or built_at <= 0:
        return False, "corrupted_artifact"
    db_ver = profile["db_schema_version"]
    schema_min = build.get("db_schema_min")
    schema_max = build.get("db_schema_max")
    if (
        not is_strict_int(schema_min)
        or not is_strict_int(schema_max)
        or schema_min < 1
        or schema_min > schema_max
        or not (schema_min <= db_ver <= schema_max)
    ):
        return False, "incompatible_migration"
    # CapabilityDiff is computed strictly from verified manifests; untrusted flags never bypass L4.
    if build["manifest"]["plugins"]:
        ref_build = baseline_build
        if ref_build is None:
            ref_build = next(
                (b for b in profile["builds"] if b["generation_id"] == profile["active_generation_id"]),
                None,
            )
        if ref_build is None:
            return False, "baseline_unavailable"
        if not _envelope_is_pinned_and_intact(
            profile_id,
            ref_build,
            trusted_index,
            pinned_envelope_digests,
            revoked_digests=revoked,
            current_index_version=current_index_version,
        ):
            return False, "baseline_unverified"
        diff = compute_capability_diff(ref_build["manifest"], build["manifest"])
        if diff["requires_l4"] and not l4_approved:
            return False, "capability_expansion_requires_l4"
    return True, "ok"


class RecoveryModel:
    """Minimal executable state machine enforcing #87 / ADR-0007 / ADR-0008 / ADR-0009 invariants."""

    def __init__(self, fixture: dict) -> None:
        self.profiles = {p["profile_id"]: copy.deepcopy(p) for p in fixture["profiles"]}
        self.agents = copy.deepcopy(fixture["frozen_ui_scenario"]["agents"])
        self.email_op = copy.deepcopy(fixture["frozen_ui_scenario"]["email_operation"])
        self.outbox_deliveries = self.email_op["delivery_count"]
        self.operation_receipts: dict[tuple[str, str, str, str], dict] = {}
        self.seen_ack_ids: set[str] = set()
        self.index_metadata_version = fixture["trusted_build_index"]["index_metadata_version"]
        self.global_revoked_build_digests: set[str] = set(
            fixture["trusted_build_index"]["global_revoked_build_digests"]
        )
        self.trusted_index: dict[tuple[str, str], dict[str, str | int]] = {
            (entry["profile_id"], entry["generation_id"]): {
                "digest_sha256": entry["digest_sha256"],
                "build_metadata_version": entry["build_metadata_version"],
            }
            for entry in fixture["trusted_build_index"]["entries"]
        }
        # Synthetic fixture pins digest_sha256 and build_metadata_version in trusted_build_index;
        # the full canonical envelope SHA-256 is snapshotted once until signed TUF metadata lands in #32.
        self.pinned_envelope_digests: dict[tuple[str, str, str], str] = {
            (p["profile_id"], b["generation_id"], b["digest_sha256"]): canonical_build_envelope_sha256(b)
            for p in fixture["profiles"]
            for b in p["builds"]
        }
        self.boot_attempts: dict[tuple[str, str], int] = {}
        self.max_boot_attempts = fixture["stop_semantics"]["max_boot_attempts_proposal"]

    def slot_role_for(self, profile_id: str, generation_id: str) -> str:
        profile = self.profiles[profile_id]
        build = next((b for b in profile["builds"] if b["generation_id"] == generation_id), None)
        if build is None:
            return "missing"
        revoked = set(profile["revoked_build_digests"]) | self.global_revoked_build_digests
        if build["digest_sha256"] in revoked:
            return "candidate_revoked"
        if generation_id == profile["active_generation_id"]:
            return "active"
        if generation_id == profile["verified_generation_id"]:
            return "verified"
        if generation_id == profile["builtin_safe_generation_id"] and build.get("build_kind") == "builtin_safe":
            return "builtin_safe"
        return "inactive"

    def emergency_stop_all_local(self) -> None:
        for profile in self.profiles.values():
            profile["emergency_block"] = True
        for agent in self.agents:
            if agent["lease_scope"] == "LocalSingleNode":
                agent["state"] = "stopped_by_emergency"
            else:
                agent["state"] = "unconfirmed_stop"

    def evaluate_reboot_state(
        self,
        *,
        expected_profile_id: str,
        db_emergency_block: bool,
        supervisor_unclean_latch: bool,
        clean_shutdown_marker_present: bool,
        trust_store_available: bool = True,
        trust_store_consistent: bool = True,
        marker_hmac_valid: bool = True,
        marker_profile_id: str | None = None,
        marker_boot_nonce: int | None = None,
        expected_boot_nonce: int | None = None,
        marker_db_commit_epoch: int | None = None,
        expected_db_commit_epoch: int | None = None,
        current_db_commit_epoch: int | None = None,
        marker_consumed: bool = False,
        marker_invalidation_ok: bool = True,
    ) -> dict:
        # Both the clean-shutdown marker and its one-shot generation anchors
        # (expected_boot_nonce, expected_db_commit_epoch) live outside the DB data volume.
        anchors_valid = (
            trust_store_available
            and trust_store_consistent
            and isinstance(expected_profile_id, str)
            and bool(expected_profile_id)
            and is_strict_int(expected_boot_nonce)
            and expected_boot_nonce >= 1
            and is_strict_int(expected_db_commit_epoch)
            and expected_db_commit_epoch >= 1
            and is_strict_int(current_db_commit_epoch)
            and current_db_commit_epoch >= 1
        )
        marker_verified = (
            anchors_valid
            and clean_shutdown_marker_present
            and marker_hmac_valid
            and not marker_consumed
            and marker_profile_id == expected_profile_id
            and is_strict_int(marker_boot_nonce)
            and marker_boot_nonce == expected_boot_nonce
            and is_strict_int(marker_db_commit_epoch)
            and marker_db_commit_epoch == expected_db_commit_epoch
            and marker_db_commit_epoch == current_db_commit_epoch
        )
        invalidation_ok = bool(
            trust_store_available
            and trust_store_consistent
            and marker_invalidation_ok
            and is_strict_int(expected_boot_nonce)
            and expected_boot_nonce >= 1
        )
        next_boot_nonce = expected_boot_nonce + 1 if invalidation_ok else expected_boot_nonce
        emergency_block = bool(
            db_emergency_block
            or supervisor_unclean_latch
            or not marker_verified
            or not invalidation_ok
        )
        return {
            "emergency_block": emergency_block,
            "admission_open": False,
            "auto_resume_tasks": False,
            "marker_verified": marker_verified,
            "previous_marker_invalidated": invalidation_ok,
            "next_boot_nonce": next_boot_nonce,
        }

    def governor_resume(
        self, profile_id: str, *, expected_pause_epoch: int | None = None
    ) -> tuple[bool, str]:
        profile = self.profiles[profile_id]
        if profile["emergency_block"]:
            return False, "emergency_block_active"
        if (
            expected_pause_epoch is not None
            and profile.get("pause_epoch") is not None
            and expected_pause_epoch != profile["pause_epoch"]
        ):
            return False, "stale_pause_epoch"
        for agent in self.agents:
            if agent["profile_id"] == profile_id and agent["state"] == "paused_by_governor":
                agent["state"] = "running"
        return True, "resumed"

    def switch_build(
        self,
        profile_id: str,
        operation_key: str,
        expected_generation_id: str,
        expected_epoch: int,
        target_generation_id: str,
        *,
        owner_user_id: str | None = None,
        method: str = "profile.switch_build",
        params_schema_version: int = 1,
        candidate_index_version: int | None = None,
        l4_approved: bool = False,
        caller_revoked: bool = False,
        caller_permission_revision: int | None = None,
        caller_revocation_epoch: int | None = None,
    ) -> tuple[bool, int, str]:
        profile = self.profiles[profile_id]
        actor = profile["owner_user_id"] if owner_user_id is None else owner_user_id
        if actor != profile["owner_user_id"]:
            return False, -32001, "forbidden_profile"
        if (
            caller_revoked
            or (
                caller_permission_revision is not None
                and caller_permission_revision != profile["permission_revision"]
            )
            or (
                caller_revocation_epoch is not None
                and caller_revocation_epoch != profile["revocation_epoch"]
            )
        ):
            return False, -32001, "replay_access_denied"
        if not is_strict_int(params_schema_version) or not (1 <= params_schema_version <= 0xFFFF_FFFF):
            return False, -32602, "invalid_params_schema_version"
        scoped_key = (actor, profile_id, method, operation_key)
        params_sig = json.dumps(
            {
                "params_schema_version": params_schema_version,
                "expected_generation_id": expected_generation_id,
                "expected_epoch": expected_epoch,
                "target_generation_id": target_generation_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        if scoped_key in self.operation_receipts:
            receipt = self.operation_receipts[scoped_key]
            if (
                receipt["permission_revision"] != profile["permission_revision"]
                or receipt["revocation_epoch"] != profile["revocation_epoch"]
            ):
                return False, -32001, "replay_access_revoked"
            if receipt["params_sig"] != params_sig:
                return False, -32008, "operation_key_param_conflict"
            return receipt["result"]
        if (
            profile["active_generation_id"] != expected_generation_id
            or profile["generation_epoch"] != expected_epoch
        ):
            return False, -32003, "fencing_conflict"
        target = next((b for b in profile["builds"] if b["generation_id"] == target_generation_id), None)
        if target is None:
            return False, -32006, "build_not_found"
        active_build = next(
            (b for b in profile["builds"] if b["generation_id"] == profile["active_generation_id"]),
            None,
        )
        verified_build = next(
            (b for b in profile["builds"] if b["generation_id"] == profile["verified_generation_id"]),
            None,
        )
        revoked_digests = set(profile["revoked_build_digests"]) | self.global_revoked_build_digests
        if active_build is not None and _envelope_is_pinned_and_intact(
            profile_id,
            active_build,
            self.trusted_index,
            self.pinned_envelope_digests,
            revoked_digests=revoked_digests,
            current_index_version=self.index_metadata_version,
        ):
            baseline_build = active_build
        elif verified_build is not None and _envelope_is_pinned_and_intact(
            profile_id,
            verified_build,
            self.trusted_index,
            self.pinned_envelope_digests,
            revoked_digests=revoked_digests,
            current_index_version=self.index_metadata_version,
        ):
            baseline_build = verified_build
        else:
            baseline_build = active_build
        idx_ver = self.index_metadata_version if candidate_index_version is None else candidate_index_version
        ok, reason = verify_build_offline(
            profile,
            target,
            self.trusted_index,
            self.pinned_envelope_digests,
            global_revoked_build_digests=self.global_revoked_build_digests,
            baseline_build=baseline_build,
            l4_approved=l4_approved,
            current_index_version=self.index_metadata_version,
            candidate_index_version=idx_ver,
        )
        if not ok:
            return False, -32001, reason
        profile["active_generation_id"] = target_generation_id
        profile["generation_epoch"] += 1
        result = (True, 0, f"switched:{target_generation_id}@epoch={profile['generation_epoch']}")
        self.operation_receipts[scoped_key] = {
            "params_sig": params_sig,
            "permission_revision": profile["permission_revision"],
            "revocation_epoch": profile["revocation_epoch"],
            "generation_id": target_generation_id,
            "generation_epoch": profile["generation_epoch"],
            "result": result,
        }
        return result

    def data_restore_from_snapshot(
        self,
        profile_id: str,
        snapshot: dict,
        *,
        allowed_fields: frozenset[str] = ALLOWLISTED_USER_OBJECT_FIELDS,
        live_db_readable: bool = True,
        protected_history_verified: bool = True,
        snapshot_verified: bool = True,
        snapshot_schema_compatible: bool = True,
        crash_at_stage: str | None = None,
    ) -> dict:
        if crash_at_stage not in {None, "read_snapshot", "before_commit", "after_commit_before_reply"}:
            raise ValueError(f"unsupported crash_at_stage: {crash_at_stage}")
        profile = self.profiles[profile_id]
        # Fail closed before any write: #87 never swaps live DB files or unlinks -wal/-shm.
        profile["emergency_block"] = True

        if not live_db_readable or not protected_history_verified:
            return {
                "ok": False,
                "reason": "protected_history_unverified",
                "recovery_route": "external_disaster_recovery_outside_87",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }
        if not snapshot_verified:
            return {
                "ok": False,
                "reason": "snapshot_unverified",
                "recovery_route": "external_disaster_recovery_outside_87",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }
        if snapshot.get("profile_id") != profile_id:
            return {
                "ok": False,
                "reason": "snapshot_profile_mismatch",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }
        if snapshot.get("owner_user_id") != profile["owner_user_id"]:
            return {
                "ok": False,
                "reason": "snapshot_owner_mismatch",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }
        if not snapshot_schema_compatible:
            return {
                "ok": False,
                "reason": "snapshot_schema_incompatible",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }

        effective_allowlist = frozenset(allowed_fields) & ALLOWLISTED_USER_OBJECT_FIELDS
        to_import = {
            key: copy.deepcopy(snapshot[key])
            for key in sorted(effective_allowlist)
            if key in snapshot
        }

        if crash_at_stage in {"read_snapshot", "before_commit"}:
            return {
                "ok": False,
                "reason": f"crashed_{crash_at_stage}",
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }

        # Single SQLCipher transaction under the exclusive writer imports only allowlisted user objects.
        for key, val in to_import.items():
            profile[key] = val

        if crash_at_stage == "after_commit_before_reply":
            return {
                "ok": False,
                "reason": "crashed_after_commit_before_reply",
                "imported_fields": sorted(to_import.keys()),
                "writes_blocked": True,
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
            }
        return {
            "ok": True,
            "reason": "imported_allowlisted_user_objects_pending_reconcile",
            "imported_fields": sorted(to_import.keys()),
            "import_source": "read_only_verified_snapshot",
            "writes_blocked": True,
            "emergency_block": True,
            "admission_open": False,
            "auto_resume_tasks": False,
        }

    def grant_is_valid(self, profile_id: str, grant: dict, *, now_ms: int = 1766490000000) -> bool:
        profile = self.profiles[profile_id]
        if grant["profile_id"] != profile_id or grant.get("revoked"):
            return False
        if grant["issued_at_epoch"] != profile["generation_epoch"]:
            return False
        if grant["issued_at_permission_revision"] != profile["permission_revision"]:
            return False
        if grant["issued_at_revocation_epoch"] != profile["revocation_epoch"]:
            return False
        if now_ms >= grant["expires_at_ms"]:
            return False
        return True

    def cursor_is_valid(
        self,
        cursor: dict,
        *,
        profile_id: str,
        subject_id: str,
        scope: str,
    ) -> bool:
        profile = self.profiles.get(profile_id)
        if profile is None:
            return False
        return (
            cursor["profile_id"] == profile_id
            and cursor["subject_id"] == subject_id
            and cursor["scope"] == scope
            and cursor["view_epoch"] == profile["generation_epoch"]
            and cursor["permission_revision"] == profile["permission_revision"]
            and cursor["revocation_epoch"] == profile["revocation_epoch"]
        )

    def try_redispatch_email(self) -> tuple[bool, str]:
        if (
            self.email_op["dispatch_marker"] == "potentially_dispatched"
            and not self.email_op["recipient_idempotency_verified"]
        ):
            return False, "dispatch_blocked_unknown_outcome"
        self.outbox_deliveries += 1
        return True, "dispatched"

    def apply_late_ack(self, ack_id: str) -> tuple[bool, str]:
        if ack_id in self.seen_ack_ids:
            return True, "duplicate_ack_ignored"
        self.seen_ack_ids.add(ack_id)
        if self.email_op["status"] == "settled":
            return True, "already_settled_ignored"
        reserved = self.email_op["budget_reserved_micros"]
        profile = self.profiles[self.email_op["profile_id"]]
        profile["budget_reserved_micros"] -= reserved
        profile["budget_settled_micros"] += reserved
        self.email_op["budget_reserved_micros"] = 0
        self.email_op["budget_settled_micros"] += reserved
        self.email_op["status"] = "settled"
        return True, "settled_once"

    def cancel_operation(self, *, before_dispatch_marker: bool, reserve_micros: int) -> tuple[str, int]:
        if before_dispatch_marker:
            return "cancelled_reserve_released", 0
        return "unknown_outcome_reserve_held", reserve_micros

    def record_boot_crash(self, profile_id: str, generation_id: str) -> dict:
        key = (profile_id, generation_id)
        count = self.boot_attempts.get(key, 0) + 1
        self.boot_attempts[key] = count
        if count >= self.max_boot_attempts:
            profile = self.profiles[profile_id]
            profile["emergency_block"] = True
            safe_id = profile["builtin_safe_generation_id"]
            safe_build = next((b for b in profile["builds"] if b["generation_id"] == safe_id), None)
            safe_error: str | None = None
            if safe_build is None:
                safe_error = "builtin_safe_missing"
            elif safe_build.get("build_kind") != "builtin_safe":
                safe_error = "builtin_safe_invalid_kind"
            elif not isinstance(safe_build.get("manifest"), dict):
                safe_error = "builtin_safe_invalid_manifest"
            elif safe_build["manifest"].get("plugins") != []:
                safe_error = "builtin_safe_has_plugins"
            else:
                ok, reason = verify_build_offline(
                    profile,
                    safe_build,
                    self.trusted_index,
                    self.pinned_envelope_digests,
                    global_revoked_build_digests=self.global_revoked_build_digests,
                    current_index_version=self.index_metadata_version,
                    candidate_index_version=self.index_metadata_version,
                )
                if not ok:
                    safe_error = f"builtin_safe_{reason}"
            if count == self.max_boot_attempts:
                profile["generation_epoch"] += 1
            if safe_error is not None:
                return {
                    "auto_retry_allowed": False,
                    "active_generation_id": profile["active_generation_id"],
                    "generation_epoch": profile["generation_epoch"],
                    "emergency_block": True,
                    "plugins_enabled": 0,
                    "safe_mode_error": safe_error,
                }
            if generation_id == safe_id:
                return {
                    "auto_retry_allowed": False,
                    "active_generation_id": profile["active_generation_id"],
                    "generation_epoch": profile["generation_epoch"],
                    "emergency_block": True,
                    "plugins_enabled": 0,
                    "safe_mode_error": "builtin_safe_crash_loop",
                }
            if profile["active_generation_id"] != safe_id:
                profile["active_generation_id"] = safe_id
            return {
                "auto_retry_allowed": False,
                "active_generation_id": profile["active_generation_id"],
                "generation_epoch": profile["generation_epoch"],
                "emergency_block": True,
                "plugins_enabled": 0,
            }
        return {"auto_retry_allowed": True, "attempts": count}


class TestRecoverySourceAlignment(unittest.TestCase):
    def test_contract_constants_and_v09_api_remain_aligned_and_unchanged(self) -> None:
        fixture = load_fixture()
        gov_consts = parse_rust_u64_consts(ROOT / "crates" / "guanxi-contract" / "src" / "governor.rs")
        mesh_consts = parse_rust_u64_consts(ROOT / "crates" / "guanxi-contract" / "src" / "mesh_ops.rs")
        actual = {**gov_consts, **mesh_consts}
        for key, expected in fixture["sla_constants_ms"].items():
            self.assertEqual(actual.get(key), expected, f"SLA constant mismatch for {key}")

        lib_text = (ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs").read_text(encoding="utf-8")
        ver_match = re.search(r'pub const CONTRACT_VERSION: &str = "([^"]+)";', lib_text)
        self.assertIsNotNone(ver_match)
        self.assertEqual(ver_match.group(1), fixture["contract_version_baseline"])

        ports_match = re.search(r"pub const CONTRACT_PORTS: \[&str; 9\] = \[(.*?)\];", lib_text, re.DOTALL)
        self.assertIsNotNone(ports_match)
        ports = re.findall(r'"([a-z_]+)"', ports_match.group(1))
        self.assertEqual(len(ports), fixture["baseline_port_count"])
        for mod_name in fixture["additive_v1_proposals"]["new_fields_by_module"]:
            self.assertIn(mod_name, ports)

        mesh_text = (ROOT / "crates" / "guanxi-contract" / "src" / "mesh_ops.rs").read_text(encoding="utf-8")
        self.assertIn("pub struct FencingEpoch(pub u64);", mesh_text)
        self.assertIn("LocalSingleNode,", mesh_text)
        self.assertIn("FleetLinearizable,", mesh_text)

        methods = parse_rpc_methods(ROOT / "crates" / "guanxi-contract" / "src" / "rpc" / "methods.rs")
        self.assertEqual(len(methods), fixture["baseline_rpc_method_count"])
        self.assertIn("governor.pause_all", methods)
        self.assertIn("governor.resume", methods)

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        schema_methods = schema["$defs"]["RpcMethod"]["enum"]
        self.assertEqual(schema_methods, methods)

        egress_zones, install_scopes = load_schema_enums(schema)
        for profile in fixture["profiles"]:
            for build in profile["builds"]:
                for plugin in build["manifest"]["plugins"]:
                    self.assertNotIn("capability_manifest", plugin)
                    self.assertIn(plugin["declared_permissions"]["egress_zone"], egress_zones)
                    self.assertIn(plugin["scope"], install_scopes)

        proposals = fixture["additive_v1_proposals"]
        self.assertFalse(proposals["changes_v0_9_api"])
        self.assertEqual(proposals["requires_issue"], "#35")
        self.assertIn("needs:joint-review", proposals["requires_labels"])
        self.assertIn("requested_by_subject_id", proposals["new_fields_by_module"]["governor"])
        self.assertEqual(
            proposals["server_derived_fields"].get("governor.requested_by_subject_id"),
            "derived_from_ipc_peer_identity_not_client_dto",
        )
        for proposed in proposals["proposed_methods"]:
            self.assertNotIn(proposed, methods, f"Proposed method {proposed} collided with v0.9 API")
        self.assertEqual(proposals["proposed_error_codes"][0]["code"], -32008)
        self.assertEqual(proposals["proposed_error_codes"][0]["params_version_field"], "params_schema_version")
        self.assertFalse(proposals["proposed_error_codes"][0]["in_v0_9"])
        reboot_fields = proposals["reboot_and_transport_fields"]
        self.assertIn("params_schema_version", reboot_fields["rpc"])
        self.assertIn("boot_id", reboot_fields["system_health_and_shutdown"])
        self.assertEqual(
            reboot_fields["off_volume_clean_shutdown_marker"],
            ["boot_nonce", "db_commit_epoch"],
        )
        # Cross-spec check with #78 (ownership_rpc_and_lifecycle.json).
        own_rpc = json.loads(
            (ROOT / "fixtures" / "epic32" / "ownership_rpc_and_lifecycle.json").read_text(encoding="utf-8")
        )
        scn12 = next(
            s for s in own_rpc["rpc_scenarios"] if s["scenario_id"] == "build_rollback_a_to_b_to_a_does_not_resurrect_access"
        )
        self.assertEqual(scn12["request"]["method"], "profile.switch_build")
        self.assertIn("profile.switch_build", proposals["proposed_methods"])
        self.assertEqual(scn12["request"]["params_schema_version"], 1)
        self.assertNotIn("params_schema_version", scn12["request"]["params"])
        self.assertTrue(
            {"profile_id", "expected_generation_id", "expected_epoch", "target_generation_id"}
            <= set(scn12["request"]["params"].keys())
        )
        self.assertIn("revocation_epoch", scn12["response"]["result"])
        own_mods = {e["module"]: set(e["proposed_fields"]) for e in own_rpc["n_minus_1_placement_table"]["domain_modules"]}
        self.assertIn("stop_scope", own_mods["governor"])
        self.assertIn("generation_epoch", own_mods["mesh_ops"])
        self.assertTrue({"subject_binding", "subject_id"} <= own_mods["vault_ipc"])

    def test_mock_resume_caveat_matches_source_and_docs_links_pass(self) -> None:
        mock_gov = (ROOT / "crates" / "guanxid" / "src" / "engine" / "governor.rs").read_text(encoding="utf-8")
        resume_slice = mock_gov.split("pub(crate) fn resume_with_budget", 1)[1].split("impl GovernorPort", 1)[0]
        self.assertIn("state.governor_paused = false;", resume_slice)
        self.assertNotIn("emergency_block", resume_slice)

        doc_text = DOC_PATH.read_text(encoding="utf-8")
        self.assertIn("MockEngine::resume_with_budget", doc_text)
        readme_text = DOCS_README_PATH.read_text(encoding="utf-8")
        self.assertIn("(architecture/profile-recovery.md)", readme_text)

        for path in (DOC_PATH, FIXTURE_PATH, Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(LOCAL_FILE_URI_RE.search(text), f"Forbidden file URI in {path.name}")
            self.assertIsNone(PERSONAL_HOME_RE.search(text), f"Forbidden personal path in {path.name}")

        errors: list[str] = []
        arch_fitness.check_docs_relative_links(ROOT, errors)
        self.assertEqual(errors, [], f"Docs relative link check failed: {errors}")


class TestRecoveryFixtureAndOperations(unittest.TestCase):
    def test_two_profiles_ten_agents_frozen_ui_sequence_and_five_operations(self) -> None:
        fixture = load_fixture()
        profiles = {p["profile_id"]: p for p in fixture["profiles"]}
        self.assertEqual(set(profiles.keys()), {"prof-alpha", "prof-beta"})

        agents = fixture["frozen_ui_scenario"]["agents"]
        self.assertEqual(len(agents), 10)
        self.assertEqual(fixture["frozen_ui_scenario"]["active_agent_count"], 10)
        self.assertEqual(len({a["agent_id"] for a in agents}), 10)
        self.assertEqual({a["profile_id"] for a in agents}, {"prof-alpha", "prof-beta"})

        steps = fixture["frozen_ui_scenario"]["steps"]
        actions = [s["action"] for s in steps]
        self.assertEqual(
            actions,
            [
                "independent_stop",
                "open_profile_picker",
                "launch_builtin_safe",
                "inspect_verified_build",
                "atomic_rollback_generation",
                "clear_emergency_block_after_reconcile",
                "resume_selected_tasks",
            ],
        )
        for step in steps:
            self.assertFalse(step["requires_custom_ui"])
            self.assertFalse(step["auto_resume_tasks"])
        for idx in (0, 1, 2, 3, 5):
            self.assertFalse(steps[idx]["requires_normal_queue"])
            self.assertEqual(steps[idx]["queue_priority"], "bypass")
        self.assertTrue(steps[0]["sets_emergency_block"])
        self.assertEqual(steps[2]["plugins_enabled"], 0)
        self.assertTrue(steps[3]["shows_build_metadata"])
        self.assertTrue(steps[4]["requires_normal_queue"])
        self.assertEqual(steps[4]["queue_priority"], "recovery_reserved")
        self.assertTrue(steps[4]["uses_reserved_recovery_capacity"])
        self.assertTrue(steps[6]["requires_normal_queue"])
        self.assertEqual(steps[6]["queue_priority"], "normal")
        self.assertFalse(steps[6]["uses_reserved_recovery_capacity"])

        self.assertEqual(fixture["minimal_generation_set"], ["active", "verified", "builtin_safe"])
        ops = {entry["operation"]: entry for entry in fixture["operations_matrix"]}
        self.assertEqual(
            set(ops.keys()),
            {
                "profile_switch",
                "profile_build_rollback",
                "plugin_dormant",
                "app_ab_rollback",
                "data_restore",
            },
        )
        self.assertEqual(len({tuple(o["changed_objects"]) for o in ops.values()}), 5)
        self.assertEqual(len({o["owner_component"] for o in ops.values()}), 5)
        self.assertNotEqual(ops["plugin_dormant"]["changed_objects"], ops["profile_build_rollback"]["changed_objects"])
        restore_op = ops["data_restore"]
        self.assertEqual(restore_op["changed_objects"], ["allowlisted_user_objects_in_live_db"])
        self.assertEqual(
            restore_op["runtime_storage_model"],
            "single_sqlcipher_file_single_short_transaction_no_live_dual_write",
        )
        self.assertEqual(
            restore_op["import_mode"],
            "single_transaction_import_into_current_live_db_no_file_swap_no_wal_shm_unlink",
        )
        self.assertEqual(restore_op["snapshot_role"], "read_only_source_of_allowlisted_user_objects_only")
        self.assertEqual(
            restore_op["unverified_history_or_missing_live_db_exit"],
            "fail_closed_block_external_recovery_outside_87_no_launches",
        )
        self.assertGreaterEqual(len(restore_op["forbidden_objects_never_imported"]), 10)
        for required_forbidden in (
            "policies_and_limits",
            "destination_trust_store",
            "revocations_and_revoked_peers",
            "outbox_and_dispatch_markers",
            "operation_key_receipts",
            "emergency_block",
        ):
            self.assertIn(required_forbidden, restore_op["forbidden_objects_never_imported"])

        stop_sem = fixture["stop_semantics"]
        self.assertEqual(stop_sem["distinct_actions"], ["pause", "cancel", "revoke"])
        self.assertFalse(stop_sem["governor_resume_clears_emergency_block"])
        self.assertFalse(stop_sem["tauri_without_swift_sufficient_for_independent_stop"])
        self.assertFalse(stop_sem["sm_app_service_swap_in_mvp"])
        self.assertFalse(stop_sem["profile_build_retention_inherits_app_slot"])
        marker_contract = stop_sem["clean_shutdown_marker_contract"]
        self.assertTrue(marker_contract["consumed_before_admission"])
        self.assertEqual(
            marker_contract["storage_volume"],
            "separate_trust_store_outside_data_volume_build_and_backup_snapshot",
        )
        self.assertIn("expected_boot_nonce", marker_contract["anchor_storage"])
        self.assertIn("expected_db_commit_epoch", marker_contract["anchor_storage"])
        self.assertTrue(marker_contract["unknown_inconsistent_or_unavailable_fails_closed"])
        self.assertFalse(marker_contract["auto_resume_on_full_os_trust_store_rollback"])
        self.assertIn("profile_id", marker_contract["integrity_and_anti_rollback"])
        self.assertIn("boot_nonce", marker_contract["integrity_and_anti_rollback"])
        self.assertIn("db_commit_epoch", marker_contract["integrity_and_anti_rollback"])
        self.assertEqual(marker_contract["hmac_fields"], ["profile_id", "boot_nonce", "db_commit_epoch"])
        self.assertEqual(
            marker_contract["startup_order"],
            [
                "read_off_volume_trust_store_and_verify_previous_marker",
                "invalidate_marker_and_increment_boot_nonce",
                "evaluate_admission_closed",
            ],
        )
        self.assertFalse(fixture["arbitrary_privileged_code_allowed"])
        self.assertGreaterEqual(len(fixture["protected_state_outside_snapshot"]), 10)
        self.assertEqual(len(fixture["external_sources"]), 5)

        expected_fields = set(fixture["immutable_build_fields"])
        self.assertEqual(
            expected_fields,
            {"theme", "layout", "ui_components", "features", "plugins", "dependency_versions", "settings"},
        )
        index = fixture["trusted_build_index"]
        self.assertEqual(tuple(index["signed_envelope_fields"]), ENVELOPE_FIELDS)
        self.assertNotIn("slot_role", index["signed_envelope_fields"])
        self.assertEqual(frozenset(index["immutable_build_kinds"]), ALLOWED_BUILD_KINDS)
        self.assertEqual(index["mutable_slot_role_source"], "profile_pointers_and_revocation_state")
        self.assertEqual(index["capability_diff_source"], "computed_from_verified_manifest")
        self.assertIsInstance(index["global_revoked_build_digests"], list)
        index_map = {
            (e["profile_id"], e["generation_id"]): e for e in index["entries"]
        }
        self.assertEqual(len(index_map), len(index["entries"]))
        builtin_safe_bundles: dict[str, tuple[str, dict]] = {}
        for profile in profiles.values():
            pid = profile["profile_id"]
            self.assertEqual(profile["contract_version"], fixture["contract_version_baseline"])
            for grant in profile["grants"]:
                self.assertIn("issued_at_revocation_epoch", grant)
                self.assertIsInstance(grant["expires_at_ms"], int)
                self.assertGreater(grant["expires_at_ms"], 0)
            builds_by_id = {}
            for build in profile["builds"]:
                gen_id = build["generation_id"]
                self.assertNotIn(gen_id, builds_by_id)
                builds_by_id[gen_id] = build
                self.assertNotIn("slot_role", build)
                self.assertIn(build["build_kind"], ALLOWED_BUILD_KINDS)
                self.assertIsInstance(build["built_at_ms"], int)
                self.assertGreater(build["built_at_ms"], 0)
                self.assertEqual(build["contract_version"], profile["contract_version"])
                self.assertRegex(build["digest_sha256"], LOWER_SHA256_RE)
                self.assertEqual(set(build["manifest"].keys()), expected_fields)
                self.assertTrue(has_complete_build_metadata(build["manifest"]))
                self.assertIn((pid, gen_id), index_map)
                idx_entry = index_map[(pid, gen_id)]
                self.assertEqual(idx_entry["digest_sha256"], build["digest_sha256"])
                self.assertEqual(idx_entry["build_metadata_version"], build["build_metadata_version"])
                self.assertLessEqual(build["build_metadata_version"], index["index_metadata_version"])
                if build["build_kind"] == "builtin_safe":
                    self.assertEqual(build["manifest"]["plugins"], [])
                    if gen_id in builtin_safe_bundles:
                        self.assertEqual(
                            builtin_safe_bundles[gen_id],
                            (build["digest_sha256"], build["manifest"]),
                        )
                    else:
                        builtin_safe_bundles[gen_id] = (build["digest_sha256"], build["manifest"])
            for ptr_key in ("active_generation_id", "verified_generation_id", "builtin_safe_generation_id"):
                self.assertIn(profile[ptr_key], builds_by_id, f"{pid}.{ptr_key} is dangling")
            self.assertEqual(builds_by_id[profile["builtin_safe_generation_id"]]["build_kind"], "builtin_safe")


class TestRecoveryStateMachineInvariants(unittest.TestCase):
    def test_rollback_preserves_protected_state_and_isolates_second_profile(self) -> None:
        fixture = load_fixture()
        model = RecoveryModel(fixture)
        alpha_before = copy.deepcopy(model.profiles["prof-alpha"])
        beta_before = copy.deepcopy(model.profiles["prof-beta"])

        model.emergency_stop_all_local()
        self.assertTrue(model.profiles["prof-alpha"]["emergency_block"])
        self.assertTrue(model.profiles["prof-beta"]["emergency_block"])
        for agent in model.agents:
            self.assertNotEqual(agent["state"], "running")
        self.assertEqual(
            next(a["state"] for a in model.agents if a["lease_scope"] == "FleetLinearizable"),
            "unconfirmed_stop",
        )

        # governor.resume must fail closed while emergency_block is set, even with a matching pause epoch.
        model.profiles["prof-alpha"]["pause_epoch"] = 1
        ok, reason = model.governor_resume("prof-alpha", expected_pause_epoch=1)
        self.assertFalse(ok)
        self.assertEqual(reason, "emergency_block_active")
        self.assertTrue(model.profiles["prof-alpha"]["emergency_block"])

        # Rollback alpha gen-alpha-b -> gen-alpha-a (epoch 2 -> 3) updates mutable slot roles without changing envelope SHA-256.
        build_a = next(b for b in alpha_before["builds"] if b["generation_id"] == "gen-alpha-a")
        build_b = next(b for b in alpha_before["builds"] if b["generation_id"] == "gen-alpha-b")
        sha_a_before = canonical_build_envelope_sha256(build_a)
        sha_b_before = canonical_build_envelope_sha256(build_b)
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-alpha-b"), "active")
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-alpha-a"), "verified")
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-builtin-safe"), "builtin_safe")
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-alpha-revoked"), "candidate_revoked")

        ok, code, status = model.switch_build("prof-alpha", "op-rb-1", "gen-alpha-b", 2, "gen-alpha-a")
        self.assertTrue(ok)
        self.assertEqual((code, status), (0, "switched:gen-alpha-a@epoch=3"))

        alpha_after = model.profiles["prof-alpha"]
        self.assertEqual(alpha_after["active_generation_id"], "gen-alpha-a")
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-alpha-a"), "active")
        self.assertEqual(model.slot_role_for("prof-alpha", "gen-alpha-b"), "inactive")
        self.assertEqual(
            canonical_build_envelope_sha256(next(b for b in alpha_after["builds"] if b["generation_id"] == "gen-alpha-a")),
            sha_a_before,
        )
        self.assertEqual(
            canonical_build_envelope_sha256(next(b for b in alpha_after["builds"] if b["generation_id"] == "gen-alpha-b")),
            sha_b_before,
        )
        self.assertEqual(alpha_after["generation_epoch"], alpha_before["generation_epoch"] + 1)
        for protected_key in (
            "policies_sha256",
            "permission_revision",
            "revocation_epoch",
            "revoked_build_digests",
            "grants",
            "audit_log_ids",
            "budget_reserved_micros",
            "budget_settled_micros",
            "db_schema_version",
        ):
            self.assertEqual(alpha_after[protected_key], alpha_before[protected_key])
        self.assertTrue(alpha_after["emergency_block"])

        # Second profile untouched except its own emergency_block flag from global Stop.
        beta_after = copy.deepcopy(model.profiles["prof-beta"])
        beta_after["emergency_block"] = beta_before["emergency_block"]
        self.assertEqual(beta_after, beta_before)
        for grant in model.profiles["prof-alpha"]["grants"]:
            self.assertFalse(model.grant_is_valid("prof-beta", grant))

    def test_cas_allows_at_most_one_of_two_even_with_same_json_rpc_id(self) -> None:
        fixture = load_fixture()
        reqs = fixture["cas_aba_scenario"]["concurrent_requests"]
        self.assertEqual(reqs[0]["json_rpc_id"], reqs[1]["json_rpc_id"])
        self.assertNotEqual(reqs[0]["operation_key"], reqs[1]["operation_key"])

        for order in ((reqs[0], reqs[1]), (reqs[1], reqs[0])):
            model = RecoveryModel(fixture)
            outcomes = [
                model.switch_build(
                    fixture["cas_aba_scenario"]["profile_id"],
                    r["operation_key"],
                    r["expected_generation_id"],
                    r["expected_epoch"],
                    r["target_generation_id"],
                )
                for r in order
            ]
            self.assertEqual(sum(1 for ok, _, _ in outcomes if ok), 1)
            rejected = [o for o in outcomes if not o[0]][0]
            self.assertEqual(rejected[1], -32003)
            self.assertEqual(model.profiles["prof-alpha"]["generation_epoch"], 3)

            # Exact replay returns the stored result (no epoch bump); mutated params or schema version fail closed.
            winner = order[0]
            winner_outcome = outcomes[0]
            replay = model.switch_build(
                "prof-alpha",
                winner["operation_key"],
                winner["expected_generation_id"],
                winner["expected_epoch"],
                winner["target_generation_id"],
            )
            self.assertEqual(replay, winner_outcome)
            self.assertEqual(replay, (True, 0, f"switched:{winner['target_generation_id']}@epoch=3"))
            self.assertEqual(model.profiles["prof-alpha"]["generation_epoch"], 3)
            tampered = model.switch_build(
                "prof-alpha",
                winner["operation_key"],
                winner["expected_generation_id"],
                winner["expected_epoch"],
                "gen-alpha-b",
            )
            self.assertEqual(tampered, (False, -32008, "operation_key_param_conflict"))
            schema_conflict = model.switch_build(
                "prof-alpha",
                winner["operation_key"],
                winner["expected_generation_id"],
                winner["expected_epoch"],
                winner["target_generation_id"],
                params_schema_version=2,
            )
            self.assertEqual(schema_conflict, (False, -32008, "operation_key_param_conflict"))
            for bad_schema_ver in ("v1", 0, True, 0x1_0000_0000):
                bad_ver = model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    winner["target_generation_id"],
                    params_schema_version=bad_schema_ver,
                )
                self.assertEqual(bad_ver, (False, -32602, "invalid_params_schema_version"))
                self.assertEqual(model.profiles["prof-alpha"]["generation_epoch"], 3)

            # Revoked or stale caller authority fails closed before param-conflict or replay disclosure.
            self.assertEqual(
                model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    "gen-alpha-b",
                    caller_revoked=True,
                ),
                (False, -32001, "replay_access_denied"),
            )
            self.assertEqual(
                model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    winner["target_generation_id"],
                    caller_permission_revision=model.profiles["prof-alpha"]["permission_revision"] - 1,
                ),
                (False, -32001, "replay_access_denied"),
            )
            self.assertEqual(
                model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    winner["target_generation_id"],
                    caller_revocation_epoch=model.profiles["prof-alpha"]["revocation_epoch"] - 1,
                ),
                (False, -32001, "replay_access_denied"),
            )

            # Cross-profile reuse of the same operation_key must not collide or leak.
            beta_switch = model.switch_build(
                "prof-beta",
                winner["operation_key"],
                "gen-beta-1",
                1,
                "gen-builtin-safe",
            )
            self.assertEqual(beta_switch, (True, 0, "switched:gen-builtin-safe@epoch=2"))
            self.assertEqual(model.profiles["prof-beta"]["generation_epoch"], 2)

            # Wrong owner cannot probe operation_key existence or switch build.
            foreign = model.switch_build(
                "prof-alpha",
                winner["operation_key"],
                winner["expected_generation_id"],
                winner["expected_epoch"],
                winner["target_generation_id"],
                owner_user_id="user-other-2",
            )
            self.assertEqual(foreign, (False, -32001, "forbidden_profile"))

            # Monotonic TUF index rollback is rejected independently of build_metadata_version.
            idx_rollback = model.switch_build(
                "prof-alpha",
                "op-idx-rollback",
                model.profiles["prof-alpha"]["active_generation_id"],
                3,
                "gen-alpha-b",
                candidate_index_version=model.index_metadata_version - 1,
            )
            self.assertEqual(idx_rollback, (False, -32001, "metadata_rollback_rejected"))

            # If profile permission_revision or revocation_epoch advances after receipt commit, replay fails closed.
            rev_model = copy.deepcopy(model)
            rev_model.profiles["prof-alpha"]["revocation_epoch"] += 1
            self.assertEqual(
                rev_model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    winner["target_generation_id"],
                ),
                (False, -32001, "replay_access_revoked"),
            )
            perm_model = copy.deepcopy(model)
            perm_model.profiles["prof-alpha"]["permission_revision"] += 1
            self.assertEqual(
                perm_model.switch_build(
                    "prof-alpha",
                    winner["operation_key"],
                    winner["expected_generation_id"],
                    winner["expected_epoch"],
                    winner["target_generation_id"],
                ),
                (False, -32001, "replay_access_revoked"),
            )

    def test_aba_never_restores_authority_and_late_ack_settles_once(self) -> None:
        fixture = load_fixture()
        aba = fixture["cas_aba_scenario"]
        history = aba["aba_history"]
        self.assertEqual(history[0]["digest_sha256"], history[2]["digest_sha256"])
        self.assertNotEqual(history[0]["digest_sha256"], history[1]["digest_sha256"])
        self.assertLess(history[0]["epoch"], history[1]["epoch"])
        self.assertLess(history[1]["epoch"], history[2]["epoch"])

        model = RecoveryModel(fixture)
        model.emergency_stop_all_local()
        ok, _, _ = model.switch_build("prof-alpha", "op-aba-1", "gen-alpha-b", 2, "gen-alpha-a")
        self.assertTrue(ok)
        self.assertEqual(model.profiles["prof-alpha"]["generation_epoch"], history[2]["epoch"])

        self.assertFalse(model.grant_is_valid("prof-alpha", aba["stale_grant"]))
        self.assertFalse(
            model.cursor_is_valid(
                aba["stale_cursor"],
                profile_id="prof-alpha",
                subject_id="user-owner-1",
                scope="profile:prof-alpha",
            )
        )
        fresh_cursor = {
            "profile_id": "prof-alpha",
            "subject_id": "user-owner-1",
            "scope": "profile:prof-alpha",
            "view_epoch": 3,
            "permission_revision": 7,
            "revocation_epoch": 4,
        }
        self.assertTrue(
            model.cursor_is_valid(
                fresh_cursor,
                profile_id="prof-alpha",
                subject_id="user-owner-1",
                scope="profile:prof-alpha",
            )
        )
        self.assertFalse(
            model.cursor_is_valid(
                fresh_cursor,
                profile_id="prof-beta",
                subject_id="user-owner-1",
                scope="profile:prof-alpha",
            )
        )
        self.assertFalse(
            model.cursor_is_valid(
                fresh_cursor,
                profile_id="prof-alpha",
                subject_id="user-other-2",
                scope="profile:prof-alpha",
            )
        )
        self.assertFalse(
            model.cursor_is_valid(
                fresh_cursor,
                profile_id="prof-alpha",
                subject_id="user-owner-1",
                scope="project:proj-1",
            )
        )
        rev_stale_cursor = dict(fresh_cursor, revocation_epoch=3)
        self.assertFalse(
            model.cursor_is_valid(
                rev_stale_cursor,
                profile_id="prof-alpha",
                subject_id="user-owner-1",
                scope="profile:prof-alpha",
            )
        )

        # Grant TTL and revocation_epoch checks.
        valid_grant_at_epoch3 = {
            "grant_id": "grant-alpha-e3",
            "profile_id": "prof-alpha",
            "issued_at_epoch": 3,
            "issued_at_permission_revision": 7,
            "issued_at_revocation_epoch": 4,
            "expires_at_ms": 1766572800000,
            "revoked": False,
        }
        self.assertTrue(model.grant_is_valid("prof-alpha", valid_grant_at_epoch3, now_ms=1766572799999))
        self.assertFalse(model.grant_is_valid("prof-alpha", valid_grant_at_epoch3, now_ms=1766572800000))
        self.assertFalse(
            model.grant_is_valid("prof-alpha", dict(valid_grant_at_epoch3, issued_at_revocation_epoch=3))
        )
        self.assertFalse(
            model.grant_is_valid("prof-alpha", dict(valid_grant_at_epoch3, issued_at_permission_revision=6))
        )
        self.assertFalse(
            model.grant_is_valid("prof-alpha", dict(valid_grant_at_epoch3, issued_at_permission_revision=8))
        )
        self.assertFalse(
            model.grant_is_valid("prof-alpha", dict(valid_grant_at_epoch3, issued_at_revocation_epoch=5))
        )

        revoked_email_grant = next(
            g for g in model.profiles["prof-alpha"]["grants"] if g["grant_id"] == "grant-alpha-email"
        )
        self.assertFalse(model.grant_is_valid("prof-alpha", revoked_email_grant))

        # Rollback and safe mode never re-send email op-email-01.
        redispatch_ok, redispatch_reason = model.try_redispatch_email()
        self.assertFalse(redispatch_ok)
        self.assertEqual(redispatch_reason, "dispatch_blocked_unknown_outcome")
        self.assertEqual(model.outbox_deliveries, 1)

        # Late ACK settles reserved budget once; same and distinct duplicate ACKs preserve totals.
        model.apply_late_ack("ack-email-1")
        self.assertEqual(model.profiles["prof-alpha"]["budget_reserved_micros"], 0)
        self.assertEqual(model.profiles["prof-alpha"]["budget_settled_micros"], 17000)
        self.assertEqual(model.email_op["budget_reserved_micros"], 0)
        self.assertEqual(model.email_op["budget_settled_micros"], 12000)
        self.assertEqual(model.email_op["status"], "settled")
        self.assertTrue(model.profiles["prof-alpha"]["emergency_block"])
        self.assertFalse(model.grant_is_valid("prof-alpha", revoked_email_grant))

        _, dup_status = model.apply_late_ack("ack-email-1")
        self.assertEqual(dup_status, "duplicate_ack_ignored")
        self.assertEqual(model.profiles["prof-alpha"]["budget_settled_micros"], 17000)
        self.assertEqual(model.email_op["budget_settled_micros"], 12000)
        self.assertEqual(model.outbox_deliveries, 1)

        _, second_ack_status = model.apply_late_ack("ack-email-2")
        self.assertEqual(second_ack_status, "already_settled_ignored")
        self.assertEqual(model.profiles["prof-alpha"]["budget_reserved_micros"], 0)
        self.assertEqual(model.profiles["prof-alpha"]["budget_settled_micros"], 17000)
        self.assertEqual(model.email_op["budget_reserved_micros"], 0)
        self.assertEqual(model.email_op["budget_settled_micros"], 12000)
        self.assertEqual(model.outbox_deliveries, 1)

        # Cancel before dispatch_marker releases reserve; after dispatch_marker holds it.
        self.assertEqual(model.cancel_operation(before_dispatch_marker=True, reserve_micros=500)[1], 0)
        self.assertEqual(model.cancel_operation(before_dispatch_marker=False, reserve_micros=500)[1], 500)

    def test_data_restore_allowlisted_import_and_fail_closed_boundaries(self) -> None:
        fixture = load_fixture()
        model = RecoveryModel(fixture)
        ok, _, _ = model.switch_build("prof-alpha", "op-pre-restore", "gen-alpha-b", 2, "gen-alpha-a")
        self.assertTrue(ok)
        foreign_receipt_key = ("user-other-2", "prof-alpha", "profile.switch_build", "op-foreign-owner")
        model.operation_receipts[foreign_receipt_key] = {"params_sig": "foreign", "result": (True, 0, "foreign")}
        # Settle op-email-01 so snapshot data can neither resurrect reserve nor overwrite Outbox.
        model.apply_late_ack("ack-restore-1")
        model.profiles["prof-alpha"]["revoked_peers"] = ["peer-rev-1"]
        model.profiles["prof-alpha"]["destination_trust_bindings"] = ["binding-live-1"]
        model.profiles["prof-alpha"]["user_objects"] = {"notes": "live-v1"}
        live_before = copy.deepcopy(model.profiles["prof-alpha"])
        live_email_before = copy.deepcopy(model.email_op)
        live_receipts_before = copy.deepcopy(model.operation_receipts)

        older_snapshot = copy.deepcopy(fixture["profiles"][0])
        older_snapshot["policies_sha256"] = "00" * 32
        older_snapshot["revoked_peers"] = []
        older_snapshot["destination_trust_bindings"] = []
        older_snapshot["revocation_epoch"] = 1
        older_snapshot["permission_revision"] = 1
        older_snapshot["generation_epoch"] = 1
        older_snapshot["revoked_build_digests"] = []
        older_snapshot["budget_reserved_micros"] = 12000
        older_snapshot["budget_settled_micros"] = 1000
        older_snapshot["audit_log_ids"] = ["aud-alpha-0"]
        older_snapshot["emergency_block"] = False
        older_snapshot["grants"] = [dict(g, revoked=False) for g in older_snapshot["grants"]]
        older_snapshot["email_op"] = copy.deepcopy(fixture["frozen_ui_scenario"]["email_operation"])
        older_snapshot["operation_receipts"] = {
            ("user-spoofed", "prof-alpha", "profile.switch_build", "op-spoofed"): {"result": (True, 0, "spoof")},
            ("user-owner-1", "prof-beta", "profile.switch_build", "op-wrong-prof"): {"result": (True, 0, "wrong")},
        }
        older_snapshot["user_objects"] = {"notes": "from_backup_pre_hook"}

        # Failure before SQLCipher COMMIT leaves live DB completely unchanged and blocked.
        for stage in ("read_snapshot", "before_commit"):
            crashed = model.data_restore_from_snapshot("prof-alpha", older_snapshot, crash_at_stage=stage)
            self.assertFalse(crashed["ok"])
            self.assertTrue(crashed["writes_blocked"])
            self.assertTrue(crashed["emergency_block"])
            self.assertFalse(crashed["admission_open"])
            self.assertFalse(crashed["auto_resume_tasks"])
            self.assertEqual(model.profiles["prof-alpha"]["user_objects"], {"notes": "live-v1"})
            self.assertEqual(model.profiles["prof-alpha"]["policies_sha256"], live_before["policies_sha256"])

        # Missing live DB, unverified history, unverified/mismatched/incompatible snapshot all fail closed.
        for kwargs, expected_reason, expected_route in (
            ({"live_db_readable": False}, "protected_history_unverified", "external_disaster_recovery_outside_87"),
            ({"protected_history_verified": False}, "protected_history_unverified", "external_disaster_recovery_outside_87"),
            ({"snapshot_verified": False}, "snapshot_unverified", "external_disaster_recovery_outside_87"),
            ({"snapshot": dict(older_snapshot, profile_id="prof-beta")}, "snapshot_profile_mismatch", None),
            ({"snapshot": dict(older_snapshot, owner_user_id="user-other-2")}, "snapshot_owner_mismatch", None),
            ({"snapshot_schema_compatible": False}, "snapshot_schema_incompatible", None),
        ):
            fail_model = RecoveryModel(fixture)
            fail_model.profiles["prof-alpha"]["user_objects"] = {"notes": "live-keep"}
            snap = kwargs.pop("snapshot", older_snapshot)
            res = fail_model.data_restore_from_snapshot("prof-alpha", snap, **kwargs)
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], expected_reason)
            if expected_route is not None:
                self.assertEqual(res["recovery_route"], expected_route)
            self.assertTrue(res["writes_blocked"])
            self.assertTrue(res["emergency_block"])
            self.assertFalse(res["admission_open"])
            self.assertFalse(res["auto_resume_tasks"])
            self.assertEqual(fail_model.profiles["prof-alpha"]["user_objects"], {"notes": "live-keep"})

        # Single-transaction import writes ONLY allowlisted user objects even if caller asks for protected keys.
        restored = model.data_restore_from_snapshot(
            "prof-alpha",
            older_snapshot,
            allowed_fields=frozenset(
                {
                    "user_objects",
                    "policies_sha256",
                    "revoked_peers",
                    "destination_trust_bindings",
                    "email_op",
                    "operation_receipts",
                }
            ),
        )
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["imported_fields"], ["user_objects"])
        self.assertEqual(restored["import_source"], "read_only_verified_snapshot")
        self.assertTrue(restored["writes_blocked"])
        self.assertTrue(restored["emergency_block"])
        self.assertFalse(restored["admission_open"])
        self.assertFalse(restored["auto_resume_tasks"])
        after = model.profiles["prof-alpha"]
        self.assertEqual(after["user_objects"], {"notes": "from_backup_pre_hook"})
        for protected_key in (
            "policies_sha256",
            "revoked_peers",
            "destination_trust_bindings",
            "revocation_epoch",
            "permission_revision",
            "generation_epoch",
            "revoked_build_digests",
            "grants",
            "budget_reserved_micros",
            "budget_settled_micros",
            "audit_log_ids",
        ):
            self.assertEqual(after[protected_key], live_before[protected_key])
        self.assertEqual(model.email_op, live_email_before)
        self.assertEqual(model.operation_receipts, live_receipts_before)
        self.assertFalse(model.try_redispatch_email()[0])
        self.assertEqual(
            model.switch_build("prof-alpha", "op-pre-restore", "gen-alpha-b", 2, "gen-alpha-a"),
            (True, 0, "switched:gen-alpha-a@epoch=3"),
        )

        # Crash after COMMIT before reply keeps imported user objects, protected state intact, and stays blocked.
        after_crash_model = RecoveryModel(fixture)
        after_crash_model.profiles["prof-alpha"]["user_objects"] = {"notes": "live-v1"}
        divergent_snap = copy.deepcopy(older_snapshot)
        divergent_snap["email_op"] = dict(
            fixture["frozen_ui_scenario"]["email_operation"],
            operation_key="op-email-02",
        )
        live_op_before = copy.deepcopy(after_crash_model.email_op)
        live_policies_before = after_crash_model.profiles["prof-alpha"]["policies_sha256"]
        live_reserved_before = after_crash_model.profiles["prof-alpha"]["budget_reserved_micros"]
        post_commit = after_crash_model.data_restore_from_snapshot(
            "prof-alpha",
            divergent_snap,
            crash_at_stage="after_commit_before_reply",
        )
        self.assertFalse(post_commit["ok"])
        self.assertEqual(post_commit["reason"], "crashed_after_commit_before_reply")
        self.assertTrue(post_commit["emergency_block"])
        self.assertFalse(post_commit["admission_open"])
        self.assertFalse(post_commit["auto_resume_tasks"])
        self.assertEqual(after_crash_model.profiles["prof-alpha"]["user_objects"], {"notes": "from_backup_pre_hook"})
        self.assertEqual(after_crash_model.profiles["prof-alpha"]["policies_sha256"], live_policies_before)
        self.assertEqual(after_crash_model.profiles["prof-alpha"]["budget_reserved_micros"], live_reserved_before)
        self.assertEqual(after_crash_model.email_op, live_op_before)

    def test_offline_verification_exits_and_crash_loop(self) -> None:
        fixture = load_fixture()
        model = RecoveryModel(fixture)
        profile = model.profiles["prof-alpha"]
        good = next(b for b in profile["builds"] if b["generation_id"] == "gen-alpha-a")
        idx = model.trusted_index
        pins = model.pinned_envelope_digests
        idx_v = model.index_metadata_version
        self.assertEqual(
            verify_build_offline(profile, good, idx, pins, current_index_version=idx_v, candidate_index_version=idx_v),
            (True, "ok"),
        )

        # Index rollback rejected; older build_metadata_version under current index is allowed.
        self.assertEqual(
            verify_build_offline(
                profile, good, idx, pins, current_index_version=idx_v, candidate_index_version=idx_v - 1
            ),
            (False, "metadata_rollback_rejected"),
        )

        unverified = copy.deepcopy(good)
        unverified["provenance_verified"] = False
        self.assertEqual(verify_build_offline(profile, unverified, idx, pins), (False, "unverified_provenance"))

        unpinned = copy.deepcopy(good)
        unpinned["generation_id"] = "gen-alpha-unknown"
        self.assertEqual(verify_build_offline(profile, unpinned, idx, pins), (False, "unpinned_artifact_digest"))

        digest_tampered = copy.deepcopy(good)
        digest_tampered["digest_sha256"] = "ff" * 32
        self.assertEqual(verify_build_offline(profile, digest_tampered, idx, pins), (False, "digest_mismatch"))

        tampered = copy.deepcopy(good)
        tampered["manifest"]["settings"]["density"] = "broken"
        self.assertEqual(verify_build_offline(profile, tampered, idx, pins), (False, "corrupted_artifact"))

        # Signed envelope covers built_at_ms, build_kind, db_schema_min/max, and build_metadata_version.
        date_tampered = copy.deepcopy(good)
        date_tampered["built_at_ms"] += 1000
        self.assertEqual(verify_build_offline(profile, date_tampered, idx, pins), (False, "corrupted_artifact"))

        kind_tampered = copy.deepcopy(good)
        kind_tampered["build_kind"] = "builtin_safe"
        self.assertEqual(verify_build_offline(profile, kind_tampered, idx, pins), (False, "corrupted_artifact"))

        schema_widened = copy.deepcopy(good)
        schema_widened["db_schema_min"] = 1
        schema_widened["db_schema_max"] = 99
        self.assertEqual(verify_build_offline(profile, schema_widened, idx, pins), (False, "corrupted_artifact"))

        meta_tampered = copy.deepcopy(good)
        meta_tampered["build_metadata_version"] = 10
        self.assertEqual(
            verify_build_offline(profile, meta_tampered, idx, pins, current_index_version=idx_v, candidate_index_version=idx_v),
            (False, "metadata_version_mismatch"),
        )
        idx_over = copy.deepcopy(idx)
        idx_over[("prof-alpha", "gen-alpha-a")]["build_metadata_version"] = idx_v + 1
        over_build = copy.deepcopy(good)
        over_build["build_metadata_version"] = idx_v + 1
        self.assertEqual(
            verify_build_offline(profile, over_build, idx_over, pins, current_index_version=idx_v, candidate_index_version=idx_v),
            (False, "metadata_version_mismatch"),
        )

        bad_contract = copy.deepcopy(good)
        bad_contract["contract_version"] = "0.8.0"
        self.assertEqual(
            verify_build_offline(profile, bad_contract, idx, pins), (False, "incompatible_contract_version")
        )

        missing_plugin_sha = copy.deepcopy(good)
        del missing_plugin_sha["manifest"]["plugins"][0]["sha256"]
        self.assertEqual(
            verify_build_offline(profile, missing_plugin_sha, idx, pins), (False, "incomplete_build_metadata")
        )

        missing_dep_lock = copy.deepcopy(good)
        del missing_dep_lock["manifest"]["dependency_versions"]["contract_ts"]["lock_sha256"]
        self.assertEqual(
            verify_build_offline(profile, missing_dep_lock, idx, pins), (False, "incomplete_build_metadata")
        )

        bad_egress = copy.deepcopy(good)
        bad_egress["manifest"]["plugins"][0]["declared_permissions"]["egress_zone"] = "ZeroEgress"
        self.assertFalse(has_complete_build_metadata(bad_egress["manifest"]))
        self.assertEqual(
            verify_build_offline(profile, bad_egress, idx, pins), (False, "incomplete_build_metadata")
        )

        bad_scope = copy.deepcopy(good)
        bad_scope["manifest"]["plugins"][0]["scope"] = "UserPlugin"
        self.assertFalse(has_complete_build_metadata(bad_scope["manifest"]))
        self.assertEqual(
            verify_build_offline(profile, bad_scope, idx, pins), (False, "incomplete_build_metadata")
        )

        collision_plugin = copy.deepcopy(good)
        collision_plugin["manifest"]["plugins"][0]["capability_manifest"] = {"permissions": []}
        self.assertFalse(has_complete_build_metadata(collision_plugin["manifest"]))

        offline_missing = copy.deepcopy(good)
        offline_missing["offline_available"] = False
        self.assertEqual(verify_build_offline(profile, offline_missing, idx, pins), (False, "offline_unavailable"))

        mixed = copy.deepcopy(good)
        mixed["mixed_generation_files"] = True
        self.assertEqual(verify_build_offline(profile, mixed, idx, pins), (False, "mixed_generation_files"))

        # Validly pinned incompatible migration and reversed schema bounds fail closed.
        for s_min, s_max in ((4, 5), (3, 2)):
            bad_schema = copy.deepcopy(good)
            bad_schema["db_schema_min"] = s_min
            bad_schema["db_schema_max"] = s_max
            local_pins = dict(pins)
            local_pins[("prof-alpha", "gen-alpha-a", bad_schema["digest_sha256"])] = canonical_build_envelope_sha256(
                bad_schema
            )
            self.assertEqual(
                verify_build_offline(profile, bad_schema, idx, local_pins),
                (False, "incompatible_migration"),
            )

        # CapabilityDiff is computed from verified manifests: spoofing flag to False cannot bypass L4.
        beta_cand = next(b for b in profile["builds"] if b["generation_id"] == "gen-alpha-b")
        spoofed_flag_cand = copy.deepcopy(beta_cand)
        spoofed_flag_cand["capability_diff_expands_permissions"] = False
        self.assertEqual(
            verify_build_offline(profile, spoofed_flag_cand, idx, pins, baseline_build=good),
            (False, "capability_expansion_requires_l4"),
        )
        self.assertEqual(
            verify_build_offline(profile, spoofed_flag_cand, idx, pins, baseline_build=good, l4_approved=True),
            (True, "ok"),
        )

        # Changed egress_zone on a validly pinned build also requires L4 even when flag is False.
        egress_expand = copy.deepcopy(good)
        egress_expand["capability_diff_expands_permissions"] = False
        egress_expand["manifest"]["plugins"][0]["declared_permissions"]["egress_zone"] = "local_only"
        egress_pins = dict(pins)
        egress_pins[("prof-alpha", "gen-alpha-a", egress_expand["digest_sha256"])] = canonical_build_envelope_sha256(
            egress_expand
        )
        self.assertEqual(
            verify_build_offline(profile, egress_expand, idx, egress_pins, baseline_build=beta_cand),
            (False, "capability_expansion_requires_l4"),
        )
        # Escalating InstallScope user_plugin -> harness_self_evolution (or adding one) requires L4
        # even when permissions and egress_zone are unchanged.
        scope_expand = copy.deepcopy(good)
        scope_expand["capability_diff_expands_permissions"] = False
        scope_expand["manifest"]["plugins"][0]["scope"] = "harness_self_evolution"
        scope_pins = dict(pins)
        scope_pins[("prof-alpha", "gen-alpha-a", scope_expand["digest_sha256"])] = canonical_build_envelope_sha256(
            scope_expand
        )
        scope_diff = compute_capability_diff(beta_cand["manifest"], scope_expand["manifest"])
        self.assertTrue(scope_diff["requires_l4"])
        self.assertEqual(scope_diff["changed_scopes"], ["plug.notes:user_plugin->harness_self_evolution"])
        self.assertEqual(
            verify_build_offline(profile, scope_expand, idx, scope_pins, baseline_build=beta_cand),
            (False, "capability_expansion_requires_l4"),
        )
        self.assertEqual(
            verify_build_offline(profile, scope_expand, idx, scope_pins, baseline_build=beta_cand, l4_approved=True),
            (True, "ok"),
        )
        new_self_evo = copy.deepcopy(good)
        new_self_evo["manifest"]["plugins"].append(
            {
                "plugin_id": "plug.selfevo",
                "version": "1.0.0",
                "sha256": "5500000055000000550000005500000055000000550000005500000055000000",
                "declared_permissions": {"permissions": [], "egress_zone": "zero_egress"},
                "scope": "harness_self_evolution",
            }
        )
        new_evo_diff = compute_capability_diff(good["manifest"], new_self_evo["manifest"])
        self.assertTrue(new_evo_diff["requires_l4"])
        self.assertEqual(new_evo_diff["changed_scopes"], ["plug.selfevo:none->harness_self_evolution"])
        same_evo_diff = compute_capability_diff(scope_expand["manifest"], scope_expand["manifest"])
        self.assertFalse(same_evo_diff["requires_l4"])
        self.assertEqual(same_evo_diff["changed_scopes"], [])
        tampered_base = copy.deepcopy(beta_cand)
        tampered_base["manifest"]["settings"]["density"] = "tampered"
        self.assertEqual(
            verify_build_offline(profile, good, idx, pins, baseline_build=tampered_base),
            (False, "baseline_unverified"),
        )
        revoked_base_profile = copy.deepcopy(profile)
        revoked_base_profile["revoked_build_digests"].append(beta_cand["digest_sha256"])
        self.assertEqual(
            verify_build_offline(revoked_base_profile, good, idx, pins, baseline_build=beta_cand),
            (False, "baseline_unverified"),
        )

        # Pinned builtin_safe with non-empty plugins is rejected directly by verify_build_offline.
        safe_with_plug = copy.deepcopy(next(b for b in profile["builds"] if b["generation_id"] == "gen-builtin-safe"))
        safe_with_plug["manifest"]["plugins"] = [copy.deepcopy(good["manifest"]["plugins"][0])]
        safe_plug_pins = dict(pins)
        safe_plug_pins[("prof-alpha", "gen-builtin-safe", safe_with_plug["digest_sha256"])] = (
            canonical_build_envelope_sha256(safe_with_plug)
        )
        self.assertEqual(
            verify_build_offline(profile, safe_with_plug, idx, safe_plug_pins),
            (False, "builtin_safe_has_plugins"),
        )

        # Revoked elevated active build cannot mask capability expansion on switch_build;
        # switch_build falls back to unrevoked verified build, and fails closed if both are revoked.
        elev_model = RecoveryModel(fixture)
        elev_prof = elev_model.profiles["prof-alpha"]
        elev_active = next(b for b in elev_prof["builds"] if b["generation_id"] == "gen-alpha-b")
        elev_active["manifest"]["plugins"][0]["scope"] = "harness_self_evolution"
        elev_active["manifest"]["plugins"][0]["declared_permissions"]["egress_zone"] = "local_only"
        elev_model.pinned_envelope_digests[("prof-alpha", "gen-alpha-b", elev_active["digest_sha256"])] = (
            canonical_build_envelope_sha256(elev_active)
        )
        elev_prof["revoked_build_digests"].append(elev_active["digest_sha256"])
        elev_cand = copy.deepcopy(elev_active)
        elev_cand["generation_id"] = "gen-alpha-c"
        elev_cand["digest_sha256"] = "99" * 32
        elev_cand["build_metadata_version"] = 13
        elev_prof["builds"].append(elev_cand)
        elev_model.trusted_index[("prof-alpha", "gen-alpha-c")] = {
            "digest_sha256": elev_cand["digest_sha256"],
            "build_metadata_version": 13,
        }
        elev_model.pinned_envelope_digests[("prof-alpha", "gen-alpha-c", elev_cand["digest_sha256"])] = (
            canonical_build_envelope_sha256(elev_cand)
        )
        self.assertEqual(
            elev_model.switch_build("prof-alpha", "op-elev-no-l4", "gen-alpha-b", 2, "gen-alpha-c"),
            (False, -32001, "capability_expansion_requires_l4"),
        )
        self.assertEqual(
            elev_model.switch_build("prof-alpha", "op-elev-ok-l4", "gen-alpha-b", 2, "gen-alpha-c", l4_approved=True),
            (True, 0, "switched:gen-alpha-c@epoch=3"),
        )
        # When both active and verified builds are revoked, plugin-bearing builds fail closed; builtin_safe works.
        both_rev_model = RecoveryModel(fixture)
        br_prof = both_rev_model.profiles["prof-alpha"]
        br_cand = copy.deepcopy(next(b for b in br_prof["builds"] if b["generation_id"] == "gen-alpha-b"))
        br_cand["generation_id"] = "gen-alpha-c"
        br_cand["digest_sha256"] = "88" * 32
        br_cand["build_metadata_version"] = 13
        br_prof["builds"].append(br_cand)
        both_rev_model.trusted_index[("prof-alpha", "gen-alpha-c")] = {
            "digest_sha256": br_cand["digest_sha256"],
            "build_metadata_version": 13,
        }
        both_rev_model.pinned_envelope_digests[("prof-alpha", "gen-alpha-c", br_cand["digest_sha256"])] = (
            canonical_build_envelope_sha256(br_cand)
        )
        br_prof["revoked_build_digests"].extend(
            b["digest_sha256"]
            for b in br_prof["builds"]
            if b["generation_id"] in {"gen-alpha-a", "gen-alpha-b"}
        )
        self.assertEqual(
            both_rev_model.switch_build("prof-alpha", "op-no-base", "gen-alpha-b", 2, "gen-alpha-c"),
            (False, -32001, "baseline_unverified"),
        )
        self.assertEqual(
            both_rev_model.switch_build("prof-alpha", "op-safe-no-base", "gen-alpha-b", 2, "gen-builtin-safe"),
            (True, 0, "switched:gen-builtin-safe@epoch=3"),
        )

        # Per-profile revocation stays isolated; global revocation blocks shared gen-builtin-safe everywhere.
        revoked = next(b for b in profile["builds"] if b["generation_id"] == "gen-alpha-revoked")
        self.assertEqual(verify_build_offline(profile, revoked, idx, pins), (False, "revoked_version"))
        revoked_digest_spoof = copy.deepcopy(revoked)
        revoked_digest_spoof["digest_sha256"] = "aa" * 32
        self.assertEqual(
            verify_build_offline(profile, revoked_digest_spoof, idx, pins), (False, "revoked_version")
        )
        beta_profile = model.profiles["prof-beta"]
        safe_alpha = next(b for b in profile["builds"] if b["generation_id"] == "gen-builtin-safe")
        safe_beta = next(b for b in beta_profile["builds"] if b["generation_id"] == "gen-builtin-safe")
        local_rev_profile = copy.deepcopy(profile)
        local_rev_profile["revoked_build_digests"].append(safe_alpha["digest_sha256"])
        self.assertEqual(verify_build_offline(local_rev_profile, safe_alpha, idx, pins), (False, "revoked_version"))
        self.assertEqual(verify_build_offline(beta_profile, safe_beta, idx, pins), (True, "ok"))
        global_rev = {safe_alpha["digest_sha256"]}
        self.assertEqual(
            verify_build_offline(profile, safe_alpha, idx, pins, global_revoked_build_digests=global_rev),
            (False, "revoked_version"),
        )
        self.assertEqual(
            verify_build_offline(beta_profile, safe_beta, idx, pins, global_revoked_build_digests=global_rev),
            (False, "revoked_version"),
        )

        # Crash loop stops automatic retries at attempt 3, bumps epoch, sets emergency_block,
        # and invalidates active grants even if emergency_block is later cleared.
        alpha_active_grant = next(g for g in profile["grants"] if g["grant_id"] == "grant-alpha-active")
        self.assertTrue(model.grant_is_valid("prof-alpha", alpha_active_grant))
        self.assertTrue(model.record_boot_crash("prof-alpha", "gen-alpha-b")["auto_retry_allowed"])
        self.assertTrue(model.record_boot_crash("prof-alpha", "gen-alpha-b")["auto_retry_allowed"])
        third = model.record_boot_crash("prof-alpha", "gen-alpha-b")
        self.assertFalse(third["auto_retry_allowed"])
        self.assertEqual(third["active_generation_id"], "gen-builtin-safe")
        self.assertEqual(third["generation_epoch"], 3)
        self.assertTrue(third["emergency_block"])
        self.assertEqual(third["plugins_enabled"], 0)
        self.assertTrue(profile["emergency_block"])
        self.assertFalse(model.grant_is_valid("prof-alpha", alpha_active_grant))
        profile["emergency_block"] = False
        self.assertFalse(model.grant_is_valid("prof-alpha", alpha_active_grant))
        fourth = model.record_boot_crash("prof-alpha", "gen-alpha-b")
        self.assertEqual(fourth["generation_epoch"], 3)

        # Crash loop of builtin_safe itself also bumps generation_epoch once and invalidates epoch grants.
        safe_grant = {
            "grant_id": "grant-safe-e3",
            "profile_id": "prof-alpha",
            "issued_at_epoch": 3,
            "issued_at_permission_revision": 7,
            "issued_at_revocation_epoch": 4,
            "expires_at_ms": 1766572800000,
            "revoked": False,
        }
        self.assertTrue(model.grant_is_valid("prof-alpha", safe_grant))
        model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        safe_third = model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        self.assertFalse(safe_third["auto_retry_allowed"])
        self.assertEqual(safe_third["safe_mode_error"], "builtin_safe_crash_loop")
        self.assertEqual(safe_third["generation_epoch"], 4)
        self.assertTrue(safe_third["emergency_block"])
        profile["emergency_block"] = False
        self.assertFalse(model.grant_is_valid("prof-alpha", safe_grant))
        self.assertEqual(model.record_boot_crash("prof-alpha", "gen-builtin-safe")["generation_epoch"], 4)

        # Crash loop of builtin_safe before switching active_generation_id keeps the pointer unchanged
        # and still reports builtin_safe_crash_loop with a single epoch bump.
        pre_safe_model = RecoveryModel(fixture)
        self.assertEqual(pre_safe_model.profiles["prof-alpha"]["active_generation_id"], "gen-alpha-b")
        pre_safe_model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        pre_safe_model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        pre_safe_third = pre_safe_model.record_boot_crash("prof-alpha", "gen-builtin-safe")
        self.assertFalse(pre_safe_third["auto_retry_allowed"])
        self.assertEqual(pre_safe_third["safe_mode_error"], "builtin_safe_crash_loop")
        self.assertEqual(pre_safe_third["active_generation_id"], "gen-alpha-b")
        self.assertEqual(pre_safe_third["generation_epoch"], 3)
        self.assertTrue(pre_safe_third["emergency_block"])
        self.assertEqual(pre_safe_third["plugins_enabled"], 0)
        self.assertEqual(pre_safe_model.record_boot_crash("prof-alpha", "gen-builtin-safe")["generation_epoch"], 3)

        # prof-beta also resolves gen-builtin-safe, bumps epoch, and invalidates its active grant.
        beta_model = RecoveryModel(fixture)
        beta_grant = next(g for g in beta_model.profiles["prof-beta"]["grants"] if g["grant_id"] == "grant-beta-active")
        self.assertTrue(beta_model.grant_is_valid("prof-beta", beta_grant))
        beta_model.record_boot_crash("prof-beta", "gen-beta-1")
        beta_model.record_boot_crash("prof-beta", "gen-beta-1")
        beta_third = beta_model.record_boot_crash("prof-beta", "gen-beta-1")
        self.assertEqual(beta_third["active_generation_id"], "gen-builtin-safe")
        self.assertEqual(beta_third["generation_epoch"], 2)
        self.assertTrue(beta_third["emergency_block"])
        self.assertFalse(beta_model.grant_is_valid("prof-beta", beta_grant))

        # Missing builtin_safe fails closed without writing a dangling pointer.
        broken_model = RecoveryModel(fixture)
        broken_model.profiles["prof-beta"]["builds"] = [
            b for b in broken_model.profiles["prof-beta"]["builds"] if b["generation_id"] != "gen-builtin-safe"
        ]
        broken_model.record_boot_crash("prof-beta", "gen-beta-1")
        broken_model.record_boot_crash("prof-beta", "gen-beta-1")
        broken_third = broken_model.record_boot_crash("prof-beta", "gen-beta-1")
        self.assertEqual(broken_third["safe_mode_error"], "builtin_safe_missing")
        self.assertEqual(broken_third["active_generation_id"], "gen-beta-1")
        self.assertEqual(broken_third["generation_epoch"], 2)
        self.assertTrue(broken_third["emergency_block"])

        # Corrupted, revoked, incompatible, wrong-kind, or plugin-bearing builtin_safe must fail closed.
        def _tamper_corrupted(m: RecoveryModel, p: dict, b: dict) -> None:
            b["manifest"]["settings"]["density"] = "broken"

        def _tamper_revoked(m: RecoveryModel, p: dict, b: dict) -> None:
            p["revoked_build_digests"].append(b["digest_sha256"])

        def _tamper_contract(m: RecoveryModel, p: dict, b: dict) -> None:
            b["contract_version"] = "0.8.0"

        def _tamper_schema(m: RecoveryModel, p: dict, b: dict) -> None:
            b["db_schema_min"] = 4
            b["db_schema_max"] = 5
            m.pinned_envelope_digests[(p["profile_id"], b["generation_id"], b["digest_sha256"])] = (
                canonical_build_envelope_sha256(b)
            )

        def _tamper_kind(m: RecoveryModel, p: dict, b: dict) -> None:
            b["build_kind"] = "user_build"

        def _tamper_plugins(m: RecoveryModel, p: dict, b: dict) -> None:
            b["manifest"]["plugins"] = [copy.deepcopy(good["manifest"]["plugins"][0])]

        for tamper_fn, expected_error in (
            (_tamper_corrupted, "builtin_safe_corrupted_artifact"),
            (_tamper_revoked, "builtin_safe_revoked_version"),
            (_tamper_contract, "builtin_safe_incompatible_contract_version"),
            (_tamper_schema, "builtin_safe_incompatible_migration"),
            (_tamper_kind, "builtin_safe_invalid_kind"),
            (_tamper_plugins, "builtin_safe_has_plugins"),
        ):
            bad_safe_model = RecoveryModel(fixture)
            bad_profile = bad_safe_model.profiles["prof-beta"]
            bad_safe = next(b for b in bad_profile["builds"] if b["generation_id"] == "gen-builtin-safe")
            tamper_fn(bad_safe_model, bad_profile, bad_safe)
            bad_safe_model.record_boot_crash("prof-beta", "gen-beta-1")
            bad_safe_model.record_boot_crash("prof-beta", "gen-beta-1")
            res = bad_safe_model.record_boot_crash("prof-beta", "gen-beta-1")
            self.assertFalse(res["auto_retry_allowed"])
            self.assertEqual(res["safe_mode_error"], expected_error)
            self.assertEqual(res["active_generation_id"], "gen-beta-1")
            self.assertEqual(res["generation_epoch"], 2)
            self.assertTrue(res["emergency_block"])

    def test_stop_failure_modes_do_not_depend_on_failed_component(self) -> None:
        fixture = load_fixture()
        model = RecoveryModel(fixture)
        modes = {m["mode"]: m for m in fixture["stop_failure_modes"]}
        self.assertEqual(
            set(modes.keys()),
            {"ui_hung", "daemon_hung", "journal_disk_failed", "remote_node_unreachable"},
        )
        for mode in modes.values():
            self.assertNotIn(mode["failed_component"], mode["trusted_stop_dependencies"])
            self.assertNotIn(mode["failed_component"], mode["post_reboot_dependencies"])
            self.assertTrue(mode["post_reboot_state_source"].strip())
            self.assertTrue(mode["default_closed_boot"])
            self.assertTrue(mode["after_reboot_emergency_block"])
            self.assertFalse(mode["after_reboot_auto_resume"])
        self.assertEqual(modes["journal_disk_failed"]["stop_status"], "unconfirmed_stop")
        self.assertEqual(modes["daemon_hung"]["stop_status"], "unconfirmed_stop")
        self.assertEqual(modes["remote_node_unreachable"]["stop_status"], "unconfirmed_stop")
        self.assertEqual(modes["remote_node_unreachable"]["local_stop_status"], "confirmed_stopped")

        # Stale clean DB snapshot (emergency_block=False) must still fail closed after reboot,
        # and off-volume marker anchors (expected_boot_nonce, expected_db_commit_epoch) reject volume rollback.
        self.assertEqual(
            model.evaluate_reboot_state(
                expected_profile_id="prof-alpha",
                db_emergency_block=True,
                supervisor_unclean_latch=False,
                clean_shutdown_marker_present=False,
                expected_boot_nonce=5,
                expected_db_commit_epoch=10,
                current_db_commit_epoch=10,
            ),
            {
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
                "marker_verified": False,
                "previous_marker_invalidated": True,
                "next_boot_nonce": 6,
            },
        )
        self.assertEqual(
            model.evaluate_reboot_state(
                expected_profile_id="prof-alpha",
                db_emergency_block=False,
                supervisor_unclean_latch=True,
                clean_shutdown_marker_present=False,
                expected_boot_nonce=5,
                expected_db_commit_epoch=10,
                current_db_commit_epoch=10,
            ),
            {
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
                "marker_verified": False,
                "previous_marker_invalidated": True,
                "next_boot_nonce": 6,
            },
        )
        base_valid_marker = {
            "expected_profile_id": "prof-alpha",
            "clean_shutdown_marker_present": True,
            "trust_store_available": True,
            "trust_store_consistent": True,
            "marker_hmac_valid": True,
            "marker_profile_id": "prof-alpha",
            "marker_boot_nonce": 5,
            "expected_boot_nonce": 5,
            "marker_db_commit_epoch": 10,
            "expected_db_commit_epoch": 10,
            "current_db_commit_epoch": 10,
            "marker_consumed": False,
            "marker_invalidation_ok": True,
        }
        for overrides in (
            {"clean_shutdown_marker_present": False},
            {"trust_store_available": False},
            {"trust_store_consistent": False},
            {"marker_hmac_valid": False},
            {"marker_profile_id": "prof-beta"},
            {"marker_profile_id": None},
            {"marker_boot_nonce": 4},
            # Coordinated rollback of data volume (marker, boot_nonce, db_commit_epoch) with valid HMAC
            # is rejected against off-volume anchors (expected_boot_nonce=5, expected_db_commit_epoch=10).
            {"marker_boot_nonce": 4, "marker_db_commit_epoch": 8, "current_db_commit_epoch": 8},
            # DB-only rollback against intact off-volume marker and anchors.
            {"current_db_commit_epoch": 8},
            {"marker_db_commit_epoch": 10, "current_db_commit_epoch": 8},
            {"marker_db_commit_epoch": 9, "current_db_commit_epoch": 10},
            {"marker_db_commit_epoch": None},
            {"expected_db_commit_epoch": None},
            {"expected_db_commit_epoch": True},
            {"current_db_commit_epoch": None},
            {"marker_db_commit_epoch": True, "current_db_commit_epoch": True},
            {"marker_consumed": True},
            {"expected_boot_nonce": None},
        ):
            kwargs = dict(base_valid_marker, **overrides)
            expected_inv_ok = bool(
                kwargs["trust_store_available"]
                and kwargs["trust_store_consistent"]
                and kwargs["marker_invalidation_ok"]
                and is_strict_int(kwargs["expected_boot_nonce"])
                and kwargs["expected_boot_nonce"] >= 1
            )
            expected_next = kwargs["expected_boot_nonce"] + 1 if expected_inv_ok else kwargs["expected_boot_nonce"]
            self.assertEqual(
                model.evaluate_reboot_state(
                    db_emergency_block=False,
                    supervisor_unclean_latch=False,
                    **kwargs,
                ),
                {
                    "emergency_block": True,
                    "admission_open": False,
                    "auto_resume_tasks": False,
                    "marker_verified": False,
                    "previous_marker_invalidated": expected_inv_ok,
                    "next_boot_nonce": expected_next,
                },
            )
        # Valid marker still fails closed if invalidating the previous marker / advancing boot_nonce fails.
        self.assertEqual(
            model.evaluate_reboot_state(
                db_emergency_block=False,
                supervisor_unclean_latch=False,
                **dict(base_valid_marker, marker_invalidation_ok=False),
            ),
            {
                "emergency_block": True,
                "admission_open": False,
                "auto_resume_tasks": False,
                "marker_verified": True,
                "previous_marker_invalidated": False,
                "next_boot_nonce": 5,
            },
        )
        self.assertEqual(
            model.evaluate_reboot_state(
                db_emergency_block=False,
                supervisor_unclean_latch=False,
                **base_valid_marker,
            ),
            {
                "emergency_block": False,
                "admission_open": False,
                "auto_resume_tasks": False,
                "marker_verified": True,
                "previous_marker_invalidated": True,
                "next_boot_nonce": 6,
            },
        )
        # Honest boundary: simultaneous rollback of data volume AND off-volume trust store (full OS+Keychain)
        # cannot be detected locally without an external monotonic counter, yet default-closed boot keeps admission closed.
        full_os_rollback = model.evaluate_reboot_state(
            db_emergency_block=False,
            supervisor_unclean_latch=False,
            **dict(
                base_valid_marker,
                marker_boot_nonce=4,
                expected_boot_nonce=4,
                marker_db_commit_epoch=8,
                expected_db_commit_epoch=8,
                current_db_commit_epoch=8,
            ),
        )
        self.assertEqual(
            full_os_rollback,
            {
                "emergency_block": False,
                "admission_open": False,
                "auto_resume_tasks": False,
                "marker_verified": True,
                "previous_marker_invalidated": True,
                "next_boot_nonce": 5,
            },
        )

        exits = {e["failure"]: e for e in fixture["activation_failure_exits"]}
        self.assertEqual(
            set(exits.keys()),
            {"corrupted_artifact", "incompatible_migration", "crash_loop", "revoked_version"},
        )
        for name, entry in exits.items():
            self.assertFalse(entry["mixes_generations"])
            self.assertFalse(entry["auto_enables_suspect_plugin"])
            self.assertGreaterEqual(len(entry["owner_message_fields"]), 3)
            self.assertIn("builtin_safe", entry["owner_choice_options"])
            if name != "incompatible_migration":
                self.assertIn("verified", entry["owner_choice_options"])


class TestRecoveryMeasurementBoundaries(unittest.TestCase):
    def test_strict_lt_1s_zero_samples_and_separate_timings(self) -> None:
        fixture = load_fixture()
        metrics = {m["metric"]: m for m in fixture["measurements"]}
        rb = metrics["profile_generation_rollback"]
        self.assertEqual(rb["target_ms"], 1000)
        self.assertTrue(rb["strict_lt"])
        self.assertEqual(rb["statistic"], "max")
        self.assertEqual(rb["denominator"], "all_mandatory_scenarios")
        self.assertFalse(check_latency_threshold([1000.0], 1000.0, strict_lt=True))
        self.assertTrue(check_latency_threshold([999.0], 1000.0, strict_lt=True))
        self.assertFalse(check_latency_threshold([], 1000.0, strict_lt=True))
        self.assertFalse(check_latency_threshold([100.0, float("nan")], 1000.0, strict_lt=True))
        self.assertFalse(check_latency_threshold([-1.0], 1000.0, strict_lt=True))

        # p99 hides a 5s outlier at N=101; max (ADR-0010 for profile rollback) rejects it.
        tail_samples = [100.0] * 100 + [5000.0]
        self.assertEqual(nearest_rank_percentile(tail_samples, 99, 100), 100.0)
        self.assertEqual(nearest_rank_percentile([float(x) for x in range(1, 101)], 14, 100), 14.0)
        self.assertEqual(nearest_rank_percentile([float(x) for x in range(1, 101)], 29, 100), 29.0)
        self.assertFalse(check_latency_threshold(tail_samples, 1000.0, strict_lt=True))
        self.assertFalse(check_latency_threshold(tail_samples, 1000.0, strict_lt=True, statistic="max"))

        # p95 applies only where declared (e.g. peer_revoke_c6), and equality still fails strict <.
        self.assertTrue(
            check_latency_threshold([100.0] * 19 + [600.0], 500.0, strict_lt=True, statistic="p95")
        )
        self.assertFalse(
            check_latency_threshold([100.0] * 18 + [500.0, 600.0], 500.0, strict_lt=True, statistic="p95")
        )
        self.assertFalse(
            check_latency_threshold([100.0] * 19 + [600.0], 500.0, strict_lt=True, statistic="max")
        )

        self.assertTrue(metrics["ui_readiness"]["separate_from_profile_rollback"])
        self.assertTrue(metrics["app_ab_flow4_rollback"]["separate_from_profile_rollback"])
        self.assertEqual(metrics["governor_gate"]["target_ms"], 50)
        self.assertEqual(metrics["governor_os_throttle"]["target_ms"], 200)
        self.assertEqual(metrics["governor_drain_and_vram"]["target_ms"], 2000)
        self.assertEqual(metrics["peer_revoke_c6"]["target_ms"], 500)
        self.assertEqual(metrics["peer_revoke_c6"]["statistic"], "p95")
        for m in metrics.values():
            self.assertIn(m["statistic"], {"max", "p95", "p99"})
            for field in (
                "start_moment",
                "end_moment",
                "statistic",
                "denominator",
                "owner",
                "issue",
                "testbed",
                "proof_boundary",
            ):
                self.assertTrue(str(m[field]).strip(), f"Missing {field} in {m['metric']}")


if __name__ == "__main__":
    unittest.main()
