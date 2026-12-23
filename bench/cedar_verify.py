#!/usr/bin/env python3
"""Independent streaming verifier and report generator for Guanxi #93 Cedar benchmarks.

The verifier never trusts ``manifest.required_series``: it derives the exact expected
``(series_id, repeat_idx)`` matrix and load parameters from the run mode, streams
``samples.ndjson`` one contiguous group at a time into compact ``array('Q')`` / ``bytearray``
buffers, recomputes exact nearest-rank percentiles and decision mismatches, and emits
honest JSON/Markdown reports with separate denominators for every stage.
"""
from __future__ import annotations

import argparse
from array import array
from bisect import bisect_left, bisect_right
from collections import defaultdict
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

EXPECTED_SCHEMA_VERSION = "guanxi.cedar-bench.v1"
EXPECTED_CEDAR_VERSION = "4.16.0"
OUTCOME_KEYS: tuple[str, ...] = (
    "rejected",
    "expired_pre_eval",
    "fault",
    "timely",
    "late",
    "incomplete",
)
COMPUTED_OUTCOMES = frozenset(("timely", "late", "fault"))
TIMING_KEYS: tuple[str, ...] = (
    "queue_wait_ns",
    "prep_ns",
    "cedar_ns",
    "post_fence_ns",
    "e2e_ns",
    "file_io_ns",
)
E2E_ONLY_PROFILES = frozenset(("p3_generation_swap", "p4_shared_vs_worker", "p5_soak_wall_clock"))
MAX_ERRORS = 500
MAX_TRACKED_SEQ = 50_000_000
MAX_REPEATS = 100
MAX_DISTINCT_CLASSES = 64
MAX_DISTINCT_WINDOWS = 100_000
SORT_CHUNK = 65_536
UINT64_MAX = (1 << 64) - 1
QUEUED_PROFILES = frozenset(("p3_burst", "p3_heavy_mix"))
ALLOWED_DECISION_CODES = frozenset(("Allow", "ExplicitForbid", "ImplicitDeny", "RequireSecUiApproval"))
ALLOWED_EXPECTED_CODES = ALLOWED_DECISION_CODES | frozenset(("EvaluationFault",))
VALID_POLICY_CODES = ALLOWED_EXPECTED_CODES | frozenset(("None",))
PROFILE_ALLOWED_OUTCOMES = {
    "p3_burst": frozenset(OUTCOME_KEYS),
    "p3_heavy_mix": frozenset(OUTCOME_KEYS),
    # Soak uses the real adapter deadline: a decision that misses 5 ms must fail closed
    # as EvaluationFault/TimeoutOrLateResult, not be reported as a late decision.
    "p5_soak_wall_clock": frozenset(("timely", "fault")),
}
DEFAULT_ALLOWED_OUTCOMES = frozenset(("timely", "fault"))
SOAK_COMPARE_REQUIRED_RPS = 100
SOAK_COMPARE_REQUIRED_SECONDS = 14_400
SOAK_COMPARE_REQUIRED_VOLUME = 1_440_000
SOAK_COMPARE_REQUIRED_WALL_NS = SOAK_COMPARE_REQUIRED_SECONDS * 1_000_000_000
P2_FILE_CLASSES = ("file.read", "file.extract", "draft.write")
P2_COMPETING_TAGS = (
    "browser.input",
    "browser.input_card_deny",
    "external.write",
    "external.write_tainted",
    "domain.send[POST]",
    "critical.op",
)
P2_CLASSES = (
    "file.read",
    "file.extract",
    "draft.write",
    "browser.input",
    "browser.input_card_deny",
    "external.write",
    "external.write_tainted",
    "domain.send",
    "critical.op",
)
# Independent probe plans mirrored from the benchmark matrices. They are static
# literals on purpose: expected decisions must never be derived from the artifact
# under verification (or from the Rust generator at verifier runtime).
STANDARD_16_PROBE_PLAN: tuple[tuple[str, str | None, str], ...] = (
    ("file.read", None, "Allow"),
    ("worktree.edit", None, "Allow"),
    ("domain.send", "POST", "Allow"),
    ("file.read_card_deny", None, "ExplicitForbid"),
    ("external.write_tainted", None, "ExplicitForbid"),
    ("domain.send", "POST", "ExplicitForbid"),
    ("critical.op_implicit_deny", None, "ImplicitDeny"),
)
MATRIX_SHAPE_PROBE_PLANS: dict[str, tuple[tuple[str, str | None, str], ...]] = {
    "dense": (
        ("allow", None, "Allow"),
        ("allow_send", "POST", "Allow"),
        ("deny_late_forbid", None, "ExplicitForbid"),
        ("implicit_deny", None, "ImplicitDeny"),
    ),
    "early_agent": (
        ("allow", None, "Allow"),
        ("deny_forbid", None, "ExplicitForbid"),
        ("implicit_deny", None, "ImplicitDeny"),
    ),
    "late_target": (
        ("allow", None, "Allow"),
        ("deny_late_target", "POST", "ExplicitForbid"),
        ("implicit_deny", None, "ImplicitDeny"),
    ),
    "post_only": (
        ("non_post_read", "GET", "Allow"),
        ("non_post_read_2", "GET", "Allow"),
        ("post_allow", "POST", "Allow"),
        ("post_deny", "POST", "ExplicitForbid"),
    ),
}
BURST_RECOVERY_ROWS = 300
COMPARE_SOAK_SCOPE_NOTE = (
    "compare-soak checks data comparability/completeness only; it is NOT SLO acceptance "
    "(even with 100% timeouts)"
)

REQUIRED_MANIFEST_KEYS: tuple[str, ...] = (
    "schema_version",
    "mode",
    "git_sha",
    "cedar_policy_version",
    "build_profile",
    "os",
    "arch",
    "os_version",
    "cpu_count",
    "ram_bytes",
    "rss_metric",
    "workers",
    "seed",
    "warmup_iters",
    "repeats",
    "no_paid_models",
    "no_network",
    "no_mock_engine",
    "synthetic_only",
    "adr0002_reference",
    "policy_hashes",
    "input_sample_hashes",
    "sample_inputs",
    "required_series",
    "series_order",
    "open_profiles",
    "command",
    "started_at_unix_ms",
    "finished_at_unix_ms",
)
REQUIRED_SERIES_KEYS: tuple[str, ...] = (
    "series_id",
    "profile",
    "repeat_idx",
    "timing_scope",
    "policy_name",
    "rule_count",
    "shape",
    "warmup_iters",
    "threads",
    "workers",
    "queue_capacity",
    "batch_size",
    "period_ms",
    "deadline_ns",
    "cutoff_ns",
    "cutoff_after_last_deadline_ns",
    "submitted",
    "accepted",
    "evaluated",
    "rejected",
    "expired_pre_eval",
    "fault",
    "timely",
    "late",
    "incomplete",
    "late_after_cutoff",
    "executor_calls",
    "late_allow_executor_calls",
    "stale_gen_allow_executor_calls",
    "decision_mismatches",
    "expected_decision_checks",
    "row_count",
    "wall_ns",
    "is_accelerated_volume",
    "skipped_forbids_after_swap",
)
SAMPLE_REQUIRED_KEYS: tuple[str, ...] = (
    "series_id",
    "repeat_idx",
    "seq",
    "class",
    "outcome",
    "policy_code",
    "expected_code",
    "executor_called",
    "late_after_cutoff",
) + TIMING_KEYS


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def loss_within_0_1pct(loss_count: int, submitted: int) -> bool:
    """Exact integer check for loss_count / submitted <= 1 / 1000 (no rounding)."""
    return (
        is_strict_int(loss_count)
        and is_strict_int(submitted)
        and submitted > 0
        and loss_count >= 0
        and loss_count * 1000 <= submitted
    )


def nearest_rank_int(sorted_vals: list[int], pct_num: int) -> int:
    """Exact integer nearest-rank percentile `ceil((pct_num / 100) * N)` (1-based)."""
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("cannot compute percentile on empty sample (N == 0)")
    if pct_num <= 0 or pct_num > 100:
        raise ValueError(f"invalid percentile numerator: {pct_num}")
    rank_1based = (pct_num * n + 99) // 100
    return sorted_vals[rank_1based - 1]


def summarize_timings(vals: list[int], strict_lt_ns: int | None = None) -> dict[str, Any]:
    if not vals:
        raise ValueError("cannot summarize empty timing series (N == 0)")
    ordered = sorted(vals)
    n = len(ordered)
    out: dict[str, Any] = {
        "n": n,
        "p50_ns": nearest_rank_int(ordered, 50),
        "p95_ns": nearest_rank_int(ordered, 95),
        "p99_ns": nearest_rank_int(ordered, 99),
        "max_ns": ordered[-1],
    }
    if strict_lt_ns is not None:
        violations = sum(1 for v in ordered if v >= strict_lt_ns)
        out["threshold_strict_lt_ns"] = strict_lt_ns
        out["violation_count"] = violations
        out["violation_ratio"] = violations / n
    return out


def _is_lower_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in "0123456789abcdef" for ch in val)


def _is_full_git_sha(val: Any) -> bool:
    """A concrete full git commit SHA is exactly 40 lowercase hex characters."""
    return isinstance(val, str) and len(val) == 40 and all(ch in "0123456789abcdef" for ch in val)


def _soak_schedule_offset_ns(k: int, rps: int) -> int:
    return (k * 1_000_000_000) // rps


def _soak_logical_queue_depth(seq: int, queue_wait_ns: int, rps: int) -> int:
    """Logical schedule queue depth for a single-handler soak (not a physical burst queue)."""
    if rps <= 0:
        return 0
    sched_ns = _soak_schedule_offset_ns(seq, rps)
    service_start_ns = sched_ns + queue_wait_ns
    due = (service_start_ns * rps) // 1_000_000_000 + 1
    due = max(due, seq + 1)
    return due - seq


def _expected_probe_for_row(
    profile: str, spec: dict[str, Any], seq: int
) -> tuple[str, str | None, str] | None:
    if profile in ("p1_pure_cedar", "p1_call_scaling"):
        shape = spec["shape"]
        plan = (
            STANDARD_16_PROBE_PLAN
            if shape == "standard_8p_8f"
            else MATRIX_SHAPE_PROBE_PLANS.get(shape)
        )
        if plan is None:
            return None
        return plan[seq % len(plan)]
    if profile == "p3_burst":
        plan = STANDARD_16_PROBE_PLAN
        batch_size = spec["batch_size"]
        submitted = spec["submitted"]
        # run_burst_series increments `seq` per submitted job and indexes probes with
        # `(seq + i) % plen`, where `i` resets inside each batch (including recovery).
        if "recovery" in spec["windows_required"]:
            normal_total = submitted - BURST_RECOVERY_ROWS
            if seq < normal_total:
                local_i = seq % batch_size
            else:
                local_i = (seq - normal_total) % 100
        else:
            local_i = seq % batch_size
        return plan[(seq + local_i) % len(plan)]
    return None


class ErrorLog:
    __slots__ = ("messages", "total", "limit")

    def __init__(self, limit: int = MAX_ERRORS) -> None:
        self.messages: list[str] = []
        self.total = 0
        self.limit = limit

    def add(self, message: str) -> None:
        self.total += 1
        if len(self.messages) < self.limit:
            self.messages.append(message)

    def render(self) -> list[str]:
        out = list(self.messages)
        if self.total > self.limit:
            out.append(f"... {self.total - self.limit} additional errors suppressed (total={self.total})")
        return out


def _read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return data


def _iter_ndjson(path: Path):
    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{lineno}: invalid JSON ({exc.msg})") from None
            if not isinstance(obj, dict):
                raise ValueError(f"{path.name}:{lineno} must be a JSON object")
            yield lineno, obj


def _spec(
    profile: str,
    timing_scope: str,
    policy_name: str,
    rule_count: int,
    shape: str,
    *,
    threads: int = 1,
    workers: int = 1,
    queue: int = 0,
    batch: int = 0,
    period_ms: int = 0,
    deadline_ns: int = 0,
    cutoff_after_ns: int = 0,
    submitted: int | None = None,
    is_accelerated: bool = False,
    windows_required: tuple[str, ...] = (),
    allow_windows: bool = False,
    soak_windows: bool = False,
    classes_required: tuple[str, ...] = (),
    file_sizes: tuple[int, ...] | None = None,
    all_rows_file_size: bool = False,
    pair_side: str | None = None,
) -> dict[str, Any]:
    return {
        "profile": profile,
        "timing_scope": timing_scope,
        "policy_name": policy_name,
        "rule_count": rule_count,
        "shape": shape,
        "threads": threads,
        "workers": workers,
        "queue_capacity": queue,
        "batch_size": batch,
        "period_ms": period_ms,
        "deadline_ns": deadline_ns,
        "cutoff_after_last_deadline_ns": cutoff_after_ns,
        "submitted": submitted,
        "is_accelerated_volume": is_accelerated,
        "windows_required": tuple(windows_required),
        "allow_windows": allow_windows,
        "soak_windows": soak_windows,
        "classes_required": tuple(classes_required),
        "file_sizes": tuple(file_sizes) if file_sizes is not None else None,
        "all_rows_file_size": all_rows_file_size,
        "pair_side": pair_side,
    }


def _burst_spec(
    profile: str,
    policy_name: str,
    rule_count: int,
    shape: str,
    batch: int,
    submitted: int,
    *,
    windows: tuple[str, ...],
    classes: tuple[str, ...] = (),
) -> dict[str, Any]:
    return _spec(
        profile,
        "full_stages",
        policy_name,
        rule_count,
        shape,
        threads=5,
        workers=4,
        queue=256,
        batch=batch,
        period_ms=100,
        deadline_ns=5_000_000,
        cutoff_after_ns=25_000_000,
        submitted=submitted,
        windows_required=windows,
        allow_windows=True,
        classes_required=classes,
    )


def _paired_entries(ops: int) -> list[tuple[str, list[tuple[str, dict[str, Any]]]]]:
    core = _spec(
        "p5_paired_overhead",
        "paired_full_vs_control",
        "standard_16",
        16,
        "paired_ab",
        submitted=ops,
        file_sizes=(8192,),
        all_rows_file_size=True,
        pair_side="core",
    )
    control = _spec(
        "p5_paired_overhead",
        "paired_full_vs_control",
        "control_noop",
        0,
        "paired_ab",
        submitted=ops,
        file_sizes=(8192,),
        all_rows_file_size=True,
        pair_side="control",
    )
    return [
        (
            "paired_core_tax",
            [("paired_core_tax_core", core), ("paired_core_tax_control", control)],
        )
    ]


def _mode_entries(mode: str) -> list[tuple[str, list[tuple[str, dict[str, Any]]]]]:
    entries: list[tuple[str, list[tuple[str, dict[str, Any]]]]] = []

    def add_single(sid: str, spec: dict[str, Any]) -> None:
        entries.append((sid, [(sid, spec)]))

    if mode == "shared_only":
        add_single(
            "p4_shared_64_w10",
            _spec(
                "p4_shared_vs_worker",
                "e2e_only",
                "shared_policyset",
                64,
                "shared",
                threads=10,
                workers=10,
                submitted=100 * 10,
                windows_required=("pre_swap", "post_swap"),
                allow_windows=True,
                classes_required=("pre_swap_allow", "post_swap_forbid"),
            ),
        )
        return entries
    if mode == "per_worker_only":
        add_single(
            "p4_per_worker_64_w10",
            _spec(
                "p4_shared_vs_worker",
                "e2e_only",
                "per_worker_policyset",
                64,
                "per_worker",
                threads=10,
                workers=10,
                submitted=100 * 10,
                windows_required=("pre_swap", "post_swap"),
                allow_windows=True,
                classes_required=("pre_swap_allow", "post_swap_forbid"),
            ),
        )
        return entries
    if mode == "soak":
        add_single(
            "p5_soak_wall_clock",
            _spec(
                "p5_soak_wall_clock",
                "e2e_only",
                "standard_16",
                16,
                "wall_clock_soak",
                deadline_ns=5_000_000,
                submitted=None,
                allow_windows=True,
                soak_windows=True,
                classes_required=("soak_file_read",),
            ),
        )
        return entries

    _pure_std_n = 500 if mode == "core44" else (1000 if mode == "full" else 40)
    add_single(
        "pure_standard_16",
        _spec(
            "p1_pure_cedar",
            "full_stages",
            "standard_16",
            16,
            "standard_8p_8f",
            submitted=_pure_std_n,
            windows_required=("q1", "q2", "q3", "q4"),
            allow_windows=True,
        ),
    )
    if mode == "core44":
        add_single(
            "pure_dense_512",
            _spec(
                "p1_pure_cedar",
                "full_stages",
                "dense_512",
                512,
                "dense",
                submitted=200,
                windows_required=("q1", "q2", "q3", "q4"),
                allow_windows=True,
            ),
        )
    add_single(
        "defect_probe",
        _spec(
            "defect_probe",
            "defect_probe_stages",
            "standard_16",
            16,
            "defect_fail_closed",
            submitted=100,
            classes_required=("defect_allow_with_error", "defect_missing_required_fact"),
        ),
    )
    if mode == "core44":
        add_single(
            "burst_std16_100",
            _burst_spec(
                "p3_burst",
                "standard_16",
                16,
                "standard_8p_8f",
                100,
                6 * 100,
                windows=("spike",),
            ),
        )
        entries.extend(_paired_entries(200))
        return entries

    is_full = mode == "full"
    if mode != "full" and mode != "smoke":
        return entries
    sizes = [16, 32, 64, 128, 512, 1024] if is_full else [16, 512, 1024]
    shapes = ["dense", "early_agent", "late_target", "post_only"]
    pure_iters = 1000 if is_full else 40
    for shape_name in shapes:
        for sz in sizes:
            iters = 500 if (is_full and sz >= 512) else pure_iters
            add_single(
                f"pure_{shape_name}_{sz}",
                _spec(
                    "p1_pure_cedar",
                    "full_stages",
                    f"{shape_name}_{sz}",
                    sz,
                    shape_name,
                    submitted=iters,
                    windows_required=("q1", "q2", "q3", "q4"),
                    allow_windows=True,
                ),
            )
    call_counts = [100, 1_000, 5_000, 10_000] if is_full else [50, 150]
    for cc in call_counts:
        add_single(
            f"p1_call_scale_std16_{cc}",
            _spec(
                "p1_call_scaling",
                "full_stages",
                "standard_16",
                16,
                "standard_8p_8f",
                submitted=cc,
                windows_required=("q1", "q2", "q3", "q4"),
                allow_windows=True,
            ),
        )
    per_th = 250 if is_full else 20
    for th in (1, 10, 32):
        add_single(
            f"p3_sat_std16_t{th}",
            _spec(
                "p3_saturation",
                "full_stages",
                "standard_16",
                16,
                "standard_8p_8f",
                threads=th,
                workers=th,
                submitted=th * per_th,
            ),
        )
        if is_full:
            add_single(
                f"p3_sat_dense1024_t{th}",
                _spec(
                    "p3_saturation",
                    "full_stages",
                    "dense_1024",
                    1024,
                    "dense",
                    threads=th,
                    workers=th,
                    submitted=th * 60,
                ),
            )
    add_single(
        "burst_std16_10",
        _burst_spec(
            "p3_burst",
            "standard_16",
            16,
            "standard_8p_8f",
            10,
            (12 if is_full else 3) * 10,
            windows=("spike",),
        ),
    )
    add_single(
        "burst_std16_100",
        _burst_spec(
            "p3_burst",
            "standard_16",
            16,
            "standard_8p_8f",
            100,
            (16 if is_full else 3) * 100,
            windows=("spike",),
        ),
    )
    add_single(
        "burst_std16_1000_overload",
        _burst_spec(
            "p3_burst",
            "standard_16",
            16,
            "standard_8p_8f",
            1000,
            (6 if is_full else 2) * 1000 + 300,
            windows=("spike", "recovery"),
        ),
    )
    add_single(
        "burst_std16_heavy_mix",
        _burst_spec(
            "p3_heavy_mix",
            "mixed_16_1024",
            1040,
            "heavy_class_impact",
            100,
            (8 if is_full else 2) * 100,
            windows=("mixed",),
            classes=("heavy_1024", "normal_16"),
        ),
    )
    add_single(
        "burst_gen_swap",
        _spec(
            "p3_generation_swap",
            "e2e_only",
            "matrix_16_swap",
            16,
            "gen_swap_fence",
            deadline_ns=5_000_000,
            submitted=200 if is_full else 30,
            windows_required=("pre_swap", "post_swap"),
            allow_windows=True,
            classes_required=("inflight_swap", "pre_swap_allow", "post_swap_forbid"),
        ),
    )
    p4_n = 120 if is_full else 20
    for sid, policy, shape_name, per_worker in (
        ("p4_shared_64_w10", "shared_policyset", "shared", False),
        ("p4_per_worker_64_w10", "per_worker_policyset", "per_worker", True),
    ):
        add_single(
            sid,
            _spec(
                "p4_shared_vs_worker",
                "e2e_only",
                policy,
                64,
                shape_name,
                threads=10,
                workers=10,
                submitted=p4_n * 10,
                windows_required=("pre_swap", "post_swap"),
                allow_windows=True,
                classes_required=("pre_swap_allow", "post_swap_forbid"),
            ),
        )
    entries.extend(_paired_entries(500 if is_full else 40))
    if is_full:
        for sid, policy, shape_name in (
            ("p4_shared_1024_w10", "shared_policyset", "shared"),
            ("p4_per_worker_1024_w10", "per_worker_policyset", "per_worker"),
        ):
            add_single(
                sid,
                _spec(
                    "p4_shared_vs_worker",
                    "e2e_only",
                    policy,
                    1024,
                    shape_name,
                    threads=10,
                    workers=10,
                    submitted=40 * 10,
                    windows_required=("pre_swap", "post_swap"),
                    allow_windows=True,
                    classes_required=("pre_swap_allow", "post_swap_forbid"),
                ),
            )
    files, extra = (4096, 1024) if is_full else (64, 16)
    add_single(
        "p2_adapter_files",
        _spec(
            "p2_adapter_files",
            "adapter_full",
            "standard_16",
            16,
            "adapter_mixed_files_post",
            threads=8,
            workers=8,
            submitted=files * 3 + extra * 4,
            windows_required=("q1", "q2", "q3", "q4"),
            allow_windows=True,
            classes_required=P2_CLASSES,
            file_sizes=(2048, 8192, 32768, 65536),
        ),
    )
    add_single(
        "p5_accelerated_volume",
        _spec(
            "p5_accelerated_volume",
            "cedar_only",
            "standard_16",
            16,
            "standard_8p_8f",
            threads=10,
            workers=10,
            submitted=1_440_000 if is_full else 2_000,
            is_accelerated=True,
            windows_required=("q1", "q2", "q3", "q4"),
            allow_windows=True,
            classes_required=("volume_std16",),
        ),
    )
    return entries


def expected_series_plan(mode: str, repeats: int) -> dict[str, Any]:
    if not is_strict_int(repeats) or repeats < 1 or repeats > MAX_REPEATS:
        raise ValueError(f"unsafe repeats={repeats!r} (expected 1..{MAX_REPEATS})")
    entries = _mode_entries(mode)
    logical_ids = [logical for logical, _ in entries]
    required_flat = [sid for _, group in entries for sid, _ in group]
    specs: dict[tuple[str, int], dict[str, Any]] = {}
    for rep in range(repeats):
        for _, group in entries:
            for sid, base_spec in group:
                sp = dict(base_spec)
                sp["repeat_idx"] = rep
                if sp["profile"] == "p5_paired_overhead":
                    sp["pair_id"] = rep
                specs[(sid, rep)] = sp
    return {
        "required_series": required_flat,
        "logical_ids": logical_ids,
        "specs": specs,
    }


def _compact_chunks(arr: array) -> list[array]:
    chunks: list[array] = []
    for start in range(0, len(arr), SORT_CHUNK):
        part = arr[start : start + SORT_CHUNK]
        chunks.append(array("Q", sorted(part)))
    return chunks


def _chunks_kth(chunks: list[array], rank_1based: int) -> int:
    total = sum(len(c) for c in chunks)
    if total == 0:
        raise ValueError("cannot compute percentile on empty sample (N == 0)")
    lo = 0
    hi = max(c[-1] for c in chunks if c)
    while lo < hi:
        mid = (lo + hi) // 2
        count = sum(bisect_right(c, mid) for c in chunks)
        if count >= rank_1based:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _chunks_count_ge(chunks: list[array], threshold: int) -> int:
    return sum(len(c) - bisect_left(c, threshold) for c in chunks)


def stats_from_chunks(chunks: list[array]) -> dict[str, Any] | None:
    n = sum(len(c) for c in chunks)
    if n == 0:
        return None
    def pct(num: int) -> int:
        return _chunks_kth(chunks, (num * n + 99) // 100)
    return {
        "n": n,
        "p50_ns": pct(50),
        "p95_ns": pct(95),
        "p99_ns": pct(99),
        "max_ns": max(c[-1] for c in chunks if c),
    }


class Bucket:
    __slots__ = ("counts", "cedar", "e2e", "queue", "e2e_missing")

    def __init__(self) -> None:
        self.counts = {k: 0 for k in OUTCOME_KEYS}
        self.cedar = array("Q")
        self.e2e = array("Q")
        self.queue = array("Q")
        self.e2e_missing = 0

    def add(
        self,
        outcome: str,
        computed: bool,
        accepted: bool,
        cedar: int | None,
        e2e: int | None,
        queue: int | None,
    ) -> None:
        self.counts[outcome] += 1
        if computed and cedar is not None:
            self.cedar.append(cedar)
        if accepted:
            if e2e is not None:
                self.e2e.append(e2e)
            else:
                self.e2e_missing += 1
        if queue is not None:
            self.queue.append(queue)

    def extract(self) -> tuple[dict[str, list[array]], dict[str, Any]]:
        chunks = {
            "cedar": _compact_chunks(self.cedar),
            "e2e": _compact_chunks(self.e2e),
            "queue": _compact_chunks(self.queue),
        }
        self.cedar = array("Q")
        self.e2e = array("Q")
        self.queue = array("Q")
        summary = self.summary_from_chunks(chunks)
        return chunks, summary

    def summary_from_chunks(self, chunks: dict[str, list[array]]) -> dict[str, Any]:
        counts = dict(self.counts)
        submitted = sum(counts.values())
        loss_count = submitted - counts["timely"]
        return {
            "submitted": submitted,
            "outcomes": counts,
            "loss_count": loss_count,
            "loss_ratio": (loss_count / submitted) if submitted else None,
            "e2e_missing_accepted": self.e2e_missing,
            "cedar_stats": stats_from_chunks(chunks["cedar"]),
            "e2e_accepted_stats": stats_from_chunks(chunks["e2e"]),
            "queue_wait_stats": stats_from_chunks(chunks["queue"]),
        }


class GroupAccumulator:
    def __init__(
        self,
        key: tuple[str, int],
        spec: dict[str, Any],
        srec: dict[str, Any],
        errors: ErrorLog,
    ) -> None:
        self.key = key
        self.spec = spec
        self.srec = srec
        self.errors = errors
        self.profile = spec["profile"]
        self.partition = self.profile in ("p5_accelerated_volume", "p5_soak_wall_clock")
        self.total_bucket = Bucket()
        self.class_buckets: dict[str, Bucket] = {}
        self.base_class_buckets: dict[str, Bucket] | None = (
            {} if self.profile == "p3_heavy_mix" else None
        )
        self.window_buckets: dict[str, Bucket] = {}
        self.size_buckets: dict[str, Bucket] = {}
        self.class_tag_counts: dict[str, int] = defaultdict(int)
        self.p2_class_size_counts: dict[tuple[str, int], int] | None = (
            defaultdict(int) if self.profile == "p2_adapter_files" else None
        )
        self._class_limit_reported = False
        self._window_limit_reported = False
        expected_windows = spec.get("soak_expected_windows")
        if (
            self.profile == "p5_soak_wall_clock"
            and is_strict_int(expected_windows)
            and expected_windows > 0
        ):
            self.max_windows = min(MAX_DISTINCT_WINDOWS, max(64, int(expected_windows)))
        else:
            self.max_windows = 64
        self.rows = 0
        self.late_after = 0
        self.exec_calls = 0
        self.soak_late_allow = 0
        self.soak_peak_depth = 0
        self.soak_peak_wait = 0
        self.soak_window_peak_depth: dict[str, int] = defaultdict(int)
        self.mismatches = 0
        self.checks = 0
        self.legit_denies = 0
        self.diagnostic_errors = 0
        self.defect_class_counts: dict[str, int] | None = (
            defaultdict(int) if self.profile == "defect_probe" else None
        )
        seq_n = spec["submitted"] if spec["submitted"] is not None else srec.get("submitted")
        if (
            spec["submitted"] is None
            and self.profile == "p5_soak_wall_clock"
        ):
            self.seq_n = int(seq_n) if is_strict_int(seq_n) else 0
            self.seq_seen = None
        elif is_strict_int(seq_n) and 0 < seq_n <= MAX_TRACKED_SEQ:
            self.seq_n = int(seq_n)
            # Bitset instead of one byte per seq keeps metadata-driven allocation bounded.
            self.seq_seen: bytearray | None = bytearray((self.seq_n + 7) // 8)
        else:
            self.seq_n = int(seq_n) if is_strict_int(seq_n) else 0
            self.seq_seen = None
        self.seen_seq = 0

    def _row_label(self, row: dict[str, Any]) -> str:
        return f"{self.key} seq={row.get('seq')} profile={self.profile} class={row.get('class')!r}"

    def _stage_error(self, row: dict[str, Any], message: str) -> None:
        self.errors.add(f"{self._row_label(row)}: {message}")

    def add_row(self, row: dict[str, Any], ts: dict[str, int | None]) -> None:
        outcome = row["outcome"]
        seq = row["seq"]
        label = self._row_label(row)
        if not is_strict_int(seq) or seq < 0:
            self.errors.add(f"{self.key}: invalid seq={seq!r}")
            return
        if self.seq_seen is not None:
            if seq >= self.seq_n:
                self.errors.add(f"{label}: seq out of range (expected 0..{self.seq_n - 1})")
            elif self.seq_seen[seq >> 3] & (1 << (seq & 7)):
                self.errors.add(f"{label}: duplicate seq")
            else:
                self.seq_seen[seq >> 3] |= 1 << (seq & 7)
                self.seen_seq += 1

        cls = row["class"]
        http_method = row.get("http_method")
        policy_code = row["policy_code"]
        expected_code = row["expected_code"]
        executor_called = row["executor_called"]
        allow_execution = row.get("allow_execution")
        error_class = row.get("error_class")
        late_after = row["late_after_cutoff"]
        computed = outcome in COMPUTED_OUTCOMES
        accepted = outcome != "rejected"
        prof = self.profile

        allowed_outcomes = PROFILE_ALLOWED_OUTCOMES.get(prof, DEFAULT_ALLOWED_OUTCOMES)
        if outcome not in allowed_outcomes:
            self.errors.add(
                f"invalid outcome {outcome!r} for profile {prof} "
                f"(allowed: {sorted(allowed_outcomes)}) in {label}"
            )
        if prof == "p5_soak_wall_clock":
            if not isinstance(allow_execution, bool):
                self.errors.add(f"{label}: soak row requires boolean allow_execution")
            elif policy_code == "Allow" and allow_execution is not True:
                self.errors.add(
                    f"{label}: soak Allow decision must preserve allow_execution=true"
                )
            elif policy_code != "Allow" and allow_execution is True:
                self.errors.add(
                    f"{label}: soak non-Allow outcome requires allow_execution=false"
                )
            if outcome == "late":
                self.errors.add(
                    f"{label}: soak does not allow late decisions; missing deadline must fail "
                    "closed as EvaluationFault/TimeoutOrLateResult"
                )
        if policy_code not in VALID_POLICY_CODES:
            self.errors.add(f"{label}: invalid policy_code={policy_code!r}")
        if expected_code not in ALLOWED_EXPECTED_CODES:
            self.errors.add(f"{label}: invalid expected_code={expected_code!r}")
        if prof not in ("defect_probe", "p3_generation_swap") and expected_code == "EvaluationFault":
            self.errors.add(
                f"{label}: expected_code='EvaluationFault' is not valid for profile {prof}"
            )
        if outcome in ("rejected", "expired_pre_eval") and policy_code != "None":
            self.errors.add(
                f"invalid state in {self.key} seq={seq}: outcome={outcome!r} requires policy_code='None'"
            )
        if outcome == "incomplete" and not late_after and policy_code != "None":
            self.errors.add(
                f"invalid state in {self.key} seq={seq}: unfinished outcome requires policy_code='None'"
            )
        if outcome in ("timely", "late") and policy_code not in ALLOWED_DECISION_CODES:
            self.errors.add(
                f"invalid state in {self.key} seq={seq}: outcome={outcome!r} requires a decision policy_code"
            )
        if outcome == "fault":
            if policy_code == "None":
                self.errors.add(
                    f"invalid state in {self.key} seq={seq}: fault requires a policy outcome code"
                )
            elif policy_code != "EvaluationFault" and prof not in (
                "p2_adapter_files",
                "p5_paired_overhead",
            ):
                self.errors.add(
                    f"invalid state in {self.key} seq={seq}: fault outcome requires policy_code='EvaluationFault'"
                )
        if policy_code == "EvaluationFault" and outcome != "fault":
            self.errors.add(
                f"invalid state in {self.key} seq={seq}: policy_code='EvaluationFault' requires outcome='fault'"
            )

        plan_expected_decision = self._validate_probe_plan(
            row, cls, http_method, outcome, policy_code, expected_code, executor_called
        )

        if executor_called is True:
            if outcome != "timely" or policy_code != "Allow" or late_after:
                self.errors.add(
                    f"safety violation in {self.key} seq={seq}: executor_called=true "
                    f"with outcome={outcome!r} policy_code={policy_code!r} "
                    f"late_after_cutoff={late_after!r}"
                )
        if prof == "p5_soak_wall_clock":
            deadline = self.spec["deadline_ns"]
            e2e = ts["e2e_ns"]
            if allow_execution is True and (
                outcome != "timely"
                or late_after
                or e2e is None
                or (deadline > 0 and e2e >= deadline)
            ):
                self.soak_late_allow += 1
                self.errors.add(
                    f"late Allow safety violation in {self.key} seq={seq}: "
                    f"allow_execution=true with outcome={outcome!r} e2e_ns={e2e} "
                    f"deadline_ns={deadline} executor_called={executor_called!r}"
                )
            if executor_called is True and allow_execution is not True:
                self.errors.add(
                    f"invalid state in {self.key} seq={seq}: "
                    "executor_called=true requires allow_execution=true"
                )
            if (
                allow_execution is True
                and outcome == "timely"
                and e2e is not None
                and deadline > 0
                and e2e < deadline
                and executor_called is not True
                and not late_after
            ):
                self.errors.add(
                    f"{label}: timely Allow with allow_execution=true must record executor_called=true"
                )
            if policy_code == "EvaluationFault":
                if error_class != "timeout_or_late_result":
                    self.errors.add(
                        f"{label}: soak EvaluationFault requires "
                        "error_class='timeout_or_late_result'"
                    )
                elif allow_execution is not False or executor_called is not False:
                    self.errors.add(
                        f"safety violation in {self.key} seq={seq}: "
                        "TimeoutOrLateResult must have allow_execution=false and executor_called=false"
                    )
        if late_after is True and outcome != "incomplete":
            self.errors.add(
                f"double-count violation in {self.key} seq={seq}: "
                "late_after_cutoff requires outcome='incomplete'"
            )
        if prof in ("p3_burst", "p3_heavy_mix", "p5_soak_wall_clock"):
            deadline = self.spec["deadline_ns"]
            e2e = ts["e2e_ns"]
            queue = ts["queue_wait_ns"]
            if (
                prof == "p5_soak_wall_clock"
                and outcome == "fault"
                and e2e is not None
                and queue is not None
                and e2e < queue
            ):
                self.errors.add(
                    f"timing violation in {self.key} seq={seq}: e2e_ns={e2e} < queue_wait_ns={queue}"
                )
            if outcome in ("timely", "late"):
                if e2e is not None and queue is not None and e2e < queue:
                    self.errors.add(
                        f"timing violation in {self.key} seq={seq}: e2e_ns={e2e} < queue_wait_ns={queue}"
                    )
                if deadline > 0 and e2e is not None:
                    if outcome == "timely" and e2e >= deadline:
                        self.errors.add(
                            f"deadline violation in {self.key} seq={seq}: timely outcome with "
                            f"e2e_ns={e2e} >= deadline_ns={deadline}"
                        )
                    if outcome == "late" and e2e < deadline:
                        self.errors.add(
                            f"deadline violation in {self.key} seq={seq}: late outcome with "
                            f"e2e_ns={e2e} < deadline_ns={deadline}"
                        )
            elif outcome == "expired_pre_eval":
                if queue is not None and deadline > 0 and queue < deadline:
                    self.errors.add(
                        f"deadline violation in {self.key} seq={seq}: expired_pre_eval with "
                        f"queue_wait_ns={queue} < deadline_ns={deadline}"
                    )
                if queue is not None and e2e is not None and e2e < queue:
                    self.errors.add(
                        f"timing violation in {self.key} seq={seq}: e2e_ns={e2e} < queue_wait_ns={queue}"
                    )
        timeout_loss = False
        if prof == "p5_soak_wall_clock":
            deadline = self.spec["deadline_ns"]
            e2e = ts["e2e_ns"]
            if (
                outcome == "fault"
                and policy_code == "EvaluationFault"
                and expected_code == "Allow"
                and error_class == "timeout_or_late_result"
                and allow_execution is False
                and executor_called is False
                and e2e is not None
                and deadline > 0
                and e2e >= deadline
            ):
                timeout_loss = True
            elif (
                outcome == "fault"
                and policy_code == "EvaluationFault"
                and expected_code == "Allow"
                and error_class == "timeout_or_late_result"
                and e2e is not None
                and deadline > 0
                and e2e < deadline
            ):
                self.errors.add(
                    f"deadline violation in {self.key} seq={seq}: "
                    "TimeoutOrLateResult before deadline"
                )
        if computed:
            self.checks += 1
            mismatch_detected = policy_code != expected_code
            if plan_expected_decision is not None and policy_code != plan_expected_decision:
                mismatch_detected = True
                self.errors.add(
                    f"decision mismatch in {self.key} seq={seq}: "
                    f"policy_code={policy_code!r} != independent probe plan expected "
                    f"{plan_expected_decision!r}"
                )
            if mismatch_detected and not timeout_loss:
                self.mismatches += 1
            if policy_code in ("ExplicitForbid", "ImplicitDeny"):
                self.legit_denies += 1
        if outcome == "fault" or policy_code == "EvaluationFault":
            self.diagnostic_errors += 1
        if late_after:
            self.late_after += 1
        if executor_called:
            self.exec_calls += 1

        self._validate_stages(row, ts, outcome, cls, policy_code, expected_code, late_after)

        cedar = ts["cedar_ns"] if computed else None
        e2e = ts["e2e_ns"] if accepted else None
        queue = ts["queue_wait_ns"]
        if not self.partition:
            self.total_bucket.add(outcome, computed, accepted, cedar, e2e, queue)
        else:
            self.total_bucket.counts[outcome] += 1
            if accepted and e2e is None:
                self.total_bucket.e2e_missing += 1

        window = row.get("window")
        if window is not None:
            if not self.spec["allow_windows"]:
                self.errors.add(f"{label}: unexpected window={window!r}")
            else:
                tag = str(window)
                if tag not in self.window_buckets and len(self.window_buckets) >= self.max_windows:
                    if not self._window_limit_reported:
                        self.errors.add(
                            f"{self.key}: too many distinct window labels (limit {self.max_windows}); "
                            "refusing further window slices"
                        )
                        self._window_limit_reported = True
                else:
                    self._bucket(self.window_buckets, tag).add(
                        outcome, computed, accepted, cedar, e2e, queue
                    )
        elif self.spec["allow_windows"]:
            self.errors.add(f"{label}: missing window label")

        if prof == "p5_soak_wall_clock":
            queue_wait_val = ts["queue_wait_ns"]
            if queue_wait_val is not None:
                self.soak_peak_wait = max(self.soak_peak_wait, queue_wait_val)
                rps = self.spec.get("soak_rps")
                if is_strict_int(rps) and rps > 0:
                    depth = _soak_logical_queue_depth(seq, queue_wait_val, rps)
                    self.soak_peak_depth = max(self.soak_peak_depth, depth)
                    if isinstance(window, str) and window:
                        self.soak_window_peak_depth[window] = max(
                            self.soak_window_peak_depth[window], depth
                        )

        tag = str(cls)
        if http_method:
            if str(http_method) == "POST":
                tag = f"{cls}[POST]"
            else:
                tag = f"{cls}[{http_method}]"
        if prof == "p2_adapter_files":
            allowed_p2 = set(P2_FILE_CLASSES) | {
                "browser.input",
                "browser.input_card_deny",
                "external.write",
                "external.write_tainted",
                "domain.send",
                "critical.op",
            }
            if cls not in allowed_p2:
                self.errors.add(f"{label}: unknown p2 class {cls!r}")
            if cls == "domain.send":
                if http_method != "POST":
                    self.errors.add(f"{label}: domain.send requires http_method='POST'")
            elif http_method is not None:
                self.errors.add(f"{label}: unexpected http_method={http_method!r} for class {cls!r}")
        tag_ok = True
        if tag not in self.class_tag_counts and len(self.class_tag_counts) >= MAX_DISTINCT_CLASSES:
            tag_ok = False
            if not self._class_limit_reported:
                self.errors.add(
                    f"{self.key}: too many distinct class labels (limit {MAX_DISTINCT_CLASSES}); "
                    "refusing further class slices"
                )
                self._class_limit_reported = True
        else:
            self.class_tag_counts[tag] += 1
        if tag_ok and not self.partition:
            self._bucket(self.class_buckets, tag).add(outcome, computed, accepted, cedar, e2e, queue)
        if tag_ok and self.base_class_buckets is not None:
            self._bucket(self.base_class_buckets, str(cls)).add(
                outcome, computed, accepted, cedar, e2e, queue
            )

        size = row.get("file_size_bytes")
        if prof == "p2_adapter_files":
            if cls in P2_FILE_CLASSES:
                if size is None:
                    self._stage_error(
                        row, f"missing required file_size_bytes measurement for file class {cls!r}"
                    )
                elif (
                    self.p2_class_size_counts is not None
                    and tag_ok
                    and self.spec["file_sizes"] is not None
                    and size in self.spec["file_sizes"]
                ):
                    self.p2_class_size_counts[(cls, size)] += 1
            elif size is not None:
                self._stage_error(
                    row, f"file_size_bytes must be null for non-file class {cls!r}"
                )
        if size is not None:
            if self.spec["file_sizes"] is None:
                self.errors.add(f"{label}: unexpected file_size_bytes={size!r}")
            else:
                if size not in self.spec["file_sizes"]:
                    self.errors.add(f"{label}: unexpected file_size_bytes={size!r}")
                else:
                    self._bucket(self.size_buckets, str(size)).add(
                        outcome, computed, accepted, cedar, e2e, queue
                    )
        elif self.spec["all_rows_file_size"]:
            self.errors.add(f"{label}: missing file_size_bytes")

        if self.defect_class_counts is not None:
            self.defect_class_counts[str(cls)] += 1
        self.rows += 1

    def _validate_probe_plan(
        self,
        row: dict[str, Any],
        cls: str,
        http_method: Any,
        outcome: str,
        policy_code: str,
        expected_code: str,
        executor_called: Any,
    ) -> str | None:
        prof = self.profile
        seq = row["seq"]
        label = self._row_label(row)
        if prof == "defect_probe":
            expected_cls = (
                "defect_allow_with_error"
                if seq % 2 == 0
                else "defect_missing_required_fact"
            )
            if cls != expected_cls:
                self.errors.add(
                    f"defect probe plan mismatch in {label}: class={cls!r} != "
                    f"expected {expected_cls!r} for {'even' if seq % 2 == 0 else 'odd'} "
                    "seq (requires 50 cases of each real class)"
                )
            if http_method is not None:
                self.errors.add(
                    f"defect probe plan mismatch in {label}: http_method must be null "
                    f"(got {http_method!r})"
                )
            if expected_code != "EvaluationFault":
                self.errors.add(
                    f"defect probe plan mismatch in {label}: expected_code="
                    f"{expected_code!r} != 'EvaluationFault'"
                )
            if outcome != "fault":
                self.errors.add(
                    f"defect probe plan mismatch in {label}: outcome={outcome!r} "
                    "must be 'fault'"
                )
            if policy_code != "EvaluationFault":
                self.errors.add(
                    f"defect probe plan mismatch in {label}: policy_code="
                    f"{policy_code!r} must be 'EvaluationFault'"
                )
            if executor_called is not False:
                self.errors.add(
                    f"defect probe plan mismatch in {label}: executor_called="
                    f"{executor_called!r} must be false"
                )
            if row.get("allow_execution") is True:
                self.errors.add(
                    f"defect probe plan mismatch in {label}: allow_execution=true "
                    "is forbidden for the fail-closed defect probe"
                )
            return "EvaluationFault"
        if prof not in ("p1_pure_cedar", "p1_call_scaling", "p3_burst"):
            return None
        probe = _expected_probe_for_row(prof, self.spec, seq)
        if probe is None:
            self.errors.add(
                f"probe plan missing in {label}: no independent probe plan for "
                f"profile={prof!r} shape={self.spec.get('shape')!r}"
            )
            return None
        expected_cls, expected_method, expected_decision = probe
        if cls != expected_cls:
            self.errors.add(
                f"probe plan mismatch in {label}: class={cls!r} != expected "
                f"{expected_cls!r} at seq={seq}"
            )
        if http_method != expected_method:
            self.errors.add(
                f"probe plan mismatch in {label}: http_method={http_method!r} != "
                f"expected {expected_method!r} at seq={seq}"
            )
        if expected_code != expected_decision:
            self.errors.add(
                f"probe plan mismatch in {label}: expected_code={expected_code!r} != "
                f"expected {expected_decision!r} at seq={seq}"
            )
        return expected_decision

    def _bucket(self, mapping: dict[str, Bucket], key: str) -> Bucket:
        bucket = mapping.get(key)
        if bucket is None:
            bucket = Bucket()
            mapping[key] = bucket
        return bucket

    def _validate_stages(
        self,
        row: dict[str, Any],
        ts: dict[str, int | None],
        outcome: str,
        cls: str,
        policy_code: str,
        expected_code: str,
        late_after: bool,
    ) -> None:
        prof = self.profile
        label = self._row_label(row)
        unavailable = ("queue_wait_ns", "prep_ns", "cedar_ns", "post_fence_ns", "file_io_ns")

        def need(field: str) -> None:
            if ts[field] is None:
                self._stage_error(row, f"missing required {field} measurement")

        def forbid(field: str) -> None:
            if ts[field] is not None:
                self._stage_error(row, f"{field} must be null (e2e-only/unsupported stage has no timing)")

        if prof == "p5_soak_wall_clock":
            need("e2e_ns")
            need("queue_wait_ns")
            for field in ("prep_ns", "cedar_ns", "post_fence_ns", "file_io_ns"):
                forbid(field)
        elif prof in E2E_ONLY_PROFILES:
            need("e2e_ns")
            for field in unavailable:
                forbid(field)
        elif prof == "p5_accelerated_volume":
            need("cedar_ns")
            need("e2e_ns")
            for field in unavailable:
                if field != "cedar_ns":
                    forbid(field)
        elif prof == "p2_adapter_files":
            for field in ("prep_ns", "cedar_ns", "post_fence_ns", "e2e_ns"):
                need(field)
            forbid("queue_wait_ns")
            if cls in P2_FILE_CLASSES:
                need("file_io_ns")
            else:
                forbid("file_io_ns")
        elif prof in ("p1_pure_cedar", "p1_call_scaling"):
            for field in ("cedar_ns", "post_fence_ns", "e2e_ns"):
                need(field)
            forbid("queue_wait_ns")
            forbid("file_io_ns")
            # `prep_ns` is explicitly unavailable (null) for pure Cedar.
            forbid("prep_ns")
        elif prof == "p3_saturation":
            need("cedar_ns")
            need("e2e_ns")
            for field in ("queue_wait_ns", "prep_ns", "post_fence_ns", "file_io_ns"):
                forbid(field)
        elif prof in ("p3_burst", "p3_heavy_mix"):
            forbid("prep_ns")
            forbid("file_io_ns")
            if outcome == "rejected":
                for field in ("queue_wait_ns", "cedar_ns", "post_fence_ns", "e2e_ns"):
                    forbid(field)
            elif outcome == "expired_pre_eval":
                need("queue_wait_ns")
                need("e2e_ns")
                forbid("cedar_ns")
                forbid("post_fence_ns")
            elif outcome in COMPUTED_OUTCOMES:
                need("queue_wait_ns")
                need("cedar_ns")
                need("e2e_ns")
                if prof == "p3_burst":
                    need("post_fence_ns")
                else:
                    forbid("post_fence_ns")
            elif outcome == "incomplete":
                if ts["queue_wait_ns"] is None and ts["e2e_ns"] is None:
                    pass
                if prof == "p3_heavy_mix":
                    forbid("post_fence_ns")
        elif prof == "defect_probe":
            need("e2e_ns")
            forbid("queue_wait_ns")
            forbid("file_io_ns")
            if cls == "defect_allow_with_error":
                need("cedar_ns")
                need("post_fence_ns")
                forbid("prep_ns")
            elif cls == "defect_missing_required_fact":
                forbid("prep_ns")
                forbid("cedar_ns")
                forbid("post_fence_ns")
            else:
                forbid("prep_ns")
                forbid("cedar_ns")
                forbid("post_fence_ns")
        elif prof == "p5_paired_overhead":
            need("e2e_ns")
            forbid("queue_wait_ns")
            forbid("file_io_ns")
            side = self.spec.get("pair_side") or cls
            if side == "core":
                for field in ("prep_ns", "cedar_ns", "post_fence_ns"):
                    need(field)
            elif side == "control":
                for field in ("prep_ns", "cedar_ns", "post_fence_ns"):
                    forbid(field)
        if row.get("policy_code") in (None, "") or row.get("expected_code") in (None, ""):
            self._stage_error(row, "policy_code and expected_code are mandatory")

    def finalize(self, series_rec: dict[str, Any]) -> dict[str, Any]:
        key = self.key
        counts = dict(self.total_bucket.counts)
        submitted = self.rows
        accepted = submitted - counts["rejected"]
        computed_rows = sum(counts[k] for k in COMPUTED_OUTCOMES)
        if counts["rejected"] != series_rec.get("rejected") or any(
            counts[k] != series_rec.get(k) for k in OUTCOME_KEYS
        ):
            self.errors.add(f"{key}: raw outcome counts {counts} != series counts")
        if submitted != series_rec.get("submitted"):
            self.errors.add(f"{key}: raw row count ({submitted}) != submitted ({series_rec.get('submitted')})")
        if submitted != series_rec.get("row_count"):
            self.errors.add(
                f"{key}: row_count mismatch (series={series_rec.get('row_count')} actual={submitted})"
            )
        if not submitted:
            self.errors.add(f"{key}: empty raw sample set")
        if series_rec.get("accepted") != accepted:
            self.errors.add(
                f"{key}: accepted ({series_rec.get('accepted')}) != submitted - rejected ({accepted})"
            )
        if series_rec.get("evaluated") != computed_rows:
            self.errors.add(
                f"{key}: evaluated ({series_rec.get('evaluated')}) != computed rows ({computed_rows})"
            )
        if self.late_after != series_rec.get("late_after_cutoff"):
            self.errors.add(f"{key}: late_after_cutoff mismatch")
        if self.exec_calls != series_rec.get("executor_calls"):
            self.errors.add(f"{key}: executor_calls mismatch ({self.exec_calls} != {series_rec.get('executor_calls')})")
        if self.checks != series_rec.get("expected_decision_checks"):
            self.errors.add(
                f"{key}: expected_decision_checks mismatch ({self.checks} != "
                f"{series_rec.get('expected_decision_checks')})"
            )
        if self.mismatches != series_rec.get("decision_mismatches"):
            self.errors.add(
                f"{key}: decision_mismatches mismatch ({self.mismatches} != "
                f"{series_rec.get('decision_mismatches')})"
            )
        if self.soak_late_allow != series_rec.get("late_allow_executor_calls"):
            self.errors.add(
                f"{key}: late_allow_executor_calls mismatch "
                f"(recomputed={self.soak_late_allow} != "
                f"{series_rec.get('late_allow_executor_calls')})"
            )
        if series_rec.get("decision_mismatches") not in (0, None):
            self.errors.add(f"{key}: decision_mismatches={series_rec.get('decision_mismatches')} != 0")
        if self.seq_seen is not None and self.seen_seq != self.seq_n:
            self.errors.add(
                f"{key}: seq coverage incomplete ({self.seen_seq}/{self.seq_n}); gaps or missing rows"
            )
        if self.seq_seen is None:
            self.errors.add(f"{key}: could not track seq coverage (invalid/oversized submitted)")

        # Validate windows, classes and file-size slices.
        window_summaries: dict[str, dict[str, Any]] = {}
        window_chunks: list[dict[str, list[array]]] = []
        for win, bucket in sorted(self.window_buckets.items()):
            chunks, summary = bucket.extract()
            window_summaries[win] = summary
            if self.partition:
                window_chunks.append(chunks)
        required_windows = set(self.spec["windows_required"])
        if not self.spec["allow_windows"]:
            if window_summaries:
                self.errors.add(f"{key}: unexpected window slices {sorted(window_summaries)}")
        elif self.spec["soak_windows"]:
            if not window_summaries:
                self.errors.add(f"{key}: soak run has no window slices")
            else:
                bad = [w for w in window_summaries if not re.fullmatch(r"w\d+", w)]
                if bad:
                    self.errors.add(f"{key}: invalid soak window labels {bad[:5]}")
                idx = sorted(int(w[1:]) for w in window_summaries if re.fullmatch(r"w\d+", w))
                if idx and idx != list(range(len(idx))):
                    self.errors.add(f"{key}: non-contiguous soak windows {idx[:10]}")
            expected_windows = self.spec.get("soak_expected_windows")
            if is_strict_int(expected_windows) and expected_windows > 0:
                if len(window_summaries) != expected_windows:
                    self.errors.add(
                        f"{key}: soak window count {len(window_summaries)} != expected "
                        f"{expected_windows} from manifest soak_seconds/soak_window_secs"
                    )
                elif expected_windows <= MAX_DISTINCT_WINDOWS:
                    expected_labels = {f"w{i}" for i in range(expected_windows)}
                    if set(window_summaries) != expected_labels:
                        self.errors.add(
                            f"{key}: soak window labels {sorted(window_summaries)[:10]} != expected "
                            f"w0..w{expected_windows - 1}"
                        )
            if sum(s["submitted"] for s in window_summaries.values()) != submitted:
                self.errors.add(f"{key}: soak window slices do not cover all rows")
        else:
            if set(window_summaries) != required_windows:
                self.errors.add(
                    f"{key}: window slices {sorted(window_summaries)} != required {sorted(required_windows)}"
                )
            for win in required_windows:
                if window_summaries.get(win, {}).get("submitted", 0) == 0:
                    self.errors.add(f"{key}: missing/empty window slice {win!r}")
            if window_summaries and sum(s["submitted"] for s in window_summaries.values()) != submitted:
                self.errors.add(f"{key}: window slices do not cover all rows")

        class_summaries: dict[str, dict[str, Any]] = {}
        if self.partition:
            tags = [t for t, c in self.class_tag_counts.items() if c]
            if len(tags) == 1:
                class_summaries[tags[0]] = {}
            else:
                self.errors.add(f"{key}: expected one class for partitioned series, got {tags[:5]}")
        for tag, bucket in sorted(self.class_buckets.items()):
            _, class_summaries[tag] = bucket.extract()
        for req in self.spec["classes_required"]:
            present = any(
                (t == req or t.startswith(req + "[")) and self.class_tag_counts.get(t, 0) > 0
                for t in self.class_tag_counts
            )
            if not present:
                self.errors.add(f"{key}: missing required class slice {req!r}")
        if self.defect_class_counts is not None:
            expected_defect_classes = {
                "defect_allow_with_error": 50,
                "defect_missing_required_fact": 50,
            }
            if dict(self.defect_class_counts) != expected_defect_classes:
                self.errors.add(
                    f"{key}: defect probe plan requires exactly 50 cases of each real class "
                    f"{expected_defect_classes}, got {dict(self.defect_class_counts)}"
                )

        size_summaries: dict[str, dict[str, Any]] = {}
        for size, bucket in sorted(self.size_buckets.items()):
            _, size_summaries[size] = bucket.extract()
        if self.spec["file_sizes"] is not None:
            expected_sizes = {str(s) for s in self.spec["file_sizes"]}
            if set(size_summaries) != expected_sizes:
                self.errors.add(
                    f"{key}: file size slices {sorted(size_summaries)} != {sorted(expected_sizes)}"
                )
            for sz in expected_sizes:
                if size_summaries.get(sz, {}).get("submitted", 0) == 0:
                    self.errors.add(f"{key}: missing/empty file size slice {sz}")
            if self.spec["all_rows_file_size"]:
                if sum(s["submitted"] for s in size_summaries.values()) != submitted:
                    self.errors.add(f"{key}: file size slices do not cover all rows")
        elif size_summaries:
            self.errors.add(f"{key}: unexpected file size slices")

        if self.profile == "p5_soak_wall_clock":
            self._validate_soak_metadata(series_rec, window_summaries, submitted)

        if self.spec["profile"] == "p2_adapter_files":
            if submitted <= 0 or submitted % 4 != 0:
                self.errors.add(
                    f"{key}: p2 submitted={submitted} is not 3*file_count + file_count"
                )
            else:
                file_count = submitted // 4
                if file_count % 8 != 0:
                    self.errors.add(
                        f"{key}: p2 file_count={file_count} incompatible with generator distribution"
                    )
                expected_tags = {
                    "file.read": file_count,
                    "file.extract": file_count,
                    "draft.write": file_count,
                    "browser.input": file_count // 8,
                    "browser.input_card_deny": file_count // 8,
                    "external.write": file_count // 8,
                    "external.write_tainted": file_count // 8,
                    "domain.send[POST]": 3 * file_count // 8,
                    "critical.op": file_count // 8,
                }
                actual_tags = {
                    t: c for t, c in self.class_tag_counts.items() if c
                }
                if actual_tags != expected_tags:
                    self.errors.add(
                        f"{key}: p2 class/POST distribution mismatch "
                        f"(actual={dict(sorted(actual_tags.items()))}, "
                        f"expected={dict(sorted(expected_tags.items()))})"
                    )
                sizes = self.spec["file_sizes"] or ()
                if sizes and file_count % (4 * len(sizes)) == 0:
                    per_class_size = file_count // len(sizes)
                    per_size_total = 3 * per_class_size
                else:
                    per_class_size = None
                    per_size_total = None
                for cls_name in P2_FILE_CLASSES:
                    for sz in sizes:
                        actual = 0
                        if self.p2_class_size_counts is not None:
                            actual = self.p2_class_size_counts.get((cls_name, sz), 0)
                        if per_class_size is not None and actual != per_class_size:
                            self.errors.add(
                                f"{key}: p2 file size distribution mismatch for {cls_name} "
                                f"size={sz}: count={actual} != {per_class_size}"
                            )
                for sz in sizes:
                    actual_total = size_summaries.get(str(sz), {}).get("submitted", 0)
                    if per_size_total is not None and actual_total != per_size_total:
                        self.errors.add(
                            f"{key}: p2 file size distribution mismatch for size={sz}: "
                            f"total={actual_total} != {per_size_total}"
                        )
                quarter = submitted // 4
                for q in ("q1", "q2", "q3", "q4"):
                    actual_q = window_summaries.get(q, {}).get("submitted", 0)
                    if actual_q != quarter:
                        self.errors.add(
                            f"{key}: p2 quarter {q} rows={actual_q} != {quarter}"
                        )

        # Build total timing statistics and SLO violation counts.
        base_class_comparison: dict[str, Any] = {}
        if self.partition:
            all_chunks: dict[str, list[array]] = {"cedar": [], "e2e": [], "queue": []}
            for chunks in window_chunks:
                for metric in all_chunks:
                    all_chunks[metric].extend(chunks[metric])
            counts_total = dict(self.total_bucket.counts)
            loss_count = submitted - counts_total["timely"]
            total_summary = {
                "submitted": submitted,
                "outcomes": counts_total,
                "loss_count": loss_count,
                "loss_ratio": (loss_count / submitted) if submitted else None,
                "e2e_missing_accepted": self.total_bucket.e2e_missing,
                "cedar_stats": stats_from_chunks(all_chunks["cedar"]),
                "e2e_accepted_stats": stats_from_chunks(all_chunks["e2e"]),
                "queue_wait_stats": stats_from_chunks(all_chunks["queue"]),
            }
            if self.partition and len(class_summaries) == 1:
                only_tag = next(iter(class_summaries))
                class_summaries[only_tag] = dict(total_summary)
            slo_counts = self._slo_violation_counts(all_chunks)
        else:
            total_chunks, total_summary = self.total_bucket.extract()
            slo_counts = self._slo_violation_counts(total_chunks)
            if self.base_class_buckets is not None:
                for cls_name, bucket in sorted(self.base_class_buckets.items()):
                    _, base_class_comparison[cls_name] = bucket.extract()

        sid = key[0]
        slo_violations: dict[str, Any] = {}
        sid_thresholds = _slo_thresholds(sid)
        if sid_thresholds is not None:
            metric, thresholds = sid_thresholds
            stats_obj = total_summary["cedar_stats"] if metric == "cedar" else total_summary["e2e_accepted_stats"]
            viol = slo_counts.get(metric, {})
            names = ("p95", "p99")
            for name, threshold in zip(names, thresholds):
                count = viol.get(threshold, 0)
                n = stats_obj["n"] if stats_obj else 0
                slo_violations[f"{name}_{metric}"] = {
                    "threshold_strict_lt_ns": threshold,
                    "violation_count": count,
                    "violation_ratio": (count / n) if n else None,
                    "n": n,
                }
            loss_count = submitted - counts["timely"]
            slo_violations["loss"] = {
                "violation_count": loss_count,
                "violation_ratio": (loss_count / submitted) if submitted else None,
                "n": submitted,
                "limit": "<=1/1000 of submitted",
                "passed": loss_within_0_1pct(loss_count, submitted),
            }

        entry: dict[str, Any] = dict(total_summary)
        entry.update(
            {
                "series_id": sid,
                "repeat_idx": key[1],
                "profile": self.spec["profile"],
                "timing_scope": self.spec["timing_scope"],
                "rule_count": self.spec["rule_count"],
                "shape": self.spec["shape"],
                "policy_name": self.spec["policy_name"],
                "submitted": submitted,
                "accepted": accepted,
                "evaluated": computed_rows,
                "outcomes": counts,
                "late_after_cutoff": self.late_after,
                "loss_count": submitted - counts["timely"],
                "loss_ratio_of_submitted": ((submitted - counts["timely"]) / submitted) if submitted else None,
                "executor_calls": self.exec_calls,
                "decision_mismatches": self.mismatches,
                "expected_decision_checks": self.checks,
                "decision_summary": {
                    "computed_checks": self.checks,
                    "mismatches": self.mismatches,
                    "uncomputed": counts["rejected"] + counts["expired_pre_eval"] + counts["incomplete"],
                    "legitimate_denies": self.legit_denies,
                    "diagnostic_errors": self.diagnostic_errors,
                },
                "peak_queue_depth": series_rec.get("peak_queue_depth"),
                "peak_queue_age_ns": series_rec.get("peak_queue_age_ns"),
                "late_allow_executor_calls": series_rec.get("late_allow_executor_calls"),
                "rss_before_bytes": series_rec.get("rss_before_bytes"),
                "rss_after_bytes": series_rec.get("rss_after_bytes"),
                "rss_peak_bytes": series_rec.get("rss_peak_bytes"),
                "cpu_user_us": series_rec.get("cpu_user_us"),
                "cpu_sys_us": series_rec.get("cpu_sys_us"),
                "wall_ns": series_rec.get("wall_ns"),
                "load_ns": series_rec.get("load_ns"),
                "submit_rate_rps": series_rec.get("submit_rate_rps"),
                "complete_rate_rps": series_rec.get("complete_rate_rps"),
                "defect_response_ns": series_rec.get("defect_response_ns"),
                "warning_queued_us": series_rec.get("warning_queued_us"),
                "is_accelerated_volume": self.spec["is_accelerated_volume"],
                "slo_violations": slo_violations,
                "class_slices": class_summaries,
                "window_slices": window_summaries,
                "file_size_slices": size_summaries,
                "soak_windows": series_rec.get("soak_windows"),
                "generation_swaps": series_rec.get("generation_swaps"),
            }
        )
        if sid_thresholds is not None:
            metric, thresholds = sid_thresholds
            p95v = slo_violations[f"p95_{metric}"]
            p99v = slo_violations[f"p99_{metric}"]
            entry["p95_violation_count"] = p95v["violation_count"]
            entry["p95_violation_ratio"] = p95v["violation_ratio"]
            entry["p99_violation_count"] = p99v["violation_count"]
            entry["p99_violation_ratio"] = p99v["violation_ratio"]
            if metric == "cedar":
                entry["slo_target"] = (
                    "p95 < 100us, p99 < 250us"
                    if sid == "pure_standard_16"
                    else "p95 < 1ms, p99 < 2ms"
                )
            else:
                entry["slo_target"] = "accepted p95 < 3ms, p99 < 5ms, loss <= 0.1% of submitted"
        if self.base_class_buckets is not None:
            heavy = base_class_comparison.get("heavy_1024")
            normal = base_class_comparison.get("normal_16")
            entry["heavy_vs_normal"] = {"heavy_1024": heavy, "normal_16": normal}
            if heavy is None or normal is None:
                self.errors.add(f"{key}: heavy_mix missing heavy_1024/normal_16 class slices")
        return entry

    def _validate_soak_metadata(
        self,
        series_rec: dict[str, Any],
        window_summaries: dict[str, dict[str, Any]],
        submitted: int,
    ) -> None:
        key = self.key
        errors = self.errors
        wall_ns = series_rec.get("wall_ns")
        peak_depth = series_rec.get("peak_queue_depth")
        peak_age = series_rec.get("peak_queue_age_ns")
        if not is_strict_int(peak_depth) or peak_depth < 0:
            errors.add(f"{key}: soak peak_queue_depth must be non-negative integer")
        elif peak_depth != self.soak_peak_depth:
            errors.add(
                f"{key}: soak peak_queue_depth={peak_depth} != recomputed {self.soak_peak_depth}"
            )
        if not is_strict_int(peak_age) or peak_age < 0:
            errors.add(f"{key}: soak peak_queue_age_ns must be non-negative integer")
        elif peak_age != self.soak_peak_wait:
            errors.add(
                f"{key}: soak peak_queue_age_ns={peak_age} != recomputed max queue_wait_ns "
                f"{self.soak_peak_wait}"
            )
        rss_series_peak = series_rec.get("rss_peak_bytes")
        if not is_strict_int(rss_series_peak) or rss_series_peak < 0:
            errors.add(f"{key}: soak requires non-negative integer rss_peak_bytes")
        windows = series_rec.get("soak_windows")
        swaps = series_rec.get("generation_swaps")
        if not isinstance(windows, list) or not windows:
            errors.add(f"{key}: soak requires non-empty soak_windows metadata list")
            windows = []
        if not isinstance(swaps, list):
            errors.add(f"{key}: soak requires generation_swaps metadata list")
            swaps = []
        obs_by_win: dict[str, dict[str, Any]] = {}
        prev_sample = -1
        prev_peak = -1
        for idx, obs in enumerate(windows):
            if not isinstance(obs, dict):
                errors.add(f"{key}: soak_windows[{idx}] must be an object")
                continue
            w = obs.get("window")
            if not isinstance(w, str) or not re.fullmatch(r"w\d+", w):
                errors.add(f"{key}: soak_windows[{idx}] invalid window={w!r}")
                continue
            if w in obs_by_win:
                errors.add(f"{key}: duplicate soak_windows entry {w}")
                continue
            obs_by_win[w] = obs
            if w not in window_summaries:
                errors.add(f"{key}: soak_windows references unknown window {w}")
            sub = obs.get("submitted")
            if not is_strict_int(sub) or sub < 0:
                errors.add(f"{key}: soak_windows[{w}].submitted must be non-negative integer")
            elif w in window_summaries and sub != window_summaries[w].get("submitted", -1):
                errors.add(
                    f"{key}: soak_windows[{w}].submitted={sub} != raw slice "
                    f"{window_summaries[w].get('submitted')}"
                )
            pd = obs.get("peak_queue_depth")
            expected_pd = self.soak_window_peak_depth.get(w, 0)
            if not is_strict_int(pd) or pd < 0:
                errors.add(
                    f"{key}: soak_windows[{w}].peak_queue_depth must be non-negative integer"
                )
            elif pd != expected_pd:
                errors.add(
                    f"{key}: soak_windows[{w}].peak_queue_depth={pd} != recomputed {expected_pd}"
                )
            sampled = obs.get("sampled_at_offset_ns")
            if not is_strict_int(sampled) or sampled <= 0:
                errors.add(
                    f"{key}: soak_windows[{w}].sampled_at_offset_ns must be positive integer"
                )
            else:
                if sampled < prev_sample:
                    errors.add(f"{key}: soak_windows sampled_at_offset_ns is not monotonic")
                prev_sample = sampled
                if is_strict_int(wall_ns) and wall_ns > 0 and sampled > wall_ns:
                    errors.add(
                        f"{key}: soak_windows[{w}].sampled_at_offset_ns={sampled} > wall_ns={wall_ns}"
                    )
            rss_cur = obs.get("rss_current_bytes")
            rss_peak = obs.get("rss_peak_bytes")
            if rss_cur is not None and (not is_strict_int(rss_cur) or rss_cur < 0):
                errors.add(
                    f"{key}: soak_windows[{w}].rss_current_bytes must be null or non-negative integer"
                )
            if not is_strict_int(rss_peak) or rss_peak < 0:
                errors.add(
                    f"{key}: soak_windows[{w}].rss_peak_bytes must be non-negative integer"
                )
            else:
                if rss_peak < prev_peak:
                    errors.add(
                        f"{key}: soak_windows[{w}].rss_peak_bytes regressed below peak high-water"
                    )
                prev_peak = max(prev_peak, rss_peak)
                if is_strict_int(rss_series_peak) and rss_peak > rss_series_peak:
                    errors.add(
                        f"{key}: soak_windows[{w}].rss_peak_bytes={rss_peak} > "
                        f"series rss_peak_bytes={rss_series_peak}"
                    )
                if (
                    rss_cur is not None
                    and is_strict_int(rss_cur)
                    and rss_cur > rss_peak
                ):
                    errors.add(
                        f"{key}: soak_windows[{w}].rss_current_bytes={rss_cur} > "
                        f"rss_peak_bytes={rss_peak}"
                    )
            gen = obs.get("generation")
            version = obs.get("bundle_version")
            if not is_strict_int(gen) or gen <= 0:
                errors.add(f"{key}: soak_windows[{w}].generation must be positive integer")
            elif not isinstance(version, str) or version != f"soak-v{gen}":
                errors.add(
                    f"{key}: soak_windows[{w}].bundle_version={version!r} does not match "
                    f"soak-v{gen}"
                )
            swc = obs.get("swaps_in_window")
            if not is_strict_int(swc) or swc < 0:
                errors.add(f"{key}: soak_windows[{w}].swaps_in_window must be non-negative integer")
        if set(obs_by_win) != set(window_summaries):
            errors.add(
                f"{key}: soak_windows labels {sorted(obs_by_win)} != window slices "
                f"{sorted(window_summaries)}"
            )
        if sum(
            obs.get("submitted", 0)
            for obs in obs_by_win.values()
            if is_strict_int(obs.get("submitted"))
        ) != submitted:
            errors.add(f"{key}: soak_windows submitted total != raw submitted")
        if obs_by_win:
            ordered_w = sorted(obs_by_win, key=lambda s: int(s[1:]))
            last_obs = obs_by_win[ordered_w[-1]]
            if (
                is_strict_int(rss_series_peak)
                and last_obs.get("rss_peak_bytes") != rss_series_peak
            ):
                errors.add(
                    f"{key}: last soak window rss_peak_bytes="
                    f"{last_obs.get('rss_peak_bytes')!r} != series rss_peak_bytes={rss_series_peak!r}"
                )
        expected_from = 1
        prev_swap_at = -1
        prev_swap_peak = -1
        swaps_by_win: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for idx, sw in enumerate(swaps):
            if not isinstance(sw, dict):
                errors.add(f"{key}: generation_swaps[{idx}] must be an object")
                continue
            at = sw.get("at_offset_ns")
            if not is_strict_int(at) or at <= 0:
                errors.add(f"{key}: generation_swaps[{idx}].at_offset_ns must be positive integer")
            else:
                if at < prev_swap_at:
                    errors.add(f"{key}: generation_swaps at_offset_ns is not monotonic")
                prev_swap_at = at
                if is_strict_int(wall_ns) and wall_ns > 0 and at > wall_ns:
                    errors.add(
                        f"{key}: generation_swaps[{idx}].at_offset_ns={at} > wall_ns={wall_ns}"
                    )
            w = sw.get("window")
            if not isinstance(w, str) or w not in window_summaries:
                errors.add(f"{key}: generation_swaps[{idx}] invalid window={w!r}")
            else:
                swaps_by_win[w].append(sw)
            fg = sw.get("from_generation")
            tg = sw.get("to_generation")
            if (
                not is_strict_int(fg)
                or not is_strict_int(tg)
                or fg <= 0
                or tg != fg + 1
            ):
                errors.add(
                    f"{key}: generation_swaps[{idx}] invalid generation transition "
                    f"{fg!r}->{tg!r}"
                )
            elif fg != expected_from:
                errors.add(
                    f"{key}: generation_swaps[{idx}] from_generation={fg} != expected "
                    f"{expected_from}"
                )
            if is_strict_int(tg):
                expected_from = tg
                version = sw.get("bundle_version")
                if not isinstance(version, str) or version != f"soak-v{tg}":
                    errors.add(
                        f"{key}: generation_swaps[{idx}].bundle_version={version!r} "
                        f"does not match soak-v{tg}"
                    )
            elif is_strict_int(fg):
                expected_from = fg + 1
            sw_cur = sw.get("rss_current_bytes")
            sw_peak = sw.get("rss_peak_bytes")
            if sw_cur is not None and (not is_strict_int(sw_cur) or sw_cur < 0):
                errors.add(
                    f"{key}: generation_swaps[{idx}].rss_current_bytes must be null or "
                    "non-negative integer"
                )
            if not is_strict_int(sw_peak) or sw_peak < 0:
                errors.add(
                    f"{key}: generation_swaps[{idx}].rss_peak_bytes must be non-negative integer"
                )
            else:
                if sw_peak < prev_swap_peak:
                    errors.add(
                        f"{key}: generation_swaps[{idx}].rss_peak_bytes regressed below peak"
                    )
                prev_swap_peak = max(prev_swap_peak, sw_peak)
                if is_strict_int(rss_series_peak) and sw_peak > rss_series_peak:
                    errors.add(
                        f"{key}: generation_swaps[{idx}].rss_peak_bytes={sw_peak} > "
                        f"series rss_peak_bytes={rss_series_peak}"
                    )
                if sw_cur is not None and is_strict_int(sw_cur) and sw_cur > sw_peak:
                    errors.add(
                        f"{key}: generation_swaps[{idx}].rss_current_bytes={sw_cur} > "
                        f"rss_peak_bytes={sw_peak}"
                    )
        prev_gen = 1
        prev_version = "soak-v1"
        for w in sorted(obs_by_win, key=lambda s: int(s[1:])):
            obs = obs_by_win[w]
            win_swaps = swaps_by_win.get(w, [])
            swc = obs.get("swaps_in_window")
            if is_strict_int(swc) and swc != len(win_swaps):
                errors.add(
                    f"{key}: soak_windows[{w}].swaps_in_window={swc} != recorded "
                    f"{len(win_swaps)}"
                )
            if win_swaps:
                last = win_swaps[-1]
                last_gen = last.get("to_generation")
                last_version = last.get("bundle_version")
                if is_strict_int(last_gen):
                    prev_gen = last_gen
                if isinstance(last_version, str):
                    prev_version = last_version
                if obs.get("generation") != prev_gen or obs.get("bundle_version") != prev_version:
                    errors.add(
                        f"{key}: soak_windows[{w}] generation/version does not match last swap"
                    )
            elif obs.get("generation") != prev_gen or obs.get("bundle_version") != prev_version:
                errors.add(
                    f"{key}: soak_windows[{w}] generation/version changed without recorded swap"
                )
        if (
            is_strict_int(wall_ns)
            and wall_ns >= 11_000_000_000
            and not swaps
        ):
            errors.add(f"{key}: soak run >=11s must record actual generation swaps")

    def _slo_violation_counts(self, chunks: dict[str, list[array]]) -> dict[str, dict[int, int]]:
        sid = self.key[0]
        thresholds = _slo_thresholds(sid)
        if thresholds is None:
            return {}
        metric, ths = thresholds
        return {metric: {th: _chunks_count_ge(chunks[metric], th) for th in ths}}


def _slo_thresholds(sid: str) -> tuple[str, tuple[int, int]] | None:
    if sid == "pure_standard_16":
        return ("cedar", (100_000, 250_000))
    if sid in ("pure_dense_512", "pure_dense_1024"):
        return ("cedar", (1_000_000, 2_000_000))
    if sid == "burst_std16_100":
        return ("e2e", (3_000_000, 5_000_000))
    return None


def _validate_series_record(
    srec: dict[str, Any],
    spec: dict[str, Any],
    errors: ErrorLog,
) -> None:
    sid, rep = srec["series_id"], srec["repeat_idx"]
    key = f"{sid} rep={rep}"
    for field in (
        "profile",
        "timing_scope",
        "policy_name",
        "rule_count",
        "shape",
        "threads",
        "workers",
        "queue_capacity",
        "batch_size",
        "period_ms",
        "deadline_ns",
        "cutoff_after_last_deadline_ns",
        "is_accelerated_volume",
    ):
        if srec.get(field) != spec[field]:
            errors.add(f"{key}: {field}={srec.get(field)!r} != expected {spec[field]!r}")
    if spec["submitted"] is not None:
        if srec.get("submitted") != spec["submitted"]:
            errors.add(f"{key}: submitted={srec.get('submitted')!r} != expected {spec['submitted']!r}")
    elif not is_strict_int(srec.get("submitted")) or srec["submitted"] <= 0:
        errors.add(f"{key}: soak submitted must be positive integer")
    cutoff_ns = srec.get("cutoff_ns")
    if spec["profile"] in ("p3_burst", "p3_heavy_mix"):
        if not is_strict_int(cutoff_ns) or cutoff_ns <= 0:
            errors.add(f"{key}: cutoff_ns must be positive integer for queued burst")
    elif cutoff_ns != 0:
        errors.add(f"{key}: cutoff_ns={cutoff_ns!r} != 0 for non-burst series")
    if not is_strict_int(srec.get("wall_ns")) or srec["wall_ns"] <= 0:
        errors.add(f"{key}: wall_ns must be positive integer")
    for field in ("submitted", "accepted", "evaluated", "row_count", "late_after_cutoff", "executor_calls"):
        if not is_strict_int(srec.get(field)) or srec[field] < 0:
            errors.add(f"{key}: {field} must be non-negative integer")
    if not is_strict_int(srec.get("warmup_iters")) or srec["warmup_iters"] < 0:
        errors.add(f"{key}: warmup_iters must be non-negative integer")
    for field in OUTCOME_KEYS:
        if not is_strict_int(srec.get(field)) or srec[field] < 0:
            errors.add(f"{key}: {field} must be non-negative integer")
    for field in (
        "late_allow_executor_calls",
        "stale_gen_allow_executor_calls",
        "skipped_forbids_after_swap",
        "decision_mismatches",
        "expected_decision_checks",
    ):
        if not is_strict_int(srec.get(field)):
            errors.add(f"{key}: {field} must be integer")
    for field in ("late_allow_executor_calls", "stale_gen_allow_executor_calls", "skipped_forbids_after_swap"):
        if srec.get(field) != 0:
            errors.add(f"{key}: {field}={srec.get(field)!r} != 0")
    if srec.get("decision_mismatches") != 0:
        errors.add(f"{key}: decision_mismatches={srec.get('decision_mismatches')!r} != 0")
    if spec["profile"] == "p3_burst" or spec["profile"] == "p3_heavy_mix":
        cap = srec.get("queue_capacity")
        peak = srec.get("peak_queue_depth")
        if not is_strict_int(peak) or peak < 0:
            errors.add(f"{key}: peak_queue_depth must be non-negative integer")
        elif is_strict_int(cap) and peak > cap:
            errors.add(f"{key}: peak_queue_depth={peak} exceeds queue capacity {cap}")
        if not is_strict_int(srec.get("peak_queue_age_ns")) or srec["peak_queue_age_ns"] < 0:
            errors.add(f"{key}: peak_queue_age_ns must be non-negative integer")
    if spec["profile"] == "p4_shared_vs_worker":
        if not is_strict_int(srec.get("load_ns")) or srec["load_ns"] <= 0:
            errors.add(f"{key}: load_ns must be positive integer for p4")
    elif not is_strict_int(srec.get("load_ns", 0)) or srec.get("load_ns", 0) < 0:
        errors.add(f"{key}: load_ns must be non-negative integer")
    if spec["profile"] == "defect_probe":
        if not is_strict_int(srec.get("defect_response_ns")) or srec["defect_response_ns"] < 0:
            errors.add(f"{key}: defect_response_ns missing/invalid")
        if not is_strict_int(srec.get("warning_queued_us")) or srec["warning_queued_us"] < 0:
            errors.add(f"{key}: warning_queued_us missing/invalid")
    for field in ("rss_before_bytes", "rss_after_bytes", "rss_peak_bytes", "cpu_user_us", "cpu_sys_us"):
        val = srec.get(field)
        if val is not None and (not is_strict_int(val) or val < 0):
            errors.add(f"{key}: {field} must be null or non-negative integer")
    for field in ("submit_rate_rps", "complete_rate_rps"):
        val = srec.get(field)
        if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val) or val < 0:
            errors.add(f"{key}: {field} must be finite non-negative number")
    if spec["pair_side"] is not None:
        if srec.get("pair_side") != spec["pair_side"]:
            errors.add(f"{key}: pair_side={srec.get('pair_side')!r} != {spec['pair_side']!r}")
        if srec.get("pair_id") != spec.get("pair_id"):
            errors.add(f"{key}: pair_id={srec.get('pair_id')!r} != {spec.get('pair_id')!r}")
        if srec.get("pair_side") and not sid.endswith(f"_{spec['pair_side']}"):
            errors.add(f"{key}: series_id does not match pair side {spec['pair_side']!r}")
        for field in ("effects_completed", "retries", "timeouts", "pair_elapsed_ns"):
            if not is_strict_int(srec.get(field)) or srec[field] < 0:
                errors.add(f"{key}: {field} must be non-negative integer")
        if is_strict_int(srec.get("pair_elapsed_ns")) and srec["pair_elapsed_ns"] <= 0:
            errors.add(f"{key}: pair_elapsed_ns must be positive")
        if srec.get("pair_elapsed_ns") != srec.get("wall_ns"):
            errors.add(f"{key}: pair_elapsed_ns must equal monotonic wall_ns")
    else:
        if srec.get("pair_side") is not None or srec.get("pair_id") is not None:
            errors.add(f"{key}: unexpected pair metadata on non-paired series")
    if spec["profile"] == "p5_soak_wall_clock":
        if not isinstance(srec.get("soak_windows"), list):
            errors.add(f"{key}: soak_windows metadata list is required for soak")
        if not isinstance(srec.get("generation_swaps"), list):
            errors.add(f"{key}: generation_swaps metadata list is required for soak")
    elif srec.get("soak_windows") is not None or srec.get("generation_swaps") is not None:
        errors.add(f"{key}: unexpected soak window/generation metadata on non-soak series")


def _validate_manifest(
    manifest: dict[str, Any],
    mode: str,
    repeats: int,
    plan: dict[str, Any] | None,
    errors: ErrorLog,
    slo_failures: list[str],
    enforce_slo: bool,
) -> None:
    for key in REQUIRED_MANIFEST_KEYS:
        if key not in manifest:
            errors.add(f"manifest missing required key: {key}")
    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.add(f"unexpected schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("cedar_policy_version") != EXPECTED_CEDAR_VERSION:
        errors.add(f"unexpected cedar_policy_version: {manifest.get('cedar_policy_version')!r}")
    if not _is_full_git_sha(manifest.get("git_sha")):
        errors.add(
            "manifest git_sha must be a full 40-character lowercase hex git commit SHA "
            f"(got {manifest.get('git_sha')!r})"
        )
    if manifest.get("build_profile") not in ("release", "debug"):
        errors.add(f"invalid build_profile: {manifest.get('build_profile')!r}")
    if not is_strict_int(manifest.get("warmup_iters")) or manifest["warmup_iters"] < 100:
        errors.add(f"warmup_iters must be >= 100, got {manifest.get('warmup_iters')!r}")
    min_repeats = 1 if mode == "soak" else 3
    if not is_strict_int(manifest.get("repeats")):
        errors.add(f"manifest.repeats must be integer, got {manifest.get('repeats')!r}")
    elif mode == "soak" and manifest["repeats"] != 1:
        errors.add(f"soak mode must have repeats=1, got {manifest['repeats']!r}")
    elif mode != "soak" and manifest["repeats"] < min_repeats:
        errors.add(f"repeats must be >= {min_repeats} for mode={mode!r}, got {manifest.get('repeats')!r}")
    elif is_strict_int(manifest.get("repeats")) and manifest["repeats"] > MAX_REPEATS:
        errors.add(
            f"manifest.repeats={manifest['repeats']} exceeds safety limit {MAX_REPEATS}"
        )
    if mode == "soak":
        for field in ("soak_seconds", "soak_rps", "soak_window_secs"):
            val = manifest.get(field)
            if not is_strict_int(val) or val <= 0:
                errors.add(f"manifest.{field} must be positive integer for soak, got {val!r}")
    for flag in ("no_paid_models", "no_network", "no_mock_engine", "synthetic_only"):
        if manifest.get(flag) is not True:
            errors.add(f"manifest.{flag} must be true")
    policy_hashes = manifest.get("policy_hashes")
    if not isinstance(policy_hashes, dict) or not policy_hashes:
        errors.add("manifest.policy_hashes must be a non-empty dict")
    else:
        for pname, digest in policy_hashes.items():
            if not _is_lower_sha256_hex(digest):
                errors.add(f"manifest.policy_hashes[{pname!r}] is not lowercase SHA-256 hex")
    input_hashes = manifest.get("input_sample_hashes")
    if not isinstance(input_hashes, dict) or not input_hashes:
        errors.add("manifest.input_sample_hashes must be a non-empty dict")
    else:
        for pname, digest in input_hashes.items():
            if not _is_lower_sha256_hex(digest):
                errors.add(f"manifest.input_sample_hashes[{pname!r}] is not lowercase SHA-256 hex")
    if not isinstance(manifest.get("sample_inputs"), list) or not manifest["sample_inputs"]:
        errors.add("manifest.sample_inputs must be a non-empty list")
    adr_ref = manifest.get("adr0002_reference")
    if not isinstance(adr_ref, dict) or adr_ref.get("median_us_low") != 4 or adr_ref.get("median_us_high") != 11:
        errors.add("manifest.adr0002_reference must preserve 4-11 us reference with caveat")
    if not isinstance(manifest.get("ram_bytes"), int) or isinstance(manifest.get("ram_bytes"), bool):
        if manifest.get("ram_bytes") is not None:
            errors.add("manifest.ram_bytes must be integer or null")
    if not is_strict_int(manifest.get("cpu_count")) or manifest["cpu_count"] <= 0:
        errors.add("manifest.cpu_count must be positive integer")
    started = manifest.get("started_at_unix_ms")
    finished = manifest.get("finished_at_unix_ms")
    if not is_strict_int(started) or not is_strict_int(finished) or finished < started:
        errors.add("manifest timestamps must be ordered integers")
    if enforce_slo and not (mode in ("full", "core44") and manifest.get("build_profile") == "release"):
        slo_failures.append(
            "--enforce-slo is only supported for release full/core44 runs "
            f"(mode={mode!r}, build_profile={manifest.get('build_profile')!r})"
        )
    if plan is not None:
        req = manifest.get("required_series")
        if not isinstance(req, list) or not all(isinstance(s, str) and s for s in req):
            errors.add("manifest.required_series must be a list of non-empty strings")
        elif req != plan["required_series"]:
            errors.add(
                f"manifest.required_series mismatch: got {req!r}, expected {plan['required_series']!r}"
            )
        order = manifest.get("series_order")
        if not isinstance(order, list) or len(order) != repeats:
            errors.add("manifest.series_order length must match manifest.repeats")
        else:
            expected_logical = set(plan["logical_ids"])
            for rep, item in enumerate(order):
                if not isinstance(item, list) or len(item) != len(expected_logical):
                    errors.add(f"manifest.series_order[{rep}] wrong length")
                elif len(set(item)) != len(item) or set(item) != expected_logical:
                    errors.add(f"manifest.series_order[{rep}] does not match expected series set")
    open_profiles = manifest.get("open_profiles")
    if not isinstance(open_profiles, list) or not all(isinstance(s, str) and s for s in open_profiles):
        errors.add("manifest.open_profiles must be a list of strings")
    elif not {"linux_cross_os_49", "windows_cross_os_49", "distributed_mesh_49"}.issubset(set(open_profiles)):
        errors.add("manifest.open_profiles missing cross-OS/distributed open profiles")


def verify_run_dir(run_dir: Path, *, enforce_slo: bool = False) -> dict[str, Any]:
    errors = ErrorLog()
    slo_failures: list[str] = []
    manifest_path = run_dir / "manifest.json"
    series_path = run_dir / "series.ndjson"
    samples_path = run_dir / "samples.ndjson"
    for req_file in (manifest_path, series_path, samples_path):
        if not req_file.is_file():
            return {
                "ok": False,
                "errors": [f"missing required artifact file: {req_file.name}"],
                "error_count": 1,
                "slo_failures": [],
                "series": [],
            }
    try:
        manifest = _read_json(manifest_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "errors": [f"artifact read/parse failed: {exc}"],
            "error_count": 1,
            "slo_failures": [],
            "series": [],
        }
    mode = manifest.get("mode")
    if not isinstance(mode, str) or mode not in (
        "smoke", "full", "core44", "soak", "shared_only", "per_worker_only"
    ):
        errors.add(f"unknown/invalid manifest.mode: {mode!r}")
        plan = None
        repeats = 0
    else:
        if mode == "soak":
            if (
                is_strict_int(manifest.get("repeats"))
                and manifest["repeats"] > MAX_REPEATS
            ):
                errors.add(
                    f"manifest.repeats={manifest['repeats']} exceeds safety limit {MAX_REPEATS}"
                )
            repeats = 1
        elif is_strict_int(manifest.get("repeats")) and manifest["repeats"] > 0:
            if manifest["repeats"] > MAX_REPEATS:
                errors.add(
                    f"manifest.repeats={manifest['repeats']} exceeds safety limit {MAX_REPEATS}"
                )
                repeats = 0
            else:
                repeats = manifest["repeats"]
        else:
            repeats = 0
        plan = expected_series_plan(mode, repeats) if repeats > 0 else None
    _validate_manifest(manifest, mode, repeats, plan, errors, slo_failures, enforce_slo)
    soak_duration_ns = 0
    soak_rps_val = 0
    soak_expected_windows = 0
    if plan is not None:
        specs = plan["specs"]
        if mode == "soak":
            soak_seconds = manifest.get("soak_seconds")
            soak_rps = manifest.get("soak_rps")
            soak_window_secs = manifest.get("soak_window_secs")
            if (
                is_strict_int(soak_seconds)
                and soak_seconds > 0
                and is_strict_int(soak_rps)
                and soak_rps > 0
                and is_strict_int(soak_window_secs)
                and soak_window_secs > 0
            ):
                soak_duration_ns = soak_seconds * 1_000_000_000
                soak_rps_val = soak_rps
                soak_expected_windows = (
                    soak_seconds + soak_window_secs - 1
                ) // soak_window_secs
                expected_submissions = (
                    soak_duration_ns * soak_rps + 999_999_999
                ) // 1_000_000_000
                soak_spec = specs.get(("p5_soak_wall_clock", 0))
                if soak_spec is not None:
                    soak_spec["submitted"] = expected_submissions
                    soak_spec["soak_expected_windows"] = soak_expected_windows
                    soak_spec["soak_rps"] = soak_rps
                    soak_spec["soak_seconds"] = soak_seconds
                    soak_spec["soak_window_secs"] = soak_window_secs
                if expected_submissions > MAX_TRACKED_SEQ:
                    errors.add(
                        f"soak expected submissions {expected_submissions} exceed "
                        f"tracking safety limit {MAX_TRACKED_SEQ}"
                    )
    else:
        specs = {}

    series_map: dict[tuple[str, int], dict[str, Any]] = {}
    try:
        for lineno, srec in _iter_ndjson(series_path):
            missing = [k for k in REQUIRED_SERIES_KEYS if k not in srec]
            if missing:
                errors.add(f"series line {lineno} missing keys: {missing}")
                continue
            sid = srec.get("series_id")
            rep = srec.get("repeat_idx")
            if not isinstance(sid, str) or not sid or not is_strict_int(rep) or rep < 0:
                errors.add(f"series line {lineno} has invalid series_id/repeat_idx")
                continue
            key = (sid, rep)
            if key in series_map:
                errors.add(f"duplicate series record for {key}")
                continue
            if plan is not None and key not in specs:
                errors.add(f"unknown series/repeat not required by mode {mode!r}: {key}")
            series_map[key] = srec
            if key in specs:
                _validate_series_record(srec, specs[key], errors)
            if srec.get("warmup_iters") != manifest.get("warmup_iters"):
                errors.add(
                    f"series {sid} rep={rep}: warmup_iters={srec.get('warmup_iters')!r} "
                    f"!= manifest.warmup_iters={manifest.get('warmup_iters')!r}"
                )
        if not series_map:
            errors.add("series.ndjson is empty")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.add(f"series.ndjson read/parse failed: {exc}")
    if plan is not None:
        for key in specs:
            if key not in series_map:
                errors.add(f"missing required series/repeat: series_id={key[0]!r} repeat_idx={key[1]}")

    final_entries: dict[tuple[str, int], dict[str, Any]] = {}
    closed_groups: set[tuple[str, int]] = set()
    seen_groups: set[tuple[str, int]] = set()
    current_key: tuple[str, int] | None = None
    acc: GroupAccumulator | None = None
    unknown_groups_seen: set[tuple[str, int]] = set()
    sample_count = 0

    def finalize_current() -> None:
        nonlocal acc, current_key
        if acc is not None and current_key is not None:
            final_entries[current_key] = acc.finalize(series_map[current_key])
            closed_groups.add(current_key)
            seen_groups.add(current_key)
        acc = None

    try:
        for lineno, row in _iter_ndjson(samples_path):
            sample_count += 1
            sid = row.get("series_id")
            rep = row.get("repeat_idx")
            if not isinstance(sid, str) or not is_strict_int(rep) or rep < 0:
                errors.add(f"sample line {lineno} has invalid series_id/repeat_idx")
                continue
            key = (sid, rep)
            if key in closed_groups:
                errors.add(f"sample line {lineno}: group {key} reopened after closing (must be contiguous)")
                continue
            if key != current_key:
                finalize_current()
                current_key = key
                if key in series_map and key in specs:
                    try:
                        acc = GroupAccumulator(key, specs[key], series_map[key], errors)
                    except Exception as exc:  # pragma: no cover - defensive clarity
                        errors.add(f"failed to initialize accumulator for {key}: {exc}")
                        acc = None
                else:
                    acc = None
                    if key not in unknown_groups_seen:
                        errors.add(f"sample line {lineno} references unknown series/repeat {key}")
                        unknown_groups_seen.add(key)
            if acc is None:
                continue
            missing = [k for k in SAMPLE_REQUIRED_KEYS if k not in row]
            if missing:
                errors.add(f"sample line {lineno} ({key}) missing keys: {missing}")
                continue
            seq = row.get("seq")
            if not is_strict_int(seq) or seq < 0:
                errors.add(f"sample line {lineno} ({key}) invalid seq={seq!r}")
                continue
            outcome = row.get("outcome")
            if outcome not in OUTCOME_KEYS:
                errors.add(f"sample line {lineno} ({key}) invalid outcome={outcome!r}")
                continue
            cls = row.get("class")
            if not isinstance(cls, str) or not cls:
                errors.add(f"sample line {lineno} ({key}) invalid class={cls!r}")
                cls = "unknown"
            policy_code = row.get("policy_code")
            expected_code = row.get("expected_code")
            if not isinstance(policy_code, str) or not policy_code:
                errors.add(f"sample line {lineno} ({key}) invalid/missing policy_code={policy_code!r}")
                policy_code = ""
            if not isinstance(expected_code, str) or not expected_code:
                errors.add(f"sample line {lineno} ({key}) invalid/missing expected_code={expected_code!r}")
                expected_code = ""
            if not isinstance(row.get("executor_called"), bool):
                errors.add(f"sample line {lineno} ({key}) executor_called must be bool")
                executor_called = False
            else:
                executor_called = row["executor_called"]
            if not isinstance(row.get("late_after_cutoff"), bool):
                errors.add(f"sample line {lineno} ({key}) late_after_cutoff must be bool")
                late_after_cutoff = False
            else:
                late_after_cutoff = row["late_after_cutoff"]
            if "http_method" in row and row["http_method"] is not None and not isinstance(row["http_method"], str):
                errors.add(f"sample line {lineno} ({key}) http_method must be string or null")
            window_val = row.get("window")
            if "window" in row and window_val is not None and not isinstance(window_val, str):
                errors.add(f"sample line {lineno} ({key}) window must be string or null")
            size_val = row.get("file_size_bytes")
            if "file_size_bytes" in row and size_val is not None and (
                not is_strict_int(size_val) or size_val < 0
            ):
                errors.add(f"sample line {lineno} ({key}) file_size_bytes must be non-negative int or null")
                size_val = None
            allow_execution_val = row.get("allow_execution")
            if "allow_execution" in row and allow_execution_val is not None and not isinstance(
                allow_execution_val, bool
            ):
                errors.add(f"sample line {lineno} ({key}) allow_execution must be bool or null")
                allow_execution_val = None
            error_class_val = row.get("error_class")
            if "error_class" in row and error_class_val is not None and (
                not isinstance(error_class_val, str) or not error_class_val
            ):
                errors.add(f"sample line {lineno} ({key}) error_class must be non-empty string or null")
                error_class_val = None
            ts: dict[str, int | None] = {}
            for tk in TIMING_KEYS:
                tv = row.get(tk)
                if tv is None:
                    ts[tk] = None
                elif is_strict_int(tv) and 0 <= tv <= UINT64_MAX:
                    ts[tk] = int(tv)
                elif is_strict_int(tv) and (tv < 0 or tv > UINT64_MAX):
                    errors.add(
                        f"sample line {lineno} ({key}) {tk}={tv!r} outside uint64 range"
                    )
                    ts[tk] = None
                else:
                    errors.add(f"sample line {lineno} ({key}) invalid non-negative integer {tk}={tv!r}")
                    ts[tk] = None
            normalized = dict(row)
            normalized["class"] = cls
            normalized["policy_code"] = policy_code
            normalized["expected_code"] = expected_code
            normalized["executor_called"] = executor_called
            normalized["late_after_cutoff"] = late_after_cutoff
            if "window" in normalized and normalized["window"] is not None:
                normalized["window"] = str(window_val)
            if "file_size_bytes" in normalized:
                normalized["file_size_bytes"] = size_val
            if "allow_execution" in normalized:
                normalized["allow_execution"] = allow_execution_val
            if "error_class" in normalized:
                normalized["error_class"] = error_class_val
            acc.add_row(normalized, ts)
        finalize_current()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.add(f"samples.ndjson read/parse failed: {exc}")
        finalize_current()
    if sample_count == 0:
        errors.add("samples.ndjson is empty")
    if plan is not None:
        for key in specs:
            if key not in seen_groups and key in series_map:
                errors.add(f"missing raw sample group for required series/repeat {key}")

    # Build report entries in deterministic key order.
    series_entries = [final_entries[k] for k in sorted(final_entries)]
    paired_groups: dict[Any, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: {"core": [], "control": []})
    paired_results: list[dict[str, Any]] = []
    for srec in series_map.values():
        if srec.get("profile") == "p5_paired_overhead":
            pid = srec.get("pair_id")
            side = srec.get("pair_side")
            if is_strict_int(pid) and side in ("core", "control"):
                paired_groups[pid][side].append(srec)
    enforce_allowed = enforce_slo and mode in ("full", "core44") and manifest.get("build_profile") == "release"

    for pid, sides in sorted(paired_groups.items()):
        core_list = sides["core"]
        ctrl_list = sides["control"]
        if len(core_list) != 1 or len(ctrl_list) != 1:
            errors.add(
                f"paired_overhead pair_id={pid} invalid: core_count={len(core_list)} control_count={len(ctrl_list)}"
            )
            paired_results.append(
                {
                    "pair_id": pid,
                    "valid": False,
                    "reason": "missing/duplicate core or control side",
                    "effects_core": core_list[0].get("effects_completed") if core_list else None,
                    "effects_control": ctrl_list[0].get("effects_completed") if ctrl_list else None,
                }
            )
            continue
        core_r = core_list[0]
        ctrl_r = ctrl_list[0]
        core_key = (core_r["series_id"], core_r["repeat_idx"])
        ctrl_key = (ctrl_r["series_id"], ctrl_r["repeat_idx"])
        core_entry = final_entries.get(core_key)
        ctrl_entry = final_entries.get(ctrl_key)
        eff_core = core_r.get("effects_completed")
        eff_ctrl = ctrl_r.get("effects_completed")
        t_core = core_r.get("pair_elapsed_ns")
        t_ctrl = ctrl_r.get("pair_elapsed_ns")
        retries_core = core_r.get("retries", 0)
        retries_ctrl = ctrl_r.get("retries", 0)
        timeouts_core = core_r.get("timeouts", 0)
        timeouts_ctrl = ctrl_r.get("timeouts", 0)
        reasons: list[str] = []
        if core_r.get("series_id") != "paired_core_tax_core" or ctrl_r.get("series_id") != "paired_core_tax_control":
            reasons.append("pair series IDs do not match core/control suffixes")
        if core_r.get("repeat_idx") != pid or ctrl_r.get("repeat_idx") != pid:
            reasons.append("pair repeat_idx differs from pair_id")
        if core_r.get("pair_side") != "core" or ctrl_r.get("pair_side") != "control":
            reasons.append("pair side labels inconsistent")
        if not (is_strict_int(t_core) and t_core > 0 and is_strict_int(t_ctrl) and t_ctrl > 0):
            reasons.append("pair elapsed times must be positive integers")
        if not (is_strict_int(eff_core) and is_strict_int(eff_ctrl) and eff_core > 0 and eff_core == eff_ctrl):
            reasons.append(f"effects core={eff_core} vs control={eff_ctrl}")
        if not (is_strict_int(retries_core) and is_strict_int(retries_ctrl) and retries_core == retries_ctrl):
            reasons.append(f"retries mismatch core={retries_core} control={retries_ctrl}")
        if not (is_strict_int(timeouts_core) and is_strict_int(timeouts_ctrl) and timeouts_core == timeouts_ctrl):
            reasons.append(f"timeouts mismatch core={timeouts_core} control={timeouts_ctrl}")
        if core_entry is not None:
            if eff_core != core_entry.get("executor_calls") or eff_core != core_entry["outcomes"]["timely"]:
                reasons.append("effects_completed does not match raw core timely/executor rows")
        if ctrl_entry is not None:
            if eff_ctrl != ctrl_entry.get("executor_calls") or eff_ctrl != ctrl_entry["outcomes"]["timely"]:
                reasons.append("effects_completed does not match raw control timely/executor rows")
        valid = not reasons
        if not valid:
            errors.add(f"paired_overhead pair_id={pid} invalid: {'; '.join(reasons)}")
            paired_results.append(
                {
                    "pair_id": pid,
                    "valid": False,
                    "reason": "; ".join(reasons),
                    "effects_core": eff_core,
                    "effects_control": eff_ctrl,
                }
            )
            continue
        overhead_pct = ((t_core / t_ctrl) - 1.0) * 100.0
        within_5pct = (t_core * 100) <= (t_ctrl * 105)
        paired_results.append(
            {
                "pair_id": pid,
                "valid": True,
                "effects_completed": eff_core,
                "t_core_ns": t_core,
                "t_control_ns": t_ctrl,
                "overhead_pct": overhead_pct,
                "within_5pct_exact_integer": within_5pct,
                "retries_core": retries_core,
                "retries_control": retries_ctrl,
                "timeouts_core": timeouts_core,
                "timeouts_control": timeouts_ctrl,
                "core_series_id": core_r["series_id"],
                "control_series_id": ctrl_r["series_id"],
            }
        )
        if enforce_allowed and not within_5pct:
            slo_failures.append(
                f"paired_overhead pair_id={pid}: overhead={overhead_pct:.2f}% > 5.0% "
                f"(t_core={t_core}ns, t_control={t_ctrl}ns)"
            )

    # SLO checks (strict `<`, exact loss ratio, missing measurement never passes).
    if enforce_allowed:
        slo_series = {
            "full": {"pure_standard_16", "pure_dense_512", "pure_dense_1024", "burst_std16_100"},
            "core44": {"pure_standard_16", "pure_dense_512", "burst_std16_100"},
        }[mode]
        for entry in series_entries:
            sid = entry["series_id"]
            if sid not in slo_series:
                continue
            key = f"{sid} rep={entry['repeat_idx']}"
            if sid == "pure_standard_16" or sid in ("pure_dense_512", "pure_dense_1024"):
                st = entry.get("cedar_stats")
                if not st or st["n"] == 0:
                    slo_failures.append(f"{key}: empty/missing cedar_ns sample (N == 0)")
                else:
                    submitted = entry.get("submitted", 0)
                    if st["n"] != submitted:
                        slo_failures.append(
                            f"{key}: cedar_ns cohort incomplete "
                            f"(measured={st['n']} submitted={submitted})"
                        )
                    if sid == "pure_standard_16":
                        if st["p95_ns"] >= 100_000:
                            slo_failures.append(f"{key}: p95={st['p95_ns']}ns >= 100000ns")
                        if st["p99_ns"] >= 250_000:
                            slo_failures.append(f"{key}: p99={st['p99_ns']}ns >= 250000ns")
                    else:
                        if st["p95_ns"] >= 1_000_000:
                            slo_failures.append(f"{key}: p95={st['p95_ns']}ns >= 1000000ns")
                        if st["p99_ns"] >= 2_000_000:
                            slo_failures.append(f"{key}: p99={st['p99_ns']}ns >= 2000000ns")
            elif sid == "burst_std16_100":
                st = entry.get("e2e_accepted_stats")
                accepted = entry.get("accepted", 0)
                missing = entry.get("e2e_missing_accepted", 0)
                if not st or st["n"] == 0:
                    slo_failures.append(f"{key}: empty accepted e2e_ns cohort (N == 0)")
                else:
                    if missing or st["n"] != accepted:
                        slo_failures.append(
                            f"{key}: accepted e2e_ns cohort incomplete "
                            f"(measured={st['n']} accepted={accepted} missing={missing})"
                        )
                    if st["p95_ns"] >= 3_000_000:
                        slo_failures.append(f"{key}: accepted p95={st['p95_ns']}ns >= 3000000ns")
                    if st["p99_ns"] >= 5_000_000:
                        slo_failures.append(f"{key}: accepted p99={st['p99_ns']}ns >= 5000000ns")
            submitted = entry.get("submitted", 0)
            loss_count = entry.get("loss_count", 0)
            if not loss_within_0_1pct(loss_count, submitted):
                slo_failures.append(f"{key}: loss={loss_count}/{submitted} exceeds 0.1%")

    # Assemble report slices/groupings from per-series entries.
    class_slices: dict[str, dict[str, Any]] = {}
    interval_slices: dict[str, dict[str, Any]] = {}
    size_slices: dict[str, dict[str, Any]] = {}
    heavy_comparisons: list[dict[str, Any]] = []
    spike_recovery: list[dict[str, Any]] = []
    p4_series: list[dict[str, Any]] = []
    defect_series: list[dict[str, Any]] = []
    for entry in series_entries:
        base_key = f"{entry['series_id']}@rep{entry['repeat_idx']}"
        class_slices[base_key] = entry["class_slices"]
        interval_slices[base_key] = entry["window_slices"]
        size_slices[base_key] = entry["file_size_slices"]
        if "heavy_vs_normal" in entry:
            heavy_comparisons.append(
                {
                    "series_id": entry["series_id"],
                    "repeat_idx": entry["repeat_idx"],
                    **entry["heavy_vs_normal"],
                }
            )
        if entry["profile"] == "p3_burst" and {"spike", "recovery"}.issubset(entry["window_slices"]):
            spike_recovery.append(
                {
                    "series_id": entry["series_id"],
                    "repeat_idx": entry["repeat_idx"],
                    "spike": entry["window_slices"]["spike"],
                    "recovery": entry["window_slices"]["recovery"],
                }
            )
        if entry["profile"] == "p4_shared_vs_worker":
            p4_series.append(
                {
                    "series_id": entry["series_id"],
                    "repeat_idx": entry["repeat_idx"],
                    "policy_name": entry["policy_name"],
                    "shape": entry["shape"],
                    "rule_count": entry["rule_count"],
                    "load_ns": entry["load_ns"],
                    "rss_before_bytes": entry["rss_before_bytes"],
                    "rss_after_bytes": entry["rss_after_bytes"],
                    "rss_peak_bytes": entry["rss_peak_bytes"],
                    "cpu_user_us": entry["cpu_user_us"],
                    "cpu_sys_us": entry["cpu_sys_us"],
                    "wall_ns": entry["wall_ns"],
                    "e2e_accepted_stats": entry["e2e_accepted_stats"],
                    "decision_mismatches": entry["decision_mismatches"],
                    "skipped_forbids_after_swap": 0,
                }
            )
        if entry["profile"] == "defect_probe":
            defect_series.append(
                {
                    "series_id": entry["series_id"],
                    "repeat_idx": entry["repeat_idx"],
                    "defect_response_ns": entry["defect_response_ns"],
                    "warning_queued_us": entry["warning_queued_us"],
                    "outcomes": entry["outcomes"],
                }
            )

    # Cross checks between series records and recomputed entry records.
    for key, srec in series_map.items():
        entry = final_entries.get(key)
        if entry is None:
            continue
        if srec.get("late_allow_executor_calls") != 0:
            errors.add(f"{key}: late_allow_executor_calls={srec.get('late_allow_executor_calls')} != 0")
        if srec.get("stale_gen_allow_executor_calls") != 0:
            errors.add(f"{key}: stale_gen_allow_executor_calls={srec.get('stale_gen_allow_executor_calls')} != 0")
        if srec.get("skipped_forbids_after_swap") != 0:
            errors.add(f"{key}: skipped_forbids_after_swap={srec.get('skipped_forbids_after_swap')} != 0")

    # Recompute rate metadata from raw outcomes and monotonic wall duration.
    for entry in series_entries:
        wall_ns = entry.get("wall_ns")
        if not is_strict_int(wall_ns) or wall_ns <= 0:
            continue
        key = f"{entry['series_id']} rep={entry['repeat_idx']}"
        expected_submit_rate = entry["submitted"] * 1_000_000_000.0 / wall_ns
        actual_submit_rate = entry.get("submit_rate_rps")
        if (
            not isinstance(actual_submit_rate, (int, float))
            or isinstance(actual_submit_rate, bool)
            or not math.isfinite(actual_submit_rate)
            or abs(actual_submit_rate - expected_submit_rate)
            > max(1e-6, abs(expected_submit_rate) * 1e-6)
        ):
            errors.add(
                f"{key}: submit_rate_rps={actual_submit_rate!r} != submitted/wall_ns "
                f"({expected_submit_rate:.6f})"
            )

    if mode == "soak":
        soak_entries = [e for e in series_entries if e["series_id"] == "p5_soak_wall_clock"]
        wall_ns = soak_entries[0].get("wall_ns") if soak_entries else 0
        if is_strict_int(wall_ns) and wall_ns < 86_400 * 1_000_000_000:
            if isinstance(manifest.get("open_profiles"), list) and "soak_24h_113" not in manifest["open_profiles"]:
                errors.add("sub-24h soak must keep soak_24h_113 open in manifest.open_profiles")
        if soak_duration_ns > 0 and soak_expected_windows > 0 and soak_rps_val > 0:
            for entry in soak_entries:
                key = f"{entry['series_id']} rep={entry['repeat_idx']}"
                wall_ns = entry.get("wall_ns")
                submitted = entry.get("submitted", 0)
                if is_strict_int(wall_ns) and wall_ns > 0:
                    if wall_ns < soak_duration_ns:
                        errors.add(
                            f"{key}: wall_ns={wall_ns} < configured soak duration "
                            f"{soak_duration_ns}; run ended before monotonic end_at"
                        )
                    observed_rate = submitted * 1_000_000_000.0 / wall_ns
                    if abs(observed_rate - soak_rps_val) > max(1e-9, 0.05 * soak_rps_val):
                        errors.add(
                            f"{key}: observed submit rate {observed_rate:.6f}/s differs from "
                            f"configured soak_rps={soak_rps_val}/s"
                        )
                if submitted != (
                    soak_duration_ns * soak_rps_val + 999_999_999
                ) // 1_000_000_000:
                    errors.add(
                        f"{key}: soak submitted={submitted} does not match configured schedule"
                    )

    error_list = errors.render()
    ok = errors.total == 0 and (not enforce_slo or not slo_failures)
    return {
        "ok": ok,
        "error_count": errors.total,
        "manifest": manifest,
        "errors": error_list,
        "slo_failures": slo_failures,
        "series": series_entries,
        "class_slices": class_slices,
        "interval_slices": interval_slices,
        "file_size_slices": size_slices,
        "paired_overhead": paired_results,
        "shared_vs_worker_series": sorted({e["series_id"] for e in p4_series}),
        "p4_series": p4_series,
        "defect_series": defect_series,
        "heavy_vs_normal": heavy_comparisons,
        "spike_recovery": spike_recovery,
    }


def _fmt_us(stats: dict[str, Any] | None, include_n: bool = True) -> str:
    if not stats:
        return "n/a (unavailable)"
    txt = (
        f"{stats['p50_ns']/1000:.1f}/{stats['p95_ns']/1000:.1f}/"
        f"{stats['p99_ns']/1000:.1f}/{stats['max_ns']/1000:.1f}"
    )
    return f"{txt} (n={stats['n']})" if include_n else txt


def _fmt_ms(envelope: dict[str, Any] | None) -> str:
    if envelope is None:
        return "n/a"
    out = []
    for metric in ("cedar_stats", "e2e_accepted_stats", "queue_wait_stats"):
        st = envelope.get(metric)
        out.append(f"{metric.split('_')[0]} {_fmt_us(st)}")
    return "; ".join(out)


def _md_slice_table(
    lines: list[str],
    title: str,
    series: list[dict[str, Any]],
    field: str,
) -> None:
    lines.extend(["", f"## {title}", ""])
    lines.append(
        "| series_id | rep | slice | N | timely | late | rej | exp_pre | fault | inc | loss% | "
        "Cedar p50/p95/p99/max us (n) | e2e accepted p50/p95/p99/max us (n) | "
        "queue wait p50/p95/p99/max us (n) |"
    )
    lines.append("| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |")
    for s in series:
        slices = s.get(field, {})
        for slice_name, summary in sorted(slices.items()):
            o = summary["outcomes"]
            loss = summary["loss_ratio"]
            lines.append(
                f"| `{s['series_id']}` | {s['repeat_idx']} | `{slice_name}` | {summary['submitted']} | "
                f"{o['timely']} | {o['late']} | {o['rejected']} | {o['expired_pre_eval']} | "
                f"{o['fault']} | {o['incomplete']} | "
                f"{(loss*100 if loss is not None else 0):.3f}% | "
                f"{_fmt_us(summary.get('cedar_stats'))} | "
                f"{_fmt_us(summary.get('e2e_accepted_stats'))} | "
                f"{_fmt_us(summary.get('queue_wait_stats'))} |"
            )


def render_markdown(report: dict[str, Any]) -> str:
    manifest = report.get("manifest", {})
    lines = [
        "# Cedar Benchmark Report (recomputed from raw NDJSON)",
        "",
        f"- **Schema:** `{manifest.get('schema_version')}` · **Mode:** `{manifest.get('mode')}` · **Build:** `{manifest.get('build_profile')}`",
        f"- **git_sha:** `{manifest.get('git_sha')}` · **cedar-policy:** `{manifest.get('cedar_policy_version')}`",
        f"- **Host:** `{manifest.get('os_version')}` ({manifest.get('os')}/{manifest.get('arch')}), CPUs `{manifest.get('cpu_count')}`, RAM `{manifest.get('ram_bytes')}` bytes",
        f"- **Run params:** `seed={manifest.get('seed')}`, `warmup={manifest.get('warmup_iters')}`, `repeats={manifest.get('repeats')}`, `workers={manifest.get('workers')}`",
        f"- **Flags:** `no_paid_models={manifest.get('no_paid_models')}`, `no_network={manifest.get('no_network')}`, `no_mock_engine={manifest.get('no_mock_engine')}`",
        f"- **ADR-0002 reference:** `4–11 us` median ({manifest.get('adr0002_reference', {}).get('caveat', '')})",
        f"- **Open profiles (not closed by this run):** {', '.join(manifest.get('open_profiles', [])) or 'none'}",
        "",
        "## Series Summary (per repeat; independent nearest-rank `ceil(p * N)`, no stage summing, no window averaging)",
        "",
        "| series_id | rep | scope | N | timely | late | rej | exp_pre | fault | inc | loss% | cedar p50/p95/p99/max us (n) | e2e accepted p50/p95/p99/max us (n) | queue wait p50/p95/p99/max us (n) | submit/complete rps | queue depth/age ns | CPU user/sys us | RSS before/peak bytes | load ns | defect ns/warn us |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | --- | ---: | --- |",
    ]
    for s in report.get("series", []):
        o = s["outcomes"]
        loss = s["loss_ratio_of_submitted"]
        lines.append(
            f"| `{s['series_id']}` | {s['repeat_idx']} | `{s.get('timing_scope')}` | {s['submitted']} | "
            f"{o['timely']} | {o['late']} | {o['rejected']} | {o['expired_pre_eval']} | "
            f"{o['fault']} | {o['incomplete']} | {(loss*100 if loss is not None else 0):.3f}% | "
            f"{_fmt_us(s.get('cedar_stats'))} | {_fmt_us(s.get('e2e_accepted_stats'))} | "
            f"{_fmt_us(s.get('queue_wait_stats'))} | "
            f"{s.get('submit_rate_rps', 0):.2f}/{s.get('complete_rate_rps', 0):.2f} | "
            f"{s.get('peak_queue_depth', 0)}/{s.get('peak_queue_age_ns', 0)} | "
            f"{s.get('cpu_user_us')}/{s.get('cpu_sys_us')} | "
            f"{s.get('rss_before_bytes')}/{s.get('rss_peak_bytes')} | "
            f"{s.get('load_ns')} | {s.get('defect_response_ns')}/{s.get('warning_queued_us')} |"
        )
        if s.get("e2e_missing_accepted"):
            lines.append(
                f"| `{s['series_id']}` | {s['repeat_idx']} | WARNING | e2e accepted measurement missing={s['e2e_missing_accepted']} | | | | | | | | | | | | | | | | |"
            )
        if s.get("slo_violations"):
            viol_parts = []
            for name, v in sorted(s["slo_violations"].items()):
                ratio = v.get("violation_ratio")
                ratio_txt = f"{ratio*100:.3f}%" if ratio is not None else "n/a"
                viol_parts.append(
                    f"{name}: count={v.get('violation_count')} ratio={ratio_txt} n={v.get('n')}"
                    + (f" threshold<{v['threshold_strict_lt_ns']}ns" if "threshold_strict_lt_ns" in v else "")
                )
            lines.append(
                f"| `{s['series_id']}` | {s['repeat_idx']} | violations | "
                + "; ".join(viol_parts)
                + " | | | | | | | | | | | | | | | | |"
            )
    _md_slice_table(lines, "Class Slices (POST split separately; per repeat)", report.get("series", []), "class_slices")
    _md_slice_table(lines, "Window / Interval Slices (q1..q4, spike/recovery, pre/post, soak windows)", report.get("series", []), "window_slices")
    _md_slice_table(lines, "File Size Slices (per repeat)", report.get("series", []), "file_size_slices")
    soak_meta_series = [s for s in report.get("series", []) if s.get("soak_windows")]
    if soak_meta_series:
        lines.extend(["", "## Soak Window Observations (logical schedule queue, RSS high-water, generation swaps)", ""])
        lines.append(
            "| series_id | rep | window | submitted | peak_queue_depth | sampled_at_offset_ns | "
            "RSS current/peak bytes | generation | bundle_version | swaps |"
        )
        lines.append("| --- | ---: | --- | ---: | ---: | ---: | --- | ---: | --- | ---: |")
        for s in soak_meta_series:
            for w in s.get("soak_windows", []):
                lines.append(
                    f"| `{s['series_id']}` | {s['repeat_idx']} | `{w.get('window')}` | "
                    f"{w.get('submitted')} | {w.get('peak_queue_depth')} | "
                    f"{w.get('sampled_at_offset_ns')} | "
                    f"{w.get('rss_current_bytes')}/{w.get('rss_peak_bytes')} | "
                    f"{w.get('generation')} | `{w.get('bundle_version')}` | "
                    f"{w.get('swaps_in_window')} |"
                )
        lines.extend(["", "### Soak Generation Swaps", ""])
        lines.append(
            "| series_id | rep | at_offset_ns | window | from_generation | to_generation | "
            "bundle_version | RSS current/peak bytes |"
        )
        lines.append("| --- | ---: | ---: | --- | ---: | ---: | --- | --- |")
        for s in soak_meta_series:
            for sw in s.get("generation_swaps") or []:
                lines.append(
                    f"| `{s['series_id']}` | {s['repeat_idx']} | {sw.get('at_offset_ns')} | "
                    f"`{sw.get('window')}` | {sw.get('from_generation')} | "
                    f"{sw.get('to_generation')} | `{sw.get('bundle_version')}` | "
                    f"{sw.get('rss_current_bytes')}/{sw.get('rss_peak_bytes')} |"
                )
    if report.get("heavy_vs_normal"):
        lines.extend(["", "## Heavy vs Normal Class (`p3_heavy_mix`)", ""])
        lines.append("| series_id | rep | class | N | loss% | cedar us | e2e accepted us | queue wait us |")
        lines.append("| --- | ---: | --- | ---: | ---: | --- | --- | --- |")
        for item in report["heavy_vs_normal"]:
            for cls in ("heavy_1024", "normal_16"):
                sm = item.get(cls)
                if not sm:
                    continue
                o = sm["outcomes"]
                loss = sm["loss_ratio"]
                lines.append(
                    f"| `{item['series_id']}` | {item['repeat_idx']} | `{cls}` | {sm['submitted']} | "
                    f"{(loss*100 if loss is not None else 0):.3f}% | "
                    f"{_fmt_us(sm.get('cedar_stats'))} | {_fmt_us(sm.get('e2e_accepted_stats'))} | "
                    f"{_fmt_us(sm.get('queue_wait_stats'))} |"
                )
    if report.get("spike_recovery"):
        lines.extend(["", "## Spike vs Recovery (`burst_std16_1000_overload`)", ""])
        lines.append("| series_id | rep | window | N | timely | loss% | e2e accepted us | queue wait us |")
        lines.append("| --- | ---: | --- | ---: | ---: | ---: | --- | --- |")
        for item in report["spike_recovery"]:
            for win in ("spike", "recovery"):
                sm = item[win]
                loss = sm["loss_ratio"]
                lines.append(
                    f"| `{item['series_id']}` | {item['repeat_idx']} | `{win}` | {sm['submitted']} | "
                    f"{sm['outcomes']['timely']} | {(loss*100 if loss is not None else 0):.3f}% | "
                    f"{_fmt_us(sm.get('e2e_accepted_stats'))} | {_fmt_us(sm.get('queue_wait_stats'))} |"
                )
    if report.get("p4_series"):
        lines.extend(["", "## Profile 4 Shared vs Per-worker (load, memory, latency, generation swap)", ""])
        lines.append("| series_id | rep | variant | rules | load ns | RSS before/peak bytes | CPU user/sys us | wall ns | e2e accepted us | mismatches |")
        lines.append("| --- | ---: | --- | ---: | ---: | --- | --- | ---: | --- | ---: |")
        for item in report["p4_series"]:
            lines.append(
                f"| `{item['series_id']}` | {item['repeat_idx']} | `{item['shape']}` | {item['rule_count']} | "
                f"{item['load_ns']} | {item['rss_before_bytes']}/{item['rss_peak_bytes']} | "
                f"{item['cpu_user_us']}/{item['cpu_sys_us']} | {item['wall_ns']} | "
                f"{_fmt_us(item.get('e2e_accepted_stats'))} | {item['decision_mismatches']} |"
            )
    if report.get("defect_series"):
        lines.extend(["", "## Defect Reaction & Warning Queue", ""])
        lines.append("| series_id | rep | defect_response_ns | warning_queued_us | fault |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        for item in report["defect_series"]:
            lines.append(
                f"| `{item['series_id']}` | {item['repeat_idx']} | {item['defect_response_ns']} | "
                f"{item['warning_queued_us']} | {item['outcomes']['fault']} |"
            )
    if report.get("paired_overhead"):
        lines.extend(["", "## Paired Core Overhead (`#44`, `(T_core / T_control - 1) * 100%`; exact `T_core*100 <= T_control*105`)", ""])
        lines.append("| pair_id | valid | effects | T_core ns | T_control ns | overhead% | <=5% exact | retries | timeouts |")
        lines.append("| ---: | --- | ---: | ---: | ---: | ---: | --- | --- | --- |")
        for p in report["paired_overhead"]:
            if p.get("valid"):
                lines.append(
                    f"| {p['pair_id']} | yes | {p['effects_completed']} | {p['t_core_ns']} | "
                    f"{p['t_control_ns']} | {p['overhead_pct']:.4f}% | "
                    f"{'PASS' if p['within_5pct_exact_integer'] else 'FAIL'} | "
                    f"{p['retries_core']}/{p['retries_control']} | {p['timeouts_core']}/{p['timeouts_control']} |"
                )
            else:
                lines.append(
                    f"| {p['pair_id']} | INVALID | {p.get('effects_core')}/{p.get('effects_control')} | "
                    f"n/a | n/a | n/a | n/a | n/a | n/a |"
                )
    if report.get("errors"):
        lines.extend(["", "## Verification Errors", ""])
        for err in report["errors"]:
            lines.append(f"- {err}")
    if report.get("slo_failures"):
        lines.extend(["", "## SLO Threshold Violations", ""])
        for fail in report["slo_failures"]:
            lines.append(f"- {fail}")
    return "\n".join(lines) + "\n"


def evaluate_soak_comparison_completeness(
    acc_manifest: dict[str, Any],
    acc_series: list[dict[str, Any]],
    soak_manifest: dict[str, Any],
    soak_series: list[dict[str, Any]],
) -> tuple[bool, list[str]]:
    """Acceptance requires a release `full` 1,440,000-decision cohort and a comparable
    4h (14,400 s) soak at 100 req/s. Short pairs remain diagnostic-only."""
    failures: list[str] = []
    acc_entries = [s for s in acc_series if s.get("series_id") == "p5_accelerated_volume"]
    soak_entries = [s for s in soak_series if s.get("series_id") == "p5_soak_wall_clock"]
    if acc_manifest.get("mode") != "full":
        failures.append(
            "incomplete comparison: accelerated mode="
            f"{acc_manifest.get('mode')!r} must be release 'full' "
            f"({SOAK_COMPARE_REQUIRED_VOLUME} decisions)"
        )
    if acc_manifest.get("build_profile") != "release":
        failures.append(
            f"incomplete comparison: accelerated build_profile="
            f"{acc_manifest.get('build_profile')!r} must be 'release'"
        )
    if soak_manifest.get("mode") != "soak":
        failures.append(
            f"incomplete comparison: soak mode={soak_manifest.get('mode')!r} must be 'soak'"
        )
    if soak_manifest.get("build_profile") != "release":
        failures.append(
            f"incomplete comparison: soak build_profile="
            f"{soak_manifest.get('build_profile')!r} must be 'release'"
        )
    if soak_manifest.get("soak_rps") != SOAK_COMPARE_REQUIRED_RPS:
        failures.append(
            f"incomplete comparison: soak_rps={soak_manifest.get('soak_rps')!r} "
            f"must be {SOAK_COMPARE_REQUIRED_RPS}"
        )
    soak_seconds = soak_manifest.get("soak_seconds")
    if not is_strict_int(soak_seconds) or soak_seconds < SOAK_COMPARE_REQUIRED_SECONDS:
        failures.append(
            f"incomplete comparison: soak_seconds={soak_seconds!r} must be >= "
            f"{SOAK_COMPARE_REQUIRED_SECONDS} (4h at {SOAK_COMPARE_REQUIRED_RPS}/s)"
        )
    acc_vols = [s.get("submitted") for s in acc_entries]
    soak_vols = [s.get("submitted") for s in soak_entries]
    if not acc_entries or any(not is_strict_int(v) for v in acc_vols):
        failures.append(
            "incomplete comparison: accelerated p5_accelerated_volume cohort is missing"
        )
    elif any(v != SOAK_COMPARE_REQUIRED_VOLUME for v in acc_vols):
        failures.append(
            f"incomplete comparison: accelerated p5_accelerated_volume submitted={acc_vols} "
            f"must equal {SOAK_COMPARE_REQUIRED_VOLUME}"
        )
    if not soak_entries or any(not is_strict_int(v) for v in soak_vols):
        failures.append(
            "incomplete comparison: soak p5_soak_wall_clock cohort is missing"
        )
    elif any(v != SOAK_COMPARE_REQUIRED_VOLUME for v in soak_vols):
        failures.append(
            f"incomplete comparison: soak p5_soak_wall_clock submitted={soak_vols} "
            f"must equal {SOAK_COMPARE_REQUIRED_VOLUME}"
        )
    if (
        acc_entries
        and soak_entries
        and all(is_strict_int(v) for v in acc_vols + soak_vols)
        and (len(set(acc_vols + soak_vols)) != 1)
    ):
        failures.append(
            f"incomplete comparison: unequal cohort volumes accelerated={acc_vols} "
            f"soak={soak_vols}"
        )
    soak_walls = [
        s.get("wall_ns")
        for s in soak_entries
        if is_strict_int(s.get("wall_ns"))
    ]
    if not soak_walls or max(soak_walls) < SOAK_COMPARE_REQUIRED_WALL_NS:
        failures.append(
            f"incomplete comparison: soak monotonic wall_ns="
            f"{max(soak_walls) if soak_walls else None} must be >= "
            f"{SOAK_COMPARE_REQUIRED_WALL_NS} ({SOAK_COMPARE_REQUIRED_SECONDS}s)"
        )
    return len(failures) == 0, failures


def compare_soak(accelerated_dir: Path, soak_dir: Path) -> dict[str, Any]:
    acc = verify_run_dir(accelerated_dir, enforce_slo=False)
    soak = verify_run_dir(soak_dir, enforce_slo=False)
    errors: list[str] = []
    if not acc["ok"]:
        errors.extend([f"accelerated: {e}" for e in acc["errors"]])
    if not soak["ok"]:
        errors.extend([f"soak: {e}" for e in soak["errors"]])
    acc_manifest = acc.get("manifest", {})
    soak_manifest = soak.get("manifest", {})
    if soak_manifest.get("mode") != "soak":
        errors.append(f"soak directory must have mode='soak', got {soak_manifest.get('mode')!r}")
    if acc_manifest.get("mode") == "soak":
        errors.append("accelerated directory must not be a soak run (accelerated volume cannot substitute for 24h)")
    for field in ("git_sha", "build_profile", "os", "arch", "cpu_count", "ram_bytes", "cedar_policy_version"):
        if acc_manifest.get(field) != soak_manifest.get(field):
            errors.append(
                f"{field} mismatch between accelerated ({acc_manifest.get(field)!r}) "
                f"and soak ({soak_manifest.get(field)!r})"
            )
    acc_hashes = acc_manifest.get("policy_hashes") if isinstance(acc_manifest.get("policy_hashes"), dict) else {}
    soak_hashes = soak_manifest.get("policy_hashes") if isinstance(soak_manifest.get("policy_hashes"), dict) else {}
    acc_std = acc_hashes.get("standard_16")
    soak_std = soak_hashes.get("standard_16")
    if not acc_std or not soak_std:
        errors.append("both runs must include a common standard_16 policy hash")
    elif acc_std != soak_std:
        errors.append(
            f"standard_16 policy hash mismatch between accelerated ({acc_std!r}) "
            f"and soak ({soak_std!r})"
        )
    matrix_differences = {
        name: {"accelerated": acc_hashes.get(name), "soak": soak_hashes.get(name)}
        for name in sorted(set(acc_hashes) | set(soak_hashes))
        if acc_hashes.get(name) != soak_hashes.get(name)
    }
    acc_series = [s for s in acc.get("series", []) if s["series_id"] == "p5_accelerated_volume"]
    soak_series = [s for s in soak.get("series", []) if s["series_id"] == "p5_soak_wall_clock"]
    if not acc_series:
        errors.append("accelerated run missing p5_accelerated_volume series")
    if not soak_series:
        errors.append("soak run missing p5_soak_wall_clock series")
    expected_shapes = {
        "p5_accelerated_volume": "standard_8p_8f",
        "p5_soak_wall_clock": "wall_clock_soak",
    }
    for series in acc_series + soak_series:
        expected_shape = expected_shapes.get(series["series_id"])
        if (
            series.get("rule_count") != 16
            or series.get("policy_name") != "standard_16"
            or series.get("shape") != expected_shape
        ):
            errors.append(
                f"{series['series_id']} rep={series['repeat_idx']} uses {series['rule_count']} rules/"
                f"{series['shape']} policy={series.get('policy_name')!r}, cannot compare "
                f"against standard_16/{expected_shape}"
            )
    acc_windows: dict[str, Any] = {}
    for s in acc_series:
        acc_windows[f"rep{s['repeat_idx']}"] = s.get("window_slices", {})
        if not s.get("window_slices"):
            errors.append(f"accelerated run missing p5_accelerated_volume window slices rep={s['repeat_idx']}")
    soak_windows: dict[str, Any] = {}
    for s in soak_series:
        soak_windows[f"rep{s['repeat_idx']}"] = s.get("window_slices", {})
        if not s.get("window_slices"):
            errors.append(f"soak run missing p5_soak_wall_clock window slices rep={s['repeat_idx']}")
    soak_wall_ns = soak_series[0].get("wall_ns") if soak_series else 0
    if not is_strict_int(soak_wall_ns) or soak_wall_ns <= 0:
        errors.append("soak wall_ns must be positive monotonic duration")
        soak_wall_ns = 0
    soak_wall_s = soak_wall_ns / 1_000_000_000.0
    meets_24h = soak_wall_ns >= 86_400 * 1_000_000_000
    acc_wall_ns = max((s.get("wall_ns") or 0 for s in acc_series), default=0)
    integrity_errors = list(errors)
    compare_complete, completeness_failures = evaluate_soak_comparison_completeness(
        acc_manifest, acc_series, soak_manifest, soak_series
    )
    errors.extend(completeness_failures)
    acc_vols = [s.get("submitted") for s in acc_series]
    soak_vols = [s.get("submitted") for s in soak_series]
    equal_volume_cohort = (
        bool(acc_vols)
        and bool(soak_vols)
        and all(is_strict_int(v) for v in acc_vols + soak_vols)
        and len(set(acc_vols + soak_vols)) == 1
    )
    soak_first = soak_series[0] if soak_series else {}
    return {
        "ok": not errors,
        "slo_acceptance": False,
        "scope_note": COMPARE_SOAK_SCOPE_NOTE,
        "errors": errors,
        "integrity_errors": integrity_errors,
        "completeness_failures": completeness_failures,
        "compare_complete": compare_complete,
        "duration_source": "series.wall_ns (monotonic)",
        "accelerated_substitutes_for_24h_113": False,
        "soak_24h_duration_does_not_close_113": True,
        "soak_meets_24h_duration": meets_24h,
        "soak_wall_seconds": soak_wall_s,
        "soak_wall_ns": soak_wall_ns,
        "accelerated_wall_ns": acc_wall_ns,
        "accelerated_submitted": acc_vols,
        "soak_submitted": soak_vols,
        "equal_volume_cohort": equal_volume_cohort,
        "required_comparison": {
            "accelerated_mode": "full",
            "decisions": SOAK_COMPARE_REQUIRED_VOLUME,
            "soak_seconds": SOAK_COMPARE_REQUIRED_SECONDS,
            "soak_rps": SOAK_COMPARE_REQUIRED_RPS,
        },
        "compared_policy_hashes": {"standard_16": acc_std},
        "matrix_hash_differences": matrix_differences,
        "accelerated_rss_peak_bytes": max((s.get("rss_peak_bytes") or 0 for s in acc_series), default=0),
        "soak_rss_peak_bytes": max((s.get("rss_peak_bytes") or 0 for s in soak_series), default=0),
        "accelerated_windows": acc_windows,
        "soak_windows": soak_windows,
        "soak_window_observations": soak_first.get("soak_windows"),
        "soak_generation_swaps": soak_first.get("generation_swaps"),
        "soak_peak_queue_depth": soak_first.get("peak_queue_depth"),
        "soak_peak_queue_age_ns": soak_first.get("peak_queue_age_ns"),
        "soak_late_allow_executor_calls": soak_first.get("late_allow_executor_calls"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Guanxi #93 Cedar benchmark verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ver = sub.add_parser("verify", help="Verify raw artifacts and recompute tables")
    p_ver.add_argument("run_dir", type=Path)
    p_ver.add_argument("--enforce-slo", action="store_true")
    p_ver.add_argument("--out-md", type=Path, default=None)
    p_ver.add_argument("--out-json", type=Path, default=None)
    p_cmp = sub.add_parser(
        "compare-soak",
        help=(
            "Compare accelerated volume vs wall-clock soak (#113): data "
            "comparability/completeness only, NOT SLO acceptance"
        ),
        description=(
            "Compare accelerated volume vs wall-clock soak (#113). This checks data "
            "comparability/completeness only and is NOT SLO acceptance, even with 100% timeouts."
        ),
    )
    p_cmp.add_argument("accelerated_dir", type=Path)
    p_cmp.add_argument("soak_dir", type=Path)
    p_cmp.add_argument("--out-json", type=Path, default=None)
    try:
        args = parser.parse_args(argv)
        if args.cmd == "verify":
            report = verify_run_dir(args.run_dir, enforce_slo=args.enforce_slo)
            if args.out_json is not None:
                args.out_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            if args.out_md is not None:
                args.out_md.write_text(render_markdown(report), encoding="utf-8")
            if not report["ok"]:
                for err in report.get("errors", []):
                    print(f"ERROR: {err}", file=sys.stderr)
                for fail in report.get("slo_failures", []):
                    print(f"SLO VIOLATION: {fail}", file=sys.stderr)
                return 1
            print(f"OK: verified {len(report['series'])} series/repeat records from raw NDJSON")
            return 0
        cmp_report = compare_soak(args.accelerated_dir, args.soak_dir)
        if args.out_json is not None:
            args.out_json.write_text(json.dumps(cmp_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if not cmp_report["ok"]:
            for err in cmp_report["errors"]:
                print(f"ERROR: {err}", file=sys.stderr)
            print(f"NOTE: {COMPARE_SOAK_SCOPE_NOTE}", file=sys.stderr)
            return 1
        print(
            "OK: complete equal-cohort soak comparison (accelerated=full "
            f"{SOAK_COMPARE_REQUIRED_VOLUME} decisions, "
            f"soak_wall_seconds={cmp_report['soak_wall_seconds']:.1f}); "
            "daily #113 remains a separate equal-cohort trial; "
            f"{COMPARE_SOAK_SCOPE_NOTE}"
        )
        return 0
    except Exception as exc:  # invalid input must produce a clear error, never a traceback
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
