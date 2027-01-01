#!/usr/bin/env python3
"""Deterministic, stdlib-only load and queue scaling model for Guanxi (#82).

All outputs from this module are strictly *modeled* (synthetic) or *arithmetic_only*
and MUST NOT be reported as measured system capacity. Reference probe figures from
repository ADRs are kept isolated in ``REFERENCE_MEASUREMENTS``.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
import heapq
import json
import math
from pathlib import Path
import sys
from typing import Any

DEFAULT_FIXTURES_PATH = Path(__file__).resolve().parent / "queue_fixtures" / "scenarios.json"

# Isolated reference numbers cited from accepted ADRs and GitHub #82.
# These are NEVER mixed into simulation outputs.
REFERENCE_MEASUREMENTS: tuple[dict[str, Any], ...] = (
    {
        "id": "issue82_telemetry_200_24h",
        "data_kind": "arithmetic_only",
        "source": "GitHub #82 (200 devices x 5 events/s x 1 KiB x 86_400 s)",
        "events": 86_400_000,
        "bytes_raw": 88_473_600_000,
        "gib_raw": 82.3974609375,
        "note": "Incoming stream arithmetic before compression, metadata, transactions, and retries.",
    },
    {
        "id": "adr0007_sqlite_3tx_probe",
        "data_kind": "measured_probe_and_scenario",
        "source": "docs/adrs/ADR-0007-core-persistence-and-delivery.md",
        "tx_per_command": 3,
        "tx_duration_ms": 3.505,
        "service_tx_per_s": 1.0,
        "modeled_commands_per_s": 94.8,
        "scenario_backlog_end_of_day": 2_386_168,
        "note": "Trial scenario for #113, not a product ceiling.",
    },
    {
        "id": "adr0010_cedar_burst_probe",
        "data_kind": "measured_probe",
        "source": "docs/adrs/ADR-0010-runtime-measurement-and-c7.md (#93)",
        "bursts": 36,
        "requests_per_burst": 1_000,
        "accepted_p99_ms": 4.986,
        "no_timely_outcome_count": 26_678 + 69 + 19,
        "submitted_total": 36_000,
        "no_timely_outcome_pct": 74.35,
        "note": "Small fast p99 denominator does not hide 74.35% without timely decision.",
    },
    {
        "id": "adr0010_dendrem_768d_probe",
        "data_kind": "measured_probe",
        "source": "docs/adrs/ADR-0010-runtime-measurement-and-c7.md (#112)",
        "vectors": 50_000,
        "dimensions": 768,
        "p95_cache_256mib_ms": 24.22,
        "p95_cache_2mib_ms": 173.11,
        "note": "Standalone probe without full integration.",
    },
)


class EventOutcome(str, Enum):
    """Mutually exclusive final outcome for one logical event at cutoff."""

    ACKED_TIMELY = "acked_timely"
    ACKED_LATE = "acked_late"
    WAITING = "waiting"
    REJECTED_OVERFLOW = "rejected_overflow"
    EXPIRED_IN_QUEUE = "expired_in_queue"
    LOST_OPTIONAL_DROP = "lost_optional_drop"
    LOST_VOLATILE_CRASH = "lost_volatile_crash"
    ERROR_UNKNOWN = "error_unknown"


OUTCOME_GROUP: dict[EventOutcome, str] = {
    EventOutcome.ACKED_TIMELY: "confirmation",
    EventOutcome.ACKED_LATE: "confirmation",
    EventOutcome.WAITING: "waiting",
    EventOutcome.REJECTED_OVERFLOW: "rejection",
    EventOutcome.EXPIRED_IN_QUEUE: "rejection",
    EventOutcome.LOST_OPTIONAL_DROP: "loss",
    EventOutcome.LOST_VOLATILE_CRASH: "loss",
    EventOutcome.ERROR_UNKNOWN: "error",
}


def nearest_rank_percentile(values: list[int], p_num: int, p_den: int = 100) -> int | None:
    """Return 1-indexed nearest-rank percentile ``ceil(p * N)`` with exact integer math.

    Returns ``None`` when ``values`` is empty (ADR-0010 forbids claiming success on N = 0).
    """
    if p_den <= 0 or not (0 < p_num <= p_den):
        raise ValueError(f"Percentile fraction must satisfy 0 < p_num <= p_den, got {p_num}/{p_den}")
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    rank = (p_num * n + p_den - 1) // p_den
    return ordered[rank - 1]


def _frac(value: int | float) -> Fraction:
    return Fraction(str(value))


def _ms_to_us(value_ms: float) -> int:
    scaled = Fraction(str(value_ms)) * 1000
    result = round(scaled)
    return int(result)


def compute_telemetry_arithmetic(
    *,
    nodes: int,
    events_per_node_per_s: float,
    payload_bytes: int,
    duration_s: int,
    metadata_bytes: int = 0,
    compression_ratio: float = 1.0,
) -> dict[str, Any]:
    """Compute incoming event/byte arithmetic without claiming write or transaction capacity."""
    if nodes < 0 or duration_s < 0 or payload_bytes < 0 or metadata_bytes < 0:
        raise ValueError("nodes, duration_s, payload_bytes, and metadata_bytes must be non-negative")
    if not math.isfinite(events_per_node_per_s) or not math.isfinite(compression_ratio):
        raise ValueError("events_per_node_per_s and compression_ratio must be finite")
    if events_per_node_per_s < 0:
        raise ValueError("events_per_node_per_s must be non-negative")
    if compression_ratio <= 0:
        raise ValueError("compression_ratio must be > 0")

    events_frac = Fraction(nodes) * _frac(events_per_node_per_s) * Fraction(duration_s)
    if events_frac.denominator != 1:
        raise ValueError(
            f"Expected integer total events over window, got fraction {events_frac}"
        )
    total_events = int(events_frac)
    raw_bytes = total_events * payload_bytes
    wire_bytes = total_events * (payload_bytes + metadata_bytes)
    comp_frac = Fraction(wire_bytes) / _frac(compression_ratio)
    compressed_bytes = (comp_frac.numerator + comp_frac.denominator - 1) // comp_frac.denominator
    gib_div = 1024 ** 3
    return {
        "data_kind": "arithmetic_only",
        "nodes": nodes,
        "events_per_node_per_s": events_per_node_per_s,
        "duration_s": duration_s,
        "payload_bytes": payload_bytes,
        "metadata_bytes": metadata_bytes,
        "compression_ratio": compression_ratio,
        "total_events": total_events,
        "raw_bytes": raw_bytes,
        "raw_gib": raw_bytes / gib_div,
        "wire_bytes": wire_bytes,
        "wire_gib": wire_bytes / gib_div,
        "compressed_bytes": compressed_bytes,
        "compressed_gib": compressed_bytes / gib_div,
    }


def sqlite_writer_capacity(
    *,
    tx_per_command: float = 3.0,
    tx_fixed_ms: float = 3.505,
    service_tx_per_s: float = 1.0,
    batch_size: int = 1,
    tx_per_item_ms: float = 0.0,
    data_kind: str = "modeled",
) -> dict[str, Any]:
    """Estimate single-writer SQLCipher command throughput under fixed + per-item tx timing."""
    for field_name, val in (
        ("tx_per_command", tx_per_command),
        ("tx_fixed_ms", tx_fixed_ms),
        ("tx_per_item_ms", tx_per_item_ms),
        ("service_tx_per_s", service_tx_per_s),
    ):
        if not math.isfinite(val):
            raise ValueError(f"{field_name} must be finite")
    if tx_per_command <= 0:
        raise ValueError("tx_per_command must be > 0")
    if tx_fixed_ms < 0 or tx_per_item_ms < 0:
        raise ValueError("tx_fixed_ms and tx_per_item_ms must be >= 0")
    if service_tx_per_s < 0:
        raise ValueError("service_tx_per_s must be >= 0")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    batch_duration_ms = tx_fixed_ms + batch_size * tx_per_item_ms
    if not math.isfinite(batch_duration_ms) or batch_duration_ms <= 0:
        raise ValueError("batch_duration_ms must be finite and > 0")

    raw_tx_per_s = 1000.0 / batch_duration_ms
    available_tx_per_s = max(0.0, raw_tx_per_s - service_tx_per_s)
    commands_per_s = (available_tx_per_s / tx_per_command) * batch_size
    if not math.isfinite(raw_tx_per_s) or not math.isfinite(commands_per_s):
        raise ValueError("computed throughput must be finite")
    return {
        "data_kind": data_kind,
        "batch_size": batch_size,
        "tx_per_command": tx_per_command,
        "tx_fixed_ms": tx_fixed_ms,
        "tx_per_item_ms": tx_per_item_ms,
        "batch_duration_ms": batch_duration_ms,
        "service_tx_per_s": service_tx_per_s,
        "raw_tx_per_s": raw_tx_per_s,
        "available_tx_per_s": available_tx_per_s,
        "commands_per_s": commands_per_s,
    }


@dataclass(frozen=True)
class RateScenarioConfig:
    """Configuration for exact 1-second tick queue and backlog simulation."""

    name: str
    regime: str  # "steady" | "sync_burst" | "pause_recovery"
    nodes: int
    command_rate_per_node_s: float = 0.0
    analytics_rate_per_node_s: float = 0.0
    command_payload_bytes: int = 1024
    analytics_payload_bytes: int = 1024
    metadata_bytes: int = 0
    compression_ratio: float = 1.0
    command_tx_per_event: float = 1.0
    analytics_tx_per_event: float = 1.0
    service_tx_per_s: float = 0.0
    writer_tx_per_s: float = 1200.0
    recovery_tx_per_s: float | None = None
    duration_s: int = 360
    pause_start_s: int | None = None
    pause_duration_s: int = 0
    burst_period_s: int = 10
    burst_duration_s: int = 1
    queue_max_events: int = 100_000
    queue_max_bytes: int = 512 * 1024 * 1024
    drop_analytics_on_overflow: bool = True
    max_retries: int = 0
    retry_backoff_s: int = 1
    record_series: bool = False

    def validate(self) -> None:
        if self.regime not in ("steady", "sync_burst", "pause_recovery"):
            raise ValueError(f"Unsupported regime: {self.regime!r}")
        if self.nodes < 0:
            raise ValueError("nodes must be >= 0")
        for field_name, val in (
            ("command_rate_per_node_s", self.command_rate_per_node_s),
            ("analytics_rate_per_node_s", self.analytics_rate_per_node_s),
            ("compression_ratio", self.compression_ratio),
            ("command_tx_per_event", self.command_tx_per_event),
            ("analytics_tx_per_event", self.analytics_tx_per_event),
            ("service_tx_per_s", self.service_tx_per_s),
            ("writer_tx_per_s", self.writer_tx_per_s),
        ):
            if not math.isfinite(val):
                raise ValueError(f"{field_name} must be finite")
        if self.recovery_tx_per_s is not None and not math.isfinite(self.recovery_tx_per_s):
            raise ValueError("recovery_tx_per_s must be finite")
        if self.command_rate_per_node_s < 0 or self.analytics_rate_per_node_s < 0:
            raise ValueError("arrival rates must be >= 0")
        if self.command_payload_bytes < 0 or self.analytics_payload_bytes < 0 or self.metadata_bytes < 0:
            raise ValueError("byte sizes must be >= 0")
        if self.compression_ratio <= 0:
            raise ValueError("compression_ratio must be > 0")
        if self.command_tx_per_event <= 0 or self.analytics_tx_per_event <= 0:
            raise ValueError("tx_per_event values must be > 0")
        if self.service_tx_per_s < 0 or self.writer_tx_per_s < 0:
            raise ValueError("writer and service tx rates must be >= 0")
        if self.recovery_tx_per_s is not None and self.recovery_tx_per_s < 0:
            raise ValueError("recovery_tx_per_s must be >= 0")
        if self.duration_s < 1:
            raise ValueError("duration_s must be >= 1")
        if self.pause_duration_s < 0:
            raise ValueError("pause_duration_s must be >= 0")
        if self.pause_duration_s > 0 and self.pause_start_s is None:
            raise ValueError("pause_duration_s > 0 requires pause_start_s")
        if self.pause_start_s is not None and not (0 <= self.pause_start_s <= self.duration_s):
            raise ValueError("pause_start_s must lie in [0, duration_s]")
        if self.regime == "pause_recovery" and (
            self.pause_start_s is None or self.pause_duration_s < 1
        ):
            raise ValueError("pause_recovery requires pause_start_s and pause_duration_s >= 1")
        if self.regime == "sync_burst":
            if self.burst_period_s < 1 or not (1 <= self.burst_duration_s <= self.burst_period_s):
                raise ValueError("sync_burst requires 1 <= burst_duration_s <= burst_period_s")
        if self.queue_max_events < 0 or self.queue_max_bytes < 0:
            raise ValueError("queue bounds must be >= 0")
        if self.max_retries < 0 or self.retry_backoff_s < 1:
            raise ValueError("max_retries must be >= 0 and retry_backoff_s must be >= 1")


def _fit_count(
    requested: int,
    ev_bytes: int,
    used_events: int,
    used_bytes: int,
    max_events: int,
    max_bytes: int,
) -> int:
    if requested <= 0:
        return 0
    avail_ev = max(0, max_events - used_events)
    if ev_bytes == 0:
        return min(requested, avail_ev)
    avail_b = max(0, max_bytes - used_bytes)
    return min(requested, avail_ev, avail_b // ev_bytes)


def _enqueue_bucket(queue: deque[list[int]], tick: int, count: int) -> None:
    if count <= 0:
        return
    if queue and queue[-1][0] == tick:
        queue[-1][1] += count
    else:
        queue.append([tick, count])


def _serve_queue(
    queue: deque[list[int]],
    cost_units: int,
    budget_units: int,
    origin_counts: dict[int, int] | None = None,
) -> tuple[int, int]:
    """Serve oldest buckets first using integer tx units. Returns ``(served, remaining_budget)``."""
    if not queue or budget_units < cost_units:
        return 0, budget_units
    max_serve = budget_units // cost_units
    served = 0
    while queue and served < max_serve:
        head = queue[0]
        take = min(head[1], max_serve - served)
        head[1] -= take
        served += take
        if origin_counts is not None:
            origin = head[0]
            rem = origin_counts[origin] - take
            if rem == 0:
                del origin_counts[origin]
            else:
                origin_counts[origin] = rem
        if head[1] == 0:
            queue.popleft()
    return served, budget_units - served * cost_units


def _drop_tail_buckets(queue: deque[list[int]], count: int) -> int:
    dropped = 0
    while queue and dropped < count:
        tail = queue[-1]
        take = min(tail[1], count - dropped)
        tail[1] -= take
        dropped += take
        if tail[1] == 0:
            queue.pop()
    return dropped


def simulate_rate_timeline(config: RateScenarioConfig) -> dict[str, Any]:
    """Simulate commands, analytics, transactions, bytes, retries, and pauses at 1 s resolution.

    Conservation laws guaranteed on every run:
      - ``commands.submitted_unique == served + backlog_end + rejected_final + in_retry_wait``
      - ``analytics.submitted_unique == served + backlog_end + rejected_final + dropped_optional``
    """
    config.validate()

    cmd_tx_f = _frac(config.command_tx_per_event)
    ana_tx_f = _frac(config.analytics_tx_per_event)
    cap_f = _frac(config.writer_tx_per_s)
    rec_cap_f = _frac(config.recovery_tx_per_s) if config.recovery_tx_per_s is not None else cap_f
    svc_f = _frac(config.service_tx_per_s)

    tx_scale = math.lcm(
        cmd_tx_f.denominator,
        ana_tx_f.denominator,
        cap_f.denominator,
        rec_cap_f.denominator,
        svc_f.denominator,
    )
    cmd_tx_u = int(cmd_tx_f * tx_scale)
    ana_tx_u = int(ana_tx_f * tx_scale)
    cap_u = int(cap_f * tx_scale)
    rec_cap_u = int(rec_cap_f * tx_scale)
    svc_u = int(svc_f * tx_scale)

    cmd_rate_f = Fraction(config.nodes) * _frac(config.command_rate_per_node_s)
    ana_rate_f = Fraction(config.nodes) * _frac(config.analytics_rate_per_node_s)
    if config.regime == "sync_burst":
        cmd_step_f = cmd_rate_f * config.burst_period_s / config.burst_duration_s
        ana_step_f = ana_rate_f * config.burst_period_s / config.burst_duration_s
    else:
        cmd_step_f = cmd_rate_f
        ana_step_f = ana_rate_f
    cmd_num, cmd_den = cmd_step_f.numerator, cmd_step_f.denominator
    ana_num, ana_den = ana_step_f.numerator, ana_step_f.denominator
    cmd_acc = 0
    ana_acc = 0

    cmd_bytes_per_ev = config.command_payload_bytes + config.metadata_bytes
    ana_bytes_per_ev = config.analytics_payload_bytes + config.metadata_bytes

    pause_start = config.pause_start_s if config.pause_duration_s > 0 else None
    pause_end = (pause_start + config.pause_duration_s) if pause_start is not None else None

    cmd_queue: deque[list[int]] = deque()
    # Track oldest origin_tick in cmd_queue because due retries keep their original tick.
    cmd_origin_counts: dict[int, int] = {}
    cmd_origin_heap: list[int] = []
    ana_queue: deque[list[int]] = deque()
    cmd_backlog = 0
    ana_backlog = 0
    carry_tx_u = 0

    retry_schedule: dict[int, dict[tuple[int, int], int]] = {}
    in_retry_wait = 0

    cmd_submitted = 0
    ana_submitted = 0
    cmd_served = 0
    ana_served = 0
    cmd_retries_sent = 0
    cmd_rejected_attempts = 0
    cmd_rejected_final = 0
    ana_rejected_final = 0
    ana_dropped_optional = 0
    service_tx_executed_u = 0
    cmd_tx_executed_u = 0
    ana_tx_executed_u = 0

    peak_cmd_backlog = 0
    peak_ana_backlog = 0
    peak_total_backlog = 0
    peak_total_bytes = 0
    peak_oldest_age_s = 0
    peak_arrival_events_s = 0

    backlog_at_pause_end: int | None = None
    backlog_bytes_at_pause_end: int | None = None
    drain_time_s: int | None = None
    time_to_cap_after_pause_s: int | None = None
    ticks_overflow_after_pause = 0
    last_tick_overflow = 0
    pause_loss_events = 0
    series: list[dict[str, int]] = []

    def _track_cmd_origin(origin_tick: int, count: int) -> None:
        if count <= 0:
            return
        prev = cmd_origin_counts.get(origin_tick, 0)
        cmd_origin_counts[origin_tick] = prev + count
        if prev == 0:
            heapq.heappush(cmd_origin_heap, origin_tick)

    def _cmd_queue_oldest_origin() -> int | None:
        while cmd_origin_heap and cmd_origin_heap[0] not in cmd_origin_counts:
            heapq.heappop(cmd_origin_heap)
        return cmd_origin_heap[0] if cmd_origin_heap else None

    def _schedule_retry(tick_now: int, count: int, attempt_no: int, origin_tick: int) -> None:
        nonlocal cmd_rejected_final, in_retry_wait
        if count <= 0:
            return
        if attempt_no >= config.max_retries:
            cmd_rejected_final += count
            return
        due = tick_now + config.retry_backoff_s * (2 ** attempt_no)
        bucket = retry_schedule.setdefault(due, {})
        key = (attempt_no + 1, origin_tick)
        bucket[key] = bucket.get(key, 0) + count
        in_retry_wait += count

    for t in range(config.duration_s):
        is_paused = pause_start is not None and pause_end is not None and pause_start <= t < pause_end
        after_pause = pause_end is not None and t >= pause_end

        if config.regime == "sync_burst":
            in_burst = (t % config.burst_period_s) < config.burst_duration_s
            if in_burst:
                cmd_acc += cmd_num
                fresh_cmd, cmd_acc = divmod(cmd_acc, cmd_den)
                ana_acc += ana_num
                fresh_ana, ana_acc = divmod(ana_acc, ana_den)
            else:
                fresh_cmd = 0
                fresh_ana = 0
        else:
            cmd_acc += cmd_num
            fresh_cmd, cmd_acc = divmod(cmd_acc, cmd_den)
            ana_acc += ana_num
            fresh_ana, ana_acc = divmod(ana_acc, ana_den)

        cmd_submitted += fresh_cmd
        ana_submitted += fresh_ana
        peak_arrival_events_s = max(peak_arrival_events_s, fresh_cmd + fresh_ana)

        if is_paused:
            carry_tx_u = 0
            budget_u = 0
        else:
            active_cap_u = rec_cap_u if after_pause else cap_u
            applied_svc_u = min(active_cap_u, svc_u)
            service_tx_executed_u += applied_svc_u
            budget_u = carry_tx_u + (active_cap_u - applied_svc_u)

        # 1. Serve queued commands before analytics (ADR-0007 priority rule).
        served_q_cmd, budget_u = _serve_queue(cmd_queue, cmd_tx_u, budget_u, cmd_origin_counts)
        cmd_backlog -= served_q_cmd
        cmd_served += served_q_cmd
        cmd_tx_executed_u += served_q_cmd * cmd_tx_u

        # 2. Process due command retries (oldest attempt first), then fresh commands.
        cmd_rejected_tick = 0
        cmd_rejected_final_tick = 0
        ana_rejected_tick = 0
        ana_dropped_tick = 0
        due_map = retry_schedule.pop(t, None)
        cmd_batches: list[tuple[int, int, int]] = []
        if due_map:
            for att_no, origin_tick in sorted(due_map, key=lambda item: (item[1], -item[0])):
                cnt = due_map[(att_no, origin_tick)]
                in_retry_wait -= cnt
                cmd_retries_sent += cnt
                cmd_batches.append((cnt, att_no, origin_tick))
        if fresh_cmd > 0:
            cmd_batches.append((fresh_cmd, 0, t))

        for batch_count, attempt_no, origin_tick in cmd_batches:
            direct = min(batch_count, budget_u // cmd_tx_u) if cmd_tx_u > 0 else 0
            if direct > 0:
                budget_u -= direct * cmd_tx_u
                cmd_served += direct
                cmd_tx_executed_u += direct * cmd_tx_u
            leftover = batch_count - direct
            if leftover <= 0:
                continue

            used_ev = cmd_backlog + ana_backlog
            used_b = cmd_backlog * cmd_bytes_per_ev + ana_backlog * ana_bytes_per_ev
            fit = _fit_count(
                leftover,
                cmd_bytes_per_ev,
                used_ev,
                used_b,
                config.queue_max_events,
                config.queue_max_bytes,
            )

            # Commands may evict droppable optional analytics, never other commands.
            if (
                fit < leftover
                and config.drop_analytics_on_overflow
                and ana_backlog > 0
                and config.queue_max_events >= 1
                and cmd_bytes_per_ev <= config.queue_max_bytes
            ):
                cmd_only_fit = _fit_count(
                    leftover,
                    cmd_bytes_per_ev,
                    cmd_backlog,
                    cmd_backlog * cmd_bytes_per_ev,
                    config.queue_max_events,
                    config.queue_max_bytes,
                )
                if cmd_only_fit > fit:
                    deficit_ev = max(0, used_ev + cmd_only_fit - config.queue_max_events)
                    deficit_b = max(
                        0, used_b + cmd_only_fit * cmd_bytes_per_ev - config.queue_max_bytes
                    )
                    if deficit_b > 0 and ana_bytes_per_ev == 0:
                        drop_need = 0
                    elif deficit_b > 0:
                        drop_for_b = (deficit_b + ana_bytes_per_ev - 1) // ana_bytes_per_ev
                        drop_need = max(deficit_ev, drop_for_b)
                    else:
                        drop_need = deficit_ev
                    if drop_need > 0:
                        dropped = _drop_tail_buckets(ana_queue, min(ana_backlog, drop_need))
                        ana_backlog -= dropped
                        ana_dropped_optional += dropped
                        ana_dropped_tick += dropped
                        used_ev = cmd_backlog + ana_backlog
                        used_b = cmd_backlog * cmd_bytes_per_ev + ana_backlog * ana_bytes_per_ev
                        fit = _fit_count(
                            leftover,
                            cmd_bytes_per_ev,
                            used_ev,
                            used_b,
                            config.queue_max_events,
                            config.queue_max_bytes,
                        )

            if fit > 0:
                _enqueue_bucket(cmd_queue, origin_tick, fit)
                _track_cmd_origin(origin_tick, fit)
                cmd_backlog += fit
            overflow = leftover - fit
            if overflow > 0:
                cmd_rejected_attempts += overflow
                cmd_rejected_tick += overflow
                rej_final_before = cmd_rejected_final
                _schedule_retry(t, overflow, attempt_no, origin_tick)
                cmd_rejected_final_tick += cmd_rejected_final - rej_final_before

        # 3. Serve queued analytics, then fresh analytics (only after commands).
        if cmd_backlog == 0:
            served_q_ana, budget_u = _serve_queue(ana_queue, ana_tx_u, budget_u)
            ana_backlog -= served_q_ana
            ana_served += served_q_ana
            ana_tx_executed_u += served_q_ana * ana_tx_u

        if fresh_ana > 0:
            direct_ana = min(fresh_ana, budget_u // ana_tx_u) if cmd_backlog == 0 else 0
            if direct_ana > 0:
                budget_u -= direct_ana * ana_tx_u
                ana_served += direct_ana
                ana_tx_executed_u += direct_ana * ana_tx_u
            leftover_ana = fresh_ana - direct_ana
            if leftover_ana > 0:
                used_ev = cmd_backlog + ana_backlog
                used_b = cmd_backlog * cmd_bytes_per_ev + ana_backlog * ana_bytes_per_ev
                fit_ana = _fit_count(
                    leftover_ana,
                    ana_bytes_per_ev,
                    used_ev,
                    used_b,
                    config.queue_max_events,
                    config.queue_max_bytes,
                )
                if fit_ana > 0:
                    _enqueue_bucket(ana_queue, t, fit_ana)
                    ana_backlog += fit_ana
                overflow_ana = leftover_ana - fit_ana
                if overflow_ana > 0:
                    if config.drop_analytics_on_overflow:
                        ana_dropped_optional += overflow_ana
                        ana_dropped_tick += overflow_ana
                    else:
                        ana_rejected_final += overflow_ana
                        ana_rejected_tick += overflow_ana

        if is_paused or (cmd_backlog == 0 and ana_backlog == 0):
            carry_tx_u = 0
        else:
            carry_tx_u = min(budget_u, max(cmd_tx_u, ana_tx_u) - 1)

        total_backlog = cmd_backlog + ana_backlog
        total_bytes = cmd_backlog * cmd_bytes_per_ev + ana_backlog * ana_bytes_per_ev
        total_pending = total_backlog + in_retry_wait
        total_pending_bytes = total_bytes + in_retry_wait * cmd_bytes_per_ev
        retry_oldest_origin = min(
            (origin_tick for buckets in retry_schedule.values() for (_, origin_tick) in buckets),
            default=None,
        )
        retry_oldest_age = (t + 1 - retry_oldest_origin) if retry_oldest_origin is not None else 0
        cmd_q_origin = _cmd_queue_oldest_origin()
        cmd_oldest_age = max((t + 1 - cmd_q_origin) if cmd_q_origin is not None else 0, retry_oldest_age)
        ana_oldest_age = (t + 1 - ana_queue[0][0]) if ana_queue else 0
        oldest_age = max(cmd_oldest_age, ana_oldest_age)

        peak_cmd_backlog = max(peak_cmd_backlog, cmd_backlog)
        peak_ana_backlog = max(peak_ana_backlog, ana_backlog)
        peak_total_backlog = max(peak_total_backlog, total_backlog)
        peak_total_bytes = max(peak_total_bytes, total_bytes)
        peak_oldest_age_s = max(peak_oldest_age_s, oldest_age)

        if pause_start is not None and t >= pause_start and drain_time_s is None:
            pause_loss_events += cmd_rejected_final_tick + ana_rejected_tick + ana_dropped_tick

        if pause_end is not None and t == pause_end - 1:
            # Include retrying commands so pause-end backlog matches drain_time_s and recovery_status.
            backlog_at_pause_end = total_pending
            backlog_bytes_at_pause_end = total_pending_bytes

        if after_pause and drain_time_s is None:
            tick_loss_or_rej = cmd_rejected_tick + ana_rejected_tick + ana_dropped_tick
            last_tick_overflow = tick_loss_or_rej
            if tick_loss_or_rej > 0:
                ticks_overflow_after_pause += 1
                if time_to_cap_after_pause_s is None:
                    time_to_cap_after_pause_s = t - pause_end
            if total_pending == 0:
                drain_time_s = (t + 1) - pause_end

        if config.record_series:
            series.append(
                {
                    "t_s": t + 1,
                    "arrived_cmd": fresh_cmd,
                    "arrived_ana": fresh_ana,
                    "backlog_cmd": cmd_backlog,
                    "backlog_ana": ana_backlog,
                    "backlog_bytes": total_bytes,
                    "oldest_age_s": oldest_age,
                    "rejected_cmd": cmd_rejected_tick,
                    "dropped_ana": ana_dropped_tick,
                }
            )

    total_backlog_end = cmd_backlog + ana_backlog
    total_bytes_end = cmd_backlog * cmd_bytes_per_ev + ana_backlog * ana_bytes_per_ev
    total_pending_end = total_backlog_end + in_retry_wait
    retry_oldest_origin_end = min(
        (origin_tick for buckets in retry_schedule.values() for (_, origin_tick) in buckets),
        default=None,
    )
    retry_oldest_end = (
        config.duration_s - retry_oldest_origin_end
        if retry_oldest_origin_end is not None
        else 0
    )
    cmd_q_origin_end = _cmd_queue_oldest_origin()
    cmd_oldest_end = max(
        (config.duration_s - cmd_q_origin_end) if cmd_q_origin_end is not None else 0,
        retry_oldest_end,
    )
    ana_oldest_end = (config.duration_s - ana_queue[0][0]) if ana_queue else 0

    if pause_end is None:
        recovery_status = "no_pause"
    elif pause_end >= config.duration_s:
        recovery_status = "still_paused"
    elif drain_time_s is not None:
        if pause_loss_events > 0:
            recovery_status = "drained_with_loss"
        elif ticks_overflow_after_pause > 0:
            recovery_status = "drained_with_overflow"
        else:
            recovery_status = "drained"
    elif (
        backlog_at_pause_end is not None and total_pending_end > backlog_at_pause_end
    ) or last_tick_overflow > 0:
        recovery_status = "growing_to_cap"
    elif backlog_at_pause_end is not None and total_pending_end == backlog_at_pause_end:
        recovery_status = "backlog_steady"
    else:
        recovery_status = "draining"

    # Hard conservation invariants (fail loudly if ever violated).
    if cmd_submitted != cmd_served + cmd_backlog + cmd_rejected_final + in_retry_wait:
        raise AssertionError("Command conservation law violated")
    if ana_submitted != ana_served + ana_backlog + ana_rejected_final + ana_dropped_optional:
        raise AssertionError("Analytics conservation law violated")

    raw_cmd_bytes = cmd_submitted * config.command_payload_bytes
    raw_ana_bytes = ana_submitted * config.analytics_payload_bytes
    wire_cmd_unique = cmd_submitted * cmd_bytes_per_ev
    wire_cmd_attempted = (cmd_submitted + cmd_retries_sent) * cmd_bytes_per_ev
    wire_ana_unique = ana_submitted * ana_bytes_per_ev
    comp_frac = Fraction(wire_cmd_unique + wire_ana_unique) / _frac(config.compression_ratio)
    compressed_archive_bytes = (comp_frac.numerator + comp_frac.denominator - 1) // comp_frac.denominator

    result: dict[str, Any] = {
        "data_kind": "modeled",
        "name": config.name,
        "regime": config.regime,
        "duration_s": config.duration_s,
        "nodes": config.nodes,
        "peak_arrival_events_s": peak_arrival_events_s,
        "mean_arrival_events_s": (cmd_submitted + ana_submitted) / config.duration_s,
        "commands": {
            "submitted_unique": cmd_submitted,
            "retries_sent": cmd_retries_sent,
            "total_attempts": cmd_submitted + cmd_retries_sent,
            "served": cmd_served,
            "backlog_end": cmd_backlog,
            "rejected_attempts": cmd_rejected_attempts,
            "rejected_final": cmd_rejected_final,
            "in_retry_wait_end": in_retry_wait,
            "silent_loss": 0,
            "oldest_age_end_s": cmd_oldest_end,
            "peak_backlog": peak_cmd_backlog,
        },
        "analytics": {
            "submitted_unique": ana_submitted,
            "served": ana_served,
            "backlog_end": ana_backlog,
            "rejected_final": ana_rejected_final,
            "dropped_optional": ana_dropped_optional,
            "oldest_age_end_s": ana_oldest_end,
            "peak_backlog": peak_ana_backlog,
        },
        "transactions": {
            "command_tx_executed": cmd_tx_executed_u / tx_scale,
            "analytics_tx_executed": ana_tx_executed_u / tx_scale,
            "service_tx_executed": service_tx_executed_u / tx_scale,
            "total_tx_executed": (cmd_tx_executed_u + ana_tx_executed_u + service_tx_executed_u) / tx_scale,
            "mean_effective_tx_s": (cmd_tx_executed_u + ana_tx_executed_u) / tx_scale / config.duration_s,
        },
        "bytes": {
            "raw_command_bytes": raw_cmd_bytes,
            "raw_analytics_bytes": raw_ana_bytes,
            "raw_total_bytes": raw_cmd_bytes + raw_ana_bytes,
            "wire_command_bytes_unique": wire_cmd_unique,
            "wire_command_bytes_attempted": wire_cmd_attempted,
            "wire_analytics_bytes_unique": wire_ana_unique,
            "compressed_archive_bytes": compressed_archive_bytes,
            "backlog_end_bytes": total_bytes_end,
            "peak_backlog_bytes": peak_total_bytes,
        },
        "queue": {
            "max_events": config.queue_max_events,
            "max_bytes": config.queue_max_bytes,
            "backlog_end_events": total_backlog_end,
            "peak_backlog_events": peak_total_backlog,
            "peak_oldest_age_s": peak_oldest_age_s,
            "oldest_age_end_s": max(cmd_oldest_end, ana_oldest_end),
        },
        "pause_recovery": {
            "pause_start_s": pause_start,
            "pause_duration_s": config.pause_duration_s,
            "backlog_at_pause_end_events": backlog_at_pause_end,
            "backlog_at_pause_end_bytes": backlog_bytes_at_pause_end,
            "drain_time_s": drain_time_s,
            "time_to_cap_after_pause_s": time_to_cap_after_pause_s,
            "ticks_overflow_after_pause": ticks_overflow_after_pause,
            "recovery_status": recovery_status,
        },
    }
    if config.record_series:
        result["series"] = series
    return result


@dataclass(frozen=True)
class CohortEventSpec:
    """Single logical event in the exact microsecond discrete-event cohort simulator."""

    event_id: int
    submit_ms: float
    event_class: str = "command"  # "command" | "analytics"
    payload_bytes: int = 1024
    metadata_bytes: int = 0
    tx_count: int = 1
    droppable: bool = False


@dataclass(frozen=True)
class EventCohortConfig:
    """Parameters for per-event outcome tracking aligned with #82 and ADR-0010."""

    name: str
    service_time_ms: float
    workers: int = 1
    queue_max_events: int = 256
    queue_max_bytes: int = 16 * 1024 * 1024
    deadline_ms: float = 20.0
    cutoff_ms: float = 1020.0
    pause_windows_ms: tuple[tuple[float, float], ...] = ()
    drop_analytics_on_overflow: bool = True
    expire_in_queue: bool = True
    max_retries: int = 0
    retry_backoff_ms: float = 10.0
    crash_at_ms: float | None = None
    unknown_ack_event_ids: frozenset[int] = frozenset()
    unsafe_retry_without_dedup: bool = False

    def validate(self, events: list[CohortEventSpec]) -> None:
        for field_name, val in (
            ("service_time_ms", self.service_time_ms),
            ("deadline_ms", self.deadline_ms),
            ("cutoff_ms", self.cutoff_ms),
            ("retry_backoff_ms", self.retry_backoff_ms),
        ):
            if not math.isfinite(val):
                raise ValueError(f"{field_name} must be finite")
        if self.crash_at_ms is not None and (
            not math.isfinite(self.crash_at_ms) or self.crash_at_ms < 0
        ):
            raise ValueError("crash_at_ms must be finite and >= 0")
        for start_ms, end_ms in self.pause_windows_ms:
            if not math.isfinite(start_ms) or not math.isfinite(end_ms):
                raise ValueError(f"pause window must be finite: ({start_ms}, {end_ms})")
            if start_ms < 0 or end_ms < start_ms:
                raise ValueError(f"Invalid pause window: ({start_ms}, {end_ms})")
        if self.service_time_ms <= 0:
            raise ValueError("service_time_ms must be > 0")
        if self.workers < 1:
            raise ValueError("workers must be >= 1")
        if self.queue_max_events < 0 or self.queue_max_bytes < 0:
            raise ValueError("queue bounds must be >= 0")
        if self.deadline_ms <= 0:
            raise ValueError("deadline_ms must be > 0")
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if self.retry_backoff_ms <= 0:
            raise ValueError("retry_backoff_ms must be > 0")
        if not events:
            raise ValueError("events cohort must be non-empty")
        seen_ids: set[int] = set()
        max_deadline_end = 0.0
        for ev in events:
            if ev.event_id in seen_ids:
                raise ValueError(f"Duplicate event_id: {ev.event_id}")
            seen_ids.add(ev.event_id)
            if not math.isfinite(ev.submit_ms) or ev.submit_ms < 0:
                raise ValueError(f"Invalid submit_ms for event {ev.event_id}")
            if ev.event_class not in ("command", "analytics"):
                raise ValueError(f"Unsupported event_class: {ev.event_class!r}")
            if ev.event_class == "command" and ev.droppable:
                raise ValueError("Durable commands cannot be marked droppable")
            if ev.payload_bytes < 0 or ev.metadata_bytes < 0 or ev.tx_count < 1:
                raise ValueError(f"Invalid size/tx_count for event {ev.event_id}")
            max_deadline_end = max(max_deadline_end, ev.submit_ms + self.deadline_ms)
        if self.cutoff_ms < max_deadline_end:
            raise ValueError(
                f"cutoff_ms ({self.cutoff_ms}) must be >= last deadline ({max_deadline_end})"
            )


def generate_steady_events(
    *,
    count: int,
    window_ms: float,
    event_class: str = "command",
    payload_bytes: int = 1024,
    metadata_bytes: int = 0,
    tx_count: int = 1,
    droppable: bool = False,
) -> list[CohortEventSpec]:
    """Generate ``count`` evenly spaced events across ``[0, window_ms)``."""
    if count < 1 or not math.isfinite(window_ms) or window_ms <= 0:
        raise ValueError("count must be >= 1 and window_ms must be finite and > 0")
    step = Fraction(str(window_ms)) / Fraction(count)
    return [
        CohortEventSpec(
            event_id=i,
            submit_ms=float(step * i),
            event_class=event_class,
            payload_bytes=payload_bytes,
            metadata_bytes=metadata_bytes,
            tx_count=tx_count,
            droppable=droppable,
        )
        for i in range(count)
    ]


def generate_sync_burst_events(
    *,
    count: int,
    burst_at_ms: float = 0.0,
    event_class: str = "command",
    payload_bytes: int = 1024,
    metadata_bytes: int = 0,
    tx_count: int = 1,
    droppable: bool = False,
) -> list[CohortEventSpec]:
    """Generate ``count`` synchronous events arriving at ``burst_at_ms``."""
    if count < 1 or not math.isfinite(burst_at_ms) or burst_at_ms < 0:
        raise ValueError("count must be >= 1 and burst_at_ms must be finite and >= 0")
    return [
        CohortEventSpec(
            event_id=i,
            submit_ms=burst_at_ms,
            event_class=event_class,
            payload_bytes=payload_bytes,
            metadata_bytes=metadata_bytes,
            tx_count=tx_count,
            droppable=droppable,
        )
        for i in range(count)
    ]


def generate_periodic_burst_events(
    *,
    bursts: int,
    per_burst: int,
    period_ms: float,
    event_class: str = "command",
    payload_bytes: int = 1024,
    metadata_bytes: int = 0,
    tx_count: int = 1,
    droppable: bool = False,
) -> list[CohortEventSpec]:
    """Generate ``bursts`` synchronous waves of ``per_burst`` events every ``period_ms``."""
    if bursts < 1 or per_burst < 1 or not math.isfinite(period_ms) or period_ms <= 0:
        raise ValueError("bursts, per_burst must be >= 1 and period_ms must be finite and > 0")
    out: list[CohortEventSpec] = []
    eid = 0
    for b in range(bursts):
        t_ms = float(Fraction(str(period_ms)) * b)
        for _ in range(per_burst):
            out.append(
                CohortEventSpec(
                    event_id=eid,
                    submit_ms=t_ms,
                    event_class=event_class,
                    payload_bytes=payload_bytes,
                    metadata_bytes=metadata_bytes,
                    tx_count=tx_count,
                    droppable=droppable,
                )
            )
            eid += 1
    return out


def _merge_pause_windows_us(windows_ms: tuple[tuple[float, float], ...]) -> list[tuple[int, int]]:
    raw: list[tuple[int, int]] = []
    for start_ms, end_ms in windows_ms:
        if end_ms < start_ms:
            raise ValueError(f"Invalid pause window: ({start_ms}, {end_ms})")
        if end_ms == start_ms:
            continue
        raw.append((_ms_to_us(start_ms), _ms_to_us(end_ms)))
    if not raw:
        return []
    raw.sort()
    merged: list[tuple[int, int]] = [raw[0]]
    for s, e in raw[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return merged


def _advance_over_pauses(start_us: int, duration_us: int, pauses: list[tuple[int, int]]) -> int:
    t = start_us
    rem = duration_us
    for ps, pe in pauses:
        if pe <= t:
            continue
        if ps <= t < pe:
            t = pe
            continue
        if t + rem > ps:
            rem -= ps - t
            t = pe
        else:
            return t + rem
    return t + rem


def _active_pause_end(t_us: int, pauses: list[tuple[int, int]]) -> int | None:
    for ps, pe in pauses:
        if ps <= t_us < pe:
            return pe
        if ps > t_us:
            return None
    return None


def simulate_event_cohort(
    events: list[CohortEventSpec],
    config: EventCohortConfig,
    *,
    include_per_event: bool = False,
) -> dict[str, Any]:
    """Run exact microsecond simulation assigning one mutually exclusive outcome per event."""
    config.validate(events)

    pauses = _merge_pause_windows_us(config.pause_windows_ms)
    service_us = _ms_to_us(config.service_time_ms)
    if service_us <= 0:
        raise ValueError("service_time_ms rounds to 0 us; specify >= 0.001 ms")
    deadline_us = _ms_to_us(config.deadline_ms)
    if deadline_us <= 0:
        raise ValueError("deadline_ms rounds to 0 us; specify >= 0.001 ms")
    cutoff_us = _ms_to_us(config.cutoff_ms)
    backoff_us = _ms_to_us(config.retry_backoff_ms)
    if backoff_us <= 0:
        raise ValueError("retry_backoff_ms rounds to 0 us; specify >= 0.001 ms")
    crash_us = _ms_to_us(config.crash_at_ms) if config.crash_at_ms is not None else None

    by_id: dict[int, CohortEventSpec] = {ev.event_id: ev for ev in events}
    submit_us_map: dict[int, int] = {ev.event_id: _ms_to_us(ev.submit_ms) for ev in events}
    max_deadline_us = max(submit_us + deadline_us for submit_us in submit_us_map.values())
    if cutoff_us < max_deadline_us:
        raise ValueError(
            f"cutoff_us ({cutoff_us}) must be >= rounded last deadline ({max_deadline_us})"
        )
    bytes_map: dict[int, int] = {ev.event_id: ev.payload_bytes + ev.metadata_bytes for ev in events}

    # Heap tuple: (arrival_us, priority_rank, is_fresh_flag, event_id, attempt_no)
    arrivals: list[tuple[int, int, int, int, int]] = []
    for ev in events:
        prio = 0 if ev.event_class == "command" else 1
        heapq.heappush(arrivals, (submit_us_map[ev.event_id], prio, 1, ev.event_id, 0))

    # Queue item: (event_id, admit_us, attempt_no)
    cmd_q: deque[tuple[int, int, int]] = deque()
    ana_q: deque[tuple[int, int, int]] = deque()
    queue_bytes = 0
    # Heap tuple: (commit_us, worker_idx, event_id, attempt_no, unknown_ack)
    inflight: list[tuple[int, int, int, int, bool]] = []
    free_workers: list[int] = list(range(config.workers))
    heapq.heapify(free_workers)

    outcomes: dict[int, EventOutcome] = {}
    applied_effects: dict[int, int] = {}
    held_unknown_ids: set[int] = set()
    acked_latencies_us: list[int] = []
    queue_waits_us: list[int] = []

    stage_submitted = len(events)
    stage_admitted = 0
    stage_started = 0
    stage_committed = 0
    stage_acked = 0
    stage_retries_sent = 0
    stage_pre_admission_rejections = 0
    duplicate_effects = 0
    peak_queue_events = 0
    peak_queue_bytes = 0
    crash_handled = False
    crash_down = False

    def _record_non_ack_outcome(event_id: int, outcome: EventOutcome) -> None:
        # Never overwrite an already committed effect with expiry/rejection/drop/waiting.
        if applied_effects.get(event_id, 0) > 0:
            outcomes[event_id] = EventOutcome.ERROR_UNKNOWN
            if not by_id[event_id].droppable:
                held_unknown_ids.add(event_id)
        else:
            outcomes[event_id] = outcome

    def _purge_expired_queues(now_us: int) -> None:
        nonlocal queue_bytes
        if not config.expire_in_queue or crash_down:
            return
        for q in (cmd_q, ana_q):
            if not q:
                continue
            kept: deque[tuple[int, int, int]] = deque()
            while q:
                event_id, admit_us, attempt_no = q.popleft()
                if now_us - submit_us_map[event_id] >= deadline_us:
                    queue_bytes -= bytes_map[event_id]
                    _record_non_ack_outcome(event_id, EventOutcome.EXPIRED_IN_QUEUE)
                else:
                    kept.append((event_id, admit_us, attempt_no))
            q.extend(kept)

    def _dispatch_item(event_id: int, admit_us: int, attempt_no: int, now_us: int) -> None:
        nonlocal stage_started
        worker_idx = heapq.heappop(free_workers)
        stage_started += 1
        queue_waits_us.append(now_us - admit_us)
        ev = by_id[event_id]
        dur_us = service_us * ev.tx_count
        commit_us = _advance_over_pauses(now_us, dur_us, pauses)
        is_unknown = attempt_no == 0 and event_id in config.unknown_ack_event_ids
        heapq.heappush(inflight, (commit_us, worker_idx, event_id, attempt_no, is_unknown))

    def _drain_ready_queue(now_us: int) -> None:
        nonlocal queue_bytes
        if crash_down or _active_pause_end(now_us, pauses) is not None:
            return
        while free_workers and (cmd_q or ana_q):
            if cmd_q:
                event_id, admit_us, attempt_no = cmd_q.popleft()
            else:
                event_id, admit_us, attempt_no = ana_q.popleft()
            queue_bytes -= bytes_map[event_id]
            if config.expire_in_queue and (now_us - submit_us_map[event_id] >= deadline_us):
                _record_non_ack_outcome(event_id, EventOutcome.EXPIRED_IN_QUEUE)
                continue
            _dispatch_item(event_id, admit_us, attempt_no, now_us)

    def _schedule_cohort_retry(event_id: int, attempt_no: int, now_us: int) -> bool:
        nonlocal stage_retries_sent
        if attempt_no >= config.max_retries:
            return False
        next_t = now_us + backoff_us * (2 ** attempt_no)
        prio = 0 if by_id[event_id].event_class == "command" else 1
        stage_retries_sent += 1
        heapq.heappush(arrivals, (next_t, prio, 0, event_id, attempt_no + 1))
        return True

    def _evict_analytics_for_command(ev_bytes: int) -> bool:
        nonlocal queue_bytes
        if not config.drop_analytics_on_overflow or config.queue_max_events < 1:
            return False
        if ev_bytes > config.queue_max_bytes:
            return False
        # Verify dropping all droppable analytics can make room before evicting any.
        droppable_count = sum(1 for eid, _, _ in ana_q if by_id[eid].droppable)
        droppable_bytes = sum(bytes_map[eid] for eid, _, _ in ana_q if by_id[eid].droppable)
        total_depth = len(cmd_q) + len(ana_q)
        if (total_depth - droppable_count + 1) > config.queue_max_events:
            return False
        if (queue_bytes - droppable_bytes + ev_bytes) > config.queue_max_bytes:
            return False
        kept_rev: list[tuple[int, int, int]] = []
        cur_depth = total_depth
        cur_bytes = queue_bytes
        while ana_q and (cur_depth + 1 > config.queue_max_events or cur_bytes + ev_bytes > config.queue_max_bytes):
            cand = ana_q.pop()
            if by_id[cand[0]].droppable:
                cur_depth -= 1
                cur_bytes -= bytes_map[cand[0]]
                _record_non_ack_outcome(cand[0], EventOutcome.LOST_OPTIONAL_DROP)
            else:
                kept_rev.append(cand)
        for item in reversed(kept_rev):
            ana_q.append(item)
        queue_bytes = cur_bytes
        return (len(cmd_q) + len(ana_q) + 1 <= config.queue_max_events) and (
            queue_bytes + ev_bytes <= config.queue_max_bytes
        )

    current_clock_us = 0
    while True:
        candidates: list[int] = []
        if inflight and inflight[0][0] <= cutoff_us:
            candidates.append(inflight[0][0])
        if crash_us is not None and not crash_handled and crash_us <= cutoff_us:
            candidates.append(crash_us)
        if arrivals and arrivals[0][0] <= cutoff_us:
            candidates.append(arrivals[0][0])
        if not crash_down and free_workers and (cmd_q or ana_q):
            pe = _active_pause_end(current_clock_us, pauses)
            if pe is not None and current_clock_us < pe <= cutoff_us:
                candidates.append(pe)
        if not candidates:
            break
        now_us = min(candidates)
        current_clock_us = now_us

        # 1. Complete in-flight commits finishing at now_us.
        while inflight and inflight[0][0] <= now_us:
            commit_us, worker_idx, event_id, attempt_no, is_unknown = heapq.heappop(inflight)
            heapq.heappush(free_workers, worker_idx)
            prev_effects = applied_effects.get(event_id, 0)
            applied_effects[event_id] = prev_effects + 1
            if prev_effects >= 1:
                duplicate_effects += 1
            stage_committed += 1
            if is_unknown:
                outcomes[event_id] = EventOutcome.ERROR_UNKNOWN
                if not by_id[event_id].droppable:
                    held_unknown_ids.add(event_id)
                if config.unsafe_retry_without_dedup:
                    _schedule_cohort_retry(event_id, attempt_no, commit_us)
                continue
            stage_acked += 1
            held_unknown_ids.discard(event_id)
            latency_us = commit_us - submit_us_map[event_id]
            acked_latencies_us.append(latency_us)
            if latency_us < deadline_us:
                outcomes[event_id] = EventOutcome.ACKED_TIMELY
            else:
                outcomes[event_id] = EventOutcome.ACKED_LATE

        # 2. Simulate process crash wiping volatile pre-COMMIT queues.
        if crash_us is not None and not crash_handled and crash_us <= now_us:
            crash_handled = True
            crash_down = True
            while cmd_q:
                eid, _, _ = cmd_q.popleft()
                queue_bytes -= bytes_map[eid]
                _record_non_ack_outcome(eid, EventOutcome.LOST_VOLATILE_CRASH)
            while ana_q:
                eid, _, _ = ana_q.popleft()
                queue_bytes -= bytes_map[eid]
                _record_non_ack_outcome(eid, EventOutcome.LOST_VOLATILE_CRASH)
            while inflight:
                _, worker_idx, eid, _, _ = heapq.heappop(inflight)
                heapq.heappush(free_workers, worker_idx)
                outcomes[eid] = EventOutcome.ERROR_UNKNOWN
                if not by_id[eid].droppable:
                    held_unknown_ids.add(eid)

        # 2b. Purge already-expired queued events before admitting arrivals.
        _purge_expired_queues(now_us)

        # 2c. Dispatch ready queued events to free workers before inspecting arrivals at now_us.
        _drain_ready_queue(now_us)

        # 3. Process arrivals at now_us (commands before analytics; retries before fresh within each class).
        while arrivals and arrivals[0][0] <= now_us:
            arr_us, _, _, event_id, attempt_no = heapq.heappop(arrivals)
            ev = by_id[event_id]
            ev_bytes = bytes_map[event_id]
            if crash_down:
                stage_pre_admission_rejections += 1
                _record_non_ack_outcome(event_id, EventOutcome.REJECTED_OVERFLOW)
                continue
            if config.expire_in_queue and (arr_us - submit_us_map[event_id] >= deadline_us):
                _record_non_ack_outcome(event_id, EventOutcome.EXPIRED_IN_QUEUE)
                continue

            can_bypass = (
                bool(free_workers)
                and not cmd_q
                and not ana_q
                and _active_pause_end(arr_us, pauses) is None
            )
            if can_bypass:
                stage_admitted += 1
                _dispatch_item(event_id, arr_us, attempt_no, arr_us)
                continue

            fits = (
                (len(cmd_q) + len(ana_q) + 1 <= config.queue_max_events)
                and (queue_bytes + ev_bytes <= config.queue_max_bytes)
            )
            if not fits and ev.event_class == "command":
                fits = _evict_analytics_for_command(ev_bytes)

            if fits:
                stage_admitted += 1
                if ev.event_class == "command":
                    cmd_q.append((event_id, arr_us, attempt_no))
                else:
                    ana_q.append((event_id, arr_us, attempt_no))
                queue_bytes += ev_bytes
                peak_queue_events = max(peak_queue_events, len(cmd_q) + len(ana_q))
                peak_queue_bytes = max(peak_queue_bytes, queue_bytes)
            elif ev.event_class == "analytics" and ev.droppable and config.drop_analytics_on_overflow:
                _record_non_ack_outcome(event_id, EventOutcome.LOST_OPTIONAL_DROP)
            else:
                stage_pre_admission_rejections += 1
                if not _schedule_cohort_retry(event_id, attempt_no, arr_us):
                    _record_non_ack_outcome(event_id, EventOutcome.REJECTED_OVERFLOW)

    # Finalize outcomes strictly at cutoff_us.
    oldest_remaining_age_us = 0
    while cmd_q:
        eid, _, _ = cmd_q.popleft()
        queue_bytes -= bytes_map[eid]
        age_us = cutoff_us - submit_us_map[eid]
        if config.expire_in_queue and age_us >= deadline_us:
            _record_non_ack_outcome(eid, EventOutcome.EXPIRED_IN_QUEUE)
        else:
            _record_non_ack_outcome(eid, EventOutcome.WAITING)
            if outcomes[eid] == EventOutcome.WAITING:
                oldest_remaining_age_us = max(oldest_remaining_age_us, age_us)
    while ana_q:
        eid, _, _ = ana_q.popleft()
        queue_bytes -= bytes_map[eid]
        age_us = cutoff_us - submit_us_map[eid]
        if config.expire_in_queue and age_us >= deadline_us:
            _record_non_ack_outcome(eid, EventOutcome.EXPIRED_IN_QUEUE)
        else:
            _record_non_ack_outcome(eid, EventOutcome.WAITING)
            if outcomes[eid] == EventOutcome.WAITING:
                oldest_remaining_age_us = max(oldest_remaining_age_us, age_us)
    for _, _, eid, _, _ in inflight:
        if applied_effects.get(eid, 0) > 0:
            outcomes[eid] = EventOutcome.ERROR_UNKNOWN
            if not by_id[eid].droppable:
                held_unknown_ids.add(eid)
        else:
            outcomes[eid] = EventOutcome.WAITING
            oldest_remaining_age_us = max(oldest_remaining_age_us, cutoff_us - submit_us_map[eid])
    for _, _, _, eid, _ in arrivals:
        if eid not in outcomes:
            outcomes[eid] = EventOutcome.WAITING
            oldest_remaining_age_us = max(oldest_remaining_age_us, max(0, cutoff_us - submit_us_map[eid]))

    # Hard ADR-0010 mutually-exclusive outcome partition check.
    if len(outcomes) != stage_submitted:
        raise AssertionError(
            f"Outcome count mismatch: got {len(outcomes)}, expected {stage_submitted}"
        )

    outcome_counts: dict[str, int] = {o.value: 0 for o in EventOutcome}
    group_counts: dict[str, int] = {
        "confirmation": 0,
        "waiting": 0,
        "rejection": 0,
        "loss": 0,
        "error": 0,
    }
    for out in outcomes.values():
        outcome_counts[out.value] += 1
        group_counts[OUTCOME_GROUP[out]] += 1

    not_timely_count = stage_submitted - outcome_counts[EventOutcome.ACKED_TIMELY.value]
    late_among_acked = outcome_counts[EventOutcome.ACKED_LATE.value]

    def _stats_ms(samples_us: list[int]) -> dict[str, Any]:
        if not samples_us:
            return {
                "denominator": 0,
                "p50_ms": None,
                "p95_ms": None,
                "p99_ms": None,
                "max_ms": None,
            }
        return {
            "denominator": len(samples_us),
            "p50_ms": nearest_rank_percentile(samples_us, 50) / 1000.0,
            "p95_ms": nearest_rank_percentile(samples_us, 95) / 1000.0,
            "p99_ms": nearest_rank_percentile(samples_us, 99) / 1000.0,
            "max_ms": max(samples_us) / 1000.0,
        }

    result: dict[str, Any] = {
        "data_kind": "modeled",
        "name": config.name,
        "submitted_events": stage_submitted,
        "cutoff_ms": config.cutoff_ms,
        "deadline_ms": config.deadline_ms,
        "outcomes": outcome_counts,
        "outcome_groups": group_counts,
        "stages_overlapping": {
            "submitted": stage_submitted,
            "admitted": stage_admitted,
            "started": stage_started,
            "committed": stage_committed,
            "acked": stage_acked,
            "retries_sent": stage_retries_sent,
            "pre_admission_rejections": stage_pre_admission_rejections,
        },
        "latency_acked_total": _stats_ms(acked_latencies_us),
        "queue_wait_started": _stats_ms(queue_waits_us),
        "budget_and_loss": {
            "not_timely_count": not_timely_count,
            "not_timely_denominator": stage_submitted,
            "not_timely_ratio": not_timely_count / stage_submitted,
            "late_among_acked_count": late_among_acked,
            "late_among_acked_denominator": stage_acked,
            "late_among_acked_ratio": (late_among_acked / stage_acked) if stage_acked > 0 else None,
            "timeouts_count": (
                outcome_counts[EventOutcome.EXPIRED_IN_QUEUE.value]
                + outcome_counts[EventOutcome.ERROR_UNKNOWN.value]
            ),
            "unknown_reservations_held": len(held_unknown_ids),
            "applied_effect_events": len(applied_effects),
            "duplicate_effects": duplicate_effects,
            "oldest_remaining_age_ms": oldest_remaining_age_us / 1000.0,
            "peak_queue_events": peak_queue_events,
            "peak_queue_bytes": peak_queue_bytes,
        },
    }
    if include_per_event:
        result["per_event_outcomes"] = {
            str(eid): outcomes[eid].value for eid in sorted(outcomes)
        }
    return result


def compare_storage_options(
    *,
    device_count: int,
    owner_count: int,
    shared_mutable_set: bool,
    required_cmd_tx_per_s: float,
    measured_tx_fixed_ms: float | None = None,
    measured_tx_per_item_ms: float | None = None,
    modeled_tx_fixed_ms: float = 3.505,
    modeled_tx_per_item_ms: float = 0.0,
    service_tx_per_s: float = 1.0,
    batch_size: int = 1,
    tx_per_command: float = 1.0,
    headroom_target: float = 1.5,
    bottleneck_is_storage: bool | None = None,
    reversible_migration_ready: bool = False,
    human_l4_approved: bool = False,
) -> dict[str, Any]:
    """Compare local batched SQLCipher, owner sharding, and server DB at equal load/durability.

    ``required_cmd_tx_per_s`` is expressed in command transactions per second
    (``commands_per_s * tx_per_command``). Device count alone is NEVER used as a
    threshold for recommending a server database, and escalating to a server DB
    requires measured storage timings (Q1), a confirmed storage bottleneck (Q2),
    a reversible migration plan, and explicit human L4 approval (Q5). For
    ``batch_size > 1``, both ``measured_tx_fixed_ms`` and
    ``measured_tx_per_item_ms`` are required to classify the local estimate as
    measured. Linear owner scaling (``owner_count > 1`` without a shared mutable
    set) is always labeled ``modeled`` until E3 measures contention, and
    ``headroom_target`` must be ``>= 1.0``.
    """
    if device_count < 0 or owner_count < 1:
        raise ValueError("device_count must be >= 0 and owner_count must be >= 1")
    for field_name, val in (
        ("required_cmd_tx_per_s", required_cmd_tx_per_s),
        ("headroom_target", headroom_target),
        ("modeled_tx_fixed_ms", modeled_tx_fixed_ms),
        ("modeled_tx_per_item_ms", modeled_tx_per_item_ms),
        ("service_tx_per_s", service_tx_per_s),
        ("tx_per_command", tx_per_command),
    ):
        if not math.isfinite(val):
            raise ValueError(f"{field_name} must be finite")
    for field_name, val in (
        ("measured_tx_fixed_ms", measured_tx_fixed_ms),
        ("measured_tx_per_item_ms", measured_tx_per_item_ms),
    ):
        if val is not None and (not math.isfinite(val) or val < 0):
            raise ValueError(f"{field_name} must be finite and >= 0")
    if modeled_tx_fixed_ms < 0 or modeled_tx_per_item_ms < 0:
        raise ValueError("modeled_tx_fixed_ms and modeled_tx_per_item_ms must be >= 0")
    if required_cmd_tx_per_s < 0 or headroom_target < 1.0:
        raise ValueError("required_cmd_tx_per_s must be >= 0 and headroom_target must be >= 1.0")

    is_measured = measured_tx_fixed_ms is not None and (
        batch_size == 1 or measured_tx_per_item_ms is not None
    )
    if is_measured:
        assert measured_tx_fixed_ms is not None
        fixed_ms = measured_tx_fixed_ms
        item_ms = measured_tx_per_item_ms if measured_tx_per_item_ms is not None else 0.0
        basis = "measured"
    else:
        fixed_ms = modeled_tx_fixed_ms
        item_ms = modeled_tx_per_item_ms
        basis = "modeled"

    local_est = sqlite_writer_capacity(
        tx_per_command=tx_per_command,
        tx_fixed_ms=fixed_ms,
        tx_per_item_ms=item_ms,
        service_tx_per_s=service_tx_per_s,
        batch_size=batch_size,
        data_kind=basis,
    )
    local_cmd_cap = local_est["commands_per_s"]
    local_tx_cap = local_cmd_cap * tx_per_command
    sharded_cmd_cap = local_cmd_cap * owner_count
    sharded_tx_cap = local_tx_cap * owner_count

    sharded_applicable = not shared_mutable_set
    sharded_data_kind = (
        None
        if not sharded_applicable
        else ("modeled" if owner_count > 1 else basis)
    )
    overall_data_kind = (
        "modeled"
        if (basis == "modeled" or (sharded_applicable and owner_count > 1))
        else "measured"
    )

    if required_cmd_tx_per_s == 0:
        verdict = "local_sufficient"
    elif not is_measured:
        verdict = "measure_first"
    elif bottleneck_is_storage is False:
        verdict = "bottleneck_outside_storage"
    elif bottleneck_is_storage is None:
        verdict = "measure_first"
    elif local_tx_cap >= required_cmd_tx_per_s * headroom_target:
        verdict = "local_sufficient"
    elif sharded_applicable:
        if sharded_tx_cap >= required_cmd_tx_per_s * headroom_target:
            verdict = "shard_owners_first"
        else:
            verdict = "measure_first"
    elif local_tx_cap >= required_cmd_tx_per_s:
        verdict = "measure_first"
    elif reversible_migration_ready and human_l4_approved:
        verdict = "server_db_justified_for_shared_set"
    else:
        verdict = "server_db_candidate_needs_migration_plan"

    return {
        "data_kind": overall_data_kind,
        "device_count": device_count,
        "owner_count": owner_count,
        "device_count_is_threshold": False,
        "shared_mutable_set": shared_mutable_set,
        "required_cmd_tx_per_s": required_cmd_tx_per_s,
        "headroom_target": headroom_target,
        "bottleneck_is_storage": bottleneck_is_storage,
        "reversible_migration_ready": reversible_migration_ready,
        "human_l4_approved": human_l4_approved,
        "options": {
            "local_batched_sqlcipher": {
                "data_kind": basis,
                "commands_per_s": local_cmd_cap,
                "cmd_tx_per_s": local_tx_cap,
                "headroom_ratio": (
                    (local_tx_cap / required_cmd_tx_per_s) if required_cmd_tx_per_s > 0 else None
                ),
                "offline_autonomy": True,
                "shared_mutable_across_hosts": False,
            },
            "sharded_by_owner": {
                "data_kind": sharded_data_kind,
                "commands_per_s": sharded_cmd_cap if sharded_applicable else None,
                "cmd_tx_per_s": sharded_tx_cap if sharded_applicable else None,
                "headroom_ratio": (
                    (sharded_tx_cap / required_cmd_tx_per_s)
                    if (sharded_applicable and required_cmd_tx_per_s > 0)
                    else None
                ),
                "applicable": sharded_applicable,
                "offline_autonomy": True,
            },
            "shared_server_db_candidate": {
                "applicable": shared_mutable_set,
                "offline_autonomy": False,
                "requires_human_l4_approval": True,
                "requires_reversible_migration_plan": True,
            },
        },
        "verdict": verdict,
    }


def load_fixtures(path: Path = DEFAULT_FIXTURES_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "presets" not in data:
        raise ValueError(f"Invalid fixture file layout: {path}")
    return data


def run_preset(preset_name: str, fixtures_path: Path = DEFAULT_FIXTURES_PATH) -> dict[str, Any]:
    fixtures = load_fixtures(fixtures_path)
    presets = fixtures["presets"]
    if preset_name not in presets:
        known = ", ".join(sorted(presets))
        raise KeyError(f"Unknown preset {preset_name!r}; available: {known}")
    spec = presets[preset_name]
    kind = spec["kind"]
    params = dict(spec["params"])
    if kind == "rate_timeline":
        return simulate_rate_timeline(RateScenarioConfig(**params))
    if kind == "telemetry_arithmetic":
        return compute_telemetry_arithmetic(**params)
    if kind == "cohort_comparison":
        steady_cfg = EventCohortConfig(**params["steady_config"])
        burst_cfg = EventCohortConfig(**params["burst_config"])
        steady_events = generate_steady_events(**params["steady_events"])
        burst_events = generate_sync_burst_events(**params["burst_events"])
        return {
            "data_kind": "modeled",
            "name": params["name"],
            "steady": simulate_event_cohort(steady_events, steady_cfg),
            "sync_burst": simulate_event_cohort(burst_events, burst_cfg),
        }
    raise ValueError(f"Unsupported preset kind: {kind!r}")


def _format_table(payload: dict[str, Any]) -> str:
    lines = [
        f"name: {payload.get('name', '-')}",
        f"data_kind: {payload.get('data_kind', '-')}",
    ]
    if "commands" in payload and "pause_recovery" in payload:
        cmd = payload["commands"]
        ana = payload["analytics"]
        tx = payload["transactions"]
        byt = payload["bytes"]
        pr = payload["pause_recovery"]
        lines.extend(
            [
                f"regime: {payload['regime']} | duration_s: {payload['duration_s']} | mean_arr_eps: {payload['mean_arrival_events_s']:.2f}",
                f"commands: submitted={cmd['submitted_unique']} served={cmd['served']} backlog_end={cmd['backlog_end']} rej_final={cmd['rejected_final']} retries={cmd['retries_sent']} silent_loss={cmd['silent_loss']}",
                f"analytics: submitted={ana['submitted_unique']} served={ana['served']} backlog_end={ana['backlog_end']} dropped_opt={ana['dropped_optional']}",
                f"tx: total={tx['total_tx_executed']:.2f} eff_tx_s={tx['mean_effective_tx_s']:.2f}",
                f"bytes: raw={byt['raw_total_bytes']} wire_cmd_att={byt['wire_command_bytes_attempted']} comp={byt['compressed_archive_bytes']} peak_q={byt['peak_backlog_bytes']}",
                f"recovery: status={pr['recovery_status']} pause_end_backlog={pr['backlog_at_pause_end_events']} drain_s={pr['drain_time_s']} cap_after_pause_s={pr['time_to_cap_after_pause_s']}",
            ]
        )
    elif "steady" in payload and "sync_burst" in payload:
        for key in ("steady", "sync_burst"):
            sub = payload[key]
            lat = sub["latency_acked_total"]
            bl = sub["budget_and_loss"]
            lines.append(
                f"{key}: sub={sub['submitted_events']} outcomes={sub['outcomes']} "
                f"not_timely={bl['not_timely_count']}/{bl['not_timely_denominator']} "
                f"p99_ms={lat['p99_ms']} (n={lat['denominator']})"
            )
    elif "total_events" in payload:
        lines.append(
            f"events={payload['total_events']} raw_bytes={payload['raw_bytes']} raw_gib={payload['raw_gib']:.6f}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Guanxi deterministic queue scaling model (#82)")
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES_PATH)
    parser.add_argument("--list-presets", action="store_true")
    parser.add_argument("--preset", type=str)
    parser.add_argument("--config", type=Path, help="Path to JSON file with RateScenarioConfig fields")
    parser.add_argument("--format", choices=("json", "table"), default="json")
    args = parser.parse_args(argv)

    if args.list_presets:
        data = load_fixtures(args.fixtures)
        for name in sorted(data["presets"]):
            print(name)
        return 0
    if args.preset and args.config:
        parser.error("Use either --preset or --config, not both")
    if args.preset:
        result = run_preset(args.preset, args.fixtures)
    elif args.config:
        with args.config.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        result = simulate_rate_timeline(RateScenarioConfig(**raw))
    else:
        parser.error("Provide --list-presets, --preset, or --config")
        return 2

    if args.format == "table":
        print(_format_table(result))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
