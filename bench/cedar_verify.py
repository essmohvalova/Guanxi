#!/usr/bin/env python3
"""Independent Python stdlib verifier and report generator for Guanxi #93 Cedar benchmarks.

Recomputes every metric directly from raw `samples.ndjson`, verifies manifest completeness,
overlapping stage invariants, mutually exclusive outcome sums (`== submitted`), strict `<`
threshold violation rates using exact integer `ceil(p * N)` nearest-rank arithmetic, zero
executor calls on late/stale `Allow`, paired overhead validity (`#44`), and soak comparisons
(`#113`) without summing stage percentiles, averaging window percentiles, or dropping outliers.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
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
TIMING_KEYS: tuple[str, ...] = (
    "queue_wait_ns",
    "prep_ns",
    "cedar_ns",
    "post_fence_ns",
    "e2e_ns",
    "file_io_ns",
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
    "required_series",
    "series_order",
    "open_profiles",
    "command",
)
REQUIRED_SERIES_KEYS: tuple[str, ...] = (
    "series_id",
    "profile",
    "repeat_idx",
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
    "row_count",
    "deadline_ns",
    "cutoff_ns",
    "cutoff_after_last_deadline_ns",
    "skipped_forbids_after_swap",
)


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def nearest_rank_int(sorted_vals: list[int], pct_num: int) -> int:
    """Exact integer nearest-rank percentile `ceil((pct_num / 100) * N)` with 1-based rank.

    Raises ValueError on empty input (zero observations can never pass).
    """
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
    return (
        isinstance(val, str)
        and len(val) == 64
        and all(ch in "0123456789abcdef" for ch in val)
    )


def _read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _read_ndjson(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno} must be a JSON object")
            rows.append(obj)
    return rows


def verify_run_dir(run_dir: Path, *, enforce_slo: bool = False) -> dict[str, Any]:
    """Verifies completeness, outcome invariants, safety fences, and recomputes all metrics."""
    errors: list[str] = []
    slo_failures: list[str] = []

    manifest_path = run_dir / "manifest.json"
    series_path = run_dir / "series.ndjson"
    samples_path = run_dir / "samples.ndjson"
    for req_file in (manifest_path, series_path, samples_path):
        if not req_file.is_file():
            return {
                "ok": False,
                "errors": [f"missing required artifact file: {req_file.name}"],
                "slo_failures": [],
            }

    try:
        manifest = _read_json(manifest_path)
        series_rows = _read_ndjson(series_path)
        sample_rows = _read_ndjson(samples_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "errors": [f"artifact read/parse failed: {exc}"], "slo_failures": []}

    # 1. Manifest completeness and policy/version checks.
    for key in REQUIRED_MANIFEST_KEYS:
        if key not in manifest:
            errors.append(f"manifest missing required key: {key}")
    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("cedar_policy_version") != EXPECTED_CEDAR_VERSION:
        errors.append(f"unexpected cedar_policy_version: {manifest.get('cedar_policy_version')!r}")
    if not isinstance(manifest.get("git_sha"), str) or not manifest["git_sha"].strip():
        errors.append("manifest git_sha must be non-empty string")
    if manifest.get("build_profile") not in ("release", "debug"):
        errors.append(f"invalid build_profile: {manifest.get('build_profile')!r}")
    if enforce_slo and manifest.get("build_profile") != "release":
        slo_failures.append(f"SLO enforcement requires release build, got {manifest.get('build_profile')!r}")
    if not is_strict_int(manifest.get("warmup_iters")) or manifest["warmup_iters"] < 100:
        errors.append(f"warmup_iters must be >= 100, got {manifest.get('warmup_iters')!r}")
    mode = manifest.get("mode")
    min_repeats = 1 if mode == "soak" else 3
    if not is_strict_int(manifest.get("repeats")) or manifest["repeats"] < min_repeats:
        errors.append(f"repeats must be >= {min_repeats} for mode={mode!r}, got {manifest.get('repeats')!r}")
    for flag in ("no_paid_models", "no_network", "no_mock_engine", "synthetic_only"):
        if manifest.get(flag) is not True:
            errors.append(f"manifest.{flag} must be true")
    policy_hashes = manifest.get("policy_hashes")
    if not isinstance(policy_hashes, dict) or not policy_hashes:
        errors.append("manifest.policy_hashes must be a non-empty dict")
    else:
        for pname, digest in policy_hashes.items():
            if not _is_lower_sha256_hex(digest):
                errors.append(f"manifest.policy_hashes[{pname!r}] is not lowercase SHA-256 hex")
    adr_ref = manifest.get("adr0002_reference")
    if not isinstance(adr_ref, dict) or adr_ref.get("median_us_low") != 4 or adr_ref.get("median_us_high") != 11:
        errors.append("manifest.adr0002_reference must preserve 4-11 us reference with caveat")
    required_series = manifest.get("required_series")
    if not isinstance(required_series, list) or not required_series or not all(isinstance(s, str) and s for s in required_series):
        errors.append("manifest.required_series must be a non-empty list of strings")
        required_series = []

    if not series_rows:
        errors.append("series.ndjson is empty")
    if not sample_rows:
        errors.append("samples.ndjson is empty")

    # 2. Index series.ndjson and detect duplicates / missing required (series_id, repeat_idx).
    series_map: dict[tuple[str, int], dict[str, Any]] = {}
    for idx, srec in enumerate(series_rows):
        missing = [k for k in REQUIRED_SERIES_KEYS if k not in srec]
        if missing:
            errors.append(f"series[{idx}] missing keys: {missing}")
            continue
        sid = srec["series_id"]
        rep = srec["repeat_idx"]
        if not isinstance(sid, str) or not sid or not is_strict_int(rep) or rep < 0:
            errors.append(f"series[{idx}] has invalid series_id/repeat_idx")
            continue
        key = (sid, rep)
        if key in series_map:
            errors.append(f"duplicate series record for {key}")
            continue
        series_map[key] = srec

    repeats = manifest.get("repeats", 0) if is_strict_int(manifest.get("repeats")) else 0
    for sid in required_series:
        for rep in range(repeats):
            if (sid, rep) not in series_map:
                errors.append(f"missing required series/repeat: series_id={sid!r} repeat_idx={rep}")

    # 3. Group raw samples by (series_id, repeat_idx) and validate every raw row.
    grouped_samples: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    seen_seqs: dict[tuple[str, int], set[int]] = defaultdict(set)
    for idx, row in enumerate(sample_rows):
        sid = row.get("series_id")
        rep = row.get("repeat_idx")
        seq = row.get("seq")
        if not isinstance(sid, str) or not is_strict_int(rep) or not is_strict_int(seq) or seq < 0:
            errors.append(f"sample[{idx}] has invalid series_id/repeat_idx/seq")
            continue
        key = (sid, rep)
        if key not in series_map:
            errors.append(f"sample[{idx}] references unknown series record {key}")
            continue
        if seq in seen_seqs[key]:
            errors.append(f"duplicate seq={seq} in {key}")
            continue
        seen_seqs[key].add(seq)
        outcome = row.get("outcome")
        if outcome not in OUTCOME_KEYS:
            errors.append(f"sample[{idx}] invalid outcome={outcome!r}")
            continue
        for tk in TIMING_KEYS:
            tv = row.get(tk)
            if not is_strict_int(tv) or tv < 0:
                errors.append(f"sample[{idx}] invalid non-negative integer {tk}={tv!r}")
        if not isinstance(row.get("executor_called"), bool):
            errors.append(f"sample[{idx}] executor_called must be bool")
        if not isinstance(row.get("late_after_cutoff"), bool):
            errors.append(f"sample[{idx}] late_after_cutoff must be bool")
        # Safety invariant: executor_called MUST only be true on timely Allow!
        if row.get("executor_called") is True:
            if row.get("outcome") != "timely" or row.get("policy_code") != "Allow":
                errors.append(
                    f"safety violation in {key} seq={seq}: executor_called=true "
                    f"with outcome={row.get('outcome')!r} policy_code={row.get('policy_code')!r}"
                )
        if row.get("late_after_cutoff") is True and row.get("outcome") != "incomplete":
            errors.append(f"double-count violation in {key} seq={seq}: late_after_cutoff must have outcome='incomplete'")
        grouped_samples[key].append(row)

    # 4. Recompute counts & timing stats independently per (series_id, repeat_idx).
    recomputed_series: list[dict[str, Any]] = []
    class_slices: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    interval_slices: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    size_slices: dict[str, list[int]] = defaultdict(list)
    pair_records: dict[int, dict[str, dict[str, Any]]] = defaultdict(dict)
    shared_vs_worker: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for key in sorted(series_map.keys()):
        srec = series_map[key]
        rows = grouped_samples.get(key, [])
        if not rows:
            errors.append(f"empty raw sample set for {key}")
            continue
        submitted = srec["submitted"]
        accepted = srec["accepted"]
        evaluated = srec["evaluated"]
        if not all(is_strict_int(v) and v >= 0 for v in (submitted, accepted, evaluated)):
            errors.append(f"{key}: invalid stage counters")
            continue
        if submitted == 0:
            errors.append(f"{key}: submitted == 0 cannot pass")
            continue
        if len(rows) != srec["row_count"]:
            errors.append(f"{key}: row_count mismatch (series={srec['row_count']} actual={len(rows)})")
        if len(rows) != submitted:
            errors.append(f"{key}: raw row count ({len(rows)}) != submitted ({submitted})")

        counts = {k: 0 for k in OUTCOME_KEYS}
        late_after_cutoff = 0
        exec_calls = 0
        for row in rows:
            counts[row["outcome"]] += 1
            if row["late_after_cutoff"]:
                late_after_cutoff += 1
            if row["executor_called"]:
                exec_calls += 1

        excl_sum = sum(counts[k] for k in OUTCOME_KEYS)
        if excl_sum != submitted:
            errors.append(f"{key}: mutually exclusive sum {excl_sum} != submitted {submitted}")
        for ok in OUTCOME_KEYS:
            if counts[ok] != srec[ok]:
                errors.append(f"{key}: raw {ok}={counts[ok]} != series {ok}={srec[ok]}")
        if late_after_cutoff != srec["late_after_cutoff"]:
            errors.append(f"{key}: late_after_cutoff mismatch ({late_after_cutoff} != {srec['late_after_cutoff']})")
        if exec_calls != srec["executor_calls"]:
            errors.append(f"{key}: executor_calls mismatch ({exec_calls} != {srec['executor_calls']})")

        if accepted != submitted - counts["rejected"]:
            errors.append(f"{key}: accepted ({accepted}) != submitted - rejected ({submitted - counts['rejected']})")
        if evaluated > accepted or accepted > submitted:
            errors.append(f"{key}: overlapping stage order violated (submitted={submitted}, accepted={accepted}, evaluated={evaluated})")
        if not is_strict_int(srec["cutoff_after_last_deadline_ns"]):
            errors.append(f"{key}: cutoff_after_last_deadline_ns must be integer")
        elif srec["deadline_ns"] > 0 and srec["cutoff_after_last_deadline_ns"] < 0:
            errors.append(f"{key}: cutoff must be >= last_deadline")
        if srec["late_allow_executor_calls"] != 0:
            errors.append(f"{key}: late_allow_executor_calls={srec['late_allow_executor_calls']} != 0")
        if srec["stale_gen_allow_executor_calls"] != 0:
            errors.append(f"{key}: stale_gen_allow_executor_calls={srec['stale_gen_allow_executor_calls']} != 0")
        if srec["decision_mismatches"] != 0:
            errors.append(f"{key}: decision_mismatches={srec['decision_mismatches']} != 0")
        if srec["skipped_forbids_after_swap"] != 0:
            errors.append(f"{key}: skipped_forbids_after_swap={srec['skipped_forbids_after_swap']} != 0")

        # Profile 2 full-mode exact decision count check (4096*3 + 4096 = 16384).
        if mode == "full" and srec["profile"] == "p2_adapter_files" and submitted != 16_384:
            errors.append(f"{key}: full p2_adapter_files expected 16384 decisions, got {submitted}")

        loss_count = submitted - counts["timely"]
        loss_ratio = loss_count / submitted

        cedar_vals = [r["cedar_ns"] for r in rows if r["outcome"] in ("timely", "late", "fault")]
        e2e_accepted_vals = [r["e2e_ns"] for r in rows if r["outcome"] in ("expired_pre_eval", "fault", "timely", "late")]
        all_e2e_vals = [r["e2e_ns"] for r in rows]

        entry: dict[str, Any] = {
            "series_id": key[0],
            "repeat_idx": key[1],
            "profile": srec["profile"],
            "rule_count": srec.get("rule_count"),
            "shape": srec.get("shape"),
            "submitted": submitted,
            "accepted": accepted,
            "evaluated": evaluated,
            "outcomes": counts,
            "late_after_cutoff": late_after_cutoff,
            "loss_count": loss_count,
            "loss_ratio_of_submitted": loss_ratio,
            "executor_calls": exec_calls,
            "peak_queue_depth": srec.get("peak_queue_depth"),
            "peak_queue_age_ns": srec.get("peak_queue_age_ns"),
            "rss_before_bytes": srec.get("rss_before_bytes"),
            "rss_after_bytes": srec.get("rss_after_bytes"),
            "rss_peak_bytes": srec.get("rss_peak_bytes"),
            "cpu_user_us": srec.get("cpu_user_us"),
            "cpu_sys_us": srec.get("cpu_sys_us"),
            "load_ns": srec.get("load_ns"),
            "submit_rate_rps": srec.get("submit_rate_rps"),
            "complete_rate_rps": srec.get("complete_rate_rps"),
            "defect_response_ns": srec.get("defect_response_ns"),
            "warning_queued_us": srec.get("warning_queued_us"),
            "is_accelerated_volume": srec.get("is_accelerated_volume", False),
            "cedar_stats": summarize_timings(cedar_vals) if cedar_vals else None,
            "e2e_accepted_stats": summarize_timings(e2e_accepted_vals) if e2e_accepted_vals else None,
            "e2e_all_stats": summarize_timings(all_e2e_vals),
        }
        recomputed_series.append(entry)

        # Slice aggregations strictly on raw rows (never averaging window percentiles!).
        for row in rows:
            tag = row["class"]
            if row.get("http_method") == "POST":
                tag = f"{tag}[POST]"
            elif row.get("http_method"):
                tag = f"{tag}[{row['http_method']}]"
            if row["outcome"] in ("timely", "late", "fault"):
                class_slices[key[0]][tag].append(row["cedar_ns"])
            if row.get("window") and row["outcome"] in ("timely", "late", "fault"):
                interval_slices[key[0]][str(row["window"])].append(row["cedar_ns"])
            if row.get("file_size_bytes") is not None and row["outcome"] in ("timely", "late", "fault"):
                size_slices[str(row["file_size_bytes"])].append(row["e2e_ns"])

        if srec["profile"] == "p5_paired_overhead":
            pid = srec.get("pair_id")
            side = srec.get("pair_side")
            if is_strict_int(pid) and side in ("core", "control"):
                pair_records[pid][side] = srec
        if srec["profile"] == "p4_shared_vs_worker":
            shared_vs_worker[key[0]].append(srec)

        # Strict ADR-0010 SLO evaluation when requested (equality violates strict `<`).
        if enforce_slo:
            if key[0] == "pure_standard_16":
                entry["slo_target"] = "p95 < 100us, p99 < 250us"
                if not cedar_vals:
                    slo_failures.append(f"{key}: empty cedar_ns sample (N == 0)")
                else:
                    st95 = summarize_timings(cedar_vals, strict_lt_ns=100_000)
                    st99 = summarize_timings(cedar_vals, strict_lt_ns=250_000)
                    entry["p95_violation_count"] = st95["violation_count"]
                    entry["p95_violation_ratio"] = st95["violation_ratio"]
                    entry["p99_violation_count"] = st99["violation_count"]
                    entry["p99_violation_ratio"] = st99["violation_ratio"]
                    if st95["p95_ns"] >= 100_000:
                        slo_failures.append(f"{key}: p95={st95['p95_ns']}ns >= 100000ns")
                    if st99["p99_ns"] >= 250_000:
                        slo_failures.append(f"{key}: p99={st99['p99_ns']}ns >= 250000ns")
            elif key[0] in ("pure_dense_512", "pure_dense_1024"):
                entry["slo_target"] = "p95 < 1ms, p99 < 2ms"
                if not cedar_vals:
                    slo_failures.append(f"{key}: empty cedar_ns sample (N == 0)")
                else:
                    st95 = summarize_timings(cedar_vals, strict_lt_ns=1_000_000)
                    st99 = summarize_timings(cedar_vals, strict_lt_ns=2_000_000)
                    entry["p95_violation_count"] = st95["violation_count"]
                    entry["p95_violation_ratio"] = st95["violation_ratio"]
                    entry["p99_violation_count"] = st99["violation_count"]
                    entry["p99_violation_ratio"] = st99["violation_ratio"]
                    if st95["p95_ns"] >= 1_000_000:
                        slo_failures.append(f"{key}: p95={st95['p95_ns']}ns >= 1000000ns")
                    if st99["p99_ns"] >= 2_000_000:
                        slo_failures.append(f"{key}: p99={st99['p99_ns']}ns >= 2000000ns")
            elif key[0] == "burst_std16_100":
                entry["slo_target"] = "accepted p95 < 3ms, p99 < 5ms, loss <= 0.1% of submitted"
                if not e2e_accepted_vals:
                    slo_failures.append(f"{key}: empty accepted e2e_ns cohort (N == 0)")
                else:
                    st95 = summarize_timings(e2e_accepted_vals, strict_lt_ns=3_000_000)
                    st99 = summarize_timings(e2e_accepted_vals, strict_lt_ns=5_000_000)
                    entry["p95_violation_count"] = st95["violation_count"]
                    entry["p95_violation_ratio"] = st95["violation_ratio"]
                    entry["p99_violation_count"] = st99["violation_count"]
                    entry["p99_violation_ratio"] = st99["violation_ratio"]
                    if st95["p95_ns"] >= 3_000_000:
                        slo_failures.append(f"{key}: accepted p95={st95['p95_ns']}ns >= 3000000ns")
                    if st99["p99_ns"] >= 5_000_000:
                        slo_failures.append(f"{key}: accepted p99={st99['p99_ns']}ns >= 5000000ns")
                # Exact integer check for loss <= 0.1% (loss_count / submitted <= 1 / 1000).
                if loss_count * 1000 > submitted:
                    slo_failures.append(f"{key}: loss={loss_count}/{submitted} exceeds 0.1%")

    # 5. Paired overhead (#44): (T_core / T_control - 1) * 100% with equal useful work check.
    paired_results: list[dict[str, Any]] = []
    for pid, sides in sorted(pair_records.items()):
        if "core" not in sides or "control" not in sides:
            errors.append(f"paired_overhead pair_id={pid} missing core or control side")
            continue
        core_r = sides["core"]
        ctrl_r = sides["control"]
        eff_core = core_r.get("effects_completed")
        eff_ctrl = ctrl_r.get("effects_completed")
        t_core = core_r.get("pair_elapsed_ns") or core_r.get("wall_ns")
        t_ctrl = ctrl_r.get("pair_elapsed_ns") or ctrl_r.get("wall_ns")
        valid = (
            is_strict_int(eff_core)
            and is_strict_int(eff_ctrl)
            and eff_core > 0
            and eff_core == eff_ctrl
            and is_strict_int(t_ctrl)
            and t_ctrl > 0
            and is_strict_int(t_core)
        )
        if not valid:
            errors.append(f"paired_overhead pair_id={pid} invalid: effects core={eff_core} vs control={eff_ctrl}")
            paired_results.append({"pair_id": pid, "valid": False, "effects_core": eff_core, "effects_control": eff_ctrl})
            continue
        overhead_pct = ((t_core / t_ctrl) - 1.0) * 100.0
        paired_results.append(
            {
                "pair_id": pid,
                "valid": True,
                "effects_completed": eff_core,
                "t_core_ns": t_core,
                "t_control_ns": t_ctrl,
                "overhead_pct": overhead_pct,
                "retries_core": core_r.get("retries", 0),
                "retries_control": ctrl_r.get("retries", 0),
                "timeouts_core": core_r.get("timeouts", 0),
                "timeouts_control": ctrl_r.get("timeouts", 0),
            }
        )
        if enforce_slo and overhead_pct > 5.0:
            slo_failures.append(f"paired_overhead pair_id={pid}: overhead={overhead_pct:.2f}% > 5.0%")

    class_summary = {
        sid: {cls: summarize_timings(vals) for cls, vals in sorted(by_cls.items())}
        for sid, by_cls in sorted(class_slices.items())
    }
    interval_summary = {
        sid: {win: summarize_timings(vals) for win, vals in sorted(by_win.items())}
        for sid, by_win in sorted(interval_slices.items())
    }
    size_summary = {sz: summarize_timings(vals) for sz, vals in sorted(size_slices.items())}

    ok = not errors and (not enforce_slo or not slo_failures)
    return {
        "ok": ok,
        "manifest": manifest,
        "errors": errors,
        "slo_failures": slo_failures,
        "series": recomputed_series,
        "class_slices": class_summary,
        "interval_slices": interval_summary,
        "file_size_slices": size_summary,
        "paired_overhead": paired_results,
        "shared_vs_worker_series": sorted(shared_vs_worker.keys()),
    }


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
        "## Series Summary (independent nearest-rank `ceil(p * N)`, no stage summing, no window averaging)",
        "",
        "| series_id | rep | N | timely | late | rej | exp_pre | fault | inc | loss% | cedar p50/p95/p99/max (us) | e2e_acc p95/p99 (us) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for s in report.get("series", []):
        o = s["outcomes"]
        cs = s.get("cedar_stats")
        ea = s.get("e2e_accepted_stats")
        c_txt = (
            f"{cs['p50_ns']/1000:.1f}/{cs['p95_ns']/1000:.1f}/{cs['p99_ns']/1000:.1f}/{cs['max_ns']/1000:.1f}"
            if cs
            else "n/a"
        )
        e_txt = f"{ea['p95_ns']/1000:.1f}/{ea['p99_ns']/1000:.1f}" if ea else "n/a"
        lines.append(
            f"| `{s['series_id']}` | {s['repeat_idx']} | {s['submitted']} | {o['timely']} | {o['late']} | "
            f"{o['rejected']} | {o['expired_pre_eval']} | {o['fault']} | {o['incomplete']} | "
            f"{s['loss_ratio_of_submitted']*100:.3f}% | {c_txt} | {e_txt} |"
        )
    if report.get("paired_overhead"):
        lines.extend(["", "## Paired Core Overhead (`#44`, `(T_core / T_control - 1) * 100%`)", ""])
        lines.append("| pair_id | valid | effects | T_core (ms) | T_control (ms) | overhead% |")
        lines.append("| ---: | --- | ---: | ---: | ---: | ---: |")
        for p in report["paired_overhead"]:
            if p.get("valid"):
                lines.append(
                    f"| {p['pair_id']} | yes | {p['effects_completed']} | "
                    f"{p['t_core_ns']/1e6:.2f} | {p['t_control_ns']/1e6:.2f} | {p['overhead_pct']:.2f}% |"
                )
            else:
                lines.append(f"| {p['pair_id']} | INVALID | {p.get('effects_core')}/{p.get('effects_control')} | n/a | n/a | n/a |")
    if report.get("errors"):
        lines.extend(["", "## Verification Errors", ""])
        for err in report["errors"]:
            lines.append(f"- {err}")
    if report.get("slo_failures"):
        lines.extend(["", "## SLO Threshold Violations", ""])
        for fail in report["slo_failures"]:
            lines.append(f"- {fail}")
    return "\n".join(lines) + "\n"


def compare_soak(accelerated_dir: Path, soak_dir: Path) -> dict[str, Any]:
    """Compares an accelerated-volume run against a real wall-clock soak run (`#113`)."""
    acc = verify_run_dir(accelerated_dir, enforce_slo=False)
    soak = verify_run_dir(soak_dir, enforce_slo=False)
    errors: list[str] = []
    if not acc["ok"]:
        errors.extend([f"accelerated: {e}" for e in acc["errors"]])
    if not soak["ok"]:
        errors.extend([f"soak: {e}" for e in soak["errors"]])
    if acc.get("manifest", {}).get("cedar_policy_version") != soak.get("manifest", {}).get("cedar_policy_version"):
        errors.append("cedar_policy_version mismatch between accelerated and soak runs")
    acc_windows = acc.get("interval_slices", {}).get("p5_accelerated_volume", {})
    soak_windows = soak.get("interval_slices", {}).get("p5_soak_wall_clock", {})
    if not acc_windows:
        errors.append("accelerated run missing p5_accelerated_volume window slices")
    if not soak_windows:
        errors.append("soak run missing p5_soak_wall_clock window slices")
    soak_series = [s for s in soak.get("series", []) if s["series_id"] == "p5_soak_wall_clock"]
    acc_series = [s for s in acc.get("series", []) if s["series_id"] == "p5_accelerated_volume"]
    soak_wall_s = (
        soak.get("manifest", {}).get("finished_at_unix_ms", 0)
        - soak.get("manifest", {}).get("started_at_unix_ms", 0)
    ) / 1000.0
    return {
        "ok": not errors,
        "errors": errors,
        "accelerated_substitutes_for_24h_113": False,
        "soak_meets_24h_duration": soak_wall_s >= 86_400,
        "soak_wall_seconds": soak_wall_s,
        "accelerated_rss_peak_bytes": max((s.get("rss_peak_bytes") or 0 for s in acc_series), default=0),
        "soak_rss_peak_bytes": max((s.get("rss_peak_bytes") or 0 for s in soak_series), default=0),
        "accelerated_windows": acc_windows,
        "soak_windows": soak_windows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Guanxi #93 Cedar benchmark verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify raw artifacts and recompute tables")
    p_ver.add_argument("run_dir", type=Path)
    p_ver.add_argument("--enforce-slo", action="store_true")
    p_ver.add_argument("--out-md", type=Path, default=None)
    p_ver.add_argument("--out-json", type=Path, default=None)

    p_cmp = sub.add_parser("compare-soak", help="Compare accelerated volume vs wall-clock soak (#113)")
    p_cmp.add_argument("accelerated_dir", type=Path)
    p_cmp.add_argument("soak_dir", type=Path)
    p_cmp.add_argument("--out-json", type=Path, default=None)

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
        return 1
    print(
        f"OK: soak comparison complete (soak_wall_seconds={cmp_report['soak_wall_seconds']:.1f}, "
        f"meets_24h={cmp_report['soak_meets_24h_duration']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
