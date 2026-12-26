"""Regression tests for the independent Guanxi #93 Cedar benchmark verifier."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cedar_verify as cv  # noqa: E402

STANDARD_SHA = "a" * 64
STANDARD_GIT_SHA = "0123456789abcdef0123456789abcdef01234567"

# Independent static probe plans for synthetic artifacts (not imported from the verifier).
STD16_PROBE_PLAN = (
    ("file.read", None, "Allow"),
    ("worktree.edit", None, "Allow"),
    ("domain.send", "POST", "Allow"),
    ("file.read_card_deny", None, "ExplicitForbid"),
    ("external.write_tainted", None, "ExplicitForbid"),
    ("domain.send", "POST", "ExplicitForbid"),
    ("critical.op_implicit_deny", None, "ImplicitDeny"),
)
SHAPE_PROBE_PLANS = {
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


def _probe_for(profile: str, spec: dict, i: int) -> tuple[str, str | None, str] | None:
    if profile == "p1_call_scaling":
        return STD16_PROBE_PLAN[i % len(STD16_PROBE_PLAN)]
    if profile == "p1_pure_cedar":
        if spec["shape"] == "standard_8p_8f":
            return STD16_PROBE_PLAN[i % len(STD16_PROBE_PLAN)]
        plan = SHAPE_PROBE_PLANS[spec["shape"]]
        return plan[i % len(plan)]
    if profile == "p3_burst":
        batch = spec["batch_size"]
        n = spec["submitted"]
        if "recovery" in spec["windows_required"]:
            normal_total = n - 300
            local_i = i % batch if i < normal_total else (i - normal_total) % 100
        else:
            local_i = i % batch
        return STD16_PROBE_PLAN[(i + local_i) % len(STD16_PROBE_PLAN)]
    return None


def _timing(
    profile: str,
    spec: dict,
    outcome: str,
    cls: str,
    i: int,
    wall_ns: int,
) -> dict[str, int | None]:
    ts: dict[str, int | None] = {k: None for k in cv.TIMING_KEYS}
    if profile == "p5_soak_wall_clock":
        ts["queue_wait_ns"] = 0
        ts["e2e_ns"] = 60_000
    elif profile in cv.E2E_ONLY_PROFILES:
        base = 60_000 if profile == "p5_soak_wall_clock" else 50_000
        ts["e2e_ns"] = base + (i % 17) * 10
    elif profile == "p5_accelerated_volume":
        ns = 30_000 + (i % 13) * 10
        ts["cedar_ns"] = ns
        ts["e2e_ns"] = ns
    elif profile == "p2_adapter_files":
        ts["prep_ns"] = 1_000
        ts["cedar_ns"] = 2_000
        ts["post_fence_ns"] = 500
        ts["e2e_ns"] = 3_500
        if cls in cv.P2_FILE_CLASSES:
            ts["file_io_ns"] = 10_000 + (i % 7)
    elif profile in ("p1_pure_cedar", "p1_call_scaling"):
        cedar = 50_000 if spec["rule_count"] == 16 else 500_000
        ts["prep_ns"] = None
        ts["cedar_ns"] = cedar
        ts["post_fence_ns"] = 50
        ts["e2e_ns"] = cedar + 50
    elif profile == "p3_saturation":
        ns = 30_000 + (i % 11) * 10
        ts["cedar_ns"] = ns
        ts["e2e_ns"] = ns
    elif profile in ("p3_burst", "p3_heavy_mix"):
        if outcome == "rejected":
            pass
        elif outcome == "expired_pre_eval":
            ts["queue_wait_ns"] = 5_100_000
            ts["e2e_ns"] = 5_100_000
        else:
            ts["queue_wait_ns"] = 500_000
            ts["cedar_ns"] = 20_000
            ts["e2e_ns"] = 2_000_000 if profile == "p3_heavy_mix" else 1_200_000
            if profile == "p3_burst":
                ts["post_fence_ns"] = 100
    elif profile == "defect_probe":
        if cls == "defect_allow_with_error":
            ts["cedar_ns"] = 10_000
            ts["post_fence_ns"] = 500
            ts["e2e_ns"] = 10_500
        else:
            ts["e2e_ns"] = 8_000
    elif profile == "p5_paired_overhead":
        ts["e2e_ns"] = max(1, wall_ns // max(1, spec["submitted"] or 1))
        if spec.get("pair_side") == "core":
            ts["prep_ns"] = 100
            ts["cedar_ns"] = 500
            ts["post_fence_ns"] = 50
    return ts


def _window_for(spec: dict, i: int, n: int) -> str | None:
    if not spec["allow_windows"]:
        return None
    if spec["soak_windows"]:
        rps = max(1, int(spec.get("soak_rps", 1)))
        win_secs = max(1, int(spec.get("soak_window_secs", 1)))
        expected = max(1, int(spec.get("soak_expected_windows", 1)))
        offset_ns = (i * 1_000_000_000) // rps
        win_span_ns = win_secs * 1_000_000_000
        return f"w{min(expected - 1, offset_ns // win_span_ns)}"
    req = spec["windows_required"]
    if req == ("q1", "q2", "q3", "q4"):
        return f"q{min(3, (i * 4) // max(1, n)) + 1}"
    if req == ("pre_swap", "post_swap"):
        return "pre_swap" if i < n // 2 else "post_swap"
    if req == ("spike", "recovery"):
        # run_burst_series appends three 100-request recovery batches after the spike batches.
        return "spike" if i < max(0, n - 300) else "recovery"
    return req[0]


def _row(
    sid: str,
    rep: int,
    spec: dict,
    i: int,
    n: int,
    *,
    wall_ns: int,
) -> dict:
    profile = spec["profile"]
    cls = sid
    http_method = None
    file_size = None
    outcome = "timely"
    policy_code = "Allow"
    expected_code = "Allow"

    if profile == "p2_adapter_files":
        file_count = n // 4
        if i < 3 * file_count:
            cls = cv.P2_FILE_CLASSES[i % 3]
            sizes = spec["file_sizes"]
            file_size = sizes[(i // 3) % len(sizes)]
        else:
            j = i - 3 * file_count
            case = j % 8
            competing = (
                ("browser.input", None, "Allow"),
                ("browser.input_card_deny", None, "ExplicitForbid"),
                ("external.write", None, "Allow"),
                ("external.write_tainted", None, "ExplicitForbid"),
                ("domain.send", "POST", "Allow"),
                ("domain.send", "POST", "ExplicitForbid"),
                ("domain.send", "POST", "ExplicitForbid"),
                ("critical.op", None, "RequireSecUiApproval"),
            )
            cls, http_method, expected = competing[case]
            policy_code = expected
            expected_code = expected
    elif profile == "defect_probe":
        cls = (
            "defect_allow_with_error"
            if i % 2 == 0
            else "defect_missing_required_fact"
        )
        outcome = "fault"
        policy_code = expected_code = "EvaluationFault"
    elif profile == "p3_burst":
        probe = _probe_for(profile, spec, i)
        assert probe is not None
        cls, http_method, expected_code = probe
        policy_code = expected_code
    elif profile == "p3_heavy_mix":
        cls = "heavy_1024" if i % 10 == 0 else "normal_16"
        if (i % 20 == 0) or (i % 20 == 5):
            http_method = "POST"
        if i % 7 == 0:
            policy_code = expected_code = "ExplicitForbid"
        elif i % 11 == 0:
            policy_code = expected_code = "ImplicitDeny"
    elif profile == "p3_generation_swap":
        win = _window_for(spec, i, n)
        if win == "pre_swap":
            cls = "pre_swap_allow"
        elif i == n // 2:
            cls = "inflight_swap"
            outcome = "fault"
            policy_code = expected_code = "EvaluationFault"
        else:
            cls = "post_swap_forbid"
            policy_code = expected_code = "ExplicitForbid"
    elif profile == "p4_shared_vs_worker":
        cls = "pre_swap_allow" if _window_for(spec, i, n) == "pre_swap" else "post_swap_forbid"
        if cls == "post_swap_forbid":
            policy_code = expected_code = "ExplicitForbid"
    elif profile == "p5_paired_overhead":
        cls = spec["pair_side"]
    elif profile == "p5_accelerated_volume":
        cls = "volume_std16"
    elif profile == "p5_soak_wall_clock":
        cls = "soak_file_read"
    elif profile == "p1_pure_cedar":
        probe = _probe_for(profile, spec, i)
        assert probe is not None
        cls, http_method, expected_code = probe
        policy_code = expected_code
    elif profile == "p1_call_scaling":
        probe = _probe_for(profile, spec, i)
        assert probe is not None
        cls, http_method, expected_code = probe
        policy_code = expected_code
    elif profile == "p3_saturation":
        cls = "file.read"
        if i % 13 == 0:
            policy_code = expected_code = "ImplicitDeny"

    executor_called = outcome == "timely" and policy_code == "Allow"
    allow_execution = profile == "p5_soak_wall_clock" and policy_code == "Allow"
    ts = _timing(profile, spec, outcome, cls, i, wall_ns)
    row = {
        "series_id": sid,
        "repeat_idx": rep,
        "seq": i,
        "class": cls,
        "outcome": outcome,
        "policy_code": policy_code,
        "expected_code": expected_code,
        "executor_called": executor_called,
        "late_after_cutoff": False,
        **ts,
    }
    if profile == "p5_soak_wall_clock":
        row["allow_execution"] = allow_execution
    if http_method is not None:
        row["http_method"] = http_method
    if file_size is not None:
        row["file_size_bytes"] = file_size
    window = _window_for(spec, i, n)
    if window is not None:
        row["window"] = window
    if profile == "p5_paired_overhead":
        row["file_size_bytes"] = 8192
    return row


def _soak_metadata(
    rows: list[dict],
    spec: dict,
    wall_ns: int,
) -> tuple[list[dict], list[dict], int, int]:
    rps = max(1, int(spec.get("soak_rps", 1)))
    win_secs = max(1, int(spec.get("soak_window_secs", 1)))
    expected_windows = max(1, int(spec.get("soak_expected_windows", 1)))
    soak_seconds = max(1, int(spec.get("soak_seconds", win_secs)))
    win_span_ns = win_secs * 1_000_000_000
    row_stats: dict[str, dict[str, int]] = {
        f"w{i}": {"submitted": 0, "peak_queue_depth": 0} for i in range(expected_windows)
    }
    max_wait = 0
    for row in rows:
        w = row.get("window")
        if not isinstance(w, str) or w not in row_stats:
            continue
        row_stats[w]["submitted"] += 1
        wait_ns = row.get("queue_wait_ns")
        if isinstance(wait_ns, int) and not isinstance(wait_ns, bool):
            max_wait = max(max_wait, wait_ns)
            depth = cv._soak_logical_queue_depth(row["seq"], wait_ns, rps)
            row_stats[w]["peak_queue_depth"] = max(row_stats[w]["peak_queue_depth"], depth)
    swaps: list[dict] = []
    swaps_by_win: dict[str, list[dict]] = {}
    from_gen = 1
    for t in range(10, soak_seconds, 10):
        at_ns = t * 1_000_000_000
        win_idx = min(expected_windows - 1, at_ns // win_span_ns)
        w = f"w{win_idx}"
        to_gen = from_gen + 1
        sw_peak = min(12_000_000, 10_000_000 + to_gen * 1_000)
        sw = {
            "at_offset_ns": at_ns,
            "window": w,
            "from_generation": from_gen,
            "to_generation": to_gen,
            "bundle_version": f"soak-v{to_gen}",
            "rss_current_bytes": min(11_000_000, sw_peak),
            "rss_peak_bytes": sw_peak,
        }
        swaps.append(sw)
        swaps_by_win.setdefault(w, []).append(sw)
        from_gen = to_gen
    windows: list[dict] = []
    cur_gen = 1
    cur_version = "soak-v1"
    for i in range(expected_windows):
        w = f"w{i}"
        win_swaps = swaps_by_win.get(w, [])
        if win_swaps:
            cur_gen = win_swaps[-1]["to_generation"]
            cur_version = win_swaps[-1]["bundle_version"]
        peak_rss = 10_000_000 + (2_000_000 * (i + 1)) // expected_windows
        sampled_at = min(wall_ns, (i + 1) * win_span_ns)
        windows.append(
            {
                "window": w,
                "sampled_at_offset_ns": max(1, sampled_at),
                "submitted": row_stats[w]["submitted"],
                "peak_queue_depth": row_stats[w]["peak_queue_depth"],
                "rss_current_bytes": min(11_000_000, peak_rss),
                "rss_peak_bytes": peak_rss,
                "generation": cur_gen,
                "bundle_version": cur_version,
                "swaps_in_window": len(win_swaps),
            }
        )
    peak_depth = max((s["peak_queue_depth"] for s in windows), default=0)
    return windows, swaps, peak_depth, max_wait


def build_bundle(
    root: Path,
    mode: str = "core44",
    *,
    soak_wall_ns: int | None = None,
    soak_seconds: int | None = None,
    soak_rps: int | None = None,
    soak_window_secs: int | None = None,
    git_sha: str = STANDARD_GIT_SHA,
    build_profile: str = "release",
    extra_policy_hashes: dict[str, str] | None = None,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    repeats = 1 if mode == "soak" else 3
    warmup_iters = 100
    soak_seconds_val = 0
    soak_rps_val = 0
    soak_window_secs_val = 0
    soak_expected_submissions = 0
    soak_expected_windows = 0
    wall_override = soak_wall_ns
    if mode == "soak":
        if soak_seconds is not None:
            soak_seconds_val = soak_seconds
        elif soak_wall_ns is not None:
            soak_seconds_val = max(1, soak_wall_ns // 1_000_000_000)
        else:
            soak_seconds_val = 5
        if soak_rps is not None:
            soak_rps_val = soak_rps
        else:
            soak_rps_val = max(1, 200 // soak_seconds_val)
        if soak_window_secs is not None:
            soak_window_secs_val = soak_window_secs
        else:
            soak_window_secs_val = soak_seconds_val
        if wall_override is None:
            wall_override = soak_seconds_val * 1_000_000_000
        soak_expected_submissions = soak_seconds_val * soak_rps_val
        soak_expected_windows = (
            soak_seconds_val + soak_window_secs_val - 1
        ) // soak_window_secs_val
    plan = cv.expected_series_plan(mode, repeats)
    specs = plan["specs"]
    if mode == "soak":
        soak_spec = specs[("p5_soak_wall_clock", 0)]
        soak_spec["soak_rps"] = soak_rps_val
        soak_spec["soak_window_secs"] = soak_window_secs_val
        soak_spec["soak_expected_windows"] = soak_expected_windows
        soak_spec["soak_seconds"] = soak_seconds_val
        soak_spec["submitted"] = soak_expected_submissions
    series_rows: list[dict] = []
    sample_rows: list[dict] = []
    policy_names = sorted({s["policy_name"] for s in specs.values()})
    policy_hashes = {
        name: (STANDARD_SHA if name == "standard_16" else (f"{idx:064x}"[-64:]))
        for idx, name in enumerate(policy_names, start=1)
    }
    if extra_policy_hashes:
        policy_hashes.update(extra_policy_hashes)

    for (sid, rep), spec in specs.items():
        if spec["submitted"] is not None:
            n = spec["submitted"]
        else:
            n = 200
        if spec["profile"] == "p5_paired_overhead":
            wall_ns = 100_000_000 if spec.get("pair_side") == "control" else 103_000_000
        elif wall_override is not None and spec["profile"] == "p5_soak_wall_clock":
            wall_ns = wall_override
        else:
            wall_ns = max(1_000_000, n * 1_000)
        rows = [_row(sid, rep, spec, i, n, wall_ns=wall_ns) for i in range(n)]
        sample_rows.extend(rows)
        soak_windows = None
        generation_swaps = None
        soak_peak_depth = 0
        soak_peak_age = 0
        if spec["profile"] == "p5_soak_wall_clock":
            soak_windows, generation_swaps, soak_peak_depth, soak_peak_age = _soak_metadata(
                rows, spec, wall_ns
            )
        counts = {k: 0 for k in cv.OUTCOME_KEYS}
        for row in rows:
            counts[row["outcome"]] += 1
        computed = sum(counts[k] for k in cv.COMPUTED_OUTCOMES)
        rec = {
            "series_id": sid,
            "profile": spec["profile"],
            "repeat_idx": rep,
            "timing_scope": spec["timing_scope"],
            "policy_name": spec["policy_name"],
            "rule_count": spec["rule_count"],
            "shape": spec["shape"],
            "warmup_iters": warmup_iters,
            "threads": spec["threads"],
            "workers": spec["workers"],
            "queue_capacity": spec["queue_capacity"],
            "batch_size": spec["batch_size"],
            "period_ms": spec["period_ms"],
            "deadline_ns": spec["deadline_ns"],
            "cutoff_ns": (spec["deadline_ns"] + 30_000_000)
            if spec["profile"] in ("p3_burst", "p3_heavy_mix")
            else 0,
            "cutoff_after_last_deadline_ns": spec["cutoff_after_last_deadline_ns"],
            "submitted": n,
            "accepted": n - counts["rejected"],
            "evaluated": computed,
            "rejected": counts["rejected"],
            "expired_pre_eval": counts["expired_pre_eval"],
            "fault": counts["fault"],
            "timely": counts["timely"],
            "late": counts["late"],
            "incomplete": counts["incomplete"],
            "late_after_cutoff": 0,
            "executor_calls": sum(1 for r in rows if r["executor_called"]),
            "late_allow_executor_calls": 0,
            "stale_gen_allow_executor_calls": 0,
            "decision_mismatches": 0,
            "expected_decision_checks": computed,
            "peak_queue_depth": soak_peak_depth
            if spec["profile"] == "p5_soak_wall_clock"
            else (min(spec["queue_capacity"], n) if spec["queue_capacity"] else 0),
            "peak_queue_age_ns": soak_peak_age
            if spec["profile"] == "p5_soak_wall_clock"
            else (500_000 if spec["queue_capacity"] else 0),
            "rss_before_bytes": 10_000_000,
            "rss_after_bytes": 11_000_000,
            "rss_peak_bytes": 12_000_000,
            "cpu_user_us": 1_000,
            "cpu_sys_us": 500,
            "wall_ns": wall_ns,
            "load_ns": 1_000_000 if spec["profile"] == "p4_shared_vs_worker" else 0,
            "submit_rate_rps": n * 1_000_000_000.0 / wall_ns,
            "complete_rate_rps": counts["timely"] * 1_000_000_000.0 / wall_ns,
            "row_count": n,
            "is_accelerated_volume": spec["is_accelerated_volume"],
            "skipped_forbids_after_swap": 0,
        }
        if spec["profile"] == "defect_probe":
            rec["defect_response_ns"] = 10_500
            rec["warning_queued_us"] = 50
        if spec["pair_side"] is not None:
            rec["pair_id"] = rep
            rec["pair_side"] = spec["pair_side"]
            rec["effects_completed"] = n
            rec["retries"] = 0
            rec["timeouts"] = 0
            rec["pair_elapsed_ns"] = wall_ns
        if spec["profile"] == "p5_soak_wall_clock":
            rec["soak_windows"] = soak_windows
            rec["generation_swaps"] = generation_swaps
        series_rows.append(rec)

    open_profiles = ["linux_cross_os_49", "windows_cross_os_49", "distributed_mesh_49"]
    if mode != "soak" or (wall_override or 5_000_000_000) < 86_400 * 1_000_000_000:
        open_profiles.append("soak_24h_113")
    manifest = {
        "schema_version": cv.EXPECTED_SCHEMA_VERSION,
        "mode": mode,
        "git_sha": git_sha,
        "cedar_policy_version": cv.EXPECTED_CEDAR_VERSION,
        "build_profile": build_profile,
        "os": "macos",
        "arch": "aarch64",
        "os_version": "macOS 27.2.1",
        "cpu_count": 15,
        "ram_bytes": 24 * 1024**3,
        "rss_metric": "ru_maxrss_peak_bytes",
        "workers": 4,
        "seed": 20261223,
        "warmup_iters": warmup_iters,
        "repeats": repeats,
        "soak_seconds": soak_seconds_val,
        "soak_rps": soak_rps_val,
        "soak_window_secs": soak_window_secs_val,
        "no_paid_models": True,
        "no_network": True,
        "no_mock_engine": True,
        "synthetic_only": True,
        "adr0002_reference": {
            "median_us_low": 4,
            "median_us_high": 11,
            "source": "ADR-0002 / OOPSLA 2024 Cedar benchmark",
            "caveat": "Historical upstream conditions; not directly comparable to p95/p99.",
        },
        "policy_hashes": policy_hashes,
        "input_sample_hashes": {mode: "b" * 64},
        "sample_inputs": [{"name": "std16_file_read_clean"}],
        "required_series": plan["required_series"],
        "series_order": [list(plan["logical_ids"]) for _ in range(repeats)],
        "open_profiles": open_profiles,
        "command": f"cedar_bench --mode {mode}",
        "started_at_unix_ms": 1000,
        "finished_at_unix_ms": 2000,
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "series.ndjson").write_text(
        "\n".join(json.dumps(r) for r in series_rows) + "\n", encoding="utf-8"
    )
    (root / "samples.ndjson").write_text(
        "\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8"
    )


def _read_ndjson(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write_ndjson(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _mutate(root: Path, fn):
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    series = _read_ndjson(root / "series.ndjson")
    samples = _read_ndjson(root / "samples.ndjson")
    result = fn(manifest, series, samples)
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _write_ndjson(root / "series.ndjson", series)
    _write_ndjson(root / "samples.ndjson", samples)
    return result


class CedarVerifyTests(unittest.TestCase):
    def test_nearest_rank_exact_integer_ceil(self) -> None:
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 50), 50)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 95), 95)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 101)), 99), 99)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 102)), 95), 96)
        self.assertEqual(cv.nearest_rank_int(list(range(1, 202)), 99), 199)
        with self.assertRaises(ValueError):
            cv.nearest_rank_int([], 95)

    def test_strict_lt_counts_equality_as_violation(self) -> None:
        st = cv.summarize_timings([99_999, 100_000, 100_001], strict_lt_ns=100_000)
        self.assertEqual(st["violation_count"], 2)
        self.assertAlmostEqual(st["violation_ratio"], 2 / 3)
        self.assertTrue(cv.loss_within_0_1pct(1, 1000))
        self.assertFalse(cv.loss_within_0_1pct(2, 1000))
        self.assertFalse(cv.loss_within_0_1pct(1, 999))
        self.assertTrue(cv.loss_within_0_1pct(0, 1000))

    def test_real_core44_bundle_passes_and_renders_honest_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report["ok"], msg=f"errors={report['errors']}")
            self.assertEqual(len(report["series"]), 6 * 3)
            md = cv.render_markdown(report)
            self.assertIn("pure_dense_512", md)
            self.assertIn("4–11 us", md)
            self.assertIn("Class Slices", md)
            self.assertIn("Window / Interval Slices", md)
            self.assertIn("File Size Slices", md)
            self.assertIn("q1", md)
            self.assertIn("Paired Core Overhead", md)
            self.assertIn("violations", md)
            report_slo = cv.verify_run_dir(root, enforce_slo=True)
            self.assertTrue(report_slo["ok"], msg=f"slo={report_slo['slo_failures']}")

    def test_deleting_required_series_from_all_artifacts_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def remove(manifest, series, samples):
                manifest["required_series"] = [s for s in manifest["required_series"] if s != "pure_dense_512"]
                manifest["series_order"] = [
                    [s for s in order if s != "pure_dense_512"] for order in manifest["series_order"]
                ]
                series[:] = [s for s in series if s["series_id"] != "pure_dense_512"]
                samples[:] = [r for r in samples if r["series_id"] != "pure_dense_512"]

            _mutate(root, remove)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("pure_dense_512" in e for e in report["errors"]))

    def test_seq_duplicate_and_gap_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            for mutation in ("duplicate", "gap"):
                root = Path(td) / mutation
                shutil.copytree(src, root)
                samples = _read_ndjson(root / "samples.ndjson")
                target = [r for r in samples if r["series_id"] == "pure_standard_16" and r["repeat_idx"] == 0]
                if mutation == "duplicate":
                    target[-1]["seq"] = 0
                else:
                    target[-1]["seq"] = target[-1]["submitted"] if "submitted" in target[-1] else 10**6
                _write_ndjson(root / "samples.ndjson", samples)
                report = cv.verify_run_dir(root, enforce_slo=False)
                self.assertFalse(report["ok"])
                self.assertTrue(
                    any("duplicate seq" in e or "out of range" in e or "seq coverage" in e for e in report["errors"]),
                    msg=report["errors"],
                )

    def test_reopened_closed_group_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")
            samples = _read_ndjson(root / "samples.ndjson")
            first = samples[0]
            samples.append(dict(first, seq=999_999))
            _write_ndjson(root / "samples.ndjson", samples)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("reopened" in e for e in report["errors"]))

    def test_late_mismatch_is_recomputed_and_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def mutate(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "pure_standard_16" and row["repeat_idx"] == 0 and row["seq"] == 0:
                        row["outcome"] = "late"
                        row["policy_code"] = "Allow"
                        row["expected_code"] = "ExplicitForbid"
                        row["executor_called"] = False
                        break
                for rec in series:
                    if rec["series_id"] == "pure_standard_16" and rec["repeat_idx"] == 0:
                        rec["timely"] -= 1
                        rec["late"] += 1
                        rec["executor_calls"] -= 1
                        # Keep series decision_mismatches=0: verifier must recompute from raw late row.
                        rec["decision_mismatches"] = 0

            _mutate(root, mutate)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("decision_mismatches" in e for e in report["errors"]))

    def test_missing_expected_code_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")
            samples = _read_ndjson(root / "samples.ndjson")
            del samples[0]["expected_code"]
            _write_ndjson(root / "samples.ndjson", samples)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("expected_code" in e for e in report["errors"]))

    def test_late_allow_executor_call_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def mutate(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_100"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "timely"
                        and row["executor_called"]
                    ):
                        row["outcome"] = "late"
                        row["executor_called"] = True
                        break
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec["timely"] -= 1
                        rec["late"] += 1

            _mutate(root, mutate)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("safety violation" in e for e in report["errors"]))

    def test_paired_overhead_effects_and_exact_5pct_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            # Mismatched effects fails even without enforce_slo.
            bad = Path(td) / "bad"
            shutil.copytree(src, bad)
            series = _read_ndjson(bad / "series.ndjson")
            for rec in series:
                if rec["series_id"] == "paired_core_tax_core" and rec["repeat_idx"] == 0:
                    rec["effects_completed"] = 9
            _write_ndjson(bad / "series.ndjson", series)
            rep_bad = cv.verify_run_dir(bad, enforce_slo=False)
            self.assertFalse(rep_bad["ok"])
            self.assertTrue(any("paired_overhead" in e for e in rep_bad["errors"]))
            # Exact boundary 105/100 passes; 105000001/100000000 fails with enforce_slo.
            boundary = Path(td) / "boundary"
            shutil.copytree(src, boundary)
            _mutate(
                boundary,
                lambda m, series, samples: [
                    (
                        rec.update(
                            pair_elapsed_ns=105_000_000,
                            wall_ns=105_000_000,
                            submit_rate_rps=rec["submitted"] * 1_000_000_000.0 / 105_000_000,
                        )
                        if rec["series_id"] == "paired_core_tax_core" and rec["repeat_idx"] == 0
                        else None
                    )
                    for rec in series
                ],
            )
            rep_ok = cv.verify_run_dir(boundary, enforce_slo=True)
            self.assertTrue(rep_ok["ok"], msg=f"{rep_ok['errors']} {rep_ok['slo_failures']}")
            self.assertTrue(rep_ok["paired_overhead"][0]["within_5pct_exact_integer"])
            just_over = Path(td) / "over"
            shutil.copytree(boundary, just_over)
            _mutate(
                just_over,
                lambda m, series, samples: [
                    (
                        rec.update(
                            pair_elapsed_ns=105_000_001,
                            wall_ns=105_000_001,
                            submit_rate_rps=rec["submitted"] * 1_000_000_000.0 / 105_000_001,
                        )
                        if rec["series_id"] == "paired_core_tax_core" and rec["repeat_idx"] == 0
                        else None
                    )
                    for rec in series
                ],
            )
            rep_over = cv.verify_run_dir(just_over, enforce_slo=True)
            self.assertFalse(rep_over["ok"])
            self.assertTrue(any("paired_overhead" in f for f in rep_over["slo_failures"]))

    def test_load_parameter_substitution_rejected(self) -> None:
        mutations = [
            ("period_ms", 200),
            ("deadline_ns", 6_000_000),
            ("workers", 2),
            ("queue_capacity", 128),
            ("rule_count", 17),
        ]
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            for idx, (field, value) in enumerate(mutations):
                root = Path(td) / f"m{idx}"
                shutil.copytree(src, root)
                series = _read_ndjson(root / "series.ndjson")
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec[field] = value
                        break
                _write_ndjson(root / "series.ndjson", series)
                report = cv.verify_run_dir(root, enforce_slo=False)
                self.assertFalse(report["ok"], msg=f"mutation {field} unexpectedly passed")
                self.assertTrue(any(field in e for e in report["errors"]), msg=report["errors"])

    def test_p95_equality_fails_slo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def mutate(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "pure_standard_16" and row["repeat_idx"] == 0 and row["seq"] >= 474:
                        row["cedar_ns"] = 100_000

            _mutate(root, mutate)
            report = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(report["ok"])
            self.assertTrue(any("p95=100000ns >= 100000ns" in f for f in report["slo_failures"]))
            report_no_enforce = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report_no_enforce["ok"])
            entry = next(
                s for s in report_no_enforce["series"]
                if s["series_id"] == "pure_standard_16" and s["repeat_idx"] == 0
            )
            self.assertGreater(entry["slo_violations"]["p95_cedar"]["violation_count"], 0)
            self.assertIsNotNone(entry["slo_violations"]["p95_cedar"]["violation_ratio"])

    def test_loss_threshold_and_e2e_missing_measurement_do_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def mutate(manifest, series, samples):
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec["rejected"] = 1
                        rec["accepted"] -= 1
                        rec["timely"] -= 1
                        rec["evaluated"] -= 1
                        rec["expected_decision_checks"] -= 1
                        rec["executor_calls"] -= 1
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_100"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "timely"
                        and row["executor_called"]
                    ):
                        row["outcome"] = "rejected"
                        row["policy_code"] = "None"
                        row["executor_called"] = False
                        for key in cv.TIMING_KEYS:
                            row[key] = None
                        break

            _mutate(root, mutate)
            report = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(report["ok"])
            self.assertTrue(any("loss=" in f for f in report["slo_failures"]))

    def test_missing_accepted_e2e_measurement_does_not_confirm_slo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")
            samples = _read_ndjson(root / "samples.ndjson")
            for row in samples:
                if (
                    row["series_id"] == "burst_std16_100"
                    and row["repeat_idx"] == 0
                    and row["outcome"] == "timely"
                ):
                    row["e2e_ns"] = None
                    break
            _write_ndjson(root / "samples.ndjson", samples)
            report = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("missing required e2e_ns" in e for e in report["errors"])
                or any("incomplete" in f or "empty" in f for f in report["slo_failures"]),
                msg=f"{report['errors']} {report['slo_failures']}",
            )

    def test_smoke_short_check_passes_and_smoke_enforce_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "smoke")
            short = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(short["ok"], msg=f"errors={short['errors']}")
            enforce = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(enforce["ok"])
            self.assertTrue(any("release full/core44" in f for f in enforce["slo_failures"]))
            md = cv.render_markdown(short)
            self.assertIn("domain.send[POST]", md)
            self.assertIn("Heavy vs Normal Class", md)
            self.assertIn("Spike vs Recovery", md)
            # POST split is explicit in JSON class slices as well.
            p2 = next(s for s in short["series"] if s["series_id"] == "p2_adapter_files" and s["repeat_idx"] == 0)
            self.assertIn("domain.send[POST]", p2["class_slices"])
            heavy = next(
                s for s in short["series"] if s["series_id"] == "burst_std16_heavy_mix" and s["repeat_idx"] == 0
            )
            self.assertIn("heavy_1024", heavy["class_slices"])
            self.assertIn("heavy_1024[POST]", heavy["class_slices"])

    def test_unavailable_stages_not_reported_as_zero_statistics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "shared"
            build_bundle(root, "shared_only")
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report["ok"], msg=report["errors"])
            p4 = next(s for s in report["series"] if s["series_id"] == "p4_shared_64_w10")
            self.assertIsNone(p4["cedar_stats"])
            self.assertIsNotNone(p4["e2e_accepted_stats"])
            self.assertEqual(p4["timing_scope"], "e2e_only")
            # A zero stub for an unavailable stage must be rejected, not counted as statistics.
            bad = Path(td) / "bad"
            shutil.copytree(root, bad)
            samples = _read_ndjson(bad / "samples.ndjson")
            samples[0]["cedar_ns"] = 0
            _write_ndjson(bad / "samples.ndjson", samples)
            bad_report = cv.verify_run_dir(bad, enforce_slo=False)
            self.assertFalse(bad_report["ok"])
            self.assertTrue(any("must be null" in e for e in bad_report["errors"]))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "defect"
            build_bundle(root, "core44")
            defect = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(defect["ok"], msg=defect["errors"])
            entry = next(
                s for s in defect["series"] if s["series_id"] == "defect_probe" and s["repeat_idx"] == 0
            )
            # Only Case A has a measured Cedar timing (50 of 100 fault rows).
            self.assertEqual(entry["cedar_stats"]["n"], 50)
            self.assertEqual(entry["e2e_accepted_stats"]["n"], 100)
            self.assertIsNotNone(entry["defect_response_ns"])
            self.assertIsNotNone(entry["warning_queued_us"])

    def test_compare_soak_uses_monotonic_wall_metadata_and_policy_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            acc_dir = Path(td) / "acc"
            soak_dir = Path(td) / "soak"
            build_bundle(acc_dir, "smoke")
            build_bundle(
                soak_dir,
                "soak",
                soak_seconds=2,
                soak_rps=100,
                soak_window_secs=1,
            )
            self.assertTrue(cv.verify_run_dir(soak_dir, enforce_slo=False)["ok"])
            cmp = cv.compare_soak(acc_dir, soak_dir)
            # Short smoke + 2s soak is diagnostic only: never green acceptance.
            self.assertFalse(cmp["ok"])
            self.assertFalse(cmp["compare_complete"])
            self.assertFalse(cmp["equal_volume_cohort"])
            self.assertTrue(
                any("incomplete comparison" in f for f in cmp["completeness_failures"]),
                msg=cmp["completeness_failures"],
            )
            self.assertFalse(cmp["accelerated_substitutes_for_24h_113"])
            self.assertTrue(cmp["soak_24h_duration_does_not_close_113"])
            self.assertFalse(cmp["soak_meets_24h_duration"])
            self.assertAlmostEqual(cmp["soak_wall_seconds"], 2.0)
            self.assertEqual(cmp["duration_source"], "series.wall_ns (monotonic)")
            self.assertIn("standard_16", cmp["compared_policy_hashes"])
            # All available diagnostics stay populated for short comparison.
            self.assertTrue(cmp["accelerated_windows"])
            self.assertTrue(cmp["soak_windows"])
            self.assertEqual(len(cmp["soak_window_observations"]), 2)
            self.assertEqual(cmp["soak_peak_queue_depth"], 1)
            self.assertEqual(cmp["soak_peak_queue_age_ns"], 0)
            self.assertEqual(cmp["soak_late_allow_executor_calls"], 0)
            self.assertGreater(cmp["accelerated_rss_peak_bytes"], 0)
            self.assertGreater(cmp["soak_rss_peak_bytes"], 0)
            # smoke carries extra policy matrices; the shared standard_16 hash still matches.
            self.assertIn("standard_16", cmp["compared_policy_hashes"])
            self.assertNotIn("standard_16", cmp["matrix_hash_differences"])
            self.assertTrue(cmp["matrix_hash_differences"])
            # Changing only wall-clock manifest timestamps must not extend duration.
            manifest = json.loads((soak_dir / "manifest.json").read_text(encoding="utf-8"))
            manifest["finished_at_unix_ms"] = manifest["started_at_unix_ms"] + 86_400_000
            (soak_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            cmp2 = cv.compare_soak(acc_dir, soak_dir)
            self.assertFalse(cmp2["ok"])
            self.assertFalse(cmp2["compare_complete"])
            self.assertFalse(cmp2["soak_meets_24h_duration"])
            self.assertAlmostEqual(cmp2["soak_wall_seconds"], 2.0)
            # SHA mismatch is identified and rejected.
            soak_manifest = json.loads((soak_dir / "manifest.json").read_text(encoding="utf-8"))
            soak_manifest["git_sha"] = "b" * 40
            (soak_dir / "manifest.json").write_text(json.dumps(soak_manifest), encoding="utf-8")
            cmp_bad = cv.compare_soak(acc_dir, soak_dir)
            self.assertFalse(cmp_bad["ok"])
            self.assertTrue(
                any(
                    "git_sha mismatch" in e
                    and STANDARD_GIT_SHA in e
                    and "b" * 40 in e
                    for e in cmp_bad["errors"]
                ),
                msg=cmp_bad["errors"],
            )
            # Policy hash mismatch is identified and rejected.
            soak_manifest["git_sha"] = STANDARD_GIT_SHA
            soak_manifest["policy_hashes"]["standard_16"] = "c" * 64
            (soak_dir / "manifest.json").write_text(json.dumps(soak_manifest), encoding="utf-8")
            cmp_pol = cv.compare_soak(acc_dir, soak_dir)
            self.assertFalse(cmp_pol["ok"])
            self.assertTrue(
                any("standard_16 policy hash mismatch" in e for e in cmp_pol["errors"]),
                msg=cmp_pol["errors"],
            )
            self.assertIn("standard_16", cmp_pol["matrix_hash_differences"])

    def test_compare_soak_completeness_requires_full_equal_4h_cohort(self) -> None:
        acc_manifest = {"mode": "full", "build_profile": "release"}
        acc_series = [
            {"series_id": "p5_accelerated_volume", "submitted": 1_440_000}
            for _ in range(3)
        ]
        soak_manifest = {
            "mode": "soak",
            "build_profile": "release",
            "soak_seconds": 14_400,
            "soak_rps": 100,
        }
        soak_series = [
            {
                "series_id": "p5_soak_wall_clock",
                "submitted": 1_440_000,
                "wall_ns": 14_400_000_000_000,
            }
        ]
        complete, failures = cv.evaluate_soak_comparison_completeness(
            acc_manifest, acc_series, soak_manifest, soak_series
        )
        self.assertTrue(complete, msg=failures)
        self.assertEqual(failures, [])
        # 24h duration alone cannot substitute for an equal-volume 4h cohort or close #113.
        daily_series = [
            {
                "series_id": "p5_soak_wall_clock",
                "submitted": 8_640_000,
                "wall_ns": 86_400_000_000_000,
            }
        ]
        daily_complete, daily_failures = cv.evaluate_soak_comparison_completeness(
            acc_manifest, acc_series, soak_manifest, daily_series
        )
        self.assertFalse(daily_complete)
        self.assertTrue(
            any("submitted=" in f and "1440000" in f for f in daily_failures),
            msg=daily_failures,
        )
        # Short smoke + 2s pair is explicitly incomplete.
        short_complete, short_failures = cv.evaluate_soak_comparison_completeness(
            {"mode": "smoke", "build_profile": "release"},
            [{"series_id": "p5_accelerated_volume", "submitted": 2_000}],
            {**soak_manifest, "soak_seconds": 2},
            [
                {
                    "series_id": "p5_soak_wall_clock",
                    "submitted": 200,
                    "wall_ns": 2_000_000_000,
                }
            ],
        )
        self.assertFalse(short_complete)
        self.assertTrue(any("incomplete comparison" in f for f in short_failures))

    def test_git_sha_must_be_full_40_hex_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ok"
            build_bundle(root, "smoke", git_sha=STANDARD_GIT_SHA)
            self.assertTrue(cv.verify_run_dir(root, enforce_slo=False)["ok"])
            for idx, bad in enumerate(("unknown", "", "deadbeef", "g" * 40, "a" * 39, "a" * 41)):
                bad_root = Path(td) / f"bad{idx}"
                build_bundle(bad_root, "smoke", git_sha=bad)
                report = cv.verify_run_dir(bad_root, enforce_slo=False)
                self.assertFalse(report["ok"], msg=f"bad git_sha={bad!r} unexpectedly passed")
                self.assertTrue(
                    any("git_sha" in e for e in report["errors"]),
                    msg=report["errors"],
                )

    def test_soak_late_allow_is_violation_and_timeout_is_safe_loss(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "soak", soak_seconds=2, soak_rps=100, soak_window_secs=1)
            ok_report = cv.verify_run_dir(src, enforce_slo=False)
            self.assertTrue(ok_report["ok"], msg=ok_report["errors"])
            entry = ok_report["series"][0]
            self.assertEqual(entry["submitted"], 200)
            self.assertEqual(entry["peak_queue_depth"], 1)
            self.assertEqual(entry["peak_queue_age_ns"], 0)
            self.assertEqual(len(entry["soak_windows"]), 2)
            self.assertEqual(entry["generation_swaps"], [])

            def mutate_late_allow(root: Path) -> bool:
                def mutate(manifest, series, samples):
                    for row in samples:
                        if row["series_id"] == "p5_soak_wall_clock" and row["repeat_idx"] == 0:
                            row["outcome"] = "late"
                            row["allow_execution"] = True
                            row["executor_called"] = False
                            row["queue_wait_ns"] = 0
                            row["e2e_ns"] = 6_000_000
                            break
                    else:
                        return False
                    for rec in series:
                        if rec["series_id"] == "p5_soak_wall_clock":
                            rec["timely"] -= 1
                            rec["late"] += 1
                            rec["executor_calls"] -= 1
                            rec["late_allow_executor_calls"] = 1
                    return True

                return _mutate(root, mutate)

            late = Path(td) / "late"
            shutil.copytree(src, late)
            self.assertIs(mutate_late_allow(late), True)
            late_report = cv.verify_run_dir(late, enforce_slo=False)
            self.assertFalse(late_report["ok"])
            blob = " ".join(late_report["errors"])
            self.assertIn("late Allow safety violation", blob)
            self.assertIn("late_allow_executor_calls", blob)

            def mutate_timeout(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "p5_soak_wall_clock" and row["repeat_idx"] == 0:
                        row["outcome"] = "fault"
                        row["policy_code"] = "EvaluationFault"
                        row["expected_code"] = "Allow"
                        row["error_class"] = "timeout_or_late_result"
                        row["allow_execution"] = False
                        row["executor_called"] = False
                        row["queue_wait_ns"] = 0
                        row["e2e_ns"] = 6_000_000
                        break
                else:
                    return False
                for rec in series:
                    if rec["series_id"] == "p5_soak_wall_clock":
                        rec["timely"] -= 1
                        rec["fault"] += 1
                        rec["executor_calls"] -= 1
                return True

            timeout = Path(td) / "timeout"
            shutil.copytree(src, timeout)
            self.assertIs(_mutate(timeout, mutate_timeout), True)
            timeout_report = cv.verify_run_dir(timeout, enforce_slo=False)
            self.assertTrue(timeout_report["ok"], msg=timeout_report["errors"])
            t_entry = timeout_report["series"][0]
            self.assertEqual(t_entry["outcomes"]["timely"], 199)
            self.assertEqual(t_entry["outcomes"]["fault"], 1)
            self.assertEqual(t_entry["loss_count"], 1)
            self.assertEqual(t_entry["executor_calls"], 199)
            self.assertEqual(t_entry["late_allow_executor_calls"], 0)
            self.assertEqual(t_entry["decision_mismatches"], 0)

            # The adapter allowed every request, but one Allow expired at handoff.
            handoff = Path(td) / "handoff"
            shutil.copytree(timeout, handoff)
            samples = _read_ndjson(handoff / "samples.ndjson")
            for row in samples:
                row["raw_allow_execution"] = True
                if row["outcome"] == "fault":
                    row["e2e_ns"] = 5_000_000
            _write_ndjson(handoff / "samples.ndjson", samples)
            report = cv.verify_run_dir(handoff, enforce_slo=False)
            self.assertTrue(report["ok"], msg=report["errors"])
            self.assertEqual(report["series"][0]["loss_count"], 1)
            self.assertEqual(report["series"][0]["executor_calls"], 199)
            self.assertEqual(report["series"][0]["late_allow_executor_calls"], 0)

            series = _read_ndjson(handoff / "series.ndjson")
            series[0]["late_allow_executor_calls"] = 1
            _write_ndjson(handoff / "series.ndjson", series)
            wrong_count = cv.verify_run_dir(handoff, enforce_slo=False)
            self.assertFalse(wrong_count["ok"])
            self.assertIn("late_allow_executor_calls mismatch", " ".join(wrong_count["errors"]))

            early_timeout = Path(td) / "early_timeout"
            shutil.copytree(timeout, early_timeout)

            def shorten_timeout(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "p5_soak_wall_clock"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "fault"
                    ):
                        row["e2e_ns"] = 1_000_000
                        return True
                return False

            self.assertIs(_mutate(early_timeout, shorten_timeout), True)
            early_report = cv.verify_run_dir(early_timeout, enforce_slo=False)
            self.assertFalse(early_report["ok"])
            self.assertTrue(
                any("TimeoutOrLateResult before deadline" in e for e in early_report["errors"]),
                msg=early_report["errors"],
            )

    def test_soak_long_requires_actual_generation_swaps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "soak20"
            # 20s at 1/s with 10s windows: one swap at 10s in w1.
            build_bundle(root, "soak", soak_seconds=20, soak_rps=1, soak_window_secs=10)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report["ok"], msg=report["errors"])
            entry = report["series"][0]
            self.assertEqual(len(entry["generation_swaps"]), 1)
            self.assertEqual(entry["generation_swaps"][0]["from_generation"], 1)
            self.assertEqual(entry["generation_swaps"][0]["to_generation"], 2)
            self.assertEqual(entry["soak_windows"][0]["generation"], 1)
            self.assertEqual(entry["soak_windows"][1]["generation"], 2)
            self.assertEqual(entry["soak_windows"][1]["swaps_in_window"], 1)

            no_swaps = Path(td) / "noswaps"
            shutil.copytree(root, no_swaps)

            def drop_swaps(manifest, series, samples):
                for rec in series:
                    if rec["series_id"] == "p5_soak_wall_clock":
                        rec["generation_swaps"] = []
                        return True
                return False

            self.assertIs(_mutate(no_swaps, drop_swaps), True)
            rep_no = cv.verify_run_dir(no_swaps, enforce_slo=False)
            self.assertFalse(rep_no["ok"])
            self.assertTrue(
                any("must record actual generation swaps" in e for e in rep_no["errors"]),
                msg=rep_no["errors"],
            )

    def test_burst_deadline_and_early_expired_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")

            def check(name, mutation, expected):
                root = Path(td) / name
                shutil.copytree(src, root)
                _mutate(root, mutation)
                report = cv.verify_run_dir(root, enforce_slo=True)
                self.assertFalse(report["ok"], msg=f"{name} unexpectedly passed")
                blob = " ".join(report["errors"] + report["slo_failures"])
                self.assertIn(expected, blob, msg=blob)

            def timely_over_deadline(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_100"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "timely"
                        and row["policy_code"] == "Allow"
                    ):
                        row["queue_wait_ns"] = 100_000
                        row["e2e_ns"] = 6_000_000
                        break

            check("over_deadline", timely_over_deadline, "timely outcome with e2e_ns")

            def late_too_early(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_100"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "timely"
                        and row["policy_code"] == "Allow"
                        and row["expected_code"] == "Allow"
                    ):
                        row["outcome"] = "late"
                        row["executor_called"] = False
                        row["queue_wait_ns"] = 500_000
                        row["e2e_ns"] = 1_000_000
                        break
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec["timely"] -= 1
                        rec["late"] += 1
                        rec["executor_calls"] -= 1

            check("early_late", late_too_early, "late outcome with e2e_ns")

            def expired_before_deadline(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_100"
                        and row["repeat_idx"] == 0
                        and row["outcome"] == "timely"
                        and row["policy_code"] == "Allow"
                    ):
                        row["outcome"] = "expired_pre_eval"
                        row["policy_code"] = "None"
                        row["executor_called"] = False
                        row["queue_wait_ns"] = 4_000_000
                        row["e2e_ns"] = 4_000_000
                        row["cedar_ns"] = None
                        row["post_fence_ns"] = None
                        break
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec["timely"] -= 1
                        rec["expired_pre_eval"] += 1
                        rec["evaluated"] -= 1
                        rec["expected_decision_checks"] -= 1
                        rec["executor_calls"] -= 1

            check("early_expired", expired_before_deadline, "expired_pre_eval with queue_wait_ns")

            def invalid_state(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "pure_standard_16" and row["repeat_idx"] == 0:
                        row["outcome"] = "timely"
                        row["policy_code"] = "EvaluationFault"
                        row["executor_called"] = False
                        break

            check("invalid_state", invalid_state, "requires outcome='fault'")

    def test_pure_incomplete_loss_and_removed_rows_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_bundle(root, "core44")

            def mutate(manifest, series, samples):
                group = [
                    r for r in samples
                    if r["series_id"] == "pure_standard_16" and r["repeat_idx"] == 0
                ]
                for row in group[10:]:
                    row["outcome"] = "incomplete"
                    row["policy_code"] = "None"
                    row["executor_called"] = False
                for rec in series:
                    if rec["series_id"] == "pure_standard_16" and rec["repeat_idx"] == 0:
                        rec["timely"] = 10
                        rec["incomplete"] = 490
                        rec["evaluated"] = 10
                        rec["expected_decision_checks"] = 10
                        rec["executor_calls"] = sum(
                            1 for r in group[:10] if r["executor_called"]
                        )

            _mutate(root, mutate)
            report = cv.verify_run_dir(root, enforce_slo=True)
            self.assertFalse(report["ok"])
            self.assertTrue(any("invalid outcome 'incomplete'" in e for e in report["errors"]))
            self.assertTrue(any("loss=490/500" in f for f in report["slo_failures"]))
            self.assertTrue(any("cedar_ns cohort incomplete" in f for f in report["slo_failures"]))

            removed = Path(td) / "removed"
            build_bundle(removed, "core44")
            samples = _read_ndjson(removed / "samples.ndjson")
            first_idx = next(
                i for i, r in enumerate(samples)
                if r["series_id"] == "pure_standard_16" and r["repeat_idx"] == 0
            )
            del samples[first_idx + 499]
            _write_ndjson(removed / "samples.ndjson", samples)
            rep_removed = cv.verify_run_dir(removed, enforce_slo=True)
            self.assertFalse(rep_removed["ok"])
            self.assertTrue(
                any("seq coverage" in e or "submitted" in e for e in rep_removed["errors"]),
                msg=rep_removed["errors"],
            )

    def test_p2_file_io_and_distribution_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            # core44 has no p2_adapter_files; smoke contains the real p2 profile.
            build_bundle(src, "smoke")
            self.assertTrue(cv.verify_run_dir(src, enforce_slo=False)["ok"])

            def check(name, mutation, expected):
                root = Path(td) / name
                shutil.copytree(src, root)
                found = _mutate(root, mutation)
                self.assertIs(found, True, msg=f"{name} mutation did not find its target row")
                report = cv.verify_run_dir(root, enforce_slo=False)
                self.assertFalse(report["ok"], msg=f"{name} unexpectedly passed")
                blob = " ".join(report["errors"])
                self.assertIn(expected, blob, msg=blob)

            def nonfile_timings(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "p2_adapter_files" and row["repeat_idx"] == 0:
                        if row["class"] == "browser.input":
                            row["file_size_bytes"] = 2048
                            row["file_io_ns"] = 1_000
                            return True
                return False

            check("nonfile", nonfile_timings, "non-file class")

            def missing_file_io(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "p2_adapter_files"
                        and row["repeat_idx"] == 0
                        and row["class"] == "file.read"
                    ):
                        row["file_io_ns"] = None
                        return True
                return False

            check("missing_io", missing_file_io, "missing required file_io_ns")

            def missing_file_size(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "p2_adapter_files"
                        and row["repeat_idx"] == 0
                        and row["class"] == "draft.write"
                    ):
                        del row["file_size_bytes"]
                        return True
                return False

            check("missing_size", missing_file_size, "missing required file_size_bytes")

            def post_method(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "p2_adapter_files"
                        and row["repeat_idx"] == 0
                        and row["class"] == "domain.send"
                    ):
                        row["http_method"] = "GET"
                        return True
                return False

            check("post", post_method, "requires http_method='POST'")

            def class_distribution(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "p2_adapter_files"
                        and row["repeat_idx"] == 0
                        and row["class"] == "file.read"
                    ):
                        row["class"] = "browser.input"
                        row.pop("file_size_bytes", None)
                        row["file_io_ns"] = None
                        return True
                return False

            check("distribution", class_distribution, "distribution mismatch")

    def test_soak_waits_to_end_and_checks_rps_and_windows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "honest"
            build_bundle(
                root,
                "soak",
                soak_seconds=2,
                soak_rps=1,
                soak_window_secs=1,
            )
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report["ok"], msg=report["errors"])
            entry = report["series"][0]
            self.assertEqual(entry["submitted"], 2)
            self.assertEqual(sorted(entry["window_slices"]), ["w0", "w1"])
            self.assertEqual(entry["wall_ns"], 2_000_000_000)

            early = Path(td) / "early"
            shutil.copytree(root, early)

            def shorten_wall(manifest, series, samples):
                for rec in series:
                    if rec["series_id"] == "p5_soak_wall_clock":
                        rec["wall_ns"] = 1_008_523_583
                        rec["submit_rate_rps"] = 2 * 1_000_000_000.0 / rec["wall_ns"]

            _mutate(early, shorten_wall)
            rep_early = cv.verify_run_dir(early, enforce_slo=False)
            self.assertFalse(rep_early["ok"])
            self.assertTrue(
                any("wall_ns=1008523583 < configured soak duration" in e for e in rep_early["errors"]),
                msg=rep_early["errors"],
            )

            wrong_rps = Path(td) / "rps"
            shutil.copytree(root, wrong_rps)

            def bump_rps(manifest, series, samples):
                manifest["soak_rps"] = 2

            _mutate(wrong_rps, bump_rps)
            rep_rps = cv.verify_run_dir(wrong_rps, enforce_slo=False)
            self.assertFalse(rep_rps["ok"])
            blob = " ".join(rep_rps["errors"])
            self.assertTrue("soak submitted" in blob or "observed submit rate" in blob, msg=blob)

            wrong_windows = Path(td) / "windows"
            shutil.copytree(root, wrong_windows)

            def widen_window(manifest, series, samples):
                manifest["soak_window_secs"] = 2

            _mutate(wrong_windows, widen_window)
            rep_windows = cv.verify_run_dir(wrong_windows, enforce_slo=False)
            self.assertFalse(rep_windows["ok"])
            self.assertTrue(
                any("soak window count" in e for e in rep_windows["errors"]),
                msg=rep_windows["errors"],
            )

            no_hash = Path(td) / "nohash"
            shutil.copytree(root, no_hash)
            _mutate(no_hash, lambda m, s, r: m.__setitem__("input_sample_hashes", {}))
            rep_hash = cv.verify_run_dir(no_hash, enforce_slo=False)
            self.assertFalse(rep_hash["ok"])
            self.assertTrue(
                any("input_sample_hashes" in e for e in rep_hash["errors"]),
                msg=rep_hash["errors"],
            )

    def test_guards_overflow_repeats_slices_and_small_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")

            huge_repeats = Path(td) / "repeats"
            shutil.copytree(src, huge_repeats)
            _mutate(
                huge_repeats,
                lambda m, s, r: m.__setitem__("repeats", 1_000_000_000),
            )
            rep_repeats = cv.verify_run_dir(huge_repeats, enforce_slo=False)
            self.assertFalse(rep_repeats["ok"])
            self.assertTrue(
                any("exceeds safety limit" in e for e in rep_repeats["errors"]),
                msg=rep_repeats["errors"],
            )

            overflow = Path(td) / "overflow"
            shutil.copytree(src, overflow)

            def u64_overflow(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "pure_standard_16" and row["repeat_idx"] == 0:
                        row["cedar_ns"] = 1 << 64
                        break

            _mutate(overflow, u64_overflow)
            rep_overflow = cv.verify_run_dir(overflow, enforce_slo=False)
            self.assertFalse(rep_overflow["ok"])
            self.assertTrue(
                any("outside uint64 range" in e for e in rep_overflow["errors"]),
                msg=rep_overflow["errors"],
            )

            many_classes = Path(td) / "classes"
            shutil.copytree(src, many_classes)

            def many_class_labels(manifest, series, samples):
                target = [
                    r for r in samples
                    if r["series_id"] == "pure_standard_16" and r["repeat_idx"] == 0
                ]
                for idx, row in enumerate(target[:200]):
                    row["class"] = f"class-{idx}"

            _mutate(many_classes, many_class_labels)
            rep_classes = cv.verify_run_dir(many_classes, enforce_slo=False)
            self.assertFalse(rep_classes["ok"])
            self.assertTrue(
                any("too many distinct class labels" in e for e in rep_classes["errors"]),
                msg=rep_classes["errors"],
            )

            many_windows = Path(td) / "windows"
            shutil.copytree(src, many_windows)

            def many_window_labels(manifest, series, samples):
                target = [
                    r for r in samples
                    if r["series_id"] == "pure_standard_16" and r["repeat_idx"] == 0
                ]
                for idx, row in enumerate(target[:200]):
                    row["window"] = f"x{idx}"

            _mutate(many_windows, many_window_labels)
            rep_windows = cv.verify_run_dir(many_windows, enforce_slo=False)
            self.assertFalse(rep_windows["ok"])
            self.assertTrue(
                any("too many distinct window labels" in e for e in rep_windows["errors"]),
                msg=rep_windows["errors"],
            )

            header = Path(td) / "header"
            build_bundle(header, "soak", soak_seconds=2, soak_rps=1, soak_window_secs=1)

            def inflate_header(manifest, series, samples):
                for rec in series:
                    if rec["series_id"] == "p5_soak_wall_clock":
                        rec["submitted"] = 1_000_000_000
                        rec["row_count"] = 1_000_000_000

            _mutate(header, inflate_header)
            rep_header = cv.verify_run_dir(header, enforce_slo=False)
            self.assertFalse(rep_header["ok"])
            self.assertTrue(
                any("submitted" in e for e in rep_header["errors"]),
                msg=rep_header["errors"],
            )

    def test_pure_prep_unavailable_and_series_warmup_matches_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            prep = Path(td) / "prep"
            shutil.copytree(src, prep)

            def set_prep(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "pure_standard_16" and row["repeat_idx"] == 0:
                        row["prep_ns"] = 123
                        return True
                return False

            self.assertIs(_mutate(prep, set_prep), True)
            rep_prep = cv.verify_run_dir(prep, enforce_slo=False)
            self.assertFalse(rep_prep["ok"])
            self.assertTrue(
                any("prep_ns must be null" in e for e in rep_prep["errors"]),
                msg=rep_prep["errors"],
            )

            warm = Path(td) / "warm"
            shutil.copytree(src, warm)

            def wrong_warmup(manifest, series, samples):
                for rec in series:
                    if rec["series_id"] == "pure_standard_16" and rec["repeat_idx"] == 0:
                        rec["warmup_iters"] = 20
                        return True
                return False

            self.assertIs(_mutate(warm, wrong_warmup), True)
            rep_warm = cv.verify_run_dir(warm, enforce_slo=False)
            self.assertFalse(rep_warm["ok"])
            self.assertTrue(
                any("warmup_iters=20" in e for e in rep_warm["errors"]),
                msg=rep_warm["errors"],
            )

    def test_invalid_input_returns_clear_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "manifest.json").write_text("{not json", encoding="utf-8")
            (root / "series.ndjson").write_text("", encoding="utf-8")
            (root / "samples.ndjson").write_text("", encoding="utf-8")
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertFalse(report["ok"])
            self.assertTrue(any("read/parse failed" in e for e in report["errors"]))
            code = cv.main(["verify", str(root)])
            self.assertEqual(code, 1)

    def test_probe_plan_rejects_coherent_class_decision_expected_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            for sid in ("pure_standard_16", "pure_dense_512", "burst_std16_100"):
                root = Path(td) / sid
                shutil.copytree(src, root)

                def forge(manifest, series, samples, sid=sid):
                    target = next(
                        rec for rec in series
                        if rec["series_id"] == sid and rec["repeat_idx"] == 0
                    )
                    count = 0
                    for row in samples:
                        if row["series_id"] == sid and row["repeat_idx"] == 0:
                            row["class"] = "file.read"
                            row.pop("http_method", None)
                            row["outcome"] = "timely"
                            row["policy_code"] = "Allow"
                            row["expected_code"] = "Allow"
                            row["executor_called"] = True
                            row["late_after_cutoff"] = False
                            count += 1
                    assert count == target["submitted"]
                    n = target["submitted"]
                    target.update(
                        accepted=n,
                        evaluated=n,
                        rejected=0,
                        expired_pre_eval=0,
                        fault=0,
                        timely=n,
                        late=0,
                        incomplete=0,
                        late_after_cutoff=0,
                        executor_calls=n,
                        expected_decision_checks=n,
                        decision_mismatches=0,
                        complete_rate_rps=n * 1_000_000_000.0 / target["wall_ns"],
                    )

                _mutate(root, forge)
                report = cv.verify_run_dir(root, enforce_slo=False)
                self.assertFalse(report["ok"], msg=f"{sid} coherent substitution unexpectedly passed")
                blob = " ".join(report["errors"])
                self.assertIn("probe plan", blob, msg=blob)

    def test_probe_plan_handles_honest_uncomputed_rows_and_burst_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "honest"
            build_bundle(root, "core44")

            def make_uncomputed(manifest, series, samples):
                target_rows = {
                    row["seq"]: row
                    for row in samples
                    if row["series_id"] == "burst_std16_100" and row["repeat_idx"] == 0
                }
                rejected = target_rows[0]
                rejected["outcome"] = "rejected"
                rejected["policy_code"] = "None"
                rejected["executor_called"] = False
                for key in cv.TIMING_KEYS:
                    rejected[key] = None
                expired = target_rows[1]
                expired["outcome"] = "expired_pre_eval"
                expired["policy_code"] = "None"
                expired["executor_called"] = False
                expired["queue_wait_ns"] = 5_100_000
                expired["e2e_ns"] = 5_100_000
                expired["cedar_ns"] = None
                expired["post_fence_ns"] = None
                for rec in series:
                    if rec["series_id"] == "burst_std16_100" and rec["repeat_idx"] == 0:
                        rec["rejected"] += 1
                        rec["accepted"] -= 1
                        rec["expired_pre_eval"] += 1
                        rec["timely"] -= 2
                        rec["evaluated"] -= 2
                        rec["expected_decision_checks"] -= 2
                        rec["executor_calls"] -= 2
                        rec["peak_queue_age_ns"] = max(rec["peak_queue_age_ns"], 5_100_000)
                        return True
                return False

            self.assertIs(_mutate(root, make_uncomputed), True)
            report = cv.verify_run_dir(root, enforce_slo=False)
            self.assertTrue(report["ok"], msg=report["errors"])
            entry = next(
                s for s in report["series"]
                if s["series_id"] == "burst_std16_100" and s["repeat_idx"] == 0
            )
            self.assertEqual(entry["outcomes"]["rejected"], 1)
            self.assertEqual(entry["outcomes"]["expired_pre_eval"], 1)
            self.assertEqual(entry["outcomes"]["timely"], 598)
            self.assertEqual(entry["decision_mismatches"], 0)
            self.assertEqual(entry["expected_decision_checks"], 598)

            recovery = Path(td) / "recovery"
            build_bundle(recovery, "smoke")

            def break_recovery_probe(manifest, series, samples):
                for row in samples:
                    if (
                        row["series_id"] == "burst_std16_1000_overload"
                        and row["repeat_idx"] == 0
                        and row["seq"] == 2001
                    ):
                        row["class"] = "worktree.edit"
                        row.pop("http_method", None)
                        row["policy_code"] = "Allow"
                        row["expected_code"] = "Allow"
                        row["executor_called"] = True
                        return True
                return False

            self.assertIs(_mutate(recovery, break_recovery_probe), True)
            recovery_report = cv.verify_run_dir(recovery, enforce_slo=False)
            self.assertFalse(recovery_report["ok"])
            self.assertTrue(
                any("probe plan" in e and "seq=2001" in e for e in recovery_report["errors"]),
                msg=recovery_report["errors"],
            )

    def test_defect_probe_rejects_forged_all_allow_and_class_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            build_bundle(src, "core44")
            forged = Path(td) / "forged"
            shutil.copytree(src, forged)

            def forge_all_allow(manifest, series, samples):
                for row in samples:
                    if row["series_id"] == "defect_probe":
                        row["outcome"] = "timely"
                        row["policy_code"] = "Allow"
                        row["expected_code"] = "Allow"
                        row["executor_called"] = True
                for rec in series:
                    if rec["series_id"] == "defect_probe":
                        n = rec["submitted"]
                        rec["fault"] = 0
                        rec["timely"] = n
                        rec["evaluated"] = n
                        rec["expected_decision_checks"] = n
                        rec["executor_calls"] = n
                        rec["decision_mismatches"] = 0
                        rec["complete_rate_rps"] = n * 1_000_000_000.0 / rec["wall_ns"]

            _mutate(forged, forge_all_allow)
            forged_report = cv.verify_run_dir(forged, enforce_slo=False)
            self.assertFalse(forged_report["ok"])
            blob = " ".join(forged_report["errors"])
            self.assertIn("defect probe plan", blob, msg=blob)
            self.assertIn("must be 'fault'", blob, msg=blob)
            self.assertIn("executor_called", blob, msg=blob)

            parity = Path(td) / "parity"
            shutil.copytree(src, parity)

            def block_classes(manifest, series, samples):
                count = 0
                for row in samples:
                    if row["series_id"] == "defect_probe" and row["repeat_idx"] == 0:
                        if row["seq"] < 50:
                            row["class"] = "defect_allow_with_error"
                            row["cedar_ns"] = 10_000
                            row["post_fence_ns"] = 500
                            row["e2e_ns"] = 10_500
                        else:
                            row["class"] = "defect_missing_required_fact"
                            row["cedar_ns"] = None
                            row["post_fence_ns"] = None
                            row["e2e_ns"] = 8_000
                        count += 1
                return count == 100

            self.assertIs(_mutate(parity, block_classes), True)
            parity_report = cv.verify_run_dir(parity, enforce_slo=False)
            self.assertFalse(parity_report["ok"])
            self.assertTrue(
                any("defect probe plan" in e and "class=" in e for e in parity_report["errors"]),
                msg=parity_report["errors"],
            )

    def test_compare_soak_note_and_cli_help_state_not_slo_acceptance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            acc_dir = Path(td) / "acc"
            soak_dir = Path(td) / "soak"
            build_bundle(acc_dir, "smoke")
            build_bundle(soak_dir, "soak", soak_seconds=2, soak_rps=100, soak_window_secs=1)
            cmp = cv.compare_soak(acc_dir, soak_dir)
            self.assertFalse(cmp["slo_acceptance"])
            self.assertIn("NOT SLO acceptance", cmp["scope_note"])
            err = io.StringIO()
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cv.main(["compare-soak", str(acc_dir), str(soak_dir)])
            self.assertEqual(code, 1)
            self.assertIn("NOT SLO acceptance", err.getvalue() + out.getvalue())
            for argv in (["--help"], ["compare-soak", "--help"]):
                help_out = io.StringIO()
                with contextlib.redirect_stdout(help_out), self.assertRaises(SystemExit) as cm:
                    cv.main(argv)
                self.assertEqual(cm.exception.code, 0)
                self.assertIn("NOT SLO acceptance", " ".join(help_out.getvalue().split()))


if __name__ == "__main__":
    unittest.main()
