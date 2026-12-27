#!/usr/bin/env python3
"""Lossless per-series timing distributions for Guanxi #93 and #110."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby
import json
import lzma
from pathlib import Path
import re
import sys


SCHEMA = "guanxi.cedar-timepack.v1"
FILES = {"manifest.json", "samples.ndjson", "series.ndjson", "summary.json"}
OUTCOMES = ("rejected", "expired_pre_eval", "fault", "timely", "late", "incomplete")
COMPUTED = {"timely", "late", "fault"}
TIMINGS = ("e2e_ns", "cedar_ns", "queue_wait_ns", "prep_ns", "post_fence_ns", "file_io_ns")
METRICS = {
    "e2e_ns": "e2e_accepted_stats",
    "cedar_ns": "cedar_stats",
    "queue_wait_ns": "queue_wait_stats",
    "prep_ns": "prep_stats",
    "post_fence_ns": "post_fence_stats",
    "file_io_ns": "file_io_stats",
    "warning_queued_us": "warning_queued_stats",
}
LIMITS = {
    "pure_standard_16": ("cedar", 100_000, 250_000),
    "pure_dense_512": ("cedar", 1_000_000, 2_000_000),
    "pure_dense_1024": ("cedar", 1_000_000, 2_000_000),
    "burst_std16_100": ("e2e", 3_000_000, 5_000_000),
}
PAIR = ("paired_core_tax_core", "paired_core_tax_control")
SOAK = "p5_soak_wall_clock"
LATE_COUNTS = ("late_executor_calls", "late_allow_executor_calls", "raw_late_allow_execution")
COUNTERS = ("submitted", "accepted", "evaluated", "executor_calls", "late_after_cutoff",
            "decision_mismatches", "expected_decision_checks", "legitimate_denies",
            "timeout_or_late_result", *LATE_COUNTS)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def natural(value):
    return type(value) is int and value >= 0


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def statistics(bins, unit="ns"):
    """Nearest ranks over sorted [time, multiplicity] bins, without expansion."""
    n = 0
    last = -1
    for value, count in bins:
        require(natural(value) and value > last and natural(count) and count, "invalid histogram")
        n += count
        last = value
    require(n > 0, "empty histogram")
    result = {"n": n, f"max_{unit}": last}
    ranks = iter((50, 95, 99))
    pct = next(ranks)
    seen = 0
    for value, count in bins:
        seen += count
        while seen * 100 >= pct * n:
            result[f"p{pct}_{unit}"] = value
            pct = next(ranks, None)
            if pct is None:
                return result


def violations(count, n):
    return {"n": n, "violation_count": count, "violation_ratio": count / n}


def thresholds(entry, histograms):
    sid = entry["series_id"]
    entry["slo_violations"] = checks = {}
    if sid not in LIMITS:
        return
    metric, *limits = LIMITS[sid]
    field = metric + "_ns"
    stats = entry[METRICS[field]]
    passed = True
    for pct, limit in zip(("p95", "p99"), limits):
        count = sum(weight for value, weight in histograms[field] if value >= limit)
        checks[f"{pct}_{metric}"] = {"threshold_strict_lt_ns": limit, **violations(count, stats["n"])}
        entry[f"{pct}_violation_count"] = count
        entry[f"{pct}_violation_ratio"] = count / stats["n"]
        passed &= stats[f"{pct}_ns"] < limit
    loss, submitted = entry["loss_count"], entry["submitted"]
    checks["loss"] = {**violations(loss, submitted), "limit": "<=1/1000 of submitted",
                      "passed": loss * 1000 <= submitted}
    entry["slo_passed"] = passed and checks["loss"]["passed"]


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.-]+", value), "invalid identifier")
    return value


def key(row):
    require(natural(row["repeat_idx"]), "invalid repeat_idx")
    return identifier(row["series_id"]), row["repeat_idx"]


def plan(mode):
    """Expected submissions per physical series, independent of the manifest."""
    if mode == "soak":
        return {SOAK: None}
    if mode == "shared_only":
        return {"p4_shared_64_w10": 1000}
    if mode == "per_worker_only":
        return {"p4_per_worker_64_w10": 1000}
    if mode == "core44":
        return {"pure_standard_16": 500, "pure_dense_512": 200, "defect_probe": 100,
                "burst_std16_100": 600, PAIR[0]: 200, PAIR[1]: 200}
    require(mode in ("full", "smoke"), "unknown mode")
    full = mode == "full"
    counts = {
        "pure_standard_16": 1000 if full else 40, "defect_probe": 100,
        "burst_std16_10": 120 if full else 30, "burst_std16_100": 1600 if full else 300,
        "burst_std16_1000_overload": 6300 if full else 2300, "burst_std16_heavy_mix": 800 if full else 200,
        "burst_gen_swap": 200 if full else 30, "p2_adapter_files": 16384 if full else 256,
        "p5_accelerated_volume": 1_440_000 if full else 2000, PAIR[0]: 500 if full else 40,
        PAIR[1]: 500 if full else 40, "p4_shared_64_w10": 1200 if full else 200,
        "p4_per_worker_64_w10": 1200 if full else 200,
    }
    sizes = [16, 32, 64, 128, 512, 1024] if full else [16, 512, 1024]
    for shape in ("dense", "early_agent", "late_target", "post_only"):
        for size in sizes:
            counts[f"pure_{shape}_{size}"] = (500 if size >= 512 else 1000) if full else 40
    for n in ([100, 1000, 5000, 10000] if full else [50, 150]):
        counts[f"p1_call_scale_std16_{n}"] = n
    for n in (1, 10, 32):
        counts[f"p3_sat_std16_t{n}"] = n * (250 if full else 20)
        if full:
            counts[f"p3_sat_dense1024_t{n}"] = n * 60
    if full:
        counts.update(p4_shared_1024_w10=400, p4_per_worker_1024_w10=400)
    return counts


def metadata(raw):
    # Only public parameters. In particular, never copy command, paths, or sample inputs.
    fields = ("schema_version", "mode", "git_sha", "cedar_policy_version", "build_profile",
              "os", "arch", "os_version", "cpu_count", "ram_bytes", "rss_metric", "workers",
              "seed", "warmup_iters", "repeats", "soak_seconds", "soak_rps", "soak_window_secs",
              "policy_hashes", "input_sample_hashes", "required_series", "series_order")
    manifest = {field: raw[field] for field in fields}
    require(manifest["schema_version"] == "guanxi.cedar-bench.v1", "unknown input format")
    require(re.fullmatch(r"[0-9a-f]{40}", manifest["git_sha"]), "invalid git_sha")
    for field in ("mode", "cedar_policy_version", "build_profile", "os", "arch", "rss_metric"):
        identifier(manifest[field])
    require(re.fullmatch(r"[a-zA-Z0-9_. -]+", manifest["os_version"]), "invalid os_version")
    for field in ("cpu_count", "ram_bytes", "workers", "seed", "warmup_iters", "repeats",
                  "soak_seconds", "soak_rps", "soak_window_secs"):
        require(natural(manifest[field]), f"invalid {field}")
    require(manifest["warmup_iters"] >= 100, "insufficient warmup")
    minimum = 1 if manifest["mode"] == "soak" else 3
    require(minimum <= manifest["repeats"] <= 100, "invalid repeat count")
    for field in ("policy_hashes", "input_sample_hashes"):
        require(manifest[field], f"missing {field}")
        for name, value in manifest[field].items():
            identifier(name)
            require(re.fullmatch(r"[0-9a-f]{64}", value), f"invalid {field}")
    ids = set(plan(manifest["mode"]))
    require(set(manifest["required_series"]) == ids and len(manifest["required_series"]) == len(ids),
            "missing or duplicate required series")
    logical = ids - set(PAIR) | {"paired_core_tax"} if PAIR[0] in ids else ids
    order = manifest["series_order"]
    require(len(order) == manifest["repeats"] and all(set(row) == logical and len(row) == len(logical)
                                                       for row in order), "invalid series_order")
    return manifest


def index(rows, manifest, *, summary=False):
    expected = {(sid, rep) for sid in manifest["required_series"] for rep in range(manifest["repeats"])}
    volumes = plan(manifest["mode"])
    if manifest["mode"] == "soak":
        volumes[SOAK] = manifest["soak_seconds"] * manifest["soak_rps"]
    result = {}
    for row in rows:
        k = key(row)
        require(k in expected and k not in result, f"unexpected or duplicate series {k}")
        require(row["submitted"] == volumes[k[0]], f"wrong volume for {k}")
        if not summary:
            require(row["warmup_iters"] == manifest["warmup_iters"], f"warmup mismatch for {k}")
        result[k] = row
    require(result.keys() == expected, "missing required series or repeat")
    return result


def check_deadline(entry, hist):
    deadline = entry["deadline_ns"]
    require(deadline == 5_000_000, "invalid deadline")
    checks = {}
    for metric in ("e2e", "queue_wait"):
        count = sum(weight for value, weight in hist[metric + "_ns"] if value >= deadline)
        checks[metric] = {"threshold_strict_lt_ns": deadline, **violations(count, entry["accepted"])}
    queue = checks["queue_wait"]["violation_count"]
    e2e = checks["e2e"]["violation_count"]
    outcomes = entry["outcomes"]
    expired = outcomes["expired_pre_eval"]
    late = outcomes["late"] + entry["timeout_or_late_result"]
    require(expired <= queue <= e2e, "queue deadline count mismatch")
    if entry["series_id"] == SOAK:
        require(e2e == late, "soak deadline count mismatch")
    else:
        require(late + expired <= e2e <= entry["loss_count"], "burst deadline count mismatch")
    entry["deadline_violations"] = checks


def summarize(record):
    entry = parameters(record)
    for field in COUNTERS:
        require(natural(record[field]), f"invalid {field}")
        entry[field] = record[field]
    hist = record["histograms"]
    sid = entry["series_id"]
    outcomes = entry["outcomes"] = record["outcomes"]
    require(set(outcomes) == set(OUTCOMES) and all(map(natural, outcomes.values())), "invalid outcomes")
    n = entry["submitted"]
    require(n > 0 and sum(outcomes.values()) == n, "outcomes do not cover submissions")
    require(entry["accepted"] == n - outcomes["rejected"], "accepted count mismatch")
    require(entry["evaluated"] == sum(outcomes[field] for field in COMPUTED), "evaluated count mismatch")
    require(entry["expected_decision_checks"] == entry["evaluated"] and not entry["decision_mismatches"],
            "decision count mismatch")
    require(entry["late_after_cutoff"] <= outcomes["incomplete"] and entry["timeout_or_late_result"] <= outcomes["fault"],
            "cutoff or timeout count mismatch")
    require(entry["executor_calls"] <= entry["evaluated"] and entry["late_executor_calls"] <= entry["executor_calls"],
            "executor count mismatch")
    require(set(hist) <= METRICS.keys(), "unexpected timing field")
    for field, name in METRICS.items():
        unit = field.rsplit("_", 1)[-1]
        entry[name] = statistics(hist[field], unit) if field in hist else None
    require(entry["e2e_accepted_stats"] and entry["e2e_accepted_stats"]["n"] == entry["accepted"],
            "missing accepted e2e timings")
    queued = entry["profile"] in ("p3_burst", "p3_heavy_mix") or sid == SOAK
    queue = entry["queue_wait_stats"]
    require((queue["n"] if queue else 0) == (entry["accepted"] if queued else 0), "queue coverage mismatch")
    cedar = entry["cedar_stats"]
    if entry["timing_scope"] == "e2e_only" or sid == PAIR[1]:
        expected = 0
    elif sid == "defect_probe":
        expected = n // 2
    else:
        expected = entry["evaluated"]
    require((cedar["n"] if cedar else 0) == expected, "cedar coverage mismatch")
    adapter = sid == "p2_adapter_files"
    fence = entry["profile"] in ("p1_pure_cedar", "p1_call_scaling", "p3_burst", "defect_probe")
    for name, count in (("prep_stats", n if adapter or sid == PAIR[0] else 0),
                        ("file_io_stats", n * 3 // 4 if adapter else 0),
                        ("post_fence_stats", expected if fence or adapter or sid == PAIR[0] else 0)):
        require((entry[name]["n"] if entry[name] else 0) == count, f"{name} coverage mismatch")
    if sid.startswith("pure_"):
        policy = sid.removeprefix("pure_")
        require(entry["policy_name"] == policy and entry["rule_count"] == int(policy.split("_")[-1]),
                "pure Cedar policy or rule_count mismatch")
        require(entry["profile"] == "p1_pure_cedar" and entry["timing_scope"] == "full_stages"
                and cedar["n"] == n and entry["threads"] == entry["workers"] == 1, "invalid pure Cedar cohort")
    if sid == "burst_std16_100":
        require(entry["profile"] == "p3_burst" and entry["policy_name"] == "standard_16",
                "invalid standard burst profile")
        require((entry["rule_count"], entry["workers"], entry["queue_capacity"], entry["batch_size"],
                 entry["period_ms"], entry["deadline_ns"]) == (16, 4, 256, 100, 100, 5_000_000),
                "invalid standard burst parameters")
    if sid == SOAK:
        require(entry["timeout_or_late_result"] == outcomes["fault"], "timeout count mismatch")
        require(entry["profile"] == SOAK and entry["rule_count"] == 16, "invalid soak profile")
    if sid in PAIR:
        require(entry["profile"] == "p5_paired_overhead" and entry["rule_count"] == (16 if sid == PAIR[0] else 0),
                "invalid pair profile")
    entry["e2e_missing_accepted"] = 0
    entry["loss_count"] = n - outcomes["timely"]
    entry["loss_ratio_of_submitted"] = entry["loss_ratio"] = entry["loss_count"] / n
    if queued:
        check_deadline(entry, hist)
    entry["decision_summary"] = {
        "computed_checks": entry["expected_decision_checks"], "mismatches": entry["decision_mismatches"],
        "uncomputed": n - entry["evaluated"], "legitimate_denies": entry["legitimate_denies"],
        "diagnostic_errors": outcomes["fault"],
    }
    thresholds(entry, hist)
    return entry


def paired(core, control):
    rep = core["repeat_idx"]
    for row, side in ((core, "core"), (control, "control")):
        require(row["pair_id"] == rep and row["pair_side"] == side, "invalid pair")
        require(row["effects_completed"] == row["outcomes"]["timely"] == row["executor_calls"] > 0,
                "invalid pair effects")
        require(row["wall_ns"] == row["pair_elapsed_ns"] > 0, "invalid pair elapsed time")
    for field in ("effects_completed", "timeouts", "retries"):
        require(core[field] == control[field], f"pair {field} mismatch")
    t, c = core["wall_ns"], control["wall_ns"]
    return {"pair_id": rep, "valid": True, "effects_completed": core["effects_completed"],
            "t_core_ns": t, "t_control_ns": c, "overhead_pct": (t / c - 1) * 100,
            "within_5pct_exact_integer": t * 100 <= c * 105,
            "retries_core": core["retries"], "retries_control": control["retries"],
            "timeouts_core": core["timeouts"], "timeouts_control": control["timeouts"],
            "core_series_id": PAIR[0], "control_series_id": PAIR[1]}


def report(pack):
    require(pack["schema_version"] == SCHEMA, "unsupported archive")
    hashes = pack["sha256"]
    require(hashes.keys() == FILES and all(re.fullmatch(r"[0-9a-f]{64}", x) for x in hashes.values()),
            "invalid source hashes")
    manifest = metadata(pack["manifest"])
    require(manifest == pack["manifest"], "unexpected manifest fields")
    mode = manifest["mode"]
    data = index(pack["series"], manifest)
    series = [summarize(data[k]) for k in sorted(data)]
    pairs = [paired(data[PAIR[0], rep], data[PAIR[1], rep]) for rep in range(manifest["repeats"])
             if PAIR[0] in manifest["required_series"]]
    result = {"schema_version": SCHEMA, "git_sha": manifest["git_sha"], "mode": mode,
              "sha256": hashes, "source_ok": pack["source_ok"], "source_error_count": pack["source_error_count"],
              "series": series, "paired_overhead": pairs}
    for name in LATE_COUNTS:
        result[name] = sum(row[name] for row in series)
    if mode == "soak":
        require(manifest["repeats"] == 1, "invalid soak repeat count")
        require(series[0]["wall_ns"] >= manifest["soak_seconds"] * 1_000_000_000, "short soak")
    failed_pairs = sum(not pair["within_5pct_exact_integer"] for pair in pairs)
    result["paired_overhead_violations"] = violations(failed_pairs, len(pairs)) if pairs else None
    passed = None
    if mode in ("full", "core44") and manifest["build_profile"] == "release":
        passed = not failed_pairs and all(row.get("slo_passed", True) for row in series)
    result["slo_passed"] = passed
    negative = (result["late_allow_executor_calls"] or result["late_executor_calls"]
                or (mode == "soak" and series[0]["outcomes"]["late"] > 0))
    require(natural(result["source_error_count"]) and type(result["source_ok"]) is bool, "invalid source status")
    if result["source_error_count"]:
        require(mode == "soak" and negative and not result["source_ok"], "unexpected source errors")
    if not result["source_ok"]:
        require(negative or passed is False, "source rejected the run")
    if negative:
        result["status"] = "negative_experiment"
    else:
        result["status"] = {None: "descriptive", True: "slo_passed", False: "slo_failed"}[passed]
    return result


def read_json(path, hashes):
    raw = path.read_bytes()
    hashes[path.name] = hashlib.sha256(raw).hexdigest()
    return json.loads(raw)


def ndjson(path, hashes):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for line in stream:
            checksum.update(line)
            yield json.loads(line)
    hashes[path.name] = checksum.hexdigest()


PARAMETERS = ("series_id", "repeat_idx", "profile", "policy_name", "shape", "timing_scope",
              "rule_count", "warmup_iters", "threads", "workers", "queue_capacity", "batch_size",
              "period_ms", "deadline_ns", "cutoff_ns", "cutoff_after_last_deadline_ns",
              "peak_queue_depth", "peak_queue_age_ns", "rss_before_bytes", "rss_after_bytes",
              "rss_peak_bytes", "cpu_user_us", "cpu_sys_us", "wall_ns", "load_ns",
              "submit_rate_rps", "complete_rate_rps", "is_accelerated_volume")
PAIR_FIELDS = ("pair_id", "pair_side", "effects_completed", "retries", "timeouts", "pair_elapsed_ns")


def parameters(record):
    fields = PARAMETERS
    if record["series_id"] in PAIR:
        fields += PAIR_FIELDS
    if record["series_id"] == "defect_probe":
        fields += ("defect_response_ns", "warning_queued_us")
    result = {field: record[field] for field in fields}
    for field in ("profile", "policy_name", "shape", "timing_scope"):
        identifier(result[field])
    for field, value in result.items():
        if field not in ("series_id", "profile", "policy_name", "shape", "timing_scope", "pair_side",
                         "submit_rate_rps", "complete_rate_rps", "is_accelerated_volume"):
            require(natural(value), f"invalid {field}")
    require(type(result["is_accelerated_volume"]) is bool, "invalid is_accelerated_volume")
    for field in ("submit_rate_rps", "complete_rate_rps"):
        require(type(result[field]) in (int, float) and result[field] >= 0, f"invalid {field}")
    return result


def collect(record, rows):
    sid, rep = key(record)
    n = record["submitted"]
    require(natural(n) and 0 < n <= 50_000_000 and record["row_count"] == n, "invalid row_count")
    seqs = bytearray(n)
    counts = Counter()
    timings = {name: Counter() for name in METRICS}
    deadline = record["deadline_ns"]
    queued = record["profile"] in ("p3_burst", "p3_heavy_mix") or sid == SOAK
    for row in rows:
        seq = row["seq"]
        require(natural(seq) and seq < n and not seqs[seq], "duplicate or invalid seq")
        seqs[seq] = 1
        outcome = row["outcome"]
        require(outcome in OUTCOMES, "invalid outcome")
        counts[outcome] += 1
        called, after = row["executor_called"], row["late_after_cutoff"]
        require(type(called) is bool and type(after) is bool, "invalid executor or cutoff flag")
        require(not after or outcome == "incomplete", "late event counted twice")
        counts["executor_calls"] += called
        counts["late_after_cutoff"] += after
        code, expected = row["policy_code"], row["expected_code"]
        require(not called or code == "Allow", "execution without Allow")
        timeout = row.get("error_class") == "timeout_or_late_result"
        if outcome in COMPUTED:
            counts["expected_decision_checks"] += 1
            counts["decision_mismatches"] += code != expected and not (sid == SOAK and timeout)
            counts["legitimate_denies"] += code in ("ExplicitForbid", "ImplicitDeny")
        e2e, queue = row["e2e_ns"], row["queue_wait_ns"]
        require((e2e is None) == (outcome == "rejected"), "missing or unexpected accepted e2e")
        require(outcome in COMPUTED or row["cedar_ns"] is None, "cedar timing without evaluation")
        if queued and outcome != "rejected":
            require(natural(queue) and queue <= e2e, "missing or invalid queue timing")
            require(outcome != "timely" or e2e < deadline, "timely result at or after deadline")
            require(outcome != "late" or e2e >= deadline, "late result before deadline")
            require(outcome != "expired_pre_eval" or queue >= deadline, "premature queue expiry")
        if timeout:
            require(outcome == "fault" and e2e >= deadline > 0, "invalid timeout")
            counts["timeout_or_late_result"] += 1
        if sid == SOAK:
            allow = row["allow_execution"]
            raw_allow = row.get("raw_allow_execution", allow)
            require(type(allow) is bool and type(raw_allow) is bool, "invalid permission flags")
            require(allow == (code == "Allow") and called == (allow and outcome == "timely"),
                    "inconsistent soak decision")
            require((outcome == "fault") == timeout, "unclassified soak fault")
            if e2e >= deadline:
                counts["late_allow_executor_calls"] += allow
                counts["raw_late_allow_execution"] += raw_allow
        if called and outcome != "timely":
            counts["late_executor_calls"] += 1
        for field in TIMINGS:
            value = row[field]
            if value is not None:
                require(natural(value) and outcome != "rejected", "invalid timing")
                timings[field][value] += 1
        warning = row.get("warning_queued_us")
        if warning is not None:
            require(natural(warning), "invalid warning timing")
            timings["warning_queued_us"][warning] += 1

    require(sum(seqs) == n, f"missing samples for {sid} repeat {rep}")
    counts["submitted"] = n
    counts["accepted"] = n - counts["rejected"]
    counts["evaluated"] = sum(counts[field] for field in COMPUTED)
    for field in (*OUTCOMES, "accepted", "evaluated", "executor_calls", "late_after_cutoff",
                  "late_allow_executor_calls", "expected_decision_checks", "decision_mismatches"):
        require(natural(record[field]) and record[field] == counts[field], f"{sid} repeat {rep}: {field} mismatch")
    require(not record["stale_gen_allow_executor_calls"] and not record["skipped_forbids_after_swap"],
            "unsafe generation change")
    result = parameters(record)
    result["outcomes"] = {name: counts[name] for name in OUTCOMES}
    for field in COUNTERS:
        result[field] = counts[field]
    result["histograms"] = {name: sorted(counter.items()) for name, counter in timings.items() if counter}
    return result


def build(raw, output):
    hashes = {}
    source = read_json(raw / "manifest.json", hashes)
    manifest = metadata(source)
    summary = read_json(raw / "summary.json", hashes)
    require(source == summary["manifest"], "manifest mismatch")
    expected = index(summary["series"], manifest, summary=True)
    records = index(ndjson(raw / "series.ndjson", hashes), manifest)
    series = []
    for k, rows in groupby(ndjson(raw / "samples.ndjson", hashes), key):
        require(k in records, f"unknown or repeated sample group {k}")
        series.append(collect(records.pop(k), rows))
    require(not records, "missing sample groups")
    pack = {"schema_version": SCHEMA, "manifest": manifest, "sha256": hashes, "series": sorted(series, key=key),
            "source_ok": summary["ok"], "source_error_count": summary["error_count"]}
    result = report(pack)
    for row in result["series"]:
        baseline = expected[key(row)]
        for field in row.keys() & baseline.keys():
            require(encode(row[field]) == encode(baseline[field]), f"summary mismatch {key(row)}: {field}")
        required = ("outcomes", "cedar_stats", "queue_wait_stats", "e2e_accepted_stats", "slo_violations",
                    "submitted", "accepted", "evaluated", "loss_count", "loss_ratio", "loss_ratio_of_submitted",
                    "late_allow_executor_calls", "executor_calls", "late_after_cutoff", "e2e_missing_accepted",
                    "decision_mismatches", "expected_decision_checks", "decision_summary", "profile",
                    "rule_count", "timing_scope", "policy_name", "shape", "wall_ns")
        require(all(name in baseline for name in required), f"missing summary field for {key(row)}")
        if row["series_id"] in LIMITS:
            require(all(f"{pct}_violation_{value}" in baseline for pct in ("p95", "p99")
                        for value in ("count", "ratio")), "missing threshold counts")
    require(encode(result["paired_overhead"]) == encode(summary["paired_overhead"]), "summary mismatch #44")
    pack["payload_sha256"] = digest(pack)
    with output.open("xb") as stream:
        stream.write(lzma.compress(encode(pack), preset=3))
    return result


def unpack(archive):
    compressed = archive.read_bytes()
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    raw = decoder.decompress(compressed)
    require(decoder.eof and not decoder.unused_data, "incomplete XZ or trailing data")
    pack = json.loads(raw)
    require(pack.pop("payload_sha256") == digest(pack), "archive digest mismatch")
    return report(pack), len(compressed), hashlib.sha256(compressed).hexdigest(), hashlib.sha256(raw).hexdigest()


def verify(archive):
    return unpack(archive)[0]


def index_archives(directory):
    paths = sorted(directory.glob("*.json.xz"))
    require(paths, "no archives")
    lines = ["archive\tbytes\tseries\trequests\tstatus\tgit_sha\tarchive_sha256\tjson_sha256\tsamples_sha256"]
    for path in paths:
        result, size, archive_sha, json_sha = unpack(path)
        series = result["series"]
        row = (identifier(path.name), size, len(series), sum(s["submitted"] for s in series),
               result["status"], result["git_sha"], archive_sha, json_sha, result["sha256"]["samples.ndjson"])
        lines.append("\t".join(map(str, row)))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    build_parser = commands.add_parser("build")
    build_parser.add_argument("raw", type=Path)
    build_parser.add_argument("archive", type=Path)
    commands.add_parser("verify").add_argument("archive", type=Path)
    for command in commands.choices.values():
        command.add_argument("--out-json", type=Path)
    commands.add_parser("index").add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "index":
            print(index_archives(args.directory))
            return 0
        if args.action == "build":
            result = build(args.raw, args.archive)
            if not args.out_json:
                result = {"series_count": len(result["series"]), "status": result["status"]}
        else:
            result = verify(args.archive)
        if args.out_json:
            with args.out_json.open("xb") as stream:
                stream.write(encode(result) + b"\n")
        else:
            print(encode(result).decode())
    except (OSError, ValueError, TypeError, KeyError, lzma.LZMAError) as error:
        print(f"timepack: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
