#!/usr/bin/env python3
"""Run the isolated #93 reaction profile or verify its raw artifacts offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from cedar_verify import _is_full_git_sha, is_strict_int, summarize_timings


ROOT = Path(__file__).resolve().parents[1]
CARGO = [
    "cargo", "test", "--locked", "--offline", "--release", "-p", "guanxid", "--lib",
    "authorization::reaction::measure", "--", "--exact", "--ignored",
]
SEED = 20261223
REPEATS = 3
SAMPLES = 1000
CASES = ("integer_overflow", "missing_required_fact")
WARNINGS = ("insert", "update")
EXPECTED = {
    "schema_version": "guanxi.cedar-reaction.v1",
    "cedar_policy_version": "4.16.0",
    "build_profile": "release",
    "command": CARGO,
    "workers": 1,
    "warmup_iters": 100,
    "repeats": REPEATS,
    "samples_per_series": SAMPLES,
    "seed": SEED,
    "schema_sha256": "28e7447698866dff2f2f617d3b553be29983b496a33356be2b898b0d869dc263",
    "bundle_sha256": "0240572c3c57bfc41eaef2af2284f51bfabbba249e991ffe4504849693eaed7e",
    "rule_count": 17,
    "inputs": {
        "action": "file.read",
        "scope": "files",
        "integer_overflow": {"taint_fact_present": True, "grant_max_trust_rank": 2**63 - 1},
        "missing_required_fact": {"taint_fact_present": False, "grant_max_trust_rank": 2},
    },
}


def load_json(raw: bytes) -> dict:
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique_fields)


def source() -> dict:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    status = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=ROOT)
    return {"git_sha": sha, "dirty": bool(status)}


def cpu_model() -> str:
    if sys.platform == "darwin":
        return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    if sys.platform.startswith("linux"):
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.partition(":")[2].strip()
    return platform.processor()


def run(output: Path, allow_dirty: bool) -> None:
    revision = source()
    if revision["dirty"] and not allow_dirty:
        raise ValueError("dirty checkout; --allow-dirty is for diagnostics only")
    output.mkdir(parents=True, exist_ok=False)
    subprocess.run(CARGO, cwd=ROOT, env={**os.environ, "GUANXI_REACTION_OUT": str(output)}, check=True)
    if source() != revision:
        raise ValueError("checkout changed during measurement; use a new directory")
    measurements = output / "measurements.json"
    manifest = load_json(measurements.read_bytes())
    manifest.update(
        revision,
        build_profile="release",
        command=CARGO,
        rustc=subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True).strip(),
        cpu_model=cpu_model(),
        samples_sha256=hashlib.sha256((output / "samples.ndjson").read_bytes()).hexdigest(),
    )
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    measurements.unlink()


def plan():
    """Rebuild the order independently of the manifest with SplitMix64 and Fisher–Yates."""
    mask = (1 << 64) - 1
    state = SEED
    for repeat in range(REPEATS):
        order = [(case, warning) for case in CASES for warning in WARNINGS]
        for i in range(len(order) - 1, 0, -1):
            state = (state + 0x9E3779B97F4A7C15) & mask
            z = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & mask
            z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & mask
            j = (z ^ (z >> 31)) % (i + 1)
            order[i], order[j] = order[j], order[i]
        for case, warning in order:
            yield {"case": case, "warning": warning, "repeat_idx": repeat}


def check_fields(record: dict, expected: dict, label: str) -> None:
    for key, value in expected.items():
        if key not in record or type(record[key]) is not type(value):
            raise ValueError(f"{label}: invalid or missing {key}")
        if isinstance(value, dict):
            check_fields(record[key], value, f"{label}.{key}")
        elif record[key] != value:
            raise ValueError(f"{label}: invalid or missing {key}")


def verify_series(series: dict, rows: list[bytes]) -> dict:
    case, warning = series["case"], series["warning"]
    overflow = case == "integer_overflow"
    expected = {
        "case": case, "warning": warning, "repeat_idx": series["repeat_idx"],
        "policy_code": "EvaluationFault", "effect": "Deny", "allow_execution": False,
        "error_class": case, "cedar_raw_decision": "Allow" if overflow else None,
        "error_count": int(overflow), "event_id": 1, "repeat_count": 1 if warning == "insert" else 2,
    }
    wall = series["wall_ns"]
    if not is_strict_int(wall) or not 0 < wall < 2**64:
        raise ValueError("invalid wall_ns")
    for field in ("cpu_user_us", "cpu_sys_us", "rss_peak_bytes"):
        if not is_strict_int(series[field]) or series[field] < 0:
            raise ValueError(f"invalid {field}")
    warning_times, response_times = [], []
    previous = 0
    for seq, raw in enumerate(rows):
        row = load_json(raw)
        label = f"{case}/{warning}/{series['repeat_idx']}/{seq}"
        check_fields(row, {**expected, "seq": seq}, label)
        detected = row["detected_at_ns"]
        queued = row["warning_at_ns"]
        response = row["response_at_ns"]
        if not all(map(is_strict_int, (detected, queued, response))) or not (
            previous <= detected < queued < response <= wall
        ):
            raise ValueError(f"{label}: invalid or unordered timestamps")
        warning_ns = queued - detected
        response_ns = response - detected
        check_fields(row, {"warning_ns": warning_ns, "response_ns": response_ns}, label)
        warning_times.append(warning_ns)
        response_times.append(response_ns)
        previous = response

    rate = len(rows) * 1_000_000_000 / wall
    return {
        **series, "submitted": len(rows), "fault": len(rows),
        "submit_rate_rps": rate, "complete_rate_rps": rate,
        "warning_ns": summarize_timings(warning_times),
        "response_ns": summarize_timings(response_times),
    }


def verify(output: Path, allow_dirty: bool = False) -> dict:
    manifest = load_json((output / "manifest.json").read_bytes())
    check_fields(manifest, EXPECTED, "manifest")
    if not _is_full_git_sha(manifest.get("git_sha")):
        raise ValueError("invalid git_sha")
    if type(manifest["dirty"]) is not bool or (manifest["dirty"] and not allow_dirty):
        raise ValueError("dirty or unverified checkout")
    for field in ("os", "arch", "os_version", "cpu_model", "rustc"):
        if not isinstance(manifest[field], str) or not manifest[field].strip():
            raise ValueError(f"invalid {field}")
    for field in ("cpu_count", "ram_bytes"):
        if not is_strict_int(manifest[field]) or manifest[field] <= 0:
            raise ValueError(f"invalid {field}")

    order = list(plan())
    series = manifest["series"]
    if not isinstance(series, list) or len(series) != len(order):
        raise ValueError("incomplete series")
    raw = (output / "samples.ndjson").read_bytes()
    rows = raw.splitlines()
    if len(rows) != len(order) * SAMPLES:
        raise ValueError("incomplete samples")
    if manifest["samples_sha256"] != hashlib.sha256(raw).hexdigest():
        raise ValueError("samples_sha256 mismatch")
    result = []
    for index, expected in enumerate(order):
        check_fields(series[index], expected, f"series {index}")
        start = index * SAMPLES
        result.append(verify_series(series[index], rows[start:start + SAMPLES]))
    return {"git_sha": manifest["git_sha"], "dirty": manifest["dirty"], "series": result}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "verify"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--allow-dirty", action="store_true", help="diagnostics only")
    args = parser.parse_args()
    output = args.output.resolve()
    try:
        if args.action == "run":
            run(output, args.allow_dirty)
        else:
            print(json.dumps(verify(output, args.allow_dirty), indent=2))
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        print(f"cedar_reaction: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
