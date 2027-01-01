"""Recompute the original #93 nearest ranks per arm and repeat. No pooling."""
import argparse
import json
from pathlib import Path
import re
from measure import EXAMPLE, PROFILES, SHA, SEED, digest, schedule

# The first digest per profile is the native #93 policy_sha256 field.
# The second pins SHA256(compact JSON array of [id, source] in original order).
HASHES = {
    "standard_16": ("03f6f684d5116aae93e3afd7a689c9a8df5cfda8caa05c7a2dd006c7f2c2a99d",
                    "87fca31967bdff51c37c967ab1adaea46c8da2a656ec2d99f4fe23164cfc3e81"),
    "dense_512": ("687088281ff0ad3921d956f39cb55a131745c2e9cc73081737db304062d89058",
                  "ebe66cd45b9c05a362f67610d244adfeb8380116ac8d6601a81c9249438c757d"),
    "dense_1024": ("feb199962cdf5d4b0c5d3db2f3a8f7a6f54c62b8ce53cce13e624cd413eef9ae",
                   "5128551f224582b06b8252684a0b8f8c052c5291d2d6dabbfcb5e78b80ccf3c1"),
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def expected(count):
    if count == 16:
        return [
            ("file.read", None, "Allow", ["permit_readonly_clean"]),
            ("worktree.edit", None, "Allow", ["permit_worktree_l2_reversible"]),
            ("domain.send", "POST", "Allow", ["permit_external_write_or_domain_send"]),
            ("file.read_card_deny", None, "ExplicitForbid", ["forbid_bank_card_deny"]),
            ("external.write_tainted", None, "ExplicitForbid",
             ["forbid_tainted_high_trust_or_egress"]),
            ("domain.send", "POST", "ExplicitForbid", ["forbid_unverified_domain_egress"]),
            ("critical.op_implicit_deny", None, "ImplicitDeny", []),
        ]
    return [
        ("allow", None, "Allow", ["permit_0"]),
        ("allow_send", "POST", "Allow", ["permit_0"]),
        ("deny_late_forbid", None, "ExplicitForbid", [f"forbid_{count//2-1}"]),
        ("implicit_deny", None, "ImplicitDeny", []),
    ]


def rank(values, pct):
    return sorted(values)[(len(values) * pct + 99) // 100 - 1]


def stats(values, limits):
    require(values and all(type(v) is int and v > 0 for v in values), "missing/invalid ns")
    result = {"n": len(values), "max_ns": max(values)}
    for pct in [50, 95, 99]:
        result[f"p{pct}_ns"] = rank(values, pct)
    for pct, limit in zip([95, 99], limits, strict=True):
        failures = sum(v >= limit for v in values)
        result[f"limit{pct}_ns"] = limit
        result[f"ge{pct}"] = failures
        result[f"fraction_ge{pct}"] = failures / len(values)
    result["meets_limits"] = result["p95_ns"] < limits[0] and result["p99_ns"] < limits[1]
    return result


def verify_pair(data, profile, order):
    count = int(profile.split("_")[1])
    n = 1000 if count == 16 else 500
    limits = (100_000, 250_000) if count == 16 else (1_000_000, 2_000_000)
    require((data["profile"], data["order"], data["rule_count"]) == (profile, order, count),
            "different profile, order or size")
    require((data["warmup_iters"], data["iters"]) == (100, n), "wrong warmup or count")
    require((data["policy_sha256"], data["ordered_docs_sha256"]) == HASHES[profile],
            "wrong corpus digest")
    probes = data["probes"]
    for row, (name, method, code, reasons) in zip(probes, expected(count), strict=True):
        require((row["class"], row["http_method"], row["expected_code"], row["reasons"]) ==
                (name, method, code, reasons), "unexpected request, decision or reasons")
        require(row["decision"] == ("Allow" if code == "Allow" else "Deny") and
                row["errors"] == [], "unexpected raw response")
    missing = ("forbid_missing_entity", "missing_entity")
    overflow = ("permit_overflow", "integer_overflow")
    absent = ("forbid_missing_fact", "missing_attribute")
    faults = [
        ("allow_with_forbid_error", "Allow", ["permit_all"], [absent],
         "cedar_allow_suppressed_by_error"),
        ("implicit_deny_with_error", "Deny", [], [missing], "implicit_deny"),
        ("explicit_forbid_with_two_errors", "Deny", ["forbid_all"], [missing, overflow],
         "explicit_forbid"),
    ]
    for row, (case, decision, reasons, errors, side) in zip(data["diagnostics"], faults, strict=True):
        require((row["class"], row["decision"], row["reasons"], row["secondary_reason"]) ==
                (case, decision, reasons, side), "unexpected diagnostic result")
        require([(v["id"], v["class"]) for v in row["errors"]] == errors and
                (row["matched_policy_id"], row["error_class"]) == errors[-1],
                "unexpected error ID/class")
        require(row["code"] == "EvaluationFault" and row["allow_execution"] is False and
                type(row["raw_errors_equal"]) is bool, "missing diagnostic rejection")
    arms = {}
    for key in order:
        arm = data[key]
        require(len(arm["ns"]) == n, "missing or extra sample")
        for field in ("load_ns", "cpu_us", "rss_peak_bytes"):
            require(type(arm[field]) is int and arm[field] > 0, "missing " + field)
        if key == "B":
            require(0 < arm["conversion_ns"] < arm["load_ns"] and
                    0 < arm["strict_ns"] < arm["load_ns"] - arm["conversion_ns"],
                    "invalid B conversion or revalidation time")
        arms[key] = {k: v for k, v in arm.items() if k != "ns"}
        arms[key].update(stats(arm["ns"], limits))
        arms[key]["by_probe_index"] = [
            stats(arm["ns"][idx::len(probes)], limits) for idx in range(len(probes))
        ]
    return arms


def summarize(group):
    result = {}
    for arm in "AB":
        rows = [r[arm] for r in group]
        result[arm] = {
            "p95_min_ns": min(r["p95_ns"] for r in rows),
            "p95_max_ns": max(r["p95_ns"] for r in rows),
            "p99_max_ns": max(r["p99_ns"] for r in rows),
            "passes": sum(r["meets_limits"] for r in rows),
            "load_p50_ns": rank([r["load_ns"] for r in rows], 50),
        }
    for order in ["AB", "BA", "all"]:
        sub = [r for r in group if order in ("all", r["order"])]
        ratios = [100 * (r["B"]["p95_ns"] / r["A"]["p95_ns"] - 1) for r in sub]
        result[order] = {
            "pairs": len(sub), "B_faster": sum(r < 0 for r in ratios),
            "paired_p95_change_pct_rank50": rank(ratios, 50),
            "paired_p95_change_pct_min": min(ratios),
            "paired_p95_change_pct_max": max(ratios),
        }
    return result


def verify(root, checkout=None):
    manifest = json.loads((root / "manifest.json").read_text())
    for key, value in dict(git_sha=SHA, cedar="4.16.0", seed=SEED, profile="release",
                           repeats=12, threads=1, synthetic=True, network=False, queue=False,
                           paid_models=False, schedule=[list(s) for s in schedule()]).items():
        require(manifest[key] == value, f"invalid {key}")
    for key in ("binary_sha256", "example_sha256", "lock_sha256", "runner_sha256",
                "generator_sha256", "plan_sha256"):
        require(re.fullmatch("[0-9a-f]{64}", manifest[key]), "missing source identity")
    for key, name in [("runner_sha256", "measure.py"), ("plan_sha256", "PLAN.md")]:
        require(digest(Path(__file__).with_name(name)) == manifest[key], "changed " + name)
    if checkout:
        paths = {
            "example_sha256": EXAMPLE,
            "generator_sha256": EXAMPLE.parent / "cedar_bench/policies.rs",
            "lock_sha256": Path("Cargo.lock"),
            "binary_sha256": Path("target/release/examples/cedar_est_probe"),
        }
        for key, path in paths.items():
            require(digest(checkout / path) == manifest[key], "source mismatch: " + key)
    names = {p.name for p in root.iterdir()}
    require(names == {"manifest.json"} | {r["name"] for r in manifest["files"]}, "missing/extra file")
    pairs, fixtures = [], {}
    for (num, profile, order), row in zip(schedule(), manifest["files"], strict=True):
        name = f"{num:02d}-{profile}-{order}.json"
        require(name == row["name"] and digest(root / name) == row["sha256"], name)
        data = json.loads((root / name).read_text())
        common = {k: v for k, v in data.items() if k not in ("A", "B", "order")}
        require(common == fixtures.setdefault(profile, common), "unstable corpus or results")
        arms = verify_pair(data, profile, order)
        pairs.append(dict(repeat=num, profile=profile, order=order, **arms))
    summary = {p: summarize([r for r in pairs if r["profile"] == p]) for p in PROFILES}
    return dict(raw_manifest_sha256=digest(root / "manifest.json"), summary=summary,
                fixtures=fixtures, pairs=pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--checkout", type=Path,
                        help="also check actual probe, generator, lockfile and original binary")
    args = parser.parse_args()
    result = verify(args.raw, args.checkout)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result["summary"], indent=2))
