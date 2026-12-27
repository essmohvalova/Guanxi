"""Run from the root of the patched checkout. Keep the output outside it."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import platform
import random
import subprocess
import time
import tomllib

SHA = "a97dc96a481af8bc53cbe2e4b9d67599705f9e01"
SEED = 20261227
PROFILES = ("standard_16", "dense_512", "dense_1024")
EXAMPLE = Path("crates/guanxid/examples/cedar_est_probe.rs")


def schedule():
    # One occurrence of every profile permutation per order. Alternate the order
    # for each profile independently of the position it takes within a round.
    rng = random.Random(SEED)
    by_order = {}
    for order in ["AB", "BA"]:
        by_order[order] = list(itertools.permutations(PROFILES))
        rng.shuffle(by_order[order])
    for num in range(1, 13):
        for profile in by_order["AB" if num % 2 else "BA"].pop():
            yield num, profile, "AB" if num % 2 else "BA"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def metadata(exe):
    sha = read("git", "rev-parse", "HEAD")
    if sha != SHA:
        raise ValueError(f"expected source {SHA}")
    changed = read("git", "status", "--porcelain", "--untracked-files=all")
    if changed.splitlines() != ["?? " + str(EXAMPLE)]:
        raise ValueError("use a clean checkout plus just the untracked Rust probe")
    lock = Path("Cargo.lock")
    cedar = [p["version"] for p in tomllib.loads(lock.read_text())["package"]
             if p["name"] == "cedar-policy"]
    if cedar != ["4.16.0"]:
        raise ValueError("unexpected Cedar version")
    return dict(
        git_sha=sha, example_sha256=digest(EXAMPLE), binary_sha256=digest(exe),
        lock_sha256=digest(lock), runner_sha256=digest(Path(__file__)),
        generator_sha256=digest(EXAMPLE.parent / "cedar_bench/policies.rs"),
        plan_sha256=digest(Path(__file__).with_name("PLAN.md")),
        rustc=read("rustc", "-Vv"), cargo=read("cargo", "-V"),
        python=platform.python_version(), cedar=cedar[0],
        os=read("sw_vers", "-productVersion"), arch=platform.machine(),
        cpu=read("sysctl", "-n", "machdep.cpu.brand_string"),
        logical_cpu=int(read("sysctl", "-n", "hw.ncpu")),
        memory_bytes=int(read("sysctl", "-n", "hw.memsize")),
        profile="release", threads=1, seed=SEED, repeats=12, synthetic=True,
        paid_models=False, network=False, queue=False, schedule=list(schedule()),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--binary", type=Path,
                        default=Path("target/release/examples/cedar_est_probe"))
    args = parser.parse_args()
    out, exe = args.out.resolve(), args.binary.resolve()
    if out.is_relative_to(Path.cwd()):
        parser.error("output must be outside the checkout")
    manifest = metadata(exe)
    out.mkdir(exist_ok=False, parents=True)
    records = []
    for num, profile, order in manifest["schedule"]:
        name = f"{num:02d}-{profile}-{order}.json"
        before = time.time_ns()
        raw = subprocess.check_output([exe, profile, order])
        after = time.time_ns()
        (out / name).write_bytes(raw)
        records.append(dict(name=name, start_unix_ns=before, end_unix_ns=after,
                            sha256=digest(out / name)))
        print(name, flush=True)
    if manifest != metadata(exe):
        raise ValueError("metadata changed mid-run")
    manifest["files"] = records
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
