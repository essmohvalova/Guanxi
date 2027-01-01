"""Run from the instrumented checkout, supplying fresh output directory and background binary."""
from pathlib import Path
import os, time, sys, json, hashlib, subprocess

out, bg_bin = map(Path, sys.argv[1:])
out.mkdir(exist_ok=False)
bin_path = Path("target/release/examples/cedar_bench")
sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
if sha != '21bc75f81c80150d4c2e13c55facd68b0bae33cb':
    raise ValueError(sha)
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
info = dict(base=sha, foreground_sha256=digest(bin_path), background_sha256=digest(bg_bin),
            events_utc_ns={})
def stamp(label):
    info['events_utc_ns'][label] = time.time_ns()
def collect(label):
    with (out / (label + ".csv")).open('xb') as f:
        stamp(label+'_start')
        subprocess.run([bin_path], env=dict(os.environ, GUANXI_CPU_PROFILE='1'),
                       stdout=f, check=True, timeout=24)
        stamp(label+'_end')
collect('a1')
stamp("background_start")
with subprocess.Popen([bg_bin,"--mode","soak","--soak-seconds","16","--soak-rps","100",
                       "--git-sha",sha,"--out",out/"background"]) as bg:
    time.sleep(2)
    if bg.poll() is not None:
        raise RuntimeError("background stopped early")
    collect('b')
    info['background_alive_at_b_end'] = bg.poll() is None
    if bg.wait(timeout=20):
        raise RuntimeError("background failed")
    stamp("background_end")
collect('a2')
(out/'execution.json').write_text(json.dumps(info, indent=2)+'\n')
