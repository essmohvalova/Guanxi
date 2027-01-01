#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

if ! command -v cargo >/dev/null 2>&1 && [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

echo "=== 0. Toolchain version checks (Python >= 3.11, Node >= 22.18.0) ==="
python3 -c '
import sys
if sys.version_info < (3, 11):
    sys.exit(f"ERROR: Python >= 3.11 required, found {sys.version.split()[0]}")
print(f"python3 {sys.version.split()[0]}")
'
node -e '
const parts = process.versions.node.split(".").map(Number);
const [maj, min] = parts;
if (maj < 22 || (maj === 22 && min < 18)) {
  console.error("ERROR: Node >= 22.18.0 required, found " + process.versions.node);
  process.exit(1);
}
console.log("node v" + process.versions.node);
'

echo "=== 1. Architecture fitness checks ==="
python3 scripts/arch_fitness.py

echo "=== 2. Policy & architecture unit tests ==="
python3 -m unittest discover -s scripts/tests -v

echo "=== 3. RFC/ADR scaffold dry-run checks ==="
python3 scripts/new_adr.py smoke-check "Smoke Check" --dry-run
python3 scripts/new_rfc.py smoke-check "Smoke Check" --dry-run

echo "=== 4. Bench Python unit & golden fixture tests ==="
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  # Отдельный Python для A2. Базовые тесты работают без установки пакетов.
  A2_ENV="$(mktemp -d "${RUNNER_TEMP:?}/a2.XXXXXXXX")"
  python3 -m venv "$A2_ENV"
  "$A2_ENV/bin/python" -m pip install --only-binary=:all: --require-hashes -r bench/requirements-a2.lock
  GUANXI_REQUIRE_A2=1 "$A2_ENV/bin/python" -m unittest discover -s bench/tests -p test_registry.py -v
fi
python3 -m unittest discover -s bench/tests -v
python3 -m unittest bench/cedar_verify_test.py -v

echo "=== 5. TypeScript contract-ts & golden schema tests ==="
node --test packages/contract-ts/test/*.mjs

echo "=== 6. Build guanxid binary & run Rust workspace unit + smoke tests ==="
GUANXID_BIN="$(
  cargo build -p guanxid --bin guanxid --message-format=json-render-diagnostics \
    | python3 -c '
import json, os, sys

exe = None
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if msg.get("reason") != "compiler-artifact":
        continue
    target = msg.get("target") or {}
    if target.get("name") == "guanxid" and "bin" in (target.get("kind") or []) and msg.get("executable"):
        exe = msg["executable"]

if not exe:
    sys.exit("ERROR: failed to resolve guanxid executable from cargo build JSON output")
print(os.path.abspath(exe))
'
)"
test -x "${GUANXID_BIN}"
export GUANXID_BIN
cargo test --workspace
cargo test --locked -p guanxid --example cedar_bench

echo "=== 7. Contract 0-drift check (JSON Schema + contract-ts) ==="
cargo run -p guanxi-contract --bin generate_contract -- --check

echo "=== 8. Storage SQLCipher build & mlock runtime probe (#79) ==="
STORAGE_PROBE_STATUS="passed"
UNAME_S="$(uname -s)"
case "${UNAME_S}" in
  Linux|Darwin)
    python3 bench/check_storage_probe.py
    ;;
  *)
    STORAGE_PROBE_STATUS="unverified (${UNAME_S})"
    echo "UNVERIFIED: storage SQLCipher & mlock runtime probe is not implemented for OS '${UNAME_S}'; NOT counted as passed (Windows runtime/VirtualLock/DACL is tracked in #53)." >&2
    ;;
esac

if [[ "${STORAGE_PROBE_STATUS}" == "passed" ]]; then
  echo "=== ALL UNIT CHECKS PASSED ==="
else
  echo "=== UNIT CHECKS PASSED WITH UNVERIFIED STORAGE PROBE: ${STORAGE_PROBE_STATUS} ==="
fi
