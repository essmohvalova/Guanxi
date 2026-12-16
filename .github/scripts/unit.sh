#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

echo "=== 1. Architecture fitness checks ==="
python3 scripts/arch_fitness.py

echo "=== 2. RFC/ADR scaffold dry-run checks ==="
python3 scripts/new_adr.py smoke-check "Smoke Check" --dry-run
python3 scripts/new_rfc.py smoke-check "Smoke Check" --dry-run

echo "=== 3. Bench Python unit & golden fixture tests ==="
python3 -m unittest discover -s bench/tests -v

echo "=== 4. TypeScript contract-ts smoke test ==="
node packages/contract-ts/test/smoke.mjs

echo "=== 5. Rust workspace unit tests ==="
if command -v cargo >/dev/null 2>&1; then
  cargo test --workspace
elif [[ "${CI:-false}" == "true" ]]; then
  echo "ERROR: cargo is required in CI but was not found on PATH." >&2
  exit 1
else
  echo "WARN: cargo not installed locally; skipping Rust tests (CI enforces cargo test --workspace)."
fi

echo "=== ALL UNIT CHECKS PASSED ==="
