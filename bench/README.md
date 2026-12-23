# Guanxi Bench (`bench/`)

> **Статус:** `Каркас S0 (пилот M0 на inspect_harbor в S0, stats.py в S2б, Chaos C1–C7 в S1–S3б)` · Подробности: [docs/experiments/evals-methodology-and-budget.md](../docs/experiments/evals-methodology-and-budget.md).

## Проверка локально
```bash
python3 -m unittest discover -s bench/tests
python3 -m unittest bench/cedar_verify_test.py -v
```

## Бенчмарк Cedar (`#93`, `ADR-0010`)

Методология, границы таймеров, оговорка по `ADR-0002` и рецепт сверки `#44`/`#113`: [docs/research/cedar-bench.md](../docs/research/cedar-bench.md).

```bash
# Smoke-прогон и независимая проверка
cargo run --release -p guanxid --example cedar_bench -- --mode smoke --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-smoke
python3 bench/cedar_verify.py verify bench/out/cedar-smoke --out-md bench/out/cedar-smoke/report.md

# Полный release-прогон целевых нормативов и проверка полноты/SLO
cargo run --release -p guanxid --example cedar_bench -- --mode full --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-full
python3 bench/cedar_verify.py verify bench/out/cedar-full --enforce-slo --out-md bench/out/cedar-full/report.md --out-json bench/out/cedar-full/summary.json
```
