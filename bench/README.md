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
# Реакция на дефект от обнаружения до записи предупреждения и безопасного отказа
python3 -B bench/cedar_reaction.py run target/cedar-reaction
python3 -B bench/cedar_reaction.py verify target/cedar-reaction > target/cedar-reaction/summary.json

# Smoke-прогон и независимая проверка
cargo run --release -p guanxid --example cedar_bench -- --mode smoke --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-smoke
python3 bench/cedar_verify.py verify bench/out/cedar-smoke --out-md bench/out/cedar-smoke/report.md

# Короткий профиль #44: --enforce-slo допустим только для release core44/full
cargo run --release -p guanxid --example cedar_bench -- --mode core44 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-core44
python3 bench/cedar_verify.py verify bench/out/cedar-core44 --enforce-slo --out-md bench/out/cedar-core44/report.md

# Полный release-прогон целевых нормативов и проверка полноты/SLO
cargo run --release -p guanxid --example cedar_bench -- --mode full --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-full
python3 bench/cedar_verify.py verify bench/out/cedar-full --enforce-slo --out-md bench/out/cedar-full/report.md --out-json bench/out/cedar-full/summary.json

# Opt-in реальный 4ч soak (14400с при 100/с = 1 440 000 решений, один повтор)
cargo run --release -p guanxid --example cedar_bench -- --mode soak --soak-seconds 14400 --soak-rps 100 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-soak
python3 bench/cedar_verify.py compare-soak bench/out/cedar-full bench/out/cedar-soak --out-json bench/out/cedar-soak/compare.json
```

Для [профиля реакции на дефект](../docs/research/cedar-reaction.md) обёртка сама определяет SHA.
Для запуска нужны чистое дерево и новый каталог.

Для `cedar_bench` `--git-sha` обязателен и должен быть полным 40-символьным lowercase hex SHA текущего
коммита; `unknown`/короткие/некорректные значения отклоняются генератором до записи и
независимо верификатором. `verify` для исправных `smoke`, `core44` и короткого `soak`
успешен (SLO-флаг по-прежнему только для release `full`/`core44`). Напротив,
`compare-soak` даёт зелёную приёмку только для пары release `full` (1 440 000 решений) и
реального `soak` 4ч = 14 400с при 100/с с равным объёмом когорт; короткая пара
`smoke` + 2с `soak` остаётся диагностической и явно неполной (код возврата 1).
Суточный `#113` — отдельное сравнение равных когорт; 24ч само по себе не закрывает `#113`.

Верификатор потоково читает `samples.ndjson` по одной группе `(series_id, repeat_idx)`,
не доверяет `manifest.required_series` и пересчитывает точные перцентили, решения и срезы.
Smoke проверяется без `--enforce-slo`; флаг SLO предназначен только для release `full`/`core44`.
Прогрев записывается в `series.warmup_iters` и сверяется с `manifest.warmup_iters`; для чистого
Cedar `prep_ns = null`. В `p2_adapter_files` файловые классы обязаны иметь `file_size_bytes` и
`file_io_ns`, а не файловые — `null`. Режим `soak` сохраняет `soak_seconds`/`soak_rps`/
`soak_window_secs` в манифесте, дожидается монотонного конца окна и проверяет по ним RPS и окна.
Для каждого запроса soak дедлайн 5 мс считается по монотонному времени (через
`evaluate_with_hook`, с учётом ожидания от расписания); `queue_wait_ns` и логическая глубина
очереди по расписанию одного обработчика проверяются по окнам вместе с RSS/peak RSS и
фактическими сменами generation/версий. Поздний `Allow` (`allow_execution=true` после
дедлайна) — ошибка серии/верификатора; `TimeoutOrLateResult` даёт безопасный отказ
(`allow_execution=false`, `executor_called=false`) и учитывается как потеря.

## Реестр M0 и закрытое хранение A2

[Протокол #156](../docs/experiments/raw-retention.md) описывает границы контроллера и восстановление.
Базовые тесты работают без Harbor и без установки пакетов A2. Для обязательного прогона A2
на Linux x86_64 или macOS arm64 используйте отдельное окружение CPython 3.12 вне Git.

```bash
A2_ENV="$(mktemp -d)"
python3.12 -m venv "$A2_ENV"
"$A2_ENV/bin/python" -m pip install --only-binary=:all: --require-hashes -r bench/requirements-a2.lock
GUANXI_REQUIRE_A2=1 "$A2_ENV/bin/python" -m unittest discover -s bench/tests -p test_registry.py -v
```

В тестах используются только временные синтетические данные. Наличие успешного теста не разрешает запуск Oracle.
