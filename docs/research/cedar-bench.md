# Cedar Latency & Load Benchmark (`#93`, `ADR-0010`)

Инструмент `crates/guanxid/examples/cedar_bench/` и независимый Python-верификатор `bench/cedar_verify.py` измеряют и проверяют бюджет времени `cedar-policy = "=4.16.0"` и адаптера `#85` (`PolicyStore`, `CedarAuthorizer`, `DecisionPolicyEvaluator`, `AuditSink`, `PolicyOutcomeCode`) без моделей, сети, внешних эффектов и `MockEngine`.

> **Статус:** реализация и верификатор подготовлены; прогоны на целевом оборудовании выполняются отдельно. Предварительные цифры до интеграции описаны в [#93](https://github.com/essmohvalova/Guanxi/issues/93) и [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md) и **не** переносятся на незавершённые профили.

## Границы таймеров (монотонные, наносекунды)

- `queue_wait_ns` — от момента подачи (`submitted_at`) до извлечения из ограниченной очереди (`256`, `4` воркера, срок `5 мс`).
- `prep_ns` — сборка запроса, проверка фактов, владельца, гранта, домена и `realpath`/TOCTOU-подготовка до `is_authorized`.
- `cedar_ns` — исключительно `cedar_policy::Authorizer::is_authorized`.
- `post_fence_ns` — пост-проверка дедлайна, `generation`, `revocation_epoch`, `SecUiApproval` и запечатывания `VerifiedTarget`.
- `e2e_ns` — полный путь проверки без времени человека и модели; для очереди включает `queue_wait_ns`.
- `file_io_ns` — фактическое чтение/запись через `VerifiedTarget` (учитывается отдельно от задержки авторизации).
- Реакция на дефект (`defect_probe`): время до безопасного `EvaluationFault` (`allow_execution = false`) и `warning_queued_us` в `InMemoryAuditSink`.

## Принятые SLO ([ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md))

| Профиль | Нагрузка | Граница таймера | Цель | Действие при превышении |
| --- | --- | --- | --- | --- |
| `pure_standard_16` | 16 правил `#85` (8 `permit`/8 `forbid`), 1 поток, прогрев 100 | `cedar_ns` | `p95 < 100 мкс`, `p99 < 250 мкс` | Остановить продвижение, сохранить сырьё, проверить форму правил/окружение |
| `pure_dense_512` / `pure_dense_1024` | 512 и 1024 плотных применимых правила раздельно, 1 поток | `cedar_ns` | `p95 < 1 мс`, `p99 < 2 мс` | Оптимизировать отсев/правила или оформить пересмотр норматива отдельным ADR |
| `burst_std16_100` | 16 правил, 100/100 мс, 4 воркера, очередь 256, срок 5 мс | `e2e_ns` принятых (включая просроченные) + доля потерь от **всех** поданных | `p95 < 3 мс`, `p99 < 5 мс`, потери `<= 0.1%` | Включить ограничение входа/откат; не скрывать потери за p99 |
| `paired_core_tax` (`#44`) | Парный AB/BA прогон с равной полезной работой | `(T_core / T_control - 1) * 100%` | `<= 5%` при `effects_core == effects_control` | При неравных эффектах сравнение недействительно |

**Оговорка ADR-0002:** историческая медиана `4–11 мкс` ([ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md)) относится к опубликованному бенчмарку OOPSLA 2024 в иных условиях (схема, железо, входы) и не заменяет проверки `p95`/`p99` и всплесков.

## Учёт стадий и исходов

- Пересекающиеся счётчики стадий: `submitted >= accepted >= evaluated`, `accepted == submitted - rejected`.
- Взаимоисключающие исходы на отсечке `cutoff >= last_deadline`: `rejected + expired_pre_eval + fault + timely + late + incomplete == submitted`.
- События после отсечки пишутся в `late_after_cutoff` отдельно и не дублируются в основной сумме.
- Штатный `Deny` (`ImplicitDeny`/`ExplicitForbid`) вовремя считается решением (`timely`). `EvaluationFault` решением не считается.
- Любой поздний `Allow` или `Allow` после смены `generation` даёт `0` вызовов исполнителя (`executor_called == false`).
- Перцентили `p50`/`p95`/`p99` считаются точным целочисленным ближайшим рангом `ceil(p * N)` (нумерация с `1`). Равенство нарушает строгий порог `<`. Стадии не складываются, окна не усредняются, выбросы не удаляются.

## Профили

1. **Профиль 1 (`p1_pure_cedar`, `p1_call_scaling`, `defect_probe`):** `standard_16` и матрица `16/32/64/128/512/1024` × `{dense, early_agent, late_target, post_only}` (выделяется срез `POST`), плюс отдельное масштабирование числа вызовов при фиксированных 16 правилах.
2. **Профиль 2 (`p2_adapter_files`):** реальный адаптер `#85` на 4096 синтетических файлах (`2/8/32/64 КиБ`) × 3 операции (чтение, извлечение, запись через `VerifiedTarget`) + 4096 конкурирующих проверок в 4 потоках (включая `domain.send` `POST`, `BANK_CARD_DENY`, `external.write`, `critical.op` `RequireSecUiApproval`) = `16 384` решения за проход; разрезы по классам (`POST` выделен), размерам и интервалам `q1..q4`.
3. **Профиль 3 (`p3_saturation`, `p3_burst`, `p3_heavy_mix`, `p3_generation_swap`):** 1/10/32 потока; пачки 10/100/1000 каждые 100 мс (очередь 256, 4 воркера, срок 5 мс), переполнение 1000 + восстановление (`recovery`), влияние тяжёлого класса `dense_1024` и смена `generation` в полёте.
4. **Профиль 4 (`p4_shared_vs_worker`):** общий `PolicyStore` vs копии на воркер (время загрузки, пиковый RSS `ru_maxrss`, задержка, `0` пропущенных запретов при смене `generation`). Доступны изолированные запуски `--mode shared-only` и `--mode per-worker-only` для чистого сравнения пикового RSS в отдельных процессах.
5. **Профиль 5 (`p5_paired_overhead`, `p5_accelerated_volume`, opt-in `p5_soak_wall_clock`):** парный налог `#44`, ускоренный объём (`1 440 000` решений в `full`) и отдельный opt-in реальный прогон `--mode soak --soak-seconds N`.

## Команды запуска из корня

```bash
# Проверка юнит-тестов верификатора
python3 -m unittest bench/cedar_verify_test.py -v

# Быстрый smoke-прогон (все профили, малый объём)
cargo run --release -p guanxid --example cedar_bench -- --mode smoke --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-smoke
python3 bench/cedar_verify.py verify bench/out/cedar-smoke --out-md bench/out/cedar-smoke/report.md

# Короткий профиль для автоматических проб #44
cargo run --release -p guanxid --example cedar_bench -- --mode core44 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-core44
python3 bench/cedar_verify.py verify bench/out/cedar-core44 --enforce-slo --out-md bench/out/cedar-core44/report.md

# Полный release-профиль #93 / ADR-0010
cargo run --release -p guanxid --example cedar_bench -- --mode full --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-full
python3 bench/cedar_verify.py verify bench/out/cedar-full --enforce-slo --out-md bench/out/cedar-full/report.md --out-json bench/out/cedar-full/summary.json

# Изолированные замеры пикового RSS для Профиля 4 (без общего high-water mark)
cargo run --release -p guanxid --example cedar_bench -- --mode shared-only --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-p4-shared
cargo run --release -p guanxid --example cedar_bench -- --mode per-worker-only --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-p4-worker

# Явно отдельный opt-in прогон реального времени и сверка с будущими 24ч (#113)
cargo run --release -p guanxid --example cedar_bench -- --mode soak --soak-seconds 3600 --soak-rps 100 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-soak
python3 bench/cedar_verify.py compare-soak bench/out/cedar-full bench/out/cedar-soak --out-json bench/out/cedar-soak/compare.json
```

## Границы и открытые пункты

- Один прогон на macOS **не** подтверждает Linux, Windows или распределённую систему (`#49`). Повтор на замороженном коде и целевых устройствах выполняется в `#49`.
- Ускоренный объём `1 440 000` решений без пауз **не** заменяет настоящую 24-часовую выдержку `#113` (сравнение окон идёт по реальному времени через `compare-soak`, без усреднения перцентилей).
- `p2_adapter_files` использует Unix `O_DIRECTORY`/`O_NOFOLLOW` из `target_guard.rs`; на non-Unix до `#33` возвращается явный отказ `unsupported_platform`.
- Изменение любого норматива возможно только отдельным ADR после обсуждения.
- Любой незавершённый или пропущенный профиль остаётся открытым в `manifest.open_profiles`.
