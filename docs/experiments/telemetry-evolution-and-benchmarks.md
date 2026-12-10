# Научный движок Guanxi: Local-First телеметрия, «Ночная мастерская» (Dreaming), `guanxi-bench` и дорожная карта ДРИП

> **Статус:** **проектная методология и спецификация стенда (запланировано)**.
> **Подсистемы:** совместный научный контур `area:runtime` (Матвей: Telemetry Lake, Tier 1 & Tier 6 Chaos) + `area:orchestration` (Екатерина: Eval Corpus, Tiers 2–5, Workshop V1) + `area:contract`.
> **Связанные документы:** [Боли и принципы](../principles.md) · [Топ-10 харнессов](../research/coding-agent-harnesses/README.md) · [Источники](../research/coding-agent-harnesses/sources.md) · [Микроядро и Rust-стек](../architecture/microkernel-and-rust-stack.md)

---

## 1. Замкнутый научный цикл платформы

Главная проблема агентных харнессов — добавление фич «по вайбу» без замеров, что ведёт к скрытому **HarnessTax** (2,1×–5× перерасход цены при нулевом приросте — *arXiv:2612.05657*) и потере ранних ограничений при сжатии (*Beyond the Model*, *CompactionBench*). В Guanxi телеметрия, самоэволюция и бенчмаркинг объединены в единый контур:

```mermaid
flowchart LR
    Run["Tier-0 / Tier-1 Runtime\n(guanxid + Agents + UI)"] -->|"OTel GenAI spans\n(in-process PII scrub)"| Lake["1. Local-First Telemetry Lake\nSQLite WAL -> zstd-Parquet\n+ Embedded DuckDB (+ OTLP)"]
    Lake -->|"SQL pattern mining\n(sleep-time)"| Dream["2. «Ночная мастерская»\nMine -> Hypothesize ->\nGuardrail Gate -> Propose"]
    Dream -->|"Mandatory Hidden\nHoldout Eval"| Bench["3. guanxi-bench (6 Tiers)\nWilson · McNemar · Bootstrap\nEqual-Budget Pareto · Chaos"]
    Bench -->|"0 regressions &\nproven ROI"| Card["A/B Evidence Card\n-> Gen #N (rollback <1s)"]
    Card -->|"Apply Gen #N"| Run
    Run -. "Post-Deploy Watchdog\n(EWMA -> Auto-Rollback)" .-> Lake
```

---

## 2. Local-First Telemetry Lake (1–5 ГБ/мес без тяжёлого Ops)

### 2.1. Встроенный двухслойный стек хранения внутри `guanxid`
Вместо обязательного развёртывания тяжёлого ClickHouse-кластера на ноутбуке (4–8+ ГБ RAM) Guanxi использует **Local-First Embedded Lake**:

1. **Hot Operational Store (`SQLite WAL`):** активные задачи, Session DAG, квоты, Outbox и последние **24–72 часа** спанов (<60 МБ RAM, переживает `SIGKILL` и сон ноутбука).
2. **Warm Analytical Lake (`BLAKE3 CAS` + `zstd`-Parquet):** асинхронный Rust-компактор (`arrow-rs` / `parquet`) каждые 15 мин сбрасывает завершённые трассы в партиционированные файлы `lake/profile=<id>/year=.../day=.../node=.../*.parquet`, а тяжёлые тексты (system prompts, tool schemas, diffs) дедуплицирует в CAS (`cas/blake3/<hash>.zst`).
3. **Embedded Query Engine (`DuckDB`):** запускается in-process поверх Parquet и `hot.sqlite3` — аналитика по месяцу трасс занимает **<500 мс**.
4. **Optional OTLP Bridge:** асинхронный `opentelemetry-otlp` экспорт **уже очищенных от PII** спанов в self-hosted **Langfuse** или **Arize Phoenix** (для визуального ревью трасс).

### 2.2. Каноническая схема (`gen_ai.*` + `guanxi.*`) и математика сжатия
- Основана на **OpenTelemetry GenAI Semantic Conventions** (`open-telemetry/semantic-conventions-genai`) с нормализацией кэш-токенов на входе адаптера (`uncached_input_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens` — без двойного счёта).
- Шесть классов спанов: **Agent/Subagent** (`cognitive_mode`, `time_budget_sec`, `eta.predicted/actual`), **LLM Generation** (`context.fill_ratio`, `tool_defs_tokens`, `account_pool.slot_id`, `ratelimit.wait_ms`), **Tool & MCP** (`args_fingerprint`, `duplicate_in_session`, `cache_status`, `idempotency_key`), **Compaction** (`strategy`, `prefix_cache_preserved`, `pinned_reqs_count`), **Distributed Handoff** (W3C `traceparent`, `trigger`, `downtime_ms`, `rework_tokens`, `revocation_ms`), **UX & Corrections** (`feature_id`, `edit_override`, `rollback_gen`).
- **Объём при интенсивной работе (~3 000 сессий/мес, ~450k спанов):** ~41,2 ГБ/мес сырого JSONL → ~12,0 ГБ после BLAKE3 CAS-дедупликации промптов/схем → **~2,2 ГБ/мес (0,8–3,5 ГБ/мес)** после `zstd`-Parquet.
- **3-уровневый Retention:** Hot (0–7д, 100% CAS для полного replay ошибок `A57`) → Warm (8–90д, 100% Parquet + *Error/Correction-Biased* хранение CAS под квотой 5 ГБ на ноутбуке / 50 ГБ на VPS) → Cold (>90д, `metrics_daily.parquet` **<20 МБ/год**).
- **Zero-Trust Privacy Ingestion:** in-process скраббер секретов (Aho-Corasick + Gitleaks-regex + энтропия Шеннона → keyed HMAC-псевдоним) и базового PII **до записи на диск**; физическое разделение партиций по профилям (`Work` / `Study` / `Personal`); 3 режима (`metrics-only`, `redacted-full`, `local-vault`).

---

## 3. «Ночная мастерская» / Dreaming Self-Evolution Engine

Опирается на **Sleep-Time Compute** ([arXiv:2504.13171](https://arxiv.org/abs/2504.13171)), **GEPA** ([arXiv:2507.19457](https://arxiv.org/abs/2507.19457), ICLR 2026 Oral), **AgentDiet** ([arXiv:2509.23586](https://arxiv.org/abs/2509.23586)), **PAST-Bench** ([arXiv:2608.04003](https://arxiv.org/abs/2608.04003)) и **Harness Evolution** ([arXiv:2607.12227v1](https://arxiv.org/html/2607.12227v1)).

Запускается **только в окнах простоя** (на зарядке / простой GPU / Batch API) и **никогда не меняет Tier-0** — все предложения оформляются как атомарные Tier-1 патчи (`Gen #N-rc1`):

```mermaid
flowchart TD
    S1["1. Mine Traces (DuckDB SQL)\n• Дубли tool-вызовов и дорогой поиск\n• Повторы правок/флоу (>=3 сессий) и ASR-жаргон\n• Неиспользуемые схемы/UI (HarnessTax)\n• Просадки после compaction"] --> S2["2. Synthesize Hypothesis\n• Шаблонные конфиг-патчи (0 LLM)\n• GEPA-lite рефлексия для skills\n• Штраф за раздувание промпта"]
    S2 --> S3{"3. Capability-Preserving\nGuardrail Gate (guanxi-bench)\n1. Policy Non-Escalation\n2. Replay на mining-трассах\n3. Hidden Capability Holdout\n4. Equal-Budget ROI Check"}
    S3 -->|"Регрессия / потеря\nредкого навыка"| Reject["Отказ или авто-конверсия\n'Delete' -> 'Deferred Tool Discovery'"]
    S3 -->|"0/N регрессий на инвариантах\nи доказанный ROI"| S4["4. A/B Evidence Card\n'-34% токенов · 0/25 регрессий'\n[Применить Gen #42] [Shadow 48ч] [Отклонить]"]
    S4 -->|"Применено"| S5["5. Post-Deploy Watchdog\nМониторинг 20 сессий / 72ч (EWMA)"]
    S5 -->|"Деградация > порога"| Rollback["Авто-откат -> Gen #41 (<1с)\n+ кейс добавлен в Holdout!"]
    S5 -->|"Стабильно"| Promote["Закрепление нового baseline"]
```

### Ключевой инвариант: защита от «лоботомии модели» (Guardrail Gate)
Чтобы авто-прунинг неиспользуемых функций **никогда случайно не отрубил модели редкие критичные способности**, этап 3 применяет 4 барьера:
1. **Static Policy Non-Escalation (<50 мс):** патч не может расширять права доступа, отключать Verifier или PII-скраббинг.
2. **Historical Replay:** подтверждение реального устранения дублей/ошибок на исходных трассах.
3. **Hidden Capability Holdout (Non-Inferiority Gate):**
   - *Core Invariants:* строго **0 регрессий (`0/N`)**;
   - *Rare-Tool Probes + конверсия `Delete → Deferred Tool Discovery`:* если редкий инструмент не вызывался 30 дней, но нужен на holdout-пробе, гейт **запрещает удаление** и переводит инструмент в ленивый 1-строчный каталог `discover_tool` (срезая ~90% JSON-схемы из базового system prompt без потери способности!);
   - *Стохастический срез:* нижняя граница 95% парного bootstrap ДИ `CI_low >= -1,0 п. п.` при доказанном выигрыше (рост качества ИЛИ снижение токенов ≥15% ИЛИ ускорение p95 ≥20%).
4. **Post-Deploy Watchdog:** при просадке EWMA (рост провалов верификатора > +10 п. п., правок пользователя > 2× или падение prefix-cache > −20 п. п.) — автоматический откат на `Gen #(N-1)` за **<1 с** и добавление провалившегося кейса в локальный Holdout навсегда.

---

## 4. Стенд `guanxi-bench`: 6 уровней оценки, абляции и статистика

### 4.1. Матрица абляций при равном бюджете (`M0..M5`)
Каждый прогон сохраняет неизменяемый `run_manifest.json` (`git_sha`, `generation_id`, версии моделей, паспорт устройств, `seed`, `max_usd_per_task`, `max_wall_clock_sec`) и выполняется **минимум на 2 семействах моделей** (локальная open-weight + внешняя frontier) при равном бюджете:

| Уровень | Конфигурация | Изолируемая гипотеза |
|---|---|---|
| **`M0`** | `mini-swe-agent` или `Pi` (4 базовых инструмента) | Внешний Pareto-baseline (*HarnessTax*) |
| **`M1`** | `guanxid` + адаптер + OTel (без роутинга/кэша/handoff) | Собственный налог ядра Guanxi (цель: **≤ +5%** к `M0`) |
| **`M2`** | `M1` + гибридный контур Кати (`Planner → Executor → Verifier → эскалация`) | ROI гибридного роутинга «качество / цена» |
| **`M3`** | `M2` + структурный журнал прогресса + контролируемый compaction | Сохранность требований на длинных цепочках и миграциях |
| **`M4`** | `M3` + кэш/дедупликация инструментов + патч «Ночной мастерской» | Чистый эффект самоэволюции при 0 регрессий |
| **`M5`** | `M4` + Laptop↔VPS mesh (`iroh`), квоты, API-pool, durable recovery | Производительность и отказоустойчивость распределённого стенда |

### 4.2. Шесть уровней оценки (`Tiers 1–6`)

| Уровень | Фокус и база | Ключевые метрики | Целевой SLA / ориентир | Владелец |
|---|---|---|---|---|
| **Tier 1: Micro & Tool Efficiency** | Налог харнесса, кэш, откат | `tool_dedup_ratio`, `schema_token_overhead`, `generation_rollback_ms`, `guanxi_tax_pct` | Rollback **<1 с**; свой налог **<5%** vs `Pi`; schema overhead **−50%+** через Deferred Discovery | Матвей + Катя |
| **Tier 2: Context & Cross-Node Handoff** | *CompactionBench*, миграция `Laptop → VPS` | `requirement_retention_rate`, `rework_token_ratio`, `prefix_cache_survival_rate` | Retention **≥90%** после 3 сжатий; rework после миграции **<15%** | Катя + Матвей |
| **Tier 3: E2E Coding & Capability** | Terminal-Bench 2.1 (40+ задач) + DeepSWE / SWE-bench-lite (40+ задач) × ≥2 модели | `Pass@1` (95% CI), **Cost per Solved Task** (с ретраями/подагентами!), `Cross-Model Fit`, 2D **Pareto** | Паритет или `+Δ Pass@1` vs `M0` при **−25…−45% Cost per Solved Task** | Катя + Joint |
| **Tier 4: Self-Evolution & Anti-Regression** | *PAST-Bench* (`ON/OFF`), *Harness Evolution* Holdout | `net_transfer_gain`, `mechanism_evidence_score`, `holdout_zero_regression_rate`, ROI vs best-of-$k$ | **0 регрессий** на Core Invariants; `mechanism_evidence ≥ 85%` | Катя + Joint |
| **Tier 5: UX, Proactivity & ETA** | Проактивность, 3 когнитивных режима, `time_budget` | `proactive_precision`, `nagging_rate`, **ETA MAPE**, `cognitive_mode_adherence` | Precision ≥75%, nagging <20%, **ETA MAPE ≤ 25%**, mode adherence ≥90% | Катя |
| **Tier 6: Distributed Chaos (`C1–C6`)** | *AgentChaos* (`arXiv:2608.06790`), 2–3 узловой стенд | `task_recovery_rate`, `failover_rto_sec`, **`duplicate_side_effects`**, `access_revocation_ms` | Recovery **≥95%**, RTO **<5 с**, дублей **строго 0**, квота **<1 с**, отзыв **p95 < 500 мс** | **Матвей** |

**Шесть Chaos-сценариев Tier 6 (стенд Матвея):** `C1` (`SIGKILL` воркера посреди шага) · `C2` (мгновенный разрыв/lid-close ноутбука → перехват на VPS) · `C3` (45 с сетевого разрыва без split-brain) · `C4` (искусственный `429 Retry-After` и переключение слота) · `C5` (битый JSON / таймаут MCP — 0 ложных «успехов») · `C6` (удар в peer-квоту и мгновенный отзыв прав).

### 4.2.1. Встроенный самосертификатор `guanxi doctor --bench` (30–90 с, Раунд 2)
Чтобы закрыть операционный разрыв между 10-секундными `greenboot`-пробами запуска и многочасовым стендом `guanxi-bench`, в `guanxid` встраивается **Self-Validation Fitness Suite** (6 микро-проб, `--quick` ~30 с / `--full` ~75 с), запускаемый при смене модели/квантизации, установке плагина и перед промоушеном `Gen #N`:
- **`P1` (Speed & Real Context, 3–8 с):** `ttft_ms`, `decode_tok_s`, давление Unified Memory/VRAM, реальный `effective_context_available`.
- **`P2` (Tool-Call Fidelity A/B, 6–15 с):** 6–8 схем **без** и **с** `LLGuidance`/`XGrammar-2`/Lazy GBNF; при `<95%` без грамматики и `100%` с ней автоматически включает `lazy_grammar_mode = ToolCallOnly`.
- **`P3` (Compaction NIAH 4k/16k, 8–20 с):** проверка 4 инвариантов после сжатия + выживаемость `prefix_cache`; при просадке на 16k автоматически зажимает `max_active_chunk_tokens = 8192`.
- **`P4` (Sandbox & Security Escape, 0 LLM, fail-closed):** 5 canary-проверок (запись в `tier0`, чтение чужих секретов, бесконечный WASM-цикл `fuel <50 мс`, FIDES No-Write-Down, MCP Rug Pull) — провал любой из 5 = немедленный **`REJECTED`**.
- **`P5` (Rollback & WAL Timing, 0 LLM):** эмуляция сбоя поколения (`rollback_ms < 1000 мс`) + `PRAGMA integrity_check` + BLAKE3 CAS.
- **`P6` (Micro-Repair, `--full`, 10–30 с):** 2 однофайловых бага с авто-тестом → автокалибровка `CapabilityTier` (`TierS..C`).

Выход — Ed25519-подписанный **`FitnessCertificate`** (`PASS` · `DEGRADED` с автокомпенсаторами `ScaffoldingProfile` · `REJECTED` с блокировкой в `Mutation Gate API`).

### 4.2.2. Публикуемый трек `T3-TTC`: «Время в обмен на интеллект» для слабых локальных моделей (Раунд 2)
В дополнение к базовой матрице `M0..M5` вводится экспериментальный трек **`T3-TTC`** на 60–80 задачах с детерминированными тестами (6 конфигураций: `W0` локальная 14B–32B в голом Freehand-режиме · `W1` + Lazy Grammar и чанки `≤12k` · `W2` + Ralph fresh-context и локальный `Best-of-N` при `\$0` API и $T \le 300\text{ с}$ · `W3` гибрид `W2 → Tier-S` для упавших узлов · `F0` флагман в Freehand · `F1` негативный контроль — флагман в тяжёлом `Tier-B`):
- **$H_1$:** `W2` бьёт `W0` на **≥ +15…+25 п. п.** (Exact McNemar, $p < 0{,}01$) и снижает синтаксические сбои tool-calls до `<1%`.
- **$H_2$:** `W2` закрывает **≥75–85%** разрыва до `F0` при `\$0` API (отдельно фиксируется $C_{\text{energy}}$), а `W3` достигает non-inferiority к `F0` при **−50…−70% Cost per Solved Task**.
- **$H_3$ (инверсия Freehand):** `F1` хуже `F0` по цене/качеству, доказывая необходимость именно **адаптивного**, а не статического харнесса (3D Pareto `Pass@1 × Time × USD`).

Сквозной реестр расширенных проверок памяти, приватного P2P, многопользовательской изоляции и голосовых/ambient-мостов (`M-LG1`, `M-LG2`, `S6–S11`) зафиксирован в [life-graph-and-p2p-sharing.md](../architecture/life-graph-and-p2p-sharing.md) и [ambient-voice-and-plugins.md](../architecture/ambient-voice-and-plugins.md).

### 4.3. Статистический протокол (`guanxi-bench stats`) и подключение к CI
- **Статистика** (по *Adding Error Bars to Evals*, `arXiv:2411.00640`): **Wilson 95% CI** (одиночные доли) · **Exact McNemar** (парные бинарные исходы) · **Paired Sign-Flip Permutation** (цена/токены/время) · **Clustered Stratified Paired Bootstrap (10 000 выборок, seed `20261215`)** · **Holm-Bonferroni** (таблицы абляций) / **Benjamini-Hochberg FDR** (ночной майнинг) · **Bootstrap Pareto-Dominance Probability**. По power analysis ($\alpha=0{,}05$, $1-\beta=0{,}80$) минимально валидный корпус Tier 3 — **60–80 независимых задач**.
- **Подключение к GitHub Actions:**
  - `.github/scripts/unit.sh` (`.github/workflows/ci.yml`, **0 платных LLM**): `cargo test`, contract-тесты `guanxi-contract`, PII-скраббер, `guanxi-bench --tier=1 --mock-llm`.
  - `.github/scripts/e2e.sh` (`.github/workflows/ci.yml`, **0 платных LLM**): 2-узловой локальный mesh + синтетический Tier 2 handoff + Chaos `C1,C2,C4,C5,C6` + проверка чтения Parquet через DuckDB.
  - `.github/scripts/evals.sh` (`.github/workflows/evals.yml`, ежедневно 21:17 МСК с жёстким `--max-budget-usd`): ежедневный smoke (Tier 2 + Tier 4 Holdout) и еженедельный `--full` Tier 3 с публикацией таблиц в `$GITHUB_STEP_SUMMARY`.
  - *Правило `AGENTS.md`:* после добавления `unit.sh` и `e2e.sh` убрать условие пропуска из `.github/workflows/ci.yml`.

---

## 5. Дорожная карта ДРИП 2026/2027 (Course Scope vs North Star)

```mermaid
flowchart LR
    M1["ЗТ · 15 дек 2026\nТема, боли (#4),\nмикроядро (#5), паспорт"] --> M2["КТ1 (рук.) · 21 янв 2027\nЗаморозка Contract v1 +\nпрототипы guanxid и цикла"]
    M2 --> M3["КТ1 (пакет) · 15 фев 2027\n2-модельный E2E +\nOTel/Parquet + unit.sh"]
    M3 --> M4["MVP & Эксп. · 31 мар 2027\nFeature Freeze 15 мар;\nMesh, Chaos, Workshop V1, T1–T6"]
    M4 --> M5["Защита · 30 апр 2027\nОтчёт, статья, Replication\nPackage, живое демо"]
    M5 -. "v2+ (май 2027+)" .-> NS["North Star\nMobile, Creator Mode,\nFull Dreaming, Dark Factories"]
```

| Веха и срок | Контур Матвея (`area:runtime`) | Контур Екатерины (`area:orchestration`) | Совместно (`area:contract` / Joint) | Критерий Go/No-Go |
|---|---|---|---|---|
| **1. ЗТ** *(15.12.2026)* | Закрыть `#4`, `#5`: выбор Tier-0 Rust + Parquet/DuckDB + Chaos-сценарии | Закрыть `#7`, `#8`: протокол Planner/Executor/Verifier + дизайн eval-корпуса | Закрыть `#9`, `#10`: паспорт темы, граница Course Scope vs North Star | Паспорт утверждён, зафиксированы гипотезы `M0..M5` |
| **2. КТ1 (рук.)** *(21.01.2027)* | Прототип `guanxid` (Generation rollback `<1 с`, MLX/`llama.cpp` + API-pool, sticky proxy, SQLite WAL + PII scrub) | Прототип оркестратора, журнал прогресса вне чата, замер внешнего baseline `M0` (`Pi`/`mini-swe-agent`) | **Заморозка `guanxi-contract` v1** (8 схем + JSON Schema/TS) + черновик ТЗ | Обе подсистемы собираются и проходят contract-тесты |
| **3. КТ1 (пакет)** *(15.02.2027)* | Компактор WAL → `zstd`-Parquet + DuckDB, Outbox idempotency, базовые квоты и песочница | Сквозной verifiable handoff, ≥30 задач Tier 2/3, модуль `guanxi-bench stats` | Подключён `.github/scripts/unit.sh`; первый 2-модельный прогон с анализом в DuckDB | Сквозная задача на 2 моделях, 0 утечек секретов, откат `<1 с` |
| **4. MVP и эксперименты** *(31.03.2027; freeze 15.03)* | `iroh` mesh (`Laptop ↔ VPS ↔ Web/PWA`), sleep-handoff, Biscuit-квоты + отзыв `<500 мс`, **Tier 6 Chaos (`C1–C6`)** | **Workshop V1** (+ Guardrail Gate), Tauri 2 + A2UI v1 (3 когнитивных режима, ETA), прогоны **Tiers 2–5** | Подключены `e2e.sh` и `evals.sh`; **16–31 марта — чистый экспериментальный спринт `M0..M5`** | 6 таблиц с 95% ДИ и p-values; `0` дублей; `<500 мс` отзыв; ≥15–30% экономия Cost per Solved Task |
| **5. Защита и статья** *(30.04.2027)* | Разделы статьи по Tier-0, mesh, квотам и Tier 1/6; упаковка стенда | Разделы по оркестрации, handoff, Workshop V1 и Tiers 2–5; UI-демо | Полный **Replication Package** (обезличенные Parquet, `run_manifest.json`, DuckDB-скрипты), рукопись, репетиция демо | Воспроизводимость всех таблиц статьи одной командой + живое демо |
