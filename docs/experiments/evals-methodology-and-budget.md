# Методология экспериментов, Статистика и Честный Бюджет (`Guanxi v3.1`)

> **Статус:** `Запланировано (замороженная методика для S3–S4 + Chaos C7 по ADR-0004)` · Владельцы: **Екатерина (Tiers 2–5, Stats)** + **Матвей (Tier 1, Chaos C1–C7, Telemetry Lake)**.

## 1. Честный бюджет evals (включая `T3-TTC`, `+30%` ретраи/Peak и `+$96` за 3 мес. CI)

Все расчёты проверены в Python/Monte Carlo (учтены `25k–50k` output-токенов = `$0.022–$0.050`/прогон и изменения прайсов начала 2027 года: `Gemini 3.8 Flash` удваивается `01.01.2027`, `Gemini 4 Carbon` `1.25×` с `12.01.2027`, `gpt-6-luna` `30m` write `1.25×`, `Q-LLM` = `$0.53–$0.68/мес`):

- **Вариант A (`$155–$220` all-in, рекомендован по умолчанию):** `deepseek-flash` Off-Peak (`~$57–$126` за матрицу статьи) + бесплатные локальные `14B–32B` (`$0` API) + `$96` за 3 мес. CI — **`0` frontier API**. Полностью достаточен для доказательной матрицы курсовой и статьи.
- **Вариант B (`$450–$650` all-in, Cut #5):** Вариант A + `K=1` frontier spot-check (`M0/M2/M5` + `F0/F1` на `N=80`).
- **Динамика трат:** декабрь–январь `~$0` (моки и локалка); февраль–март `~$32/мес` CI; пик трат — окно чистых прогонов `16–31.03.2027`.

## 2. Корпус, Абляции и Статистические гейты (`bench/stats.py`)

- **Основной корпус (`N = 80, K = 3`):** `66` задач `Terminal-Bench 4.1` + `14` стратифицированных свежих задач `SWE-bench Live` (отчётность сводная и раздельно по сьютам; запуск через `inspect_harbor`, см. [docs/external/inspect-ai-terminal-bench.md](../external/inspect-ai-terminal-bench.md)).
- **Матрица абляций:**
  - `M0`: внешний бейзлайн (`mini-swe-agent` / `Pi`);
  - `M1`: `Guanxi` Gen-1 (базовый цикл);
  - `M2`: + гибридный KV-Cache (`BP1=1h` + `BP2=5m`) + `defer_loading` / `guanxi cap run`;
  - `M3`: + структурированный журнал прогресса и Compaction (`HandoffEnvelope`);
  - `M4`: + Workshop V1 (`90d ROI Gate`, `P1`);
  - `M5`: + распределённое выполнение на 2 узлах (`iroh` + Placement + локальные `14B–32B`).
- **Локальный адаптивный трек `T3-TTC` (`W0..W3`, `$0` API):** проверка гипотезы, что локальные `14B–32B` (учёт лимита `10.67 GiB` на 16 ГБ Mac, `q8` KV >9k контекста) с итеративным верификатором и гибридной эскалацией догоняют облачные модели по соотношению `Pass@1 × Time × USD`.
- **Память `M-LG1` (`N = 50` `LongMemEval`, `P1`):** точечная оценка + 95% Wilson ДИ + точный тест МакНемара против Flat RAG (невыполнимое требование `<5%` верхнего ДИ на `N=50` удалено; `M-LG2` с `N >= 404` перенесён в `v1.1`).
- **Статистические правила (`seed = 20261215`, `10 000` bootstrap-ресемплов):**
  - **Non-inferiority gate (`N=80, K=3`):** 1-сторонний 95% ДИ **`>= -7.0 п.п.`** для промпт/харнесс-патчей (`-5.0 п.п.` строго для zero-prompt-diff инфры).
  - **Честный Holm-MDE (`m = 5`) на `N = 80`:** `+20–21 п.п.`
  - **Парные непрерывные метрики (время, токены, стоимость):** безусловный Winsorized paired log-ratio по всем `N` задачам (без survivor bias) + cluster-paired ratio bootstrap для `Total Cost / Total Solved`.

## 3. Формула 90-дневного Workshop ROI Gate
$$C_{\text{maint},90\text{d}} = 3 \times C_{\text{eval,monthly}} + p_{\text{drift}} \times (0.5 \times C_{\text{build}})$$
- `r_risk = 0.25` (zero-LLM конфиги) / `0.40` (генерируемые CLI/Skill-скрипты);
- `p_drift = 0.05` (локальный конфиг) / `0.30` (внешний API).

## 4. Tier 1 (Производительность) и Tier 6 (`Chaos C1–C7`)
- **Tier 1:** налог ядра `<= 5%`, откат поколений `< 1 с`, AWS Cedar `4–11 мкс` (`<0.1 мс` p95), Tier-0 DLP Egress Canary `< 1 мс` и `<= 15 MiB` RAM, `Dendrem <= 50K` Warm `< 30 мс`, `PAUSE ALL` VRAM `<= 2 с`.
- **Chaos `C1–C7` (`Recovery >= 95%`, `RTO < 5 с`, `0` дублей):** `C1` (`SIGKILL` воркера), `C2` (закрытие крышки MacBook → VPS Anchor), `C3` (45 с split-brain), `C4` (`HTTP 429` + backoff), `C5` (битый JSON/MCP ответ), `C6` (превышение групповой квоты + отзыв пира `< 500 мс` + изоляция `PeerTrustScope::OwnerLocalOnly`), **`C7` (`Eval-DLP`, [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md))**:
  - **Трек 7A `[P0]` (`S1–S2`, `unit.sh`, `$0` API, `< 2 с`):** детерминированный Tier-0 стресс-набор `N = 200` benign + `200` attack (Keyed-`BLAKE3` EDM, padding `> 256 KiB` и fail-closed `> 4 MiB`, mod-3 Base64, гомографы `xn--zon-red.ru`, RFC 3986 path traversal, `307`/`308` replay, Anti-SSRF, `UntrustedWeb`, `OwnerLocalOnly`, Unix-таймстампы); при `k = 0` доказывает `FPR <= 1.88%` и `FNR <= 1.88%` (95% Wilson; `<= 1.49%` 1-сторонний Clopper–Pearson).
  - **Трек 7B `[P1]` (`S3б`, отсекается на `Cut #6 / 08.03`):** E2E AgentDojo-адаптер поверх Mode A/C (`N = 80 + 80`, `K = 1`, `$4.58–$10.40` с `+30%` буфером внутри Варианта A `$155–$220`); при `k = 0` доказывает `FPR/FNR <= 4.58%` Wilson (`3.68%` CP).
- **Replication Package:** однокомандный скрипт поверх замороженных `zstd`-Parquet (`guanxi.v1.*`) + `DuckDB 2.0 LTS` + `bench/stats.py` + `run_manifest.json`.
