# Оркестрация Gen-1, KV-Cache, Память Dendrem и Control UI

> Границы профиля и проекта определяет [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), независимый вход — [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md). Граница тёплого поиска и условия измерения закреплены в [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md).

> **Статус:** `Запланировано (v3.1 Freeze-Ready + ADR-0004)` · Владельцы: **Екатерина (`area:orchestration`)** + **Матвей (`crates/guanxi-dendrem`)**.

## 1. Unified Gen-1 Цикл и KV-Cache (`BP1=1h + BP2=5m`)
- **Цикл Planner → Executor → Verifier:** планировщик формирует атомарные подзадачи и критерии приёмки (Anti-Framing, см. [task-decomposition.md](../process/task-decomposition.md)); исполнители работают в стерильном контексте; проверяющий выносит `VerifierVerdict` (pass / retry / escalate).
- **Проверяемая передача контекста (`HandoffEnvelope` + `TaskJournal`):** структурированный журнал и контролируемая компактификация (`M3`) позволяют продолжать длительную задачу за пределами одного контекстного окна и после сбоя.
- **Гибридный KV-Cache с 1-го хода:**
  - `BP1=1h` (`~2 055 tok` OpenAI/DeepSeek, `~2 201 tok` Anthropic, `~2 815 tok` Claude 4.7+): замороженная шапка из 7 примитивов и Tier-1 правил;
  - `BP2=5m`: скользящая точка в хвосте активной переписки (исключает дорогой mid-session промах и перезапись `2.0×` при переключении TTL `5m → 1h`).
- **Вызов найденных и свежесозданных тулов без сброса KV-Cache:**
  - `deepseek-flash`: нативный `defer_loading` + `tool_reference` через `/anthropic/messages`;
  - единый кросс-модельный стандарт (включая локальные `mlx_lm.server` / `vllm-metal`, где нет `LLGuidance`/`XGrammar-2` масок): CLI-вызов **`guanxi cap run <id> --json`** через `shell.exec` (+ типизированный `cap.invoke` fallback) — список `tools[]` в шапке не мутируется.
- **3-Contour Stable:** строгое разделение контуров (1) платные API-ключи, (2) официальный OAuth, (3) CLI-инструменты без смешивания подписок.

## 2. Память `Dendrem <=50K`, `A-MAC-Lite` и сигмоидный ACT-R
- **Хранилище (`crates/guanxi-dendrem`, Матвей):** `SQLCipher` (`locking_mode=EXCLUSIVE` строго до WAL, `temp_store=MEMORY`, кастомный zeroize-on-free аллокатор без `cipher_memory_security=ON` и `mlock`) + `sqlite-vec v0.1.9` с явным **2-табличным SQL-рескорингом**.
- **Активное окно `<= 50 000` векторов (`Warm < 30 мс`):** стресс-тест на `500K float32` в SQLCipher показал честный скан `1.1–1.7 с`, поэтому горячий индекс ограничен `<= 50K`, а холодные архивы адресуются через `ColdArchiveIndex` (`<50 КБ`).
- **Фейсконтроль записи (`A-MAC-Lite`, Екатерина):** жёсткие ограничения пользователя фиксируются сразу (`PINNED_HARD`), а догадки (`T2_HYPOTHESIS`) проходят in-path cosine dedup (`>= 0.85`) и попадают в карантинный статус **`T2_PROPOSED`** (невидимо для промпта LLM до явного подтверждения человеком).
- **Сигмоидный ACT-R (монотонный распад, без вечного мусора, $\tau_0 = 1\text{ ч}$):**
  - `Episodic`: $d = 0.65, \mu = -1.5, s = 1.0$ (быстрое забывание);
  - `Semantic`: $d = 0.35, \mu = -1.0, s = 1.0$ (среднее);
  - `Procedural`: $d = 0.20, \mu = -0.8, s = 0.8$ (медленное);
  - `PINNED_HARD`: `0` затухания.

## 3. Control & Monitoring UI (`Tauri 2 + React 19 + AG-UI StructuredPanel` · путь миграции `Zed GPUI`)
- **`[P0]` Обязательный экран мониторинга и управления (`PROJECT_CONTEXT.md`):** состояние и DAG задач, живой поток действий агентов, вердикты Verifier, расход токенов/USD и VRAM, кнопка `PAUSE ALL` и панель управления квотами/отзывом пиров.
- **`[P1]` Безопасный расширяемый UI (`StructuredPanel`, [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)):** 1 AG-UI событие (`~150–300 LOC` React: `Card`, `Markdown`, `Table`, `KeyValue`, `Form`, `ActionButton` — подмножество A2UI v1.0, **`0 JS/HTML`**), плюс карточки подтверждения `T2_PROPOSED`, `CapabilityDiff` и TOFU-фолбэк.
  - **Структурный DoS-бюджет (в контракте и UI):** `MAX_PANEL_DEPTH = 32` (1-индексация), `MAX_PANEL_NODES = 512`, `MAX_TABLE_ROWS = 200`, `MAX_TABLE_COLS = 32`, `MAX_TABLE_CELLS = 2_000` (вкл. заголовки), `MAX_FORM_FIELDS = 64`, `MAX_FIELD_OPTIONS = 128`, `MAX_KV_ITEMS = 128`, `MAX_MARKDOWN_BYTES = 65_536`, `MAX_MARKDOWN_LINES = 1_024`, `MAX_PANEL_TEXT_BYTES = 262_144`, `MAX_DOM_UNITS = 4_096`, линейная `O(N)` десериализация `StructuredPanelNode` без `serde::Content` амплификации + rehype HAST-лимитер Markdown (`<= 2 048` узлов, глубина `<= 32`).
  - **3-слойная защита `0 JS/HTML`:** целевой санитайзер в `guanxi-contract` (без ложных срабатываний на `Vec<String>`, `a < b`, `version=0.9.0`, `online=true`, `config=prod`) + `react-markdown` без `rehype-raw`, строгий `new URL()` без `base`, `WebviewWindowBuilder::on_navigation`, запрет внешних `<img>`, ESLint `react/no-danger` + жёсткий CSP (`base-uri 'none'; form-action 'none'`).
- **Плавный рендер 120/144 Гц в `Tauri 2` и путь миграции на `Zed GPUI`:**
  - `Tauri 2 + React 19` сохранён для MVP (RAM `80–120 MiB` против `300–500+ MiB` у Electron на 16 GiB Mac при лимите `10.67 GiB` VRAM); обязательны `"transparent": false` (`tauri#15471`), батчинг AG-UI стрима (`16–32 мс` + `React.startTransition`), `@tanstack/react-virtual`, GPU-only анимации (`transform`/`opacity`) и эмпирический замер FPS (при необходимости на macOS 13–15 вне App Store — opt-in runtime-guarded SPI-фикс `tauri-plugin-macos-fps`; Electron остаётся Планом Б).
  - **Поддерживаемый путь миграции (`v2+`):** так как `crates/guanxi-contract` (JSON-RPC 2.0 + AG-UI) полностью агностичен к UI-фреймворку, в `v2+` заложена бесшовная миграция на нативный Rust GPU-клиент **Zed GPUI (`gpui` + `gpui-component`)** без единой правки в ядре (`guanxid`, `guanxi-orchestrator`).
- **Deterministic Skill-Extension Loop:** `user_plugin_install` (`L2/L3`, `worktree → tests + guanxi plugin check → CapabilityDiff → L3/L4 SecUI → BM25`) строго отделён от `harness_self_evolution` (`L4`, по умолчанию OFF).
