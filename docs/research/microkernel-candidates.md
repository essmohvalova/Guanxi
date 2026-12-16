# Исследование открытых модульных каркасов для микроядра Guanxi v1.0.0

> **Примечание `Guanxi v3.1` (16.12.2026):** это исходное предпроектное исследование от 10.12.2026. Актуальные утверждённые решения (`AWS Cedar` вместо Biscuit, отказ от `05-ebpf-jev` и архивированного `MinIO OSS`, вынос `Wasmtime N-2 WIT` / `Loro` / `Kopia` в `v1.1/v2+`, честный бюджет `$155–220`) зафиксированы в [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md) и [логе ревью v3.1](v3.1-architecture-review-log.md).

> **Статус:** завершённый аналитический срез на **10 декабря 2026 года** (артефакт закрытия GitHub Issue `#5`).
> **Подсистема:** `area:runtime` (Матвей) с выходом на `area:contract` (`needs:joint-review`).
> **Связанные документы:** [Боли и принципы](../principles.md) · [Топ-10 харнессов](coding-agent-harnesses/README.md) · [Источники](coding-agent-harnesses/sources.md) · [Архитектура микроядра и Rust-стек](../architecture/os-security-vault-governor.md)
> **Эпистемическая разметка:** **`[Факт]`** — проверенные характеристики кода, протоколов и бенчмарков; **`[Вывод для RFC]`** — база для технического проектирования (без преждевременной фиксации кода реализации).

---

## 1. Цель исследования и критерии отбора (Issue #5)

Задача исследования — определить, на базе каких открытых компонентов строить «чистое» полностью настраиваемое микроядро **Guanxi `v1.0.0`**, удовлетворяющее принципу *Reuse > Build* ([principles.md](../principles.md)) и четырём жёстким архитектурным требованиям:

1. **Полная заменяемость компонентов:** агентный цикл, управление контекстом и сжатием, пул моделей, инструменты, память, субагенты и UI-поверхности должны заменяться декларативно — вплоть до полной кастомизации пользователем или агентом (Creator Mode).
2. **Изолированная плагинная модель:** ошибка или prompt-injection в одном расширении не должна ронять систему или получать неконтролируемый доступ к секретам и файловой системе хоста.
3. **Гарантированный атомарный откат к снапшоту (NixOS-style):** наличие неприкосновенного слоя загрузки (Tier-0), который агент не может изменить или «окирпичить», с мгновенным откатом к рабочему поколению (`gen-N`) при сбое.
4. **Кроссплатформенный лёгкий рантайм и распределённость:** низкий footprint на десктопе (macOS/Linux/Windows), работа фонового демона на личном VPS, тонкий доступ с Web/Mobile и проверяемый cross-node handoff.

---

## 2. Верифицированный разбор шести кандидатов `[Факт]`

### 2.1. DeepSeek Harness (`deepseek-ai/deepseek-harness`, модель Cordis)
- **Стек и лицензия:** TypeScript / Node.js 24.9+ (~150+ МБ footprint), **MIT** ([GitHub](https://github.com/deepseek-ai/deepseek-harness), [packages/README.md](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/README.md)).
- **Модульность:** построен на IoC/service-контейнере **Cordis** (`@deepseek-ai/cordis`) с принципом *«everything is a plugin»*. Плагин экспортирует `apply(ctx: Context)`, регистрирует сервисы, события и **обратимые эффекты (reversible effects)** — при выгрузке плагина все его подписки автоматически разматываются без рестарта. Конфигурация собирается из слоёв (`cordis.patch.yml`) и профилей (`web`, `headless`, `sdk`, `acp`) поверх `dsh-base`.
- **Бенчмарк (v0.1.14):** `−2,3 п. п.` на Terminal-Bench / **`+2,7 п. п. [+0,5; +4,9]`** на DeepSWE ([sources.md](coding-agent-harnesses/sources.md)).
- **Ограничения как ядра Tier-0:**
  - философия «нет привилегированного ядра» конфликтует с требованием неизменяемого загрузчика;
  - плагины исполняются **in-process в одном V8-процессе без memory/capability-изоляции**;
  - нет атомарных дисковых поколений и автофолбэка при краше; Node.js-рантайм тяжёл для мобильных устройств и системного демона.
- **Вердикт:** лучший **донор паттернов композиции** (слои, профили, обратимые эффекты) для Tier-1, но **не подходит** как Tier-0 микроядро.

### 2.2. Pi (`earendil-works/pi`)
- **Стек и лицензия:** TypeScript / Node.js 22.19+ (~100 МБ), **MIT** ([GitHub](https://github.com/earendil-works/pi), [Extensions API](https://docs.pi.dev/latest/extensions)).
- **Сильные инженерные примитивы:**
  - **Append-only Session Tree (DAG) в JSONL** (`uuid` + `parentUuid`, типы `session`, `message`, `compaction`, `branchSummary`, `custom`, `label`): ветвление `/tree` без разрушения истории и управляемая сборка контекста от текущего листа к корню;
  - **Граница Парето по цене/качеству** во всех 4 бенчмарках *HarnessTax* ([arXiv:2612.05657v1](https://arxiv.org/abs/2612.05657v1)).
- **Ограничения:** расширения (`~/.pi/agent/extensions/`) выполняются **внутри процесса хоста с полными правами ОС**; нет песочницы плагинов, нет Tier-0 поколений и распределённого демона.
- **Вердикт:** берём **Session Tree DAG** в модель `State Store`, а сам Pi — как **подключаемый Tier-1 исполнитель** и эталонный cost-efficient baseline.

### 2.3. OpenCode (`anomalyco/opencode`)
- **Стек и лицензия:** TypeScript + нативные Rust-компоненты CLI (`opencode-native` preview, дек 2026), **MIT** ([GitHub](https://github.com/anomalyco/opencode), [документация](https://opencode.ai/docs/)).
- **Сильные стороны:** чистая **Server-Client архитектура** (CLI, Desktop, Web, сторонний Android), плагины `@opencode/plugin` (`setup(ctx)` с очисткой), отказоустойчивые MCP-клиенты; 1-е место по совокупному сигналу v0.1.14 (**`+2,2 / +3,2 п. п.`**) и по *Cross-Model Fit* в *When Agents Fail* ([arXiv:2610.32483v1](https://arxiv.org/html/2610.32483v1#S6.SS3)).
- **Ограничения:** серверные плагины работают in-process в TS без WASM/capability-песочницы; нет Tier-0 поколений и cross-node handoff.
- **Вердикт:** подключаем как **готовый Tier-1 агент (через ACP/HTTP)** и главный multi-model baseline в `guanxi-bench`.

### 2.4. Herdr (`herdrdev/herdr-core`)
- **Стек и лицензия:** чистый **Rust**, единый бинарник (~10–20 МБ, без Electron), **Apache-2.0** ([herdr.dev](https://herdr.dev), [herdr-core](https://github.com/herdrdev/herdr-core)).
- **Сильные стороны:**
  - **Headless-демон «draws nothing»:** держит персистентные PTY-сессии в фоне, переживает обрывы SSH и перезапуск UI, автоматически восстанавливает CWD через OSC;
  - **Самодокументируемый OpenRPC Unix Socket API** (`hc schema`), координация агентов (`hc run/send/wait/read`) и семантический статус **OSC 7501** (*working / blocked / idle / done*) вместо парсинга экрана.
- **Ограничения:** это именно *PTY-мультиплексор*, а не полноценный агентный микрокернел — в нём нет WASM-песочницы, поколений Tier-0, модельного/прокси-роутера, структурированного Handoff DAG, квот и A2UI.
- **Вердикт:** ближайший системный предок `guanxid`. **Reuse:** используем `herdr-core` как готовый PTY-адаптер для 1st-party CLI-агентов (Claude Code, Codex CLI, OpenCode) и заимствуем паттерн *headless Rust daemon + JSON-Schema Socket API*.

### 2.5. OpenHands SDK (`OpenHands/software-agent-sdk`)
- **Стек и лицензия:** Python (~300+ МБ + Docker), **MIT** ([GitHub](https://github.com/OpenHands/software-agent-sdk)).
- **Сильные стороны:** чистая 4-пакетная декомпозиция (`sdk`, `tools`, `workspace`, `agent-server`), абстракция `Workspace` для прозрачного переключения между локальным хостом и Docker/Kubernetes.
- **Ограничения:** на DeepSWE v0.1.14 уступил контролю (`−7,0 п. п. [−9,3; −4,7]`); тяжёлый Python-стек не подходит для лёгкого локального микроядра и мобильных поверхностей.
- **Вердикт:** заимствуем концепцию событийного **`Workspace`** для удалённых песочниц, но не берём Python SDK в основу ядра.

### 2.6. WebAssembly Component Model (`wasmtime` + WIT + WASI 0.2/0.3) и открытый стек протоколов (MCP / ACP / A2A / A2UI)
- **Стек и лицензия:** **Wasmtime** (Rust, **Apache-2.0 with LLVM exception**, <20 МБ embed) ([docs.wasmtime.dev](https://docs.wasmtime.dev/), [wasi.dev](https://wasi.dev/)).
- **Сильные стороны:**
  - **WIT (WebAssembly Interface Types)** задаёт строго типизированный языково-независимый ABI: Tier-1 плагины пишутся на Rust, TypeScript (`jco`), Python (`componentize-py`) или Go (`TinyGo`) и запускаются без перекомпиляции на всех ОС;
  - **Истинная capability-изоляция внутри процесса:** отдельная линейная память (`Store`), нулевые права по умолчанию (доступ только к явно прокинутым host-импортам) и детерминированные лимиты CPU через **fuel / epoch interruption** (зависший плагин прерывается за микросекунды, не роняя демон);
  - *Сравнение с Extism* ([extism.org](https://extism.org/docs)): Extism проще для байтового/JSON-обмена, но скрывает богатую типизацию WIT и нативные async-стримы WASI 0.3; прямой `wasmtime::component` даёт полный контроль над fuel/memory, а для простых пользовательских скриптов достаточно одного стандартного WIT-world `guanxi:plugin/simple-json`.
  - **Внешние открытые протоколы (ортогональные слои):** **MCP** (инструменты/данные, AAIF), **ACP** (IDE/Shell ↔ coding-агент, Zed/JetBrains), **A2A** (агент ↔ независимый агент, Linux Foundation), **AG-UI + A2UI v1.0 + MCP Apps v1.0** (агент ↔ UI).

---

## 3. Сводная матрица сравнения кандидатов

| Кандидат | Язык / Footprint | Лицензия | Полная заменяемость компонентов | Плагинная изоляция | Гарантированный атомарный откат | Кроссплатформенность (6 ОС/Web) | Роль в Guanxi `v1.0.0` |
|---|---|---|---|---|---|---|---|
| **DeepSeek Harness (Cordis)** | TS / Node 24.9+ (~150 МБ) | MIT | Очень высокая (IoC `ctx`, слои, reversible effects) | Нет (in-process V8, права хоста) | Нет Tier-0 и дисковых поколений | Desktop/Server/Web; нет mobile | **Донор паттернов** композиции Tier-1 |
| **Pi** | TS / Node 22.19+ (~100 МБ) | MIT | Высокая (минимальное ядро + extensions) | Нет (in-process TS, права хоста) | Только ветвление истории `/tree` | CLI / Node; нет mobile | **Донор Session DAG** + Tier-1 воркер + Pareto baseline |
| **OpenCode** | TS (+ Rust CLI preview) | MIT | Средне-высокая (Server-Client, MCP/ACP) | Нет (in-process TS server plugins) | Чекпоинты сжатия, нет Tier-0 | CLI/Desktop/Web + сторонний Android | **Tier-1 агент (ACP)** + главный multi-model baseline |
| **Herdr (`herdr-core`)** | **Rust** (~10–20 МБ) | Apache-2.0 | Низкая для логики агента (PTY-слой) | Out-of-process PTY + socket API | Персистентные PTY, нет поколений конфига | macOS/Linux + remote SSH | **Reuse (PTY-адаптер CLI)** + эталон headless-демона |
| **OpenHands SDK** | Python (~300+ МБ + Docker) | MIT | Высокая внутри Python (4 пакета) | Docker/K8s `Workspace`, нет лёгкого plugin sandbox | Нет Tier-0 поколений | Linux/macOS/Server | **Донор абстракции `Workspace`** |
| **Wasmtime (WIT) + MCP/ACP/A2A/A2UI** | **Rust** (<20 МБ embed) | Apache-2.0 / MIT | **100% языково-независимая** | **Строгая capability-изоляция** (memory + fuel + WASI) | Поверх BLAKE3 CAS-манифестов в Tier-0 | **Все 6 платформ** | **Целевой Plugin & Protocol ABI микроядра** |

---

## 4. Итоговый вывод — база для RFC `v1.0.0` `[Вывод для RFC]`

**Ни один готовый открытый харнесс не закрывает связку «неубиваемый Tier-0 Bootloader + NixOS-откат поколений + capability-изоляция плагинов + распределённый mesh с квотами».** В то же время переписывать с нуля агентные циклы, протоколы инструментов, PTY-мультиплексоры и UI-рендереры противоречит принципу *Reuse > Build*.

Отсюда вытекает целевая формула для будущего RFC (детализирована в [microkernel-and-rust-stack.md](../architecture/os-security-vault-governor.md)):

1. **Пишем своё компактное Tier-0 микроядро (`guanxid` на Rust, ~3–5 тыс. LoC на цикл КТ1/MVP):**
   - read-only подписанный Bootloader, BLAKE3 CAS Generation Store (`STAGED → TRIAL → BLESSED | QUARANTINED` с `greenboot`-пробами и Bare Rescue Mode);
   - изоляция профилей, Capability & Sandbox Gate (Eclipse Biscuit + Wasmtime + OS sandbox), `iroh` P2P/VPS mesh, State Store (SQLite WAL + Session DAG + `zstd`-Parquet lake) и гибридный роутер моделей/прокси.
2. **Максимально переиспользуем экосистему в Tier-1 и клиентском слое:**
   - **`wasmtime` Component Model (WIT)** — изолированные in-daemon плагины (контекст, compaction, фильтры, кэши);
   - **MCP / ACP / A2A / AG-UI + A2UI v1.0 + MCP Apps** — открытые протоколы без вендорской привязки;
   - **`herdr-core`** — PTY-обёртка для официальных 1st-party CLI-агентов (Claude Code, Codex CLI, Antigravity);
   - **OpenCode и Pi** — готовые подключаемые исполнители и научные baseline-эталоны;
   - **Tauri 2.0 + React/TS + A2UI React Renderer (+ Web/PWA)** — единая кроссплатформенная оболочка поверх headless `guanxid`.

### Открытые вопросы для совместного ревью перед заморозкой `Contract v1` (КТ1)
- Финальный формат сериализации на границе `guanxid ↔ orchestrator` (JSON-RPC 2.0 + SSE/AG-UI vs gRPC `tonic` + WebSocket).
- Минимальный набор `greenboot`-проб в прототипе КТ1 (достаточно ли 3 проб на КТ1 до появления полного A2UI-бандла).
- Порядок подключения первого внешнего Tier-1 исполнителя в MVP (`Pi` vs `OpenCode` через ACP vs минимальный встроенный bash-loop).
