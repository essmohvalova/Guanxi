# Эволюция индустрии AI-агентов (2024 — декабрь 2026): от Prompting и Skill-Maxxing к Dark Factories и Agent Runtime OS

> **Примечание `Guanxi v3.1` (16.12.2026):** это исходное предпроектное исследование от 10.12.2026. Актуальные утверждённые решения (`AWS Cedar` вместо Biscuit, отказ от `05-ebpf-jev` и архивированного `MinIO OSS`, вынос `Wasmtime N-2 WIT` / `Loro` / `Kopia` в `v1.1/v2+`, честный бюджет `$155–220`) зафиксированы в [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md) и [логе ревью v3.1](v3.1-architecture-review-log.md).

> **Статус:** аналитическое исследование (срез на **10 декабря 2026 года**).
> **Связанные документы:** [Боли и принципы](../principles.md) · [Топ-10 харнессов](coding-agent-harnesses/README.md) · [Обзор рынка](coding-agent-harnesses/market-landscape.md) · [Микроядро и Rust-стек](../architecture/os-security-vault-governor.md)
> **Эпистемическая разметка:** в документе явно разведены **`[Факт]`** (проверенные даты, публикации, релизы и бенчмарки) и **`[Гипотеза Guanxi]`** (архитектурный синтез и позиционирование проекта).

---

## Главный вывод: Закон расщепления харнесса

Ключевой стратегический вопрос при проектировании Guanxi на конец 2026 года: *уходит ли harness engineering на второй план перед «тёмными фабриками» (Dark Factories / Factory-of-Factories) и проактивными агентами, или харнесс эволюционирует в универсальную ОС / суперапп?*

**Вердикт `[Гипотеза Guanxi, опирающаяся на эмпирику H2 2026]`:** **harness engineering не исчезает — он расщепляется на два разных слоя.**

1. **Когнитивная «клетка» отмирает (The Bitter Lesson).** Толстые системные промпты с микроменеджментом шагов, зоопарк из 20 специализированных файловых обёрток и неконтролируемый *skill-maxxing* на сильных моделях конца 2026 года часто ухудшают результат и раздувают стоимость в 2–3× (*Microsoft Freehand*, *HarnessTax*, эксперимент DeepMind с единым `bash`).
2. **Системный Мета-Харнесс (Agent Runtime OS) становится обязательным субстратом.** Ни **Dark Factories** (StrongDM, Gas Town, OpenAI Symphony, Factory Droid Missions, Paperclip), ни **Always-On проактивные агенты** (OpenAI Dots, Grok Bot, OpenClaw, Hermes), ни **Generative UI** (AG-UI, A2UI v1.0, MCP Apps v1.0) не работают безопасно, дёшево и кросс-девайсно «в воздухе». Даже модель следующего поколения остаётся stateless-функцией над токенами и физически не может сама себе гарантировать:
   - детерминированную изоляцию, песочницы, разделение профилей жизни и мгновенный отзыв прав;
   - проверяемое структурированное состояние и верификацию вне окна чата;
   - гибридную экономику (минимализм *Freehand* работает на флагманах, но **пропадает на моделях классом ниже**, а чисто-флагманские фабрики стоят сотни/тысячи долларов в день);
   - неубиваемое микроядро с атомарным откатом конфигураций (NixOS-поколения) и безопасную фоновую самоэволюцию (*Gated Dreaming* через скрытые evals).

---

## 1. Таймлайн эволюции рынка (2024 → декабрь 2026): пять эпох

```mermaid
flowchart LR
    E1["Эпоха 1 · 2024\nPrompting, Chains, RAG\nCanvas · MCP · Effective Agents"]
    E2["Эпоха 2 · 2025\nSkill-Maxxing & Context Eng\nClaude Code · AAIF · AGENTS.md"]
    E3["Эпоха 3 · 2026\nHarness Eng -> Bitter Lesson\nFreehand · Pi · OpenCode · Cordis"]
    E4["Эпоха 4 · 2026\nAlways-On & Proactive OS\nDots · Grok Bot · OpenClaw · Hermes"]
    E5["Эпоха 5 · 2026\nDark Factories & Dreaming\nRalph · StrongDM · Gas Town · Symphony"]

    E1 --> E2 --> E3
    E3 --> E4
    E3 --> E5
    E4 --> S["2027 Конвергенция:\nAgent Runtime OS + A2UI / MCP Apps"]
    E5 --> S
```

### Сводная карта пяти эпох

| Эпоха | Доминирующая парадигма | Ключевые вехи и даты `[Факт]` | Что доказало пользу | Где упёрлось в потолок |
|---|---|---|---|---|
| **1. Статические цепочки и RAG** *(2024)* | Ручной промптинг, жёсткие DAG, первые боковые редакторы | OpenAI Canvas (3 окт 2024), MCP (25 ноя 2024), Anthropic *Building Effective Agents* (дек 2024) | Базовые паттерны (routing, orchestrator-workers, evaluator-optimizer), разделение workflow vs agent | Хрупкость на открытых многошаговых задачах, нет автономной верификации и переноса контекста |
| **2. Skill-Maxxing и Context Engineering** *(2025)* | Взрыв MCP-серверов, `SKILL.md`, хуки, субагенты, управление контекстом | Claude Code (24 фев 2025), Letta *Sleep-time Compute* (апр 2025), AG-UI (12 мая 2025), Anthropic *Context Eng* (сен 2025) и *Long-Running Harnesses* (ноя 2025), OpenAI Apps SDK (6 окт 2025), AAIF Linux Foundation (9 дек 2025; Agent Skills переданы 22 окт 2026) | Унификация инструментов (MCP) и переносимых процедур (`AGENTS.md`, `agentskills.io`) | *Context Rot*, конфликт плагинов, **HarnessTax** (рост цены без прироста качества), высокий порог настройки |
| **3. Harness Engineering → The Bitter Lesson** *(фев–дек 2026)* | Формализация `Agent = Model + Harness` → разворот к минимализму и модульным микроядрам | Hashimoto (5 фев 2026), OpenAI Harness Eng (11 фев 2026), Fowler/Böckeler (фев–май 2026), Anthropic Harness Design (мар 2026), *Beyond the Model* (сен 2026), *When Agents Fail* (окт 2026), **Freehand** и **HarnessTax** (дек 2026), DeepMind Bash-only (конец 2026) | Минимальный цикл (`Pi`, `Freehand`, 1-Bash) до 2× дешевле на флагманах; `OpenCode` лидирует по Cross-Model Fit; детерминированные сенсоры > LLM-ревью | Минимализм ломается на слабых/локальных моделях; голый CLI не даёт кросс-девайсности, изоляции и пулинга ресурсов |
| **4. Always-On / Proactive Personal OS** *(2026)* | Агенты в фоне 24/7 с расписаниями, облачными VM и мессенджерами | Claude Cowork (12 янв 2026 → слит с Claude 16 сен 2026), OpenClaw (2026), Claude Managed Agents (8 апр 2026), Grok Bot (бета 11 авг / v1.0 ноя 2026), OpenAI Dots (29 сен 2026), Hermes Agent | Выход из реактивного чата; работа при закрытом ноутбуке и проактивные уведомления | Облачные (Dots, Grok Bot): vendor lock-in, общий security perimeter VM. Локальные (OpenClaw, Hermes): unbounded blast radius, атаки через навыки, runaway bills |
| **5. Dark Factories, Factory-of-Factories и Dreaming** *(2026)* | Автономные фабрики кода/контента с внешними оракулами + фоновая консолидация памяти | Ralph Wiggum Loop (сер. 2025 → бум 2026), Gas Town (1 янв 2026), StrongDM Software Factory (фев 2026), Paperclip AI (4 мар 2026), Claude Code Auto-Dream (24–26 мар 2026), OpenAI Symphony (мар–апр 2026), Factory Droid Missions | Fresh-context итерации + состояние на диске побеждают деградацию окна; holdout-сценарии и Digital Twins заменяют ручное ревью | Экстремальная стоимость (ориентир StrongDM — \$1 000/день/инженер); самомодификация без скрытых evals порождает тихие регрессии (*PAST-Bench*, *Harness Evolution*) |

---

## 2. Эмпирический перелом конца 2026 года `[Факт]`

### 2.1. Почему «толстые харнессы» потеряли монополию
- **Microsoft Freehand (декабрь 2026)** ([сайт](https://microsoft.github.io/FreeHand/), [GitHub](https://github.com/microsoft/FreeHand)): свёл харнесс к ~200-словному промпту, одному инструменту `bash`, редактируемому моделью файлу истории и счётчику ресурсов. На трёх сильных моделях (GPT-6 Astra, Claude Opus 5.5, Gemini 4 Carbon) в 11 конфигурациях по 5 бенчмаркам это дало **+5,1 п. п. при −49% цены** относительно штатных харнессов. **Критическая оговорка авторов:** *у моделей классом ниже преимущество исчезало* — им структурированная среда по-прежнему нужна.
- **Минималистичный Bash-эксперимент Philipp Schmid (Google DeepMind, конец 2026)** ([блог](https://www.philschmid.de)): урезание промпта до 574 токенов и замена ~20 специализированных инструментов на один `bash` сохранило точность на ~350 задачах при снижении стоимости почти в 2× за счёт высокого cache hit rate.
- **Научные абляции H2 2026** (подробнее в [sources.md](coding-agent-harnesses/sources.md)):
  - **HarnessTax** ([arXiv:2612.05657v1](https://arxiv.org/abs/2612.05657v1)): минималистичный **Pi** держит границу Парето во всех 4 бенчмарках; Claude Code стоил в 2,1× дороже без обнаруженного прироста; подагенты Codex **утроили стоимость** Terminal-Bench 2.0 без роста успеха.
  - **Beyond the Model** ([arXiv:2609.32459v1](https://arxiv.org/html/2609.32459v1#S5.SS3)): конкретное сжатие контекста отняло **3,85–4,86 п. п.**; узкоспециализированные подагенты стабильнее универсальных.
  - **CompactionBench** ([Microsoft Research](https://www.microsoft.com/en-us/research/publication/benchmarking-long-horizon-agent-context-compaction-with-compactionbench/)): многократное сжатие чата теряет ранние ограничения в зависимых цепочках.
  - **When Agents Fail** ([arXiv:2610.32483v1](https://arxiv.org/html/2610.32483v1#S6.SS3)): **OpenCode** лидирует по Cross-Model Fit (3 модели × 6 бенчмарков).
  - **PAST-Bench** ([arXiv:2608.04003](https://arxiv.org/abs/2608.04003)) и **Harness Evolution** ([arXiv:2607.12227v1](https://arxiv.org/html/2607.12227v1)): самоэволюция памяти и skills без скрытых holdout-тестов и равного бюджета переобучается и проигрывает простому test-time scaling.

### 2.2. Свежие релизы ноября — декабря 2026 `[Факт]`
- **Grok Build (30 ноября 2026):** слияние Cursor в экосистему Grok Build (редактор + облачные агенты + Rust TUI) ([анонс](https://grok.com/news/cursor-is-now-grok-build)).
- **OpenCode (v2.4.5 / v2.5.1, декабрь 2026):** отказоустойчивые MCP-соединения, интерактивный Desktop Question UI и превью нативного Rust CLI (`opencode-native`) ([GitHub](https://github.com/anomalyco/opencode)).
- **Pi + Herdr (декабрь 2026):** связка минималистичного `Pi` с персистентным Rust-рантаймом `herdr-core` (восстановление CWD через OSC-последовательности, сокетное OpenRPC API) ([Pi](https://github.com/earendil-works/pi), [Herdr](https://github.com/herdrdev/herdr-core)).
- **DeepSeek Harness / Cordis (декабрь 2026):** открытое MIT-ядро «всё есть плагин» с обратимыми эффектами и профилями (`web`, `headless`, `sdk`, `acp`) ([GitHub](https://github.com/deepseek-ai/deepseek-harness)).

### 2.3. Уроки Always-On агентов и Dark Factories `[Факт]`
- **OpenAI Dots** (анонс 29 сен 2026, [introducing-dots](https://openai.com/index/introducing-dots)) доказал массовый спрос на *выделенный облачный компьютер + встроенные time-budgets + self-wake*, но закрыт в экосистеме одного провайдера.
- **Grok Bot** (бета авг / v1.0 ноя 2026) показал силу браузерной автоматизации без API, но выявил критический риск *единого security perimeter* (все боты аккаунта делят одну VM и её сессии).
- **OpenClaw** ([openclaw.ai](https://openclaw.ai)) и **Hermes Agent** ([GitHub](https://github.com/NousResearch/hermes-agent)) доказали спрос на суверенный local-first/self-hosted рантайм с cron/heartbeat (`HEARTBEAT.md`), но наглядно показали опасности unbounded blast radius, небезопасных дефолтов (`write_approval=false`) и runaway-счетов без жёстких предохранителей.
- **Ralph Wiggum Loop** ([ghuntley.com/ralph](https://ghuntley.com/ralph)), **StrongDM Software Factory** ([factory.strongdm.ai](https://factory.strongdm.ai)), **Gas Town** ([GitHub](https://github.com/steveyegge/gastown)), **OpenAI Symphony** ([GitHub](https://github.com/openai/symphony)), **Paperclip AI** ([GitHub](https://github.com/paperclipai/paperclip)) и **Factory Droid Missions** ([документация](https://docs.factory.com/droid-cli/overview)) зафиксировали три закона промышленной автономности:
  1. *Fresh-Context Principle:* убивать грязное окно и хранить состояние на диске / в версионируемой БД;
  2. *External Oracles:* принимать работу по holdout-сценариям, валидационным контрактам и Digital Twins, а не по «честному слову» генератора;
  3. *Control Plane Governance:* бюджеты, квоты, аудит и оркестрация отделены от самих воркеров.
- **Sleep-time Compute** ([arXiv:2504.13171](https://arxiv.org/abs/2504.13171)) и **Claude Code Auto-Dream (`/dream`, март 2026)** перевели консолидацию памяти и оптимизацию в фоновый режим простоя — но для безопасности этот цикл требует обязательного holdout-eval гейта (*Gated Dreaming*).

---

## 3. Прорыв за пределы текстового чата: открытый стек Generative UI `[Факт]`

К концу 2026 года сформировался открытый трёхуровневый стек вывода интерактивных интерфейсов агента, компоненты которого дополняют, а не заменяют друг друга:

```mermaid
flowchart TB
    Core["Guanxi Core & Orchestrator"]
    Bus["1. Шина событий: AG-UI\nSSE / WebSockets · State Sync · Tool & Lifecycle Events"]
    subgraph Payloads["2. Полезная нагрузка UI"]
        A2["A2UI v1.0 (Google, ноя 2026)\nДекларативный JSON по белому каталогу\nНативный рендер (React / Flutter / SwiftUI / Voice)"]
        MCPA["MCP Apps v1.0 (SEP-1865, янв 2026)\nИзолированный HTML/JS в sandboxed iframe\nСложные виджеты (Excel, PDF, графики)"]
    end
    Client["3. Клиенты: Desktop (Tauri 2) · Web/PWA · Mobile · Voice-First"]

    Core <--> Bus
    Bus <--> A2
    Bus <--> MCPA
    A2 --> Client
    MCPA --> Client
```

- **AG-UI** ([ag-ui.com](https://ag-ui.com), май 2025): событийная шина *Агент ↔ UI* (стриминг шагов, синхронизация состояния).
- **A2UI v1.0** ([a2ui.org](https://a2ui.org/), стабильный релиз ноябрь 2026): безопасный декларативный JSON-поток поверх утверждённого каталога нативных компонентов (без исполнения сырого JS модели — идеально для карточек приёмки, диффов, бюджетов времени/денег и мобильного/голосового режимов).
- **MCP Apps v1.0** ([SEP-1865](https://apps.extensions.modelcontextprotocol.io/), стабильный релиз январь 2026): sandboxed iframe-виджеты от сторонних MCP-серверов (Excel/PDF/графики телеметрии).

---

## 4. Шесть незакрытых пробелов рынка → Ниша Guanxi `[Гипотеза Guanxi]`

| Незакрытый пробел (декабрь 2026) | Текущее состояние рынка | Ответ Guanxi |
|---|---|---|
| **1. Кросс-девайс непрерывность и live offload** | Dots/Grok Bot — vendor lock-in в облаке; OpenCode/Pi — локальный CLI | Mesh пользовательских узлов (`iroh`) + проверяемый Cross-Node Handoff («закрыл ноутбук → VPS → телефон») |
| **2. Неубиваемое Tier-0 ядро и откат поколений** | Grok Bot — shared VM; OpenClaw/Hermes — риск самополомки и небезопасные дефолты | Иммутабельный Rust-загрузчик Tier-0 + NixOS-поколения Tier-1 (`gen-N`) + физическая изоляция профилей жизни |
| **3. Научный контроль HarnessTax и абляции** | Нет встроенной A/B-проверки ROI каждого плагина, субагента и режима | Встроенный стенд `guanxi-bench` + Pre-Flight бюджет времени/денег + гибридный роутинг |
| **4. Суверенный пул локальных GPU + API + подписок** | Проприетарные сервисы заперты на 1 провайдера; OpenCode не делит кластер GPU | Двухконтурный `guanxi-router` (локалка + API-пул + официальные CLI по ACP) + sticky proxy-профили + peer-квоты |
| **5. Local-first телеметрия + Gated Dreaming** | Auto-Dream / Hermes меняют память без скрытых регрессионных тестов | SQLite WAL → `zstd`-Parquet/DuckDB озеро + 5-этапная «Ночная мастерская» с Capability-Preserving Holdout Gate |
| **6. Адаптивный Generative UI + Когнитивные режимы** | Либо «стена текста» в CLI, либо закрытые облачные UI | AG-UI + A2UI v1.0 + MCP Apps + Progressive Disclosure (`Lite → Factory OS`) и 4 когнитивных режима |

> **Формула позиционирования Guanxi:** не «ещё один CLI-агент с 50 скиллами», а **открытая распределённая Agent Runtime OS (Meta-Harness Substrate) на устройствах пользователя**, поверх которой одинаково безопасно и с измеримым ROI работают и минималистичные циклы (`Pi`/`Freehand`), и многошаговые фабрики (`Ralph`/`Missions`), и проактивные расписания, и адаптивный Generative UI.
