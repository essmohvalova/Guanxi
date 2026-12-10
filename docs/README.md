# Документация Guanxi

Цели курсового проекта, ожидаемые результаты и распределение ответственности зафиксированы в [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md). Визуальная карта разделов синхронизирована с [доской в UniDraw](https://unidraw.io/app/board/c2b8930bc817e236b52a).

## Структура

```mermaid
flowchart LR
    P["1. Боли и принципы\nprinciples.md"] --> R["2. Исследования и аудит\nresearch/"]
    P --> A["3. Архитектура, стек и безопасность\narchitecture/"]
    R --> A
    A --> E["4. Телеметрия, Dreaming и guanxi-bench\nexperiments/"]
    A --> D["5. Декомпозиция задач\nprocess/task-decomposition.md"]
```

### База проекта
- [Боли, принципы и научные выводы](principles.md) — исходные проблемы, принципы (*научный подход* и *Reuse > Build*), веса критериев отбора и инженерные выводы из исследований.
- [Декомпозиция задач (Anti-Framing)](process/task-decomposition.md) — правила дробления работы на независимые проверяемые подзадачи без переноса глобального фрейма в контекст модели.

### Исследования и аудит
- [Аудит и валидация 92 пользовательских болей (Issue #4)](research/user-pains-validation.md) — кластеризация 78+6+8 болей в 9 корневых кластеров, реестр дедупликации и отсева, очищенная колонка Матвея и 4 точки стыка с Екатериной.
- [Эволюция индустрии AI-агентов (2024 — декабрь 2026)](research/industry-trends-2024-2026.md) — таймлайн пяти эпох (от Prompting и Skill-Maxxing до Dark Factories, Always-On агентов и стека AG-UI / A2UI v1.0 / MCP Apps) и Закон расщепления харнесса.
- [Выбор модульного микроядра v1.0.0 (Issue #5)](research/microkernel-candidates.md) — сравнение DeepSeek Harness (Cordis), Pi, OpenCode, Herdr (`herdr-core`), OpenHands SDK и Wasmtime/WIT + открытые протоколы.
- [Топ‑10 открытых харнессов для AI-агентов](research/coding-agent-harnesses/README.md) — сводная таблица (срез 5 декабря 2026), [обзор рынка топ‑20 + Herdr](research/coding-agent-harnesses/market-landscape.md), [разбор Harnessly](research/coding-agent-harnesses/harnessly.md) и [источники/пересчёт v0.1.14](research/coding-agent-harnesses/sources.md).

### Архитектура и контракты (запланировано)
- [Архитектура подсистем и матрица Reuse vs Build](architecture/overview-and-reuse.md) — базовый стык агентной оркестрации и распределённого рантайма.
- [Видение продукта, каталог функций и границы скоупа](architecture/guanxi-vision-and-features.md) — 4 уровня Progressive Disclosure (`Lite → Factory OS`), изолированные профили, когнитивные режимы, Pre-Flight (контекст + ETA), A2UI, Creator Mode, «Фабрика фабрик» и жёсткое разделение Course Scope vs North Star.
- [Микроядро Tier-0, Rust-стек и контракт `guanxi-contract` v1](architecture/microkernel-and-rust-stack.md) — неубиваемый загрузчик Tier-0, NixOS-поколения (`greenboot`-пробы, откат `<1 с`), Rust `guanxid` + Tauri 2/A2UI/PWA, `iroh`+CRDT sync, sleep-handoff (`Laptop → VPS → Phone`), 3-контурный Anti-Ban роутер (вкл. официальный партнёрский OAuth), Adaptive Scaffolding для слабых моделей и 8 схем межмодульного контракта.
- [Безопасность, границы доверия и мосты реального мира](architecture/security-and-bridges.md) — «Смертельная тетрада», 4 детерминированных барьера (CaMeL, FIDES, Eclipse Biscuit, SHA-256 lockfile), лестница L0–L4 + CIBA/FIDO2, HITL Live-View, JIT OTP Lease, Outbox/Circuit Breakers и доверенный P2P-пул с отзывом `<500 мс`.
- [Life-Graph («RAG вокруг всей жизни»), приватный P2P-шеринг («关系») и Multi-User изоляция](architecture/life-graph-and-p2p-sharing.md) — би-темпоральный граф на SQLCipher+FTS5+`sqlite-vec`+`petgraph` PPR, ACT-R/Ebbinghaus Hot/Warm/Cold архив, классификатор `A35`, 3 эшелона приватного P2P-обмена (Scoped Subgraph / A2A Broker / VOPRF-PSI) и модель `HumanIdentity → ContextProfile`.
- [Телефон как пульт, Zero-Coordinate Geofencing, Real-Time Voice и витринные плагины](architecture/ambient-voice-and-plugins.md) — сценарий «1 кнопка при выключенном ПК», аппаратный геофенсинг без утечки GPS, LiveKit SIP + GigaAM-v3/Parakeet-v3/Qwen3-TTS + `VoiceConsentGrant` и 4 плагина (Portfolio, Language Tutor `fsrs-rs`, Shorts Factory, Ban-Safe Career Copilot).

### Эксперименты и бенчмарки
- [Телеметрия, «Ночная мастерская», `guanxi-bench` и дорожная карта ДРИП](experiments/telemetry-evolution-and-benchmarks.md) — Local-First озеро (SQLite WAL → `zstd`-Parquet + DuckDB + OTLP), 5-этапная самоэволюция с Capability-Preserving Guardrail Gate, 6-уровневый стенд (`M0..M5` + Chaos `C1–C6`), статистика, подключение к CI и календарный план до 30 апреля 2027.
