# Документация Guanxi (`v3.1 Freeze-Ready`)

Навигация по всей документации проекта. В каждом разделе явно различаются **Реализовано**, **Запланировано (`v3.1` MVP)**, **Отложено (`v1.1 / v2+`)** и **Результаты экспериментов**.

> **Текущий статус (декабрь 2026):**
> - **Реализовано (Gate 1 · `v0.9.0`):** каркас монорепозитория (`Cargo.toml` + 4 крейта, TS workspace, `bench/`), 6 общих скиллов (`.agents/skills/`), механический фитнес-тест (`scripts/arch_fitness.py` поверх `scripts/fitness_lib/`, включая проверку относительных ссылок `docs/**/*.md`, корневых карт, `README.md` и `SKILL.md`), генераторы RFC/ADR, CI (`unit.sh` + `fmt`/`clippy`/`cross-os`), расширенная `pr-policy.yml` и активный Ruleset `main-protection`, `crates/guanxi-contract` `v0.9.0` (9 модулей + DLP/TOFU-шов + усиленный `StructuredPanel` `depth<=32/nodes<=512`), кодогенерация JSON Schema + `packages/contract-ts` с `0 drift` и `11` новыми `v0.9` + `1` исторической `v0.1` golden-фикстурами (`12` всего, `N-1`), исполняемый демон `guanxid --mock` (8 портов, 21 JSON-RPC 2.0 метод), синхронный smoke-клиент `GuanxidRpcClient` в `crates/guanxi-orchestrator` со сквозными UDS+TCP smoke-тестами в `unit.sh`, а также `ADR-0005` (`Proposed`, ожидает подтверждения бюджета evals обоими участниками).
> - **Принято в S1 (30.12.2026)** — [локальное ядро #32 через `--local-test-profile`](research/acceptance-32-2026-12-26.md) с SQLCipher, Cedar, очередью, Outbox и восстановлением. [Отклонение по 1024 правилам](adrs/ADR-0012-s1-cedar-acceptance-exception.md) сохранено в отчёте.
> - **Запланировано (`v3.1 + ADR-0004` MVP, до `15.03.2027`):** `Contract v1.0` к `21.01.2027` (`#35`: `vault.*_domain_binding`), пилот `M0` (`#31`, `inspect_harbor` + `Terminal-Bench 4.1`), продуктовая интеграция `guanxid` (#33, #41, включая Vault, DLP, Governor и две модели), `guanxi-dendrem` (`<=50K`), `guanxi-orchestrator` (`#34`: Gen-1 + KV-Cache + Compaction/A-MAC-Lite), `apps/guanxi-ui` (Tauri 2 + 120/144 Гц чеклист + Monitoring + `StructuredPanel`), `iroh 1.7` Mesh + Placement + Групповые квоты `<500 мс` (`OwnerLocalOnly`) + Sleep Handoff + Chaos `C1–C7`.
> - **Отложено (`v1.1` май 2027 / `v2+`):** `Loro v1.21`, `Kopia`, `DuckLake 1.1`, MV3, `GigaAM-v3`, `M-LG2 (N>=404)`, Vault Mode D / Google AP2 / Stripe SPT / W3C SPC / Safe Browsing v5 / Advisory Web-Search Dossier / Advisory RU NER / Gmail-SMS OTP, `Wasmtime N-2 WIT`, `petgraph`/PPR/Leiden, нативный GPU-клиент **Zed GPUI** (`v2+` путь миграции), нативные мобильные клиенты.

## Карта разделов

### 1. Контекст и процессы
- [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md) — официальные цели курсовой, задачи и зоны ответственности Екатерины и Матвея.
- [Принципы и боли](principles.md) — базовые инженерные принципы проекта.
- [Декомпозиция задач (Anti-Framing)](process/task-decomposition.md) — правила атомарной постановки задач.
- [Командные скиллы, RFC/ADR и правила GitHub](process/skills-and-workflow.md) — как писать/использовать скиллы, цикл RFC → ADR → Ralph → Критик → PR и чеклист Public GitHub Rulesets.
- [График ДРИП, Спринт-Гант и Cut-Line](process/drip-schedule-and-roadmap.md) — официальные вехи ФКН ВШЭ (Smart LMS), 10 спринтов (`S0..S5`), 5 Sync Gates и антикризисный `P0/P1/P2` Cut-Line.

### 2. Архитектура `Guanxi v3.1` (Запланировано · Freeze-Ready)
- [Права на память](architecture/memory-access.md) и [подписки на события](architecture/wake-subscriptions.md) — спецификации #89 и #98 с проверяемыми примерами. Реальные измерения Dendrem остаются в #36.
- [Обзор архитектуры v3.1 (7 блоков, 4 флоу, 7 швов)](architecture/guanxi-v3.1-overview.md) — единая карта системы + ссылка на доску UniDraw.
- [Сессии и пакетные изменения](architecture/session-lifecycle.md) и [входящие после перезапуска](architecture/inbox-recovery.md) — проект для #35 с тестовыми сценариями #90, #91 и #99.
- [Спецификация `crates/guanxi-contract` v1](architecture/contract-v1-spec.md) — 9 модулей + DLP/TOFU-шов, 3 POSIX-хелпера, `StructuredPanel` (`depth<=32/nodes<=512`), `&self` порты, JSON Schema/TS и `N-1`.
- [Повтор RPC при потере ответа](architecture/rpc-replay.md) — проект для #35 с каталогом операций и проверяемыми сценариями #84.
- [OS, Tier-0 TCB, Cedar, 3-Mode Vault, DLP/TOFU и Governor](architecture/os-security-vault-governor.md) — безопасность, Keyed-`BLAKE3` EDM, Human TOFU, нативный SecUI, SLA `<50ms/<200ms/<=2s`, отказ от `05-ebpf-jev`.
- [Доступ к ресурсам и точка исполнения полномочий (`#86`)](architecture/resource-access.md) — спецификация `#32` (`Запланировано`, без реализации в продукте): 12 ресурсов, единый путь, делегирование, обходы macOS/Linux (`#53` Win), `CapabilityDiff` и `N-1`.
- [Классы секретов, метки и проверка без раскрытия (`#94`)](architecture/secret-handling.md) — спецификация `#32` (`Запланировано`, без реализации в продукте): 8 классов, 6 типов секретов, буфер без оракула, `DestinationTrustStore`, OTP-гонка, Mode C и тесты утечек.
- [Оркестрация Gen-1, KV-Cache, Память Dendrem и UI](architecture/harness-memory-and-ui.md) — `BP1=1h+BP2=5m`, `guanxi cap run`, `Dendrem <=50K`, `A-MAC-Lite`/ACT-R, Tauri 2 (120/144 Гц чеклист + путь миграции Zed GPUI) и `StructuredPanel`.
- [Обмен контекстом](architecture/context-sharing.md) и [группы агентов](architecture/agent-groups.md) — границы видимости, ответ дочернего агента и отзыв доступа (#88, #95, #96).
- [Сеть `iroh`, Placement, Групповые квоты, Sleep Handoff и Апгрейд](architecture/mesh-sync-and-upgrades.md) — `WSS 443`/`X25519`, квоты и отзыв `<500 мс`, `LocalSingleNode`/`FleetLinearizable`, `Staged Swap`.
- [Профиль, проект, сессия и права на результат (#78)](architecture/session-ownership.md) — модель владения, примеры выдачи и отзыва прав, совместимость с прежними клиентами.
- [Граница отката сборки профиля, безопасного запуска и обновления приложения (#87)](architecture/profile-recovery.md) — спецификация `#32`: независимый `Stop`, выбор профиля, `builtin_safe`, 5 операций, эпохи CAS/`A → B → A`, замеры `ADR-0010` и `N−1` предложения `#35`.
- [Автономный запуск на сутки, план и реакция на блокировку (#101)](architecture/autonomous-operation.md) — спецификация S1 (запланировано, не реализовано в `v0.9.0`): план 24 ч, матрица `L0–L4`/`effective_taint()`, 6 причин отказа, 2 ветки в тихом режиме, сверка 6 экранов с `methods.rs`, сценарий `ADR-0010` и фикстуры `fixtures/epic32/autonomy*.json`.
- [Обзор и переиспользование (ранний baseline)](architecture/overview-and-reuse.md) — исходный документ принципов переиспользования.

### 3. RFC, ADR и реестр внешней документации
- [RFC (исследования и предложения)](rfcs/README.md) — [RFC-0001: Архитектура Guanxi v3.1](rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002: Tier-0 DLP/TOFU, усиленный StructuredPanel и путь миграции UI](rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md).
- [ADR (архитектурные решения и отклонённые гипотезы)](adrs/README.md) — [ADR-0001](adrs/ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0002](adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0003](adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md), [ADR-0004](adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0005](adrs/ADR-0005-evals-budget-and-gate1-freeze.md), [ADR-0006](adrs/ADR-0006-gate1-rpc-and-contract-hardening.md).
- Для [#32](https://github.com/essmohvalova/Guanxi/issues/32) приняты решения о хранении и повторах [ADR-0007](adrs/ADR-0007-core-persistence-and-delivery.md), сессиях и обмене [ADR-0008](adrs/ADR-0008-sessions-and-delegated-context.md), правах и восстановлении [ADR-0009](adrs/ADR-0009-authority-and-profile-recovery.md), измерениях и C7 [ADR-0010](adrs/ADR-0010-runtime-measurement-and-c7.md). Для приёмки S1 действует [ADR-0012](adrs/ADR-0012-s1-cedar-acceptance-exception.md).
- [Реестр внешней документации](external/README.md) — официальные ссылки, версии и грабли всех используемых технологий.

### 4. Эксперименты и предпроектные исследования
- [Локальная приёмка защищённого ядра #32](research/acceptance-32-2026-12-26.md) — решение по #110, критерии, [измерения](research/evidence-32/README.md) и передача на следующие этапы.
- [Методология evals, статистика и честный бюджет](experiments/evals-methodology-and-budget.md) — Вариант A (`$155–220`) vs B (`$450–650`), `N=80`, `T3-TTC`, `LongMemEval`, `Chaos C1–C7`, DuckDB Replication Package.
- [Корпус M0 для Native Harbor (#67)](research/m0-native-harbor-corpus.md) — актуальный путь #31 после допуска #70, закреплённые версии и образы CPU-задач, порядок пилота, журнал замен и проверка D5.
- [Лог 3-раундового ревью v2 → v3 → v3.1](research/v3.1-architecture-review-log.md) — сводка 9 исправленных расчётов, 7 разблокированных швов и 6 закрытых P0/P1 багов.
- [Лог глубокого аудита и харденинга Gate 1 (PR #65)](research/gate1-deep-audit-review-log.md) — реестр 65 находок (`F-01..F-65`), 4 декомпозиций монолитов, 16 раундов критика и совместного ревью.
- [Валидация пользовательских болей](research/user-pains-validation.md) · [Тренды 2024–2026](research/industry-trends-2024-2026.md) · [Кандидаты микроядра](research/microkernel-candidates.md) · [Анализ харнессов](research/coding-agent-harnesses/README.md).
