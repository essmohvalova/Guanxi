# RFC-0001: Архитектура Guanxi v3.1 (Freeze-Ready) и саморасширяемость

- **ID:** `RFC-0001`
- **Date:** `2026-12-16`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`, `@essmohvalova`
- **Related ADR:** [ADR-0001](../adrs/ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md)

## Context

Курсовой проект Guanxi ([PROJECT_CONTEXT.md](../../PROJECT_CONTEXT.md)) требует открытой модульной платформы распределённого выполнения длительных агентных задач на пользовательских устройствах с сочетанием локальных и внешних моделей, проверяемой передачей контекста, распределением вычислений, экспериментальным групповым доступом с квотами/отзывом, UI мониторинга и воспроизводимыми сравнительными испытаниями.

Ранние проработки (`v1/v2`) содержали перегруженный скоуп (`1.5×` сверх 9.5 чистых недель ДРИП), 9 математико-бюджетных просчётов, 7 закрытых швов саморасширяемости и 6 P0/P1 системных багов (включая отклонённый `05-ebpf-jev` и архивированный `MinIO OSS`).

## Sources and Analogs

- **Agent Harnesses:** DeepSeek Harness (Cordis reversible effects), Pi (Session Tree DAG, Pareto efficiency), OpenCode (Server-Client, Cross-Model Fit) — [docs/research/microkernel-candidates.md](../research/microkernel-candidates.md).
- **Policy & Security:** AWS Cedar (OOPSLA 2024, `4–11 мкс`), `superfly/tokenizer`, Apple `LocalAuthentication` (`LAContext.localizedReason`) — [docs/external/README.md](../external/README.md).
- **Networking & Storage:** `iroh v1.7`, `SQLCipher` + `sqlite-vec`, `DuckDB 2.0 LTS` + `zstd`-Parquet.
- **Evals & Benchmarks:** UK AISI `Inspect AI`, `Terminal-Bench 4.1`, `SWE-bench Live`, `LongMemEval`.

## Proposed Design & Contract Impact

1. **7 блоков и 4 сквозных потока** ([guanxi-v3.1-overview.md](../architecture/guanxi-v3.1-overview.md)) с жёсткой изоляцией `Tier-0 TCB` (`guanxid`) от оркестрации (`guanxi-orchestrator`).
2. **Единый Rust-контракт `crates/guanxi-contract` v1** (9 модулей, автогенерация JSON Schema/TS, `0 drift`, `N-1`): [contract-v1-spec.md](../architecture/contract-v1-spec.md).
3. **7 разблокированных швов саморасширяемости:** `L2 worktree` при веб-taint на `Tier-B/C`, `mint_subgrant` + `Request::context`, `guanxi cap run` + `DeepSeek /anthropic/messages`, 3-режимный Vault, AG-UI `StructuredPanel` (`0 JS`), 5 абстрактных портов (`TriggerSpec`, `ConnectorManifest`, `CapabilitySelector`, `BackupPreHook`, `CustomProbe`), перенос `Wasmtime N-2 WIT` в `v2+`.
4. **Единый стек:** Rust для всех core-крейтов (`contract`, `guanxid`, `dendrem`, `orchestrator`), TypeScript + React 19 + Tauri 2 для UI, Python строго для `bench/`.

## Calculations, Constraints & Risks

- **Честный бюджет evals:** Вариант A (`$155–$220`, `deepseek-flash` Off-Peak + локалки `14B–32B` + CI) vs Вариант B (`$450–$650`, + `K=1` frontier spot-check).
- **Статистика `N=80, K=3`:** `66 TB 4.1 + 14 SWE-bench Live`, non-inferiority gate `-7.0 п.п.` (промпты) / `-5.0 п.п.` (zero-prompt-diff), Holm-MDE `+20–21 п.п.`, безусловный Winsorized log-ratio.
- **Календарь и Cut-Line:** учтены НГ (`31.12–08.01`) и зимняя сессия (`09–25.01`); `Gate 1 (Contract v0.9 + --mock)` вынесен на `29.12.2026`; определены 5 шагов `P2 Cut-Line` ([drip-schedule-and-roadmap.md](../process/drip-schedule-and-roadmap.md)).

## Success Criteria

- [x] Проведены 3 раунда независимого критического ревью и Python/Monte Carlo сверка всех 9 формул и бюджетов ([v3.1-architecture-review-log.md](../research/v3.1-architecture-review-log.md)).
- [x] Подтверждено 100% покрытие 7 задач `PROJECT_CONTEXT.md` (включая 2 LLM-адаптера, `HandoffEnvelope`, Placement Scheduler, Групповые квоты `<500 мс`, Monitoring UI).
- [x] Зафиксированы `ADR-0001`, `ADR-0002`, `ADR-0003` и интерактивный Спринт-Гант на доске UniDraw (`0` блокеров/предупреждений).

## Independent Critic Review

- **Дата:** `2026-12-16` · **Статус:** `PASS (GO Freeze-Ready)`
- **Проверено:** 3 раунда параллельных ревью-оркестраторов (Memory/Warehouse, Mesh/SRE, OS/Security, Harness/KV, Governor/Evals, Critical Path) закрыли все 9 математических ошибок, 7 швов саморасширяемости, 6 P0/P1 багов и 3 пробела относительно `PROJECT_CONTEXT.md`.
