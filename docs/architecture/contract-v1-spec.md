# Спецификация `crates/guanxi-contract` v1

> **Статус:** `Запланировано (Wire-freeze v0.9 к 29.12.2026, Freeze v1.0 к 21.01.2027)` · Владелец: **Совместно (`area:contract`, `needs:joint-review`)**.
> **Единый источник истины:** Rust-крейт `crates/guanxi-contract` (`serde` + `schemars` → автогенерация JSON Schema и `packages/contract-ts`, CI-проверка `0 drift`, совместимость `N-1`).

## 1. Состав портов Contract v1

По итогам аудита `v3.1` и сверки с `PROJECT_CONTEXT.md` контракт объединяет **9 модулей** (8 базовых портов v3.1 + явно сохранённый порт проверяемой передачи контекста `task_handoff`):

| # | Модуль | Ключевые типы и методы v1 | Назначение и границы |
|---|---|---|---|
| **1** | `task_handoff` | `TaskSpec`, `TaskJournalEntry`, `HandoffEnvelope`, `VerifierVerdict`, `CompactionSummary` | Проверяемая передача контекста между циклами и узлами (`PROJECT_CONTEXT.md` задача #4, абляция `M3`) |
| **2** | `policy` | `ActionEnvelope`, `TrustLevel` (`L0..L4`), `ActionClass`, `PolicyDecision`, `BudgetEnvelope`, `GrantToken`, `mint_subgrant(parent, narrower_scope)`, `PolicyRequestContext` (`Request::context`) | Tier-0 AWS Cedar (`4–11 мкс`), `realpath` до `like`, монотонные саб-гранты, `L2` worktree при веб-taint |
| **3** | `vault` & `ipc` | `VaultRef` (`vault://...`), `VaultMode` (`ReverseProxyOAuth2 \| ProtocolSidecar \| SandboxMcpEnv`), `IpcPeerIdentity` (`AuditToken` macOS / `PipeDaclToken` Win / `Ucred` Lin), `SecUiApproval` (`localized_reason`, `action_sha256`), `BANK_CARD_DENY` | 3-режимный брокер секретов (`0` секретов в LLM/CDP), анти-кликджекинг в `LAContext.localizedReason` |
| **4** | `governor` | `GovernorPhase` (`Gate \| OsThrottle \| DrainAndUnload`), `PauseCommand`, `SidecarStopPolicy` (`SIGTERM → 1500ms → SIGKILL`), `ResourceSnapshot` | SLA `<50 мс` gate, `<200 мс` OS, `<=1000 мс` drain + параллельная выгрузка VRAM `<=2000 мс` |
| **5** | `capability` | `CapabilityManifest`, `CapabilityInvocation` (`CapCliRun \| TypedInvoke`), `CapabilitySelector` (`labels`, `resources`, `egress_zone`), `SkillCheckReport`, `CapabilityDiff`, `InstallScope` (`UserPlugin \| HarnessSelfEvolution`) | Единый вызов `guanxi cap run <id> --json` (0 сброса KV) и Deterministic Skill-Extension Loop |
| **6** | `intake` | `TriggerSpec` (`Cron \| FileWatch \| Webhook \| LocalEvent`, `max_budget`, `zero_token_filter`), `ConnectorManifest` (`connector_id`, `daily_token_subquota` внутри `100K/день`, `egress_allowlist`) | Абстрактные порты проактивности без хардкода конкретных сервисов |
| **7** | `mesh` & `ops` | `FencingEpoch`, `LeaseScope::LocalSingleNode \| FleetLinearizable`, `SleepHandoffBudget` (`max_bytes=5MB`, `wire_factor=1.15`), `TaskLocality` (`Migratable \| LocalBound`), `PeerQuotaLedgerEntry`, `PeerRevokeCommand`, `BackupPreHook`, `CustomProbe` | Оффлайн/0-VPS работа локальных задач + линеаризуемый CAS + Placement + групповые квоты и отзыв `<500 мс` |
| **8** | `memory` & `otel` | `MemoryTier` (`T0 \| T1 \| T2_PROPOSED \| T2_CONFIRMED`), `MemoryDecayClass` (`Episodic \| Semantic \| Procedural \| PinnedHard`), `ColdArchiveIndexEntry`, `OtelRecordV1` (`guanxi.v1.*`) | `A-MAC-Lite`, сигмоидный ACT-R, дедуп `>=0.85`, схема Parquet/DuckDB |
| **9** | `agui` | `AgUiEvent`, `StructuredPanel` (`Card \| Markdown \| Table \| KeyValue \| Form \| ActionButton`, `0` JS/HTML), `PanelActionCallback` | Безопасные формы и мониторинг задач/квот/VRAM в Tauri 2 + React 19 |

## 2. Правила эволюции и проверки (`0 drift`)
- Любое изменение типов в `crates/guanxi-contract/` требует запуска скилла `guanxi-contract-sync` и лейблов `area:contract` + `needs:joint-review`.
- В `S0` лежит базовый дымовой контракт и эталон `fixtures/golden/contract_v0_1_smoke.json`; на `Gate 1 (29.12)` добавляются `serde`/`schemars` и полный набор 9 модулей + исполняемый `guanxid --mock`.
