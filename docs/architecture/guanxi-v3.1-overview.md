# Архитектура Guanxi v3.1 (Freeze-Ready Overview)

> **Статус:** `Запланировано (v3.1 Freeze-Ready + ADR-0004)` · Утверждённый архитектурный baseline (см. [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)).
> **Визуальный атлас (HLD, 4 Flows, Словарь, LLD, Спринт-Гант):** https://unidraw.io/app/board/c2b8930bc817e236b52a

## 1. Семь архитектурных блоков и границы ответственности

| Блок | Название | Владелец | Стек MVP | Зона ответственности |
|---|---|---|---|---|
| **B1** | OS Foundation | Матвей (`area:runtime`) | Rust + Swift (`~150 LOC`) | Интеграция с macOS/Linux (и Win CI): Keychain, sleep-события, песочницы процессов, нативный `SecUI` (`v2+`: HUD/HID) |
| **B2** | Microkernel TCB (`guanxid`) | Матвей (`area:runtime`) | Rust | Неприкосновенное ядро защиты (`Tier-0`): AWS Cedar (`4–11 мкс`), 3-режимный Vault + Tier-0 DLP (Keyed-`BLAKE3` EDM `<= 15 MiB` + Human TOFU `DestinationTrustStore`), Resource Governor, Outbox, 3-Contour LLM адаптеры |
| **B3** | Mesh, Sync & Placement | Матвей (`area:runtime`) | Rust (`iroh 1.7`) | P2P-сеть (`WSS 443` + `X25519`), VPS Anchor, Placement Scheduler, Групповые квоты и отзыв `<500 мс`, Sleep Handoff (`<=5 МБ`) |
| **B4** | Unified Harness (`guanxi-orchestrator`) | Екатерина (`area:orchestration`) | Rust | Gen-1 цикл (Planner/Exec/Verifier), KV-Cache (`BP1=1h`+`BP2=5m`), BM25/`defer_loading`/`guanxi cap run`, Compaction (`HandoffEnvelope`), `T3-TTC` |
| **B5** | Memory (`Dendrem`) & Telemetry Lake | Совместно | Rust + DuckDB/Parquet | `crates/guanxi-dendrem` (`<=50K` `sqlite-vec` поверх SQLCipher) + `A-MAC-Lite` / сигмоидный ACT-R / `T2_PROPOSED` + `zstd`-Parquet / `DuckDB 2.0 LTS` |
| **B6** | Ops, Skill-Extension & Bench | Совместно | Rust + Python | Deterministic Skill-Extension Loop (`guanxi plugin check`), Workshop V1 (90d ROI Gate), `bench/` (`inspect_harbor`, `stats.py`, `chaos/`) |
| **B7** | Control Shell & SecUI | Екатерина + Матвей | Tauri 2 + React 19 (TS) + Swift (`v2+`: путь миграции на Zed GPUI) | Мониторинг и управление задачами/квотами/VRAM (`P0`), усиленный AG-UI `StructuredPanel` (`depth<=32/nodes<=512`, `0 JS`, `P1`), нативный macOS `NSPanel`/`LAContext` (`P1`) |

## 2. Четыре сквозных потока (Flows 1–4)

1. **Flow 1 — Ход агента, KV-Cache и расширение:** Запрос (Tauri) → замороженная шапка `BP1=1h (~2.1K)` + `BP2=5m` → BM25 + `defer_loading` / `guanxi cap run` → `3-Contour Stable` LLM → Verifier/TTC → `Dendrem <=50K` (`A-MAC-Lite`, `T2_PROPOSED`) + `zstd`-Parquet/DuckDB.
2. **Flow 2 — Доверие, Vault, Tier-0 DLP/TOFU и PAUSE ALL:** `ActionEnvelope` (`vault://...`, `DataSensitivityClass`) → Tier-0 `AWS Cedar` (`4–11 мкс`, `realpath`, `mint_subgrant` без `"/"`) + детерминированный Origin/SSRF/3xx-гейт и Keyed-`BLAKE3` EDM (`<= 15 MiB`, `< 1 мс`) → `L0–L2` в песочницу + 3-Mode Vault (`CleanUserIntent` TOFU из `DestinationTrustStore`), `L3/L4` (и первый TOFU-домен) в нативный `SecUI` (`LAContext.localizedReason`, `0 JS`) → `PAUSE ALL` через `Resource Governor` (`<50 мс` gate, `<200 мс` OS, `<=2 с` drain + VRAM `SIGTERM→SIGKILL`) → Outbox + Audit Log (`0` карт в LLM/CDP).
3. **Flow 3 — Sleep Handoff, ТСПУ и Sync:** Пост-шаговые микро-чекпоинты → `Locality Gate` (`<=5 МБ × 1.15 wire`) → `LocalBound` (`PAUSED_ON_SLEEP`) или `Migratable` → `iroh 1.7 + WSS 443` (`X25519` fallback) → VPS Anchor (`FleetLinearizable` CAS; локально оффлайн работает `LocalSingleNode`).
4. **Flow 4 — Скиллы, безопасный апгрейд и откат:** `Preflight + Journal` (`guanxi plugin check` + `CapabilityDiff`) → `Pre-Break Backup` (`BackupPreHook`) → `Staged Swap` внешним апдейтером (остановка всех процессов до свопа) → `4 Пробы ОК` → `BLESSED + Digest` (72 ч Slot A) или `Rollback (<1 с)` всего приложения / `DORMANT (0 RAM)` одного несовместимого плагина.

## 3. Семь разблокированных швов саморасширяемости (`v3.1`)

1. **`L2 worktree` на `Tier-B/C` (`14B–32B`):** после веб-чтения вместо полного read-only разрешены обратимые локальные правки в zero-egress `git worktree` (при запрете `L3/L4` и утечек).
2. **`mint_subgrant` + `Request::context`:** монотонное сужение прав для роёв и >15м фабрик без `L4`-спама и без мутации `Entities` в цикле; `realpath` строго до `like`.
3. **Вызов свежесозданных тулов без сброса KV-Cache:** `DeepSeek /anthropic/messages` (`defer_loading`) + единый CLI-стандарт `guanxi cap run <id> --json`; `harness_self_evolution` (`L4`, OFF) отделён от `user_plugin_install`.
4. **3-режимный Vault Broker:** Reverse Proxy + OAuth2 (Mode A), Protocol Sidecars `ssh-agent` (Mode B, P2), allowlisted MCP `stdio` env (Mode C).
5. **Безопасный расширяемый UI:** AG-UI `StructuredPanel` (6 примитивов, `0 JS/HTML`, `depth<=32`, `nodes<=512`, `dom_units<=4_096`), 120/144 Гц чеклист `Tauri 2` и путь миграции на `Zed GPUI` (`v2+`).
6. **Абстрактные порты Contract v1:** `TriggerSpec`, `ConnectorManifest`, `CapabilitySelector`, `BackupPreHook`, `CustomProbe`.
7. **Честный карантин `Wasmtime N-2 WIT` в `v2+`:** в MVP хватает песочниц ОС + CLI + `guanxi plugin check`.
