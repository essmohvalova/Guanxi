# ADR-0003: Заморозка портов `guanxi-contract` v1, `1.0×` ДРИП скоуп и карантин `v1.1/v2+`

- **ID:** `ADR-0003`
- **Date:** `2026-12-16`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`, `@essmohvalova`
- **Area:** `area:contract`
- **Related RFC / Issue:** [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)

## Context

До защиты курсового проекта (`30.04.2027`) у команды из двух студентов остаётся ~9.5 чистых рабочих недель (с учётом новогодних каникул `31.12–08.01` и зимней сессии `09–25.01`). Без жёсткой заморозки границ контракта и явного карантина некритичных подсистем команда рискует сорвать `MVP Code Freeze (15.03)` и окно чистых экспериментов `S4 (16–31.03)`.

## Decision

1. **Замороженный состав `crates/guanxi-contract` v1 (9 модулей):** `task_handoff` (`TaskSpec`, `HandoffEnvelope`, `VerifierVerdict`), `policy` (вкл. 3 общих POSIX-хелпера с запретом `"/"` и `TaintLevel`), `vault/ipc` (вкл. аддитивный DLP/TOFU-шов `DataSensitivityClass`, `DlpAction`, `DlpVerdict`, `PeerTrustScope`, `DomainTrustBinding` по [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)), `governor`, `capability`, `intake`, `mesh/ops` (включая `PeerQuotaLedgerEntry` и `PeerRevokeCommand`), `memory/otel`, `agui` (усиленный `StructuredPanel` `depth<=32/nodes<=512/dom_units<=4_096`). Wire-freeze `v0.9` + `guanxid --mock` выполняется до Нового года (`29.12.2026`), ратификация `v1.0` (с CRUD RPC `vault.*_domain_binding`) — на `КТ1 (21.01.2027)`.
2. **Жёсткий карантин вне Course MVP (0 строк кода до `30.04.2027`):**
   - **`v1.1` (май 2027):** `Loro v1.21.0` CRDT, `Kopia`, `DuckLake 1.1`, MV3-расширение, `GigaAM-v3` Voice PTT, полный `SMAppService` swap, `M-LG2 / Router Eval (N >= 404)`, графовый MindMap, а также расширение DLP/платежей из [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md): Vault Mode D (браузерный blind-fill + `(top_origin, frame_origin)`), Google AP2 / Stripe SPT / W3C SPC, 2-шаговый Google Safe Browsing v5, Advisory Web-Search Dossier, Advisory RU NER (`WARN`), Gmail/SMS OTP.
   - **`v2+`:** `Wasmtime N-2 WIT` (opaque-ID ABI + QuickJS/Starlark-in-WASM), нативный GPU-клиент **Zed GPUI** (миграция поверх UI-агностичного `guanxi-contract`), нативные iOS/Android, полный A2UI/MCP Apps, `petgraph`/SurrealDB/PPR/Leiden, OSWorld VM-evals, LiveKit/SIP, HUD/HID.
3. **Отказ от архивированного `MinIO OSS` (`Rejected`):** MinIO OSS архивирован 25.04.2026; для S3-совместимого CAS в будущем используются стандартные S3 API (`If-Match` / HTTP `Date` / `409 Conflict`).
4. **Антикризисный `P2 Cut-Line`:** зафиксированы шаги контролируемой обрезки (`Cut #1` Win Job/DACL, `Cut #2` Self-hosted CI, `Cut #3` Vault Mode B, `Cut #4` VPS Web/PWA, `Cut #5` Вариант B Frontier, а также экстренный `Cut #6`: Workshop `M4` / `M-LG1` / `Chaos C7` Трек 7B / Swift `SecUI`) с датами проверок `21.01`, `15.02`, `08.03` ([drip-schedule-and-roadmap.md](../process/drip-schedule-and-roadmap.md)).

## Rejected Alternatives

- **Заморозка `Contract v1` только `15.01.2027`:** оставляет 4 рабочих дня до `КТ1 (21.01)` в пик зимней сессии — заменено на `Gate 1 (29.12)` с `Contract v0.9 + --mock`.
- **Попытка втащить `Wasmtime WIT`, `Loro`, `Kopia` и `DuckLake` в MVP:** создавала перегруз `1.5×` и риск срыва `15.03` Freeze.

## Risks and Rollback

- **Риск:** в ходе реализации `S1–S2` может потребоваться расширить порт контракта (`v3.2`). **Смягчение:** разрешены обратно совместимые (`N-1`) аддитивные правки через короткий ADR и `guanxi-contract-sync` без поломки существующих golden fixtures.

## Acceptance Criteria

- [x] Полный состав 9 модулей контракта задокументирован в [contract-v1-spec.md](../architecture/contract-v1-spec.md).
- [x] Спринт-Гант `S0–S5` и `P0/P1/P2` Cut-Line зафиксированы на доске UniDraw (Frames 13–14) и в [drip-schedule-and-roadmap.md](../process/drip-schedule-and-roadmap.md).
- [x] GitHub Milestones и 25 Sprint Epic Issues синхронизированы с планом `1.0×`.
- [x] Пройдено независимое ревью субагентом-критиком.

## Independent Subagent Review

- **Date:** `2026-12-16` · **Reviewer Role:** `Independent Architecture & PR Critic (fresh context)` · **Verdict:** `PASS`
- **Findings Addressed:** Verified 9-module Contract v1 coverage against all 7 `PROJECT_CONTEXT.md` deliverables, consistent `<=50K` Dendrem cap, clean `v1.1/v2+` quarantine, and zero broken links across `docs/`.

### Дополнение к проверке #97 от 2026-12-23

- **Reviewer Role:** `Independent Critic` · **Verdict:** `PASS` для кандидатного среза после повторной проверки.
- **Findings Addressed:** Согласованы разбор конвертов и проверка квитанций. Старые клиенты сохраняют 21 метод и версию 0.9.0. Включение повторов требует явного согласования. Ревью обеих сторон по #35 и проверка реального обмена в #109 остаются открытыми.
