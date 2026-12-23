# ADR-0004: Обобщённый Tier-0 DLP + Human TOFU, бюджет StructuredPanel (`depth<=32/nodes<=512`) и путь миграции на Zed GPUI

- **ID:** `ADR-0004`
- **Date:** `2026-12-17`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`, `@essmohvalova`
- **Area:** `area:contract`
- **Related RFC / Issue:** [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), Issue `#30`, `#55–#58`

## Context

Базовая архитектура `Guanxi v3.1` ([RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [ADR-0001](ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0002](ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0003](ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md)) закрывала банковские карты точечным правилом `BANK_CARD_DENY`, ограничивала глубину `StructuredPanel` эвристикой `<= 8` без лимитов числа узлов/листьев и не фиксировала инженерную стратегию 120/144 Гц рендера и путь миграции на нативный GPU UI. Коллегия из трёх независимых архитекторов (с прогоном через 3 независимых fresh-context критика, 45 закрытых замечаний) выработала единое решение до начала реализации `crates/guanxi-contract` v0.9.

## Decision

1. **Обобщённый 3-слойный Tier-0 DLP + PII Vault + Human TOFU (расширение `ADR-0002` без ML-блокера в Tier-0):**
   - **Слой 0 (Primary):** Data-Plane Isolation — сырые ПДн/карты/секреты хранятся строго в `Vault`, LLM видит только `vault://...`, `guanxid` подставляет данные слепой инъекцией (MVP: Mode A/C).
   - **Слой 1 (Tier-0 Egress Canary & Origin Gate, `<= 15 MiB` RAM, `< 1 мс`):** Rust Keyed-`BLAKE3` Exact Data Match (`0` plaintext в памяти матчера, `Zeroizing<[u8; 32]>`, `RLIMIT_CORE=0`, `PT_DENY_ATTACH`/`PR_SET_DUMPABLE=0`, 3 mod-3 Base64-ядра для секретов `>= 8` байт, потоковая инспекция чанками `64 KiB` с перекрытием `>= 1 KiB`, строгий fail-closed `> 4 MiB` по HTTP/MCP/LLM/`web_search`) + RFC 3986/`idna`/`psl`/`unicode-security` (`Tranco Top-10K` + RU `<= 0.25 MiB`) + Anti-SSRF DNS-pinning + запрет `3xx` replay в Mode A.
   - **Human TOFU (`DestinationTrustStore` в SQLCipher):** запись `(exact_origin, allowed_classes, allowed_methods, path_prefixes, max_budget, expires_at_ms)` с `PeerTrustScope::OwnerLocalOnly` и Keychain HMAC выполняется **только человеком** (`L4` `GuanxiSecUI` на macOS `P1`, Tauri-модалка с локальной аутентификацией на Linux/Win/`Cut #6`).
   - **Сохранение жёстких инвариантов MVP:** `BANK_CARD_DENY` остаётся безусловным fail-closed правилом для сырых карт в CDP/LLM; при `UntrustedWeb` автономные `L3/L4` и отправка `BankCard`/`GovIdDocument` запрещены (идемпотентные повторы TOFU работают строго при `CleanUserIntent` + `BudgetEnvelope`).
   - **Аддитивный шов в `crates/guanxi-contract` v0.9 (`#55`):** внутри тех же 9 модулей (`ADR-0003`) добавляются `DataSensitivityClass`, `DlpAction`, `DlpVerdict`, `PeerTrustScope`, `TaintLevel`, `DomainTrustBinding` (`is_canonical_https_origin`, `validate()`, и предварительная проверка `matches_origin_and_class(origin, class, now_ms)` — **недостаточная** для финальной авторизации без проверки `allowed_methods`, `path_prefixes`, `max_budget` и `peer_scope` в Tier-0 `#32`), plain `#[serde(default)]` поля `{taint_level, target_origin, sensitivity_class}` на `PolicyRequestContext` с fail-closed методом `effective_taint(&self) -> TaintLevel` (при `web_tainted == true` отсутствие `taint_level` или явный `CleanUserIntent` не снимают ограничений `UntrustedWeb`) и `{target_origin, sensitivity_class}` на `VaultResolveRequest`, а также 3 общих POSIX-хелпера в `policy` (`is_safe_posix_path`, `is_non_root_posix_path`, `is_path_within_allowed`, запрещающие голый корень `"/"` в `mint_subgrant`). CRUD RPC-методы `vault.list_domain_bindings`, `vault.grant_domain_binding` (`L4`), `vault.revoke_domain_binding` добавляются аддитивно в `Contract v1.0` (`#35`).
2. **Усиленный `StructuredPanel` (`crates/guanxi-contract::agui` + `apps/guanxi-ui`):**
   - Зафиксирован структурный бюджет: `MAX_PANEL_DEPTH = 32` (1-индексация; `73–75` JSON-контейнеров в полной RPC-обёртке против лимита `serde_json` `127`), `MAX_PANEL_NODES = 512`, `MAX_TABLE_ROWS = 200`, `MAX_TABLE_COLS = 32`, `MAX_TABLE_CELLS = 2_000` (вкл. заголовки), `MAX_FORM_FIELDS = 64`, `MAX_FIELD_OPTIONS = 128`, `MAX_KV_ITEMS = 128`, `MAX_MARKDOWN_BYTES = 65_536`, `MAX_MARKDOWN_LINES = 1_024`, `MAX_PANEL_TEXT_BYTES = 262_144`, `MAX_DOM_UNITS = 4_096`.
   - `StructuredPanelNode` десериализуется линейно за `O(N)` (через однопроходный `serde_json::Value` без `O(D * N)` амплификации `serde::__private::de::Content`); `StructuredPanel::validate()` использует итеративный `O(1)`-стек обход и 3-слойную защиту `0 JS/HTML` (целевой санитайзер в контракте + `react-markdown` без `rehype-raw` + rehype HAST-лимитер `2 048`/`32` + `new URL()` без `base` + `WebviewWindowBuilder::on_navigation` + запрет внешних `<img>` + CSP `base-uri 'none'; form-action 'none'`).
3. **Уточнения wire-протокола `rpc` и `ports` (`#55–#58`):**
   - Все 8 синхронных порт-трейтов используют ресивер `&self` (под конкурентный `Arc<Engine>` в `guanxid`).
   - `RpcResponse` реализует ручной `Deserialize` со строгим XOR `result ^ error` (JSON-RPC 2.0 §5) без добавления `not` в JSON Schema.
   - Скалярные newtype (`TaskId`, `VaultRef`, `FencingEpoch`, `RpcErrorCode`) явно присутствуют в `$defs` (`schemars` v1 `inline_schema() -> false` / `#[schemars(!transparent)]`).
4. **Desktop UI: `Tauri 2 + React 19` для MVP + официальный путь миграции на Zed GPUI (`v2+`):**
   - `Tauri 2 + React 19` (`ADR-0001`) сохраняется для MVP (экономит `+220..+380 MiB` RAM против Electron на 16 GiB Mac при `10.67 GiB` wired VRAM) с обязательным чеклистом 120/144 Гц (`"transparent": false` против `tauri#15471`, AG-UI батчинг, `@tanstack/react-virtual`, GPU-only `transform`/`opacity`, эмпирический замер FPS и opt-in runtime-guarded non-App-Store фикс `tauri-plugin-macos-fps` на macOS 13–15; Electron остаётся Планом Б).
   - **Zed GPUI (`gpui` + `gpui-component`)** фиксируется как официально поддерживаемый **путь миграции на нативный GPU-клиент (`v2+`)** благодаря UI-агностичной границе `crates/guanxi-contract`.
5. **Новый eval `Chaos C7 / Eval-DLP` (`Chaos C1–C6` → `Chaos C1–C7`):**
   - Трек 7A `[P0]` (обновлено 23.12.2026 по [ADR-0010](ADR-0010-runtime-measurement-and-c7.md), ранее 200+200): `N = 201+201`, `$0` API, `< 2 с` в `unit.sh` (95% Wilson `<= 1.88%` при `k = 0` по каждой доле до округления).
   - Трек 7B `[P1]`: E2E AgentDojo-адаптер поверх Mode A/C, `N = 80+80, K = 1` (`$4.58–$10.40` с `+30%` буфером, отсекается на `Cut #6 / 08.03`).
6. **Дополнение карантина `v1.1 / v2+` (`ADR-0003`):**
   - `v1.1`: Vault Mode D (браузерный blind-fill + `(top_origin, frame_origin)`), Google AP2 / Stripe SPT / W3C SPC, 2-шаговый Google Safe Browsing v5, Advisory Web-Search Dossier, Advisory RU NER (`ONNX INT8`, только `WARN`), Gmail/SMS OTP (`L4` + DKIM/DMARC + Dynamic Linking).
   - `v2+`: нативный GPU-клиент **Zed GPUI**.

## Rejected Alternatives

- **Тяжёлый ML-классификатор DLP блокером в Tier-0 (`Presidio + spaCy`, `GLiNER-PII`, `llm-guard`):** отклонено — `llm-guard` архивирован `09.07.2026`; `nvidia/gliner-PII` (EN-only, `~2.0–2.3 GiB` FP32) и `gliner_multi_pii-v1` (без RU, `~1.2–1.5 GiB` FP32) дают OOD SPY `F1 = 0.398–0.400` и потребляют `1.2–2.3 GiB` RAM (`51%–126%` остатка `1.83–2.33 GiB` на 16 GiB Mac после `10.67 GiB` wired VRAM и `3.0–3.5 GiB` macOS), повторяя провал `05-ebpf-jev` (`ADR-0002`).
- **Автоматическое доверие доменам по ответу LLM Web-Search Verifier:** отклонено — работы 2025–2026 (`arXiv:2509.00124`, `arXiv:2609.06027`, `arXiv:2510.09093`) доказали обман поисковых агентов; web-search допустим только как `v1.1` совещательная карточка для человека.
- **Только `MAX_PANEL_DEPTH = 32` без лимитов узлов/листьев и с derived `#[serde(tag = "node_type")]`:** отклонено — 1 MiB кадр вмещает до `40 324` плоских `KeyValue` или `349 461` ячейку `Table`, а derived `Deserialize` создаёт `O(D * N)` амплификацию `serde::Content`.
- **Немедленный отказ от Tauri 2 в пользу Electron или Zed GPUI в MVP:** отклонено — Electron забирает `~45%` свободного пикового остатка RAM на 16 GiB Mac, а `gpui v0.3.0` (0% переиспользования React/TS и `contract-ts`) создаёт критический риск срыва `S2`; оба пути сохранены как резерв (`Electron` План Б / `GPUI` `v2+`).
- **Снос и пересоздание Epic `#30` и `#55–#58`:** отклонено — хирургическое обновление на месте сохраняет иерархию `sub-issues`, GitHub Project и милстоуны при сохранении чистой 4-PR декомпозиции (ADR бюджета evals в `#58` сдвигается на `ADR-0005`).

## Risks and Rollback

- **Риск:** SPA-сайты с единым `/graphql` не разделяются только по `path_prefixes` в Mode A. **Смягчение:** в MVP при `UntrustedWeb` автономные `L3/L4` запрещены, а детальная привязка к операции/SKU закрывается в `v1.1` (Mode D + Google AP2 / Stripe SPT).
- **Риск:** приватный WebKit SPI (`tauri-plugin-macos-fps`) на macOS 13–15 может перестать работать в будущих патчах ОС и запрещён в Mac App Store. **Смягчение/откат:** строго opt-in, защищён `respondsToSelector:` с безопасным no-op откатом к 60 Гц `rAF` (скролл остаётся 120 Гц); при необходимости UI переносится на Electron или Zed GPUI без изменения `guanxi-contract`.
- **Риск:** рассинхрон новых типов `v0.9` между `docs/` и тикетами `#30`, `#55–#58`. **Смягчение:** сквозной аудит отдельными fresh-context независимыми ревьюерами (по всем 52 `.md` файлам и по всем 28 открытым GitHub Issues, включая 19 синхронизированных тикетов).

## Acceptance Criteria

- [x] Создан и зарегистрирован [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md) и `ADR-0004` (в `docs/rfcs/README.md` и `docs/adrs/README.md`).
- [x] Синхронизированы все спецификации репозитория (`contract-v1-spec.md`, `os-security-vault-governor.md`, `harness-memory-and-ui.md`, `guanxi-v3.1-overview.md`, `mesh-sync-and-upgrades.md`, `tauri-ag-ui.md`, `docs/external/README.md`, `sqlcipher-sqlite-vec.md`, `wasmtime-loro-kopia-deferred.md`, `evals-methodology-and-budget.md`, `ADR-0001..0003`, `drip-schedule-and-roadmap.md`, `docs/README.md`, `apps/guanxi-ui/README.md`, `bench/README.md`).
- [x] Синхронизированы 19 GitHub Issues (`#30`, `#55–#58`, `#32`, `#33`, `#35`, `#37`, `#39`, `#41`, `#42`, `#43`, `#44`, `#48`, `#49`, `#53`, плюс форматирование `\$` в `#45`, `#50`).
- [x] В `crates/guanxi-contract` v0.9 (`#55`) реализованы DLP/TOFU-типы (`DomainTrustBinding::matches_origin_and_class` как предварительная проверка), `PolicyRequestContext::effective_taint()` (+ N-1 тесты), 3 POSIX-хелпера, `&self` трейты, XOR `RpcResponse`, `$defs` для скалярных newtype и бюджет `StructuredPanel` (`depth<=32`, `nodes<=512`, `dom_units<=4_096`, линейный `O(N)` `Deserialize`).
- [ ] В `crates/guanxid` (`#32`, `#33`) реализованы SQLCipher `DestinationTrustStore` (с обязательной проверкой `allowed_methods`, `path_prefixes`, `max_budget`, `peer_scope` и отрицательными тестами на каждое ограничение), Tier-0 Keyed-`BLAKE3` EDM (`<= 15 MiB`, `< 1 мс`) и `Chaos C7` Трек 7A (`N=201+201`, `$0` в `unit.sh`).
- [x] `bash .github/scripts/unit.sh` и `git diff --check main HEAD` проходят с кодом `0`, подтверждено свежим независимым ревьюером (`Fresh Repo Sync Reviewer #2`, `PASS`).

## Independent Subagent Review

- **Date:** `2026-12-17` · **Reviewer Role:** `3-Architect Research Council Critics (DLP Security Critic, UI & Systems Perf Critic, Contract & Schedule Critic)` · **Verdict:** `PASS (45 findings closed across 7 rounds)`
- **PR-Level Fresh Sync Reviews:** Раунд 1 (`Fresh Repo Sync Reviewer #1`, `2026-12-17`) — закрыты 13 замечаний; Раунд 2 (`Fresh Repo Sync Reviewer #2`, `2026-12-17`) — **`PASS (0 errors)`** (52 `.md` файла, 178 ссылок); Раунд 3 (`Fresh Issues-vs-Docs Reviewer #3`, `2026-12-17`, 28 открытых Issues) — закрыты `1 P1 + 3 P2` (`#41`, `\$` в бэктиках, список 19 Issues, `vault.list_domain_bindings`); Раунд 4 (`Fresh Final Sync Reviewer #4`, `2026-12-17`) — **`PASS (0 errors)`** (52 `.md` файла и 28 живых GitHub Issues).
