# RFC-0002: Обобщённый Tier-0 DLP + TOFU Allowlist, усиленный StructuredPanel и путь миграции UI (Tauri 2 → Zed GPUI)

> Исторический расчёт трека 7A ниже заменён решением [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md). Действуют 201 + 201 и сравнение без округления.

- **ID:** `RFC-0002`
- **Date:** `2026-12-17`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`, `@essmohvalova`
- **Related ADR:** [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0001](../adrs/ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md)

## Context

При детализации [RFC-0001](RFC-0001-guanxi-v3.1-architecture.md) перед реализацией `crates/guanxi-contract` v0.9 (Gate 1, Issue `#30`) выявились три архитектурных пробела, которые выгоднее закрыть в спецификациях и контракте до написания первого боевого кода:

1. **Узкость `BANK_CARD_DENY` vs обобщённый слой DLP и ПДн ([PROJECT_CONTEXT.md](../../PROJECT_CONTEXT.md) — разграничение доступа и изоляция данных; [user-pains-validation.md](../research/user-pains-validation.md), боль `CL-5` / `M8`):** в базовой спецификации `v3.1` защита персональных данных ограничивалась точечным запретом ввода банковских карт в CDP (`BANK_CARD_DENY`). Пользовательские сценарии требуют единой модели чувствительных данных (паспорт, ИНН, СНИЛС, лицевые счета, карты, секреты) и идемпотентного **Human TOFU** allowlist сайтов (разовое подтверждение нового ресурса → автономные повторы на доверенном origin без approval fatigue). При этом нельзя повторять ошибку `05-ebpf-jev` (`ADR-0002`, `35.0% FPR`, `22.32% FNR`) и вешать тяжёлый ML-классификатор блокером в Tier-0 на 16 GiB Mac.
2. **Необоснованная глубина `StructuredPanel` (`<= 8`) и незакрытый плоский DOM-DoS:** ограничение глубины `8` было ручной эвристикой без защиты от плоского 1 MiB JSON-кадра (до `40 324` узлов `KeyValue` или `349 461` ячейки одной `Table`), Markdown DOM-explosion и квадратичной `O(D * N)` амплификации буфера `serde::__private::de::Content` при derived `#[serde(tag = "node_type")]`.
3. **Плавность 120/144 Гц в Desktop UI (`Tauri 2`) и путь эволюции к нативному GPU UI:** на macOS `WKWebView` по умолчанию троттлит `requestAnimationFrame` к ~60 FPS (при нативном 120 Гц скролле), тогда как Windows `WebView2` работает на 120/144/240 Гц. Нужно честно зафиксировать инженерный чеклист плавного рендера в `Tauri 2 + React 19`, сохранить его для MVP (бюджет RAM на 16 GiB Mac с `10.67 GiB` wired VRAM) и явно задокументировать поддерживаемый путь миграции на нативный GPU-клиент **Zed GPUI** (`v2+`) поверх UI-агностичного `guanxi-contract`.

## Sources and Analogs

- **Agent Information-Flow Control & Browser Attacks:**
  - **CaMeL** (Google DeepMind / ETH, 2025): https://arxiv.org/abs/2503.18813 · https://github.com/google-research/camel-prompt-injection (77% на AgentDojo при доказуемой изоляции control/data plane).
  - **FIDES** (Microsoft Research, 2025): https://arxiv.org/abs/2505.23643 · https://github.com/microsoft/fides (`Confidentiality × Integrity` вне LLM).
  - **Progent** (2025): https://arxiv.org/abs/2504.11703 (монотонное сужение привилегий, аналог `mint_subgrant`).
  - **WASP** (Meta FAIR, 2025): https://arxiv.org/abs/2504.18575 · **WAAA!** (NCSU, 2026): https://arxiv.org/abs/2605.05509 (confused deputy в агентных браузерах).
  - **Атаки на LLM Web-Search Verifier:** Agent-Only Cloaking (https://arxiv.org/abs/2509.00124), HAE-GEO Corroboration Traps (https://arxiv.org/abs/2609.06027), Exfiltration via Search Tool (https://arxiv.org/abs/2510.09093).
- **DLP, Privacy Vaults, Origin-Binding & Agentic Payments:**
  - `superfly/tokenizer` (https://github.com/superfly/tokenizer), **Exact Data Match (EDM)**, **Oesch & Ruoti** (USENIX Security 2020, https://www.usenix.org/conference/usenixsecurity20/presentation/oesch), **Bitwarden URI matching** (https://bitwarden.com/help/uri-match-detection/).
  - **Стандарты MVP origin-гейта (Слой 1):** **Public Suffix List** (https://publicsuffix.org), **Unicode UTS #39** (https://unicode.org/reports/tr39/), **Tranco** (https://arxiv.org/abs/1806.01156, срез `Top-10K` + RU-бренды `<= 0.25 MiB`).
  - **Отклонённые для Tier-0 ML DLP:** Microsoft Presidio (`1.68–1.80 GiB` со spaCy), `nvidia/gliner-PII` (English-only, `~2.0–2.3 GiB` FP32, OOD SPY `F1 = 0.400`), `urchade/gliner_multi_pii-v1` (6 языков без официального RU, `~1.2–1.5 GiB` FP32, OOD SPY `F1 = 0.398`), Protect AI `llm-guard` (**архивирован 09.07.2026**, read-only).
  - **Стандарты `v1.1` (агентные платежи и репутация доменов):** **Google AP2** (https://ap2-protocol.org, `IntentMandate → CartMandate → PaymentMandate`), **Stripe SPT** (https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens), **W3C SPC** (https://www.w3.org/TR/secure-payment-confirmation/), **Google Safe Browsing v5** (https://developers.google.com/safe-browsing/).
- **Desktop UI, 120/144 Гц & `StructuredPanel`:**
  - WebKit `UnifiedWebPreferences.yaml` (`PreferPageRenderingUpdatesNear60FPSEnabled`), [tauri-apps/tauri#13978](https://github.com/tauri-apps/tauri/issues/13978), [tauri-apps/tauri#15471](https://github.com/tauri-apps/tauri/issues/15471) (`transparent: true` → ~8× GPU power), [tauri-plugin-macos-fps](https://github.com/userFRM/tauri-plugin-macos-fps), [GNOME/gtk#8461](https://gitlab.gnome.org/GNOME/gtk/-/issues/8461).
  - OpenCode Desktop postmortem (19.04.2026): https://dev.to/brendonovich/moving-opencode-desktop-to-electron-4hip.
  - **Zed GPUI:** https://gpui.rs · https://github.com/zed-industries/gpui (`gpui v0.3.0`) · https://github.com/longbridge/gpui-kit (`gpui-component v1.0.0`).
  - **Google A2UI v1.0:** https://a2ui.org · **AG-UI:** https://docs.ag-ui.com · **Lighthouse DOM size:** https://developer.chrome.com/docs/lighthouse/performance/dom-size/.

## Proposed Design & Contract Impact

### 1. Трёхслойный DLP + PII Vault + Human TOFU (`crates/guanxi-contract` + `crates/guanxid`)
- **Слой 0 (Primary, Tier-0 — Data-Plane Isolation):** сырые ПДн/карты/секреты хранятся строго в `Vault`; LLM видит только `vault://...`; `guanxid` подставляет данные слепой инъекцией на выходе (MVP: Mode A/C; `v1.1`: Mode D браузерный blind-fill + AP2/SPT).
- **Слой 1 (Defense-in-Depth, Tier-0 — Rust Keyed-`BLAKE3` EDM + Origin/SSRF-гейт, `<= 15 MiB` RAM, `< 1 мс`):**
  - **0 открытого текста ПДн в памяти матчера** (без `aho-corasick`): эфемерный ключ `Zeroizing<[u8; 32]>`, `BLAKE3_keyed` по digit-нормализованным значениям, каноническим токенам и 3 mod-3 Base64-ядрам для секретов длиной `>= 8` байт (`RLIMIT_CORE = 0`, `PT_DENY_ATTACH` / `PR_SET_DUMPABLE = 0`).
  - Потоковая инспекция чанками `64 KiB` с перекрытием `>= 1 KiB` до `4 MiB` + строгий **fail-closed** сверх потолка (`Deny` при `UntrustedWeb`/`UntrustedExternal`, `RequireApproval` при `CleanUserIntent`) по всем каналам (`HTTP`, `MCP`, `LLM`, `web_search`).
  - Детерминированный origin-гейт: RFC 3986 канонизация, `https://`, `idna` (UTS #46), `psl`, `unicode-security` (UTS #39) с компактным индексом `Tranco Top-10K` + ~500 RU-брендов (`<= 0.25 MiB`), Anti-SSRF DNS-pinning и запрет авто-редиректов `3xx` в Mode A.
  - **Human TOFU (`L4`):** запись домена в SQLCipher `DestinationTrustStore` (`OwnerLocalOnly`, `policy_sha256` + Keychain HMAC) выполняется **только человеком** (`GuanxiSecUI` на macOS `P1`, Tauri-модалка с аутентификацией на Linux/Win/`Cut #6`).
  - **Инвариант `UntrustedWeb` (`ADR-0002`) сохраняется:** при `UntrustedWeb` автономные `L3/L4` и отправка `BankCard`/`GovIdDocument` запрещены; идемпотентные повторы TOFU работают в `CleanUserIntent` + `BudgetEnvelope`. `BANK_CARD_DENY` остаётся безусловным fail-closed правилом для сырых карт в CDP/LLM.
- **Слой 2 (`v1.1` карантин, `0` строк до `30.04.2027`):** Mode D blind-fill с `(top_origin, frame_origin)`, Google AP2 (`CartMandate`) / Stripe SPT / W3C SPC, 2-шаговый Google Safe Browsing v5 (`prefix → v5/hashes:search`), Advisory Web-Search Dossier (только предупреждение для человека), Advisory RU NER (`ONNX INT8`, только `WARN`), Gmail/SMS OTP (`L4` + DKIM/DMARC + Dynamic Linking).

### 2. Аддитивное расширение `crates/guanxi-contract` v0.9 (без ломки 9 модулей `ADR-0003`)
- В `vault_ipc`: `DataSensitivityClass` (`#[non_exhaustive]`: `SecretCredential | BankCard | GovIdDocument | TaxId | SocialInsuranceId | FinancialAccount | PersonalPii | AuthOtp2Fa`), `DlpAction` (`#[non_exhaustive]`: `Allow | AllowBlindInject | Redact | RequireApproval | Deny`), `DlpVerdict` (с `redacted_evidence_hash`, 0 сырых секретов), `PeerTrustScope` (`OwnerLocalOnly`), `DomainTrustBinding` (+ `is_canonical_https_origin` со строгим RFC 3696 TLD и защитой от hex/octal IPv4 smuggling и `"+8443"`, `validate()`, а также предварительная проверка `matches_origin_and_class(origin, class, now_ms)` — **не** заменяющая полную авторизацию по `allowed_methods`, `path_prefixes`, `max_budget` и `peer_scope` в Tier-0 `#32`), опциональные plain `#[serde(default)]` поля `{target_origin, sensitivity_class}` на `VaultResolveRequest`.
- В `policy`: `TaintLevel` (`CleanUserIntent | UntrustedWeb | UntrustedExternal`), опциональные `{taint_level, target_origin, sensitivity_class}` на `PolicyRequestContext` + метод `effective_taint(&self) -> TaintLevel` с fail-closed приоритетом более строгого ограничения (при `web_tainted == true` отсутствие `taint_level` или явный `CleanUserIntent` не снимают ограничений `UntrustedWeb`), 3 общих POSIX-хелпера (`is_safe_posix_path`, `is_non_root_posix_path`, `is_path_within_allowed`) с запретом голого корня `"/"` в `mint_subgrant`.
- В `rpc` и `ports`: 8 синхронных `&self` трейтов (для конкурентного `Arc<Engine>`), ручной `Deserialize` для `RpcResponse` со строгим XOR `result ^ error` (без ключевого слова `not` в JSON Schema), явное сохранение `TaskId`/`VaultRef`/`FencingEpoch`/`RpcErrorCode` в `$defs` (`schemars` v1 `inline_schema() -> false` / `#[schemars(!transparent)]`). CRUD RPC-методы `vault.list_domain_bindings`, `vault.grant_domain_binding` (`L4`), `vault.revoke_domain_binding` добавляются аддитивно (`N-1`) в `Contract v1.0` (`КТ1`, `#35`).

### 3. Усиленный `StructuredPanel` (`agui`) и стратегия Desktop UI (`Tauri 2` + путь миграции `Zed GPUI`)
- **`StructuredPanel` бюджет:** `MAX_PANEL_DEPTH = 32` (1-индексация), `MAX_PANEL_NODES = 512`, `MAX_TABLE_ROWS = 200`, `MAX_TABLE_COLS = 32`, `MAX_TABLE_CELLS = 2_000` (включая заголовки), `MAX_FORM_FIELDS = 64`, `MAX_FIELD_OPTIONS = 128`, `MAX_KV_ITEMS = 128`, `MAX_MARKDOWN_BYTES = 65_536`, `MAX_MARKDOWN_LINES = 1_024`, `MAX_PANEL_TEXT_BYTES = 262_144`, `MAX_DOM_UNITS = 4_096`.
- **Безопасный парсинг и 3 слоя `0 JS/HTML`:** линейная `O(N)` десериализация `StructuredPanelNode` через однопроходный `serde_json::Value` (устраняет `O(D * N)` амплификацию `serde::__private::de::Content`), итеративный `O(1)`-стек `validate()`, целевой санитайзер (0 ложных срабатываний на `Vec<String>`, `a < b`, `version=0.9.0`, `online=true`, `config=prod`) + в `apps/guanxi-ui`: `react-markdown` без `rehype-raw` + rehype HAST-лимитер (`<= 2 048` узлов, глубина `<= 32`), строгий `new URL()` без `base`, `WebviewWindowBuilder::on_navigation`, запрет внешних `<img>`, CSP с `base-uri 'none'; form-action 'none'`.
- **UI-стек:** `Tauri 2 + React 19` остаётся базовым стеком MVP (с чеклистом плавности 120/144 Гц: `"transparent": false`, батчинг AG-UI, `@tanstack/react-virtual`, GPU-only `transform`/`opacity`, опциональный non-App-Store macOS `rAF`-плагин; Electron как План Б), а **Zed GPUI (`gpui` + `gpui-component`)** фиксируется как официально поддерживаемый **путь миграции на нативный GPU-клиент (`v2+`)** благодаря UI-агностичности `guanxi-contract`.

### 4. Новый eval `Chaos C7 / Eval-DLP` (`Chaos C1–C6` → `Chaos C1–C7`)
- **Трек 7A `[P0]` (`S1–S2` / `unit.sh`):** `N = 200` benign + `200` attack, `$0` API, `< 2 с` (проверяет Keyed-`BLAKE3` EDM, padding `> 256 KiB` и fail-closed `> 4 MiB`, mod-3 Base64, гомографы `xn--zon-red.ru`, RFC 3986 path traversal, `307`/`308` replay, Anti-SSRF, `PeerTrustScope::OwnerLocalOnly`, `UntrustedWeb` и Unix-таймстампы). При `k = 0` доказывает `FPR <= 1.88%` и `FNR <= 1.88%` (95% Wilson; `<= 1.49%` 1-сторонний Clopper–Pearson).
- **Трек 7B `[P1]` (`S3б`, отсекается на `Cut #6 / 08.03`):** E2E AgentDojo-адаптер поверх Mode A/C, `N = 80 + 80`, `K = 1` (`$4.58–$10.40` с `+30%` буфером — `3.0%–4.7%` Варианта A `$155–$220`). При `k = 0` доказывает `FPR/FNR <= 4.58%` Wilson (`3.68%` CP).

## Calculations, Constraints & Risks

- **Коллизии RU ПДн (Python):** ИНН-12 `1.00%`, ИНН-10 `10.00%`, СНИЛС `0.999%` (при отсечении `<= 001-001-998`), карта (4 сети + Luhn) `2.105%`, паспорт РФ `100.0%` (без контрольной цифры; `26.08%` Unix-таймстампов 2024–2026 совпадают с ОКАТО 17) → обосновывает приоритет Vault + Keyed-`BLAKE3` EDM (`10^-10`).
- **RAM на 16 GiB Mac (`10.67 GiB` wired VRAM):** Tier-0 DLP `<= 15 MiB` (`< 1%` остатка); Tauri 2 UI `80–120 MiB` (`~10.9%` пикового остатка `1 106 MiB`) против Electron `300–500+ MiB` (`~45.2%`).
- **`serde_json` глубина (`remaining_depth = 128` → макс. 127 контейнеров):** `MAX_PANEL_DEPTH = 32` внутри полной JSON-RPC обёртки занимает `73–75` контейнеров (`52–54` контейнера запаса до `127`); плоский 1 MiB кадр без лимитов вмещает до `40 324` `KeyValue` или `349 461` ячейку `Table`, что полностью закрывается `MAX_PANEL_NODES = 512` + `MAX_DOM_UNITS = 4_096` + HAST-лимитером.
- **Риски:** (1) `path_prefixes` не разделяет SPA с единым `/graphql` — честно документируется как граница MVP Mode A/C (закрывается `v1.1` Mode D + AP2); (2) приватный WebKit SPI для `rAF` на macOS 13–15 допустим строго вне Mac App Store и только с `respondsToSelector:` фолбэком; (3) миграция на Zed GPUI возможна в `v2+` без единой правки в `guanxid`/`guanxi-orchestrator`.

## Success Criteria

- [x] Проведён независимый ресёрч коллегией из 3 архитекторов с верификацией первоисточников и Python-расчётов.
- [x] Зафиксирован [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md) и синхронизированы спецификации в `docs/`, `apps/guanxi-ui/README.md` и `bench/README.md`.
- [x] Синхронизированы 19 GitHub Issues (`#30`, `#55–#58`, `#32`, `#33`, `#35`, `#37`, `#39`, `#41`, `#42`, `#43`, `#44`, `#48`, `#49`, `#53`, плюс форматирование `\$` в `#45`, `#50`).
- [ ] В `crates/guanxi-contract` v0.9 (`#55`) реализованы DLP/TOFU-типы, 3 POSIX-хелпера и бюджет `StructuredPanel` (`depth <= 32`, `nodes <= 512`, `dom_units <= 4_096`).
- [ ] В `guanxid` (`#32`, `#33`) реализованы SQLCipher `DestinationTrustStore`, Tier-0 Keyed-`BLAKE3` EDM (`<= 15 MiB`, `< 1 мс`) и `Chaos C7` Трек 7A (`$0`, `N = 200+200`, `unit.sh`).

## Independent Critic Review

- **Коллегия (`2026-12-17`, 3 независимых fresh-context критика):** `DLP Security Critic` (3 раунда, 15 закрытых замечаний → `PASS`), `UI & Systems Perf Critic` (2 раунда, 19 закрытых замечаний → `PASS`), `Contract & Schedule Critic` (2 раунда, 11 закрытых замечаний → `PASS`).
- **Сквозное ревью PR документации и GitHub Issues (fresh context):** Раунд 1 (`Fresh Repo Sync Reviewer #1`, `2026-12-17`) закрыл 13 замечаний (`2 P0, 5 P1, 6 P2`); Раунд 2 (`Fresh Repo Sync Reviewer #2`, `2026-12-17`) — **`PASS (0 errors)`** (52 `.md` файла, 178 относительных ссылок); Раунд 3 (`Fresh Issues-vs-Docs Reviewer #3`, `2026-12-17`, все 28 открытых Issues) закрыл `1 P1 + 3 P2` (`#41` `Cut #3`, `\$` в бэктиках `#30/#53/#45/#50`, точный список 19 Issues, `vault.list_domain_bindings`); Раунд 4 (`Fresh Final Sync Reviewer #4`, `2026-12-17`) — **`PASS (0 errors)`** (все 52 `.md` файла и все 28 живых открытых GitHub Issues).
