# Архитектура микроядра Tier-0, Rust-стек и межмодульный контракт Guanxi v1

> **Статус:** **проектный RFC (запланировано)**. Точные структуры контракта подлежат совместному ревью (`area:contract`, `needs:joint-review`) и заморозке к **КТ1 (21 января 2027)**.
> **Подсистемы:** `area:runtime` (Матвей) ↔ `area:contract` (совместно) ↔ `area:orchestration` (Екатерина).
> **Связанные документы:** [Выбор микроядра (Issue #5)](../research/microkernel-candidates.md) · [Обзор и Reuse vs Build](overview-and-reuse.md) · [Безопасность и мосты](security-and-bridges.md) · [Телеметрия и `guanxi-bench`](../experiments/telemetry-evolution-and-benchmarks.md)

---

## 1. Архитектура Tier-0 / Tier-1: неубиваемое микроядро и NixOS-поколения

Чтобы пользователь и агент (в Creator Mode или «Ночной мастерской») могли перестраивать в харнессе **абсолютно всё** — цикл, память, плагины, промпты, UI-виджеты — но при этом **физически не могли «окирпичить» оболочку или ослабить защиту**, Guanxi делится на два строго разграниченных слоя привилегий:

```mermaid
flowchart TB
    subgraph T0["TIER-0 · IMMUTABLE MICROKERNEL (guanxid · Rust · Read-Only · Запрет записи для агента)"]
        direction LR
        Boot["Bootloader &\nGeneration Switcher\n(boot-counting)"]
        CAS["BLAKE3 CAS Store\n(blobs + signed\nGenerationManifest)"]
        Prof["Profile Manager\n(Work / Study / Personal\nisolated DB & keys)"]
        Gate["Capability, Biscuit\n& Sandbox Gate\n(Wasmtime + OS Sandbox)"]
        Net["Network, iroh Mesh &\nSticky Proxy Router\n(Fail-Closed)"]
        Watch["Crash Watchdog,\n4 Greenboot Probes &\nBare Rescue UI"]
    end

    MG["Transactional Mutation Gate API\npropose_generation -> schema/cap check -> stage -> canary"]

    subgraph T1["TIER-1 · 100% MUTABLE USER-SPACE (Настраивается пользователем / Creator Mode / Dreaming)"]
        direction LR
        Orch["Orchestration Engine\n(Planner / Executor / Verifier\nCognitive Modes)"]
        Ctx["Context, Memory &\nCompaction Plugins\n(WASM WIT)"]
        Tools["Tools & External Agents\n(MCP / ACP / A2A / Herdr PTY\nOpenCode / Pi)"]
        A2UI["A2UI v1.0 / MCP Apps\nPrompts & Factory Blueprints"]
    end

    T1 -- "Запрос прав, инструментов, моделей" --> Gate
    Gate -- "Только валидный CapabilityGrant" --> Net
    T1 -- "Предложить diff (НИКОГДА не прямая запись!)" --> MG
    MG --> CAS
    Boot --> Watch
    Watch -- "Probe FAIL / Crash -> Auto-Rollback <1s" --> Boot
    Boot -- "Активировать gen-N" --> T1
```

### 1.1. Физическая неприкосновенность Tier-0
1. **Изоляция на уровне ОС и ФС:** бинарник `guanxid`, вшитый в него статический **Bare Rescue UI** (`include_bytes!`) и корневой публичный ключ верификации хранятся в read-only подписанном бандле (`/Applications/Guanxi.app` с macOS Code Signing + Hardened Runtime; `/usr/libexec/guanxi` `0555` на Linux; `%ProgramFiles%\Guanxi` на Windows).
2. **Запрет записи в `~/.guanxi/tier0/`:** ни один WASM-плагин, MCP-сервер или sandboxed shell-процесс не получает `CapabilityGrant` на запись в директорию ядра (`generations.db`, CAS, ключи, аудит). Linux **Landlock / `bubblewrap`** и macOS **Seatbelt (`sandbox-exec`)** принудительно блокируют запись в `~/.guanxi/tier0/` и чтение `~/.ssh`, `~/.aws`.
3. **Единственная точка мутации — `Mutation Gate API`:** агент вызывает `tier0.propose_generation(diff, rationale)`. Tier-0 сохраняет артефакты в BLAKE3 CAS, проверяет JSON Schema, WIT ABI и **Capability Diff** (любое расширение прав требует явного подтверждения человека на Trusted Surface) и создаёт подписанный `GenerationManifest` (`STAGED`).

### 1.2. Жизненный цикл поколений (`systemd-bless-boot` + `greenboot`)

```mermaid
stateDiagram-v2
    [*] --> STAGED : propose_generation() прошла schema + capability check
    STAGED --> TRIAL : Bootloader переключает active_gen (tries_left = 2)
    TRIAL --> BLESSED : 4 required-пробы PASS за T_boot (10s) -> bless_generation()
    TRIAL --> TRIAL : Crash/Timeout && tries_left > 1 (tries_left--)
    TRIAL --> QUARANTINED : Probe FAIL / Crash && tries_left == 0 -> Auto-Rollback на last_known_good
    BLESSED --> SUPERSEDED : Благословлено следующее поколение (хранится для ручного отката)
    QUARANTINED --> [*] : Crash Bundle + Diff сохранены для разбора
```

**Четыре обязательные `greenboot`-пробы при активации `gen-(N+1)` (таймаут `T_boot = 10 с`):**
1. `probe_supervisor_ipc` (≤2 с): Tier-1 поднялся и прошёл handshake версии контракта.
2. `probe_plugin_load` (≤3 с): обязательные WASM-модули поколения инстанцированы в Wasmtime без trap/panic в рамках memory/fuel квот.
3. `probe_ui_mount` (≤5 с, в GUI-режиме): UI Shell загрузил A2UI-бандл и прислал nonce-подписанный `UI_MOUNTED_ACK` (гарантия от «белого экрана смерти» после правки UI агентом).
4. `probe_core_contract_smoke` (≤2 с): проверка валидации `TaskSpec`/`TraceEvent` и доступности хотя бы одного модельного адаптера.

**Bare Rescue Mode** (аналог Chrome Profile Picker + NixOS GRUB): включается при 3 крашах подряд, флагом `guanxi --rescue` или удержанием `Shift`/`Option` при старте. Загружает **только Tier-0** и вшитый минимальный Rescue UI без стороннего JS: выбор профиля, diff между поколениями, откат на любой `BLESSED`-снимок или `gen-0000` (Factory Clean) за **<1 с**.

---

## 2. Высокопроизводительный Rust-стек и кроссплатформенная UI-стратегия

### 2.1. Rust Cargo Workspace (`guanxid` — headless-демон «draws nothing»)

| Слой `guanxid` | Стек / крейты | Инженерное обоснование |
|---|---|---|
| **Async Runtime** | `tokio` (multi-threaded) | Низкая задержка, работа с сетью, таймерами, IPC и подпроцессами. |
| **Hot State & Session DAG** | **SQLite** (`sqlx`/`rusqlite`, **WAL** + **FTS5** + опц. `SQLCipher`) | Single-file ACID per profile, Pi-style Session DAG, Outbox идемпотентности, Quota Ledger, 0–72 ч спанов. |
| **Cold Telemetry Lake** | **BLAKE3 CAS + `zstd`-Parquet** (`arrow-rs`/`parquet`) + **Embedded DuckDB** + `opentelemetry-rust` | Сжатие 6×–12× (0,8–3,5 ГБ/мес вместо ~41 ГБ сырого JSONL), <500 мс аналитика без раздувания SQLite WAL + опциональный OTLP в Langfuse/Phoenix. |
| **Local IPC** | Unix Domain Socket / Named Pipe + **JSON-RPC 2.0** (или `tonic` gRPC) + **AG-UI (SSE/WS)** | <1 мс оверхед, самодокументируемая JSON Schema (как `hc schema` в Herdr), единый протокол для Desktop/Web/Mobile. |
| **P2P Mesh & Zero-Git Sync** | **`iroh`** (QUIC v1.0+, Ed25519, NAT hole-punching, Wi-Fi↔5G) + **`iroh-blobs`** + **CRDT (`Loro`/`Automerge`)** | Встраиваемый P2P без конфликта с системным VPN; детерминированное слияние конфигов/сессий + BLAKE3-передача `.wasm` и артефактов. |
| **Plugin & OS Sandboxing** | **`wasmtime`** (Component Model, WIT, WASI 0.2→0.3, fuel/epochs) + `landlock`/`bubblewrap`/Seatbelt + Firecracker/gVisor | Субмиллисекундный запуск плагинов без прав хоста; надёжная изоляция кода и браузера на VPS. |
| **Security & Crypto** | **`biscuit-auth`** (Eclipse Biscuit Datalog), `blake3`, `ed25519-dalek`, `chacha20poly1305` | <1 мс проверка прав, офлайн-аттенюация для субагентов и пиров, `<500 мс` каскадный отзыв. |

### 2.2. Кроссплатформенный UI Shell: почему Tauri 2.0 + React/TS + A2UI + Web/PWA

| Критерий | **Tauri 2.0 + React/TS + A2UI (+ Web/PWA)** *(Выбор)* | **GPUI (Zed)** | **Dioxus 0.7 (Blitz)** | **Flutter + FRB v2** |
|---|---|---|---|---|
| **Платформы (6/6)** | macOS/Linux/Win + **iOS/Android (stable 2.x)** + **Web/PWA** с VPS из одной кодовой базы | Desktop отлично; mobile эксперимент; нет Web | Desktop/Web хорошо; Blitz на mobile ранний | Все 6 готовы (Web тяжелее на старте) |
| **Footprint** | ~10–15 МБ бандл, ~30–50 МБ RAM idle | Минимальный RAM, 120 FPS | ~3–10 МБ с Blitz | ~20–40 МБ бандл, ~60–100 МБ RAM |
| **A2UI & Rich Viewers (Excel/PDF/Diff/Charts)** | **Максимум:** официальный A2UI React renderer, MCP Apps iframes, Monaco, PDF.js, SheetJS, ECharts | Всё писать с нуля на Rust | Нет готового A2UI и document viewers | Есть A2UI Flutter, но слабее Web-экосистема (Monaco/diff/MCP Apps) |
| **Скорость команды из 2 студентов** | **Оптимально:** Матвей — Rust `guanxid`, Екатерина — оркестрация и React/A2UI без Rust-GUI налога | Оба упираются в Rust UI | Отладка сырого Blitz рискует сроками ДРИП | 3 языка (Rust + Dart + TS для плагинов) |

**Поэтапная поставка UI:** на КТ1/MVP собирается **macOS Desktop (Tauri 2.0)** + **Web/PWA с VPS Anchor** (мгновенно работает на iOS и Android без Apple Developer Account и ревью сторов); в v1.x тот же проект компилируется в нативные iOS/Android приложения (с биометрией Secure Enclave / StrongBox).

---

## 3. Continuity «Закрыл ноутбук → VPS → Телефон» и Zero-Git Sync

### 3.1. Zero-Git Content-Addressed Sync (`M1`, `A15`)
- **Структурированные данные** (Session DAG, политики профилей, память, `GenerationManifest`) синхронизируются через **CRDT (`Loro`/`Automerge`)** поверх `iroh` QUIC — правки на двух устройствах сливаются без ручного `git`.
- **Бинарные артефакты** (`.wasm`-плагины, диффы, PDF, скриншоты) передаются через **`iroh-blobs`** с BLAKE3-верификацией.
- **Безопасное применение:** прилетевший с другого устройства плагин **никогда** не перезаписывает окружение вслепую — он проходит локальный `Mutation Gate` → `TRIAL` → 4 пробы; несовместимое обновление автоматически откатывается локально.
- **Топология:** прямой P2P в локальной сети + личный **VPS Anchor** (`guanxid --role=anchor`, достаточно VPS за ~\$5/мес) с E2E-шифрованием (XChaCha20-Poly1305); опциональная работа поверх Tailscale.

### 3.2. Перехват сна ОС и живой Sleep Handoff (`M7`)

```mermaid
sequenceDiagram
    participant OS as macOS / Linux Power Mgmt
    participant Lap as Laptop guanxid (Active)
    participant VPS as VPS guanxid (Anchor + Remote CDP)
    participant Ph as Phone (Web/PWA / Tauri Mobile)

    Note over Lap,VPS: Каждый шаг коммитится в WAL + BLAKE3 blobs
    OS->>Lap: kIOMessageSystemWillSleep (до 30с) / systemd-logind delay lock
    Lap->>Lap: Пауза на границе шага + сборка HandoffEnvelope
    Lap->>VPS: iroh QUIC push: Ed25519-подписанный HandoffEnvelope + дельты
    VPS->>VPS: Верификация подписи + blobs + захват Task Lease
    VPS-->>Lap: HANDOFF_ACK (lease_id)
    Lap->>OS: IOAllowPowerChange() / drop inhibitor FD -> Ноутбук засыпает
    VPS->>VPS: Продолжает Executor/Verifier + VPS Remote CDP браузер
    VPS-->>Ph: Live AG-UI/A2UI Stream + Push Approval (CIBA / HITL Live-View)
    Ph->>VPS: Пользователь подтверждает шаг с телефона
```

- **macOS (`[Факт]`):** `IORegisterForSystemPower` (`kIOMessageSystemWillSleep`) даёт гарантированное окно до **30 секунд** до принудительного сна (`IOAllowPowerChange()`).
- **Linux (`[Факт]`):** `systemd-logind` D-Bus delay inhibitor (`Inhibit("sleep", ..., mode="delay")` через крейт `zbus`).
- **Аварийный обрыв (села батарея / пропал Wi-Fi):** периодический микро-чекпоинт после каждого инструмента + TTL heartbeat lease; при истечении lease VPS восстанавливает задачу с последнего чекпоинта, сверяясь с `idempotency_ledger` (строго **0 дублей** внешних действий).
- **Непрерывность браузера:** изолированный Chromium-профиль постоянно живёт на личном VPS внутри E2EE-туннеля `iroh` и подключается по `connectOverCDP()` — при закрытии ноутбука браузерная сессия не рвётся вообще (device-pinned Passkey/банковские сессии помечаются `device_pinned = true` и не переносятся вслепую).

---

## 4. Universal Model, Quota, Sticky-Proxy & Grounded Search Fabric

### 4.1. Локальные движки и интроспекция памяти/контекста
- Адаптеры поддерживают **Apple MLX** (`mlx-lm.server` / `vLLM-mlx`), **`llama.cpp` (`llama-server`)**, **Ollama** и **vLLM** через OpenAI-совместимый API.
- Встроенный **Resource & Context Introspector** читает `/props` / `/api/ps`, давление Unified Memory (macOS) и NVIDIA NVML, отдавая оркестратору реальный `effective_context_available` (с учётом KV-cache, исключая тихую обрезку контекста и OOM).

### 4.2. Трёхконтурная Anti-Ban архитектура (`Compliant Model Fabric` — Раунд 2)

К декабрю 2026 года политика провайдеров по сторонним харнессам разделилась на три модели (`[Факт]`): **Anthropic** жёстко запретил consumer OAuth вне официальных клиентов (обновление Legal & Compliance 19 фев. 2026; OpenCode удалил Claude OAuth в `v1.3.0+`), **OpenAI** открыл официальный PKCE OIDC «Sign in with ChatGPT» (осень 2026, общий пул квот), а **Google** запустил 30-дневный официальный пилот **Google AI Ultra** (**9 дек. 2026 — 9 янв. 2027**, [blog.google](https://blog.google/innovation-and-ai/technology/developers-tools/google-ai-ultra-eligible-coding-agents/), [ai.google.dev](https://ai.google.dev/docs/google-ai-plan-in-other-apps)) для 7 whitelisted-агентов (вкл. OpenCode и Pi) с отдельной квотой, но под *Unpaid Services Terms* (данные могут использоваться для улучшения продуктов). Инцидент утечки облачного **OpenCode Console (16–17 окт. 2026)** дополнительно подтвердил запрет на облачное хранение пользовательских ключей.

Поэтому встроенный Rust-роутер **`guanxi-router`** (вместо архивированного TensorZero) реализует **3-контурную модель**:

1. **Контур 1 — Локальные модели и API-Key Pool (100% ToS-совместимый пулинг):** MLX / `llama.cpp` / Ollama / vLLM (свои и доверенные пиры `iroh`) + пул API-ключей (OpenAI / Anthropic / Gemini / DeepSeek / OpenRouter / Bedrock / Vertex) с чтением `x-ratelimit-*`, per-key circuit breaker и поддержкой **Constrained Decoding** (`XGrammar-2 TagDispatch` / `LLGuidance` Rust ~50 мкс/токен / `llama.cpp` Lazy GBNF).
2. **Контур 2 — Official Partner OAuth Subscription Adapter (официальные программы без спуфинга):** официальные OAuth PKCE-интеграции (OpenAI «Sign in with ChatGPT», GA-программа Google AI Plan или делегирование в локально авторизованный whitelisted OpenCode/Pi без извлечения токенов). Инварианты: **ноль спуфинга `client_id`**, **запрет пулинга и P2P-шаринга (`peer_shareable = false`)**, **хранение токенов строго в локальном OS Keychain (`sync_exclude = true`)**, **FIDES `Training-Exposure Guard`** (`provider_trains_on_data = true` блокирует `LocalOnly` и `Work ZDR`) и автомат истечения пилота (`ACTIVE → EXPIRING_SOON → EXPIRED_PILOT / QUOTA_EXHAUSTED → FALLBACK_ACTIVE`) с **Bill-Shock Guard** (без скрытого перевода на платный API сверх бюджета).
3. **Контур 3 — Official First-Party CLI Delegation:** для провайдеров с запретом 3rd-party OAuth (Anthropic Pro/Max, Antigravity, Copilot) — запуск немодифицированного официального CLI по **ACP** или `herdr-core` PTY с **Fail-Closed Sticky Egress IP**.
4. **Встроенный Tier-0 Proxy Router:** пер-провайдерные транспортные профили (`Direct`, `HTTP/SOCKS5` через `reqwest`, встроенный userspace WireGuard через **`boringtun`**, BSD-3-Clause). Для VLESS/Hysteria2/Reality поддерживается внешний user-supplied sidecar (`sing-box` не линкуется в MIT/Apache ядро из-за GPL-3.0). **Fail-Closed Sticky IP Guard:** при падении туннеля запрос блокируется вместо тихого фолбэка на домашний IP.

### 4.3. Adaptive Scaffolding Engine («Время в обмен на интеллект» для слабых локальных моделей)

Согласно *Microsoft Freehand* (`arXiv:2612.02442`, дек. 2026), ультратонкий харнесс выигрывает на флагманах, но **теряет преимущество на более слабых моделях**. Вместе с *Snell et al.* (`arXiv:2408.03314`), *CodeMonkeys* (`arXiv:2501.14723`), *MinionS* (`arXiv:2502.15964`) и *Tam et al.* (`arXiv:2408.02442`: сплошной JSON ухудшает рассуждения) это задаёт 4-уровневый **Adaptive Scaffolding Engine**, калибруемый по `capability_tier` модели:

- **`Tier-S` (Frontier — Opus / GPT-6 / Gemini 4):** ультратонкий режим Freehand/Pi (~250 слов, `bash` + счётчик бюджета, 0 когнитивной клетки).
- **`Tier-A` (Strong Local / Mid — 30B–80B MoE / Flash):** 4–6 базовых инструментов + Deferred Discovery + 1-шаговый внешний верификатор.
- **`Tier-B` (Local Workstation — 14B–32B, напр. `Qwen3-Coder-30B-A3B`, `Devstral 24B`, `Gemma 4`):** Anti-Framing микро-чанки `4k–16k`, двухфазное декодирование **Think-Free → Lazy Grammar** (`XGrammar-2 TagDispatch` / `LLGuidance` / Lazy GBNF — `0%` синтаксических сбоев JSON без деградации мышления), сжатые сенсоры `≤500 ток.`, **Ralph Loop сброс окна** после 2 сбоев + `HandoffEnvelope`, compute-optimal локальный **`Best-of-N` (`N ≤ 4..8`) при \$0 API** и хирургическая эскалация застрявшего узла в `Tier-S`.
- **`Tier-C` (Compact / Edge — 4B–12B):** узкоспециализированный MinionS / Q-LLM воркер (JSON-экстракция, фильтрация чанков, микро-патчи) со строгой грамматикой.

### 4.4. Трёхуровневый кэшированный Grounded Web Search
- **L1 — Локальный кэш (SQLite + FTS5 + TTL):** мгновенная отдача (`$0`) по точному и полнотекстовому совпадению (опционально синхронизируется с VPS Anchor).
- **L2 — Бесплатный self-hosted метапоиск / free grounding:** личный **SearXNG** на VPS + Rust readability-парсер (или квотированный бесплатный grounded-поиск).
- **L3 — Платная эскалация по политике бюджета:** Brave Search / Tavily / Exa / Gemini Search Grounding только при недостаточном покрытии L1/L2.

---

## 5. Межмодульный контракт `crates/guanxi-contract` v1 (`area:contract`, `needs:joint-review`)

Единый source-of-truth для обоих участников: Rust-типы + автогенерация **JSON Schema** (`schemars`), **TypeScript-типов** (`ts-rs`) и **WIT-интерфейсов**. Все структуры несут `schema_version = "1.0"` и покрываются golden-тестами совместимости в `.github/scripts/unit.sh`.

| # | Контрактный объект | Направление | Назначение и ключевые поля |
|---|---|---|---|
| **1** | **`TaskSpec`** | Orchestrator → Runtime | `task_id`, `profile_id`, `goal`, `acceptance_criteria`, `execution_mode` (`interactive \| factory_loop \| scheduled_proactive`), `cognitive_mode` (`Fast \| Careful \| Study \| Factory`), `autonomy_level` (`L0..L4`), `time_budget_sec`, `cost_budget_usd`, `placement_policy`, `residency`, `parent_task_id` |
| **2** | **`PreFlightCard`** | Orchestrator ↔ UI ↔ Runtime | `discovered_sources[]` (с `token_estimate` и флагом `included`), `plan_steps[]`, `oracle_checks[]`, `eta_p50_sec / eta_p90_sec`, `cost_range_usd`, `selected_node_id` |
| **3** | **`HandoffEnvelope`** | Cross-Cycle / Cross-Node | `envelope_id`, `task_id`, `checkpoint_seq`, `parent_checkpoint_hash`, `origin_node_id`, `verified_progress`, `invariants[]`, `verifier_verdicts[]`, `artifacts[]` (BLAKE3), `idempotency_ledger[]`, `browser_lease`, `security_ctx` (FIDES taint/residency), `signature_ed25519` |
| **4** | **`GenerationManifest`** | Tier-0 Bootloader | `generation_id`, `parent_generation_id`, `profile_id`, `status` (`Staged \| Trial \| Blessed \| Quarantined`), `created_by`, `rationale`, `components[]` (kind, BLAKE3, caps), `required_probes[]`, `manifest_hash` |
| **5** | **`ActionEnvelope` & `FirewallVerdict`** | Tier-1 → Tier-0 Firewall | `action_id`, `idempotency_key` (BLAKE3), `autonomy_level`, `tool_id` (+ SHA-256 lock), `canonical_args` (`$ref` / `vault://`), `security_ctx`, `biscuit_token`, `approval_ref` → вердикт `Allow \| RequireApproval(CIBA) \| RequireLiveView \| Deny(code, human_explanation)` |
| **6** | **`CapabilityGrant` & `QuotaPolicy`** | Runtime (Tier-0) | `grant_id`, `principal` (`Plugin \| Task \| PeerNode`), `fs_read/write_scopes` (никогда `tier0`), `net_egress_profile`, `allowed_tools`, `model_quota` (`Reserve → Execute → Settle`), `expires_at_ms`, `revocation_id` (`<500 мс` отзыв) |
| **7** | **`ModelQuotaState`** | Runtime → Orchestrator | `endpoint_id`, `node_id`, `auth_contour` (`Contour1Local/Api \| Contour2OfficialOAuth \| Contour3FirstPartyCli`), `provider_trains_on_data`, `peer_shareable`, `capability_tier` (`TierS..C`), `constrained_decoding`, `effective_context_available`, `remaining_rpm/tpm`, `cost_per_1m`, `observed_ttft_ms`, `tokens_per_sec`, `node_memory_pressure`, `health` |
| **8** | **`TraceEvent` & `AuditRecord`** | Runtime + Orchestrator → Lake / UI | OTel GenAI (`gen_ai.*` + `guanxi.*`), `generation_id`, `error_taxonomy` (`Model \| Context \| Plugin \| Config \| Network \| Sandbox`), токены (раздельно `uncached / cache_read / cache_creation`), `cost_usd`, `latency_ms` + tamper-evident hash-chained `AuditRecord` |

> **Аддитивные расширения Раунда 2 (обратно совместимы с `schema_version = "1.0"`):** `ScaffoldingProfile` и `FitnessCertificate` (из встроенного сертификатора `guanxi doctor --bench`, см. [telemetry-evolution-and-benchmarks.md](../experiments/telemetry-evolution-and-benchmarks.md)), `LifeGraphRecord` / `PeerShareEnvelope` / `HumanSessionState` ([life-graph-and-p2p-sharing.md](life-graph-and-p2p-sharing.md)) и `AmbientTriggerEvent` / `VoiceConsentGrant` / `VoiceSessionPolicy` / `PluginSafetyProfile` ([ambient-voice-and-plugins.md](ambient-voice-and-plugins.md)).

### Разделение владения и независимая проверка
- **Матвей (`crates/guanxi-runtime` / `guanxid`, `area:runtime`):** Tier-0 Bootloader, CAS Generation Store, Profile Manager, Biscuit/Wasmtime/OS Sandbox Gate, SQLite WAL + Parquet Lake, `iroh` Mesh/Sync, Sleep Handoff, `guanxi-router` + Sticky Proxy, Peer Quotas & Instant Revocation. Проверка: latency IPC, время отката `<1 с`, отзыв прав `<500 мс`, Chaos-тесты Tier 6.
- **Екатерина (`crates/guanxi-orchestrator` + `apps/guanxi-ui`, `area:orchestration`):** Planner/Executor/Verifier, Pre-Task Context Discovery, Compaction & Verifiable Handoff, Cognitive Modes, Tauri 2 + React/A2UI контрольный UI, eval-корпус и метрики качества (`guanxi-bench` Tiers 2–5). Проверка: mock-runtime по `guanxi-contract` + парные A/B evals.
- **Совместно (`crates/guanxi-contract`, `area:contract`):** любое изменение 8 структур выше требует совместного ревью (`needs:joint-review`) и прохождения двусторонних contract-тестов в `.github/scripts/unit.sh`.
