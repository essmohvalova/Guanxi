# Архитектура безопасности, границ доверия и мостов реального мира

> **Статус:** **проектная спецификация (запланировано)**. Явно разделены обязательные гарантии **Курсового MVP (до 31 марта 2027)** и расширенные мосты **Post-Course North Star**.  
> **Подсистемы:** `area:runtime` (Tier-0 TCB, песочницы, `iroh` mesh, квоты) + `area:orchestration` (разделение ролей, UI одобрений, red-team evals) + `area:contract` (`SecurityContext`, `ActionEnvelope`, `FirewallVerdict`).  
> **Связанные документы:** [Микроядро и Rust-стек](microkernel-and-rust-stack.md) · [Видение и каталог функций](guanxi-vision-and-features.md) · [Телеметрия и `guanxi-bench`](../experiments/telemetry-evolution-and-benchmarks.md)

---

## 1. Модель угроз: «Смертельная тетрада» и OWASP Agentic Top 10 (2026)

Опыт инцидентов 2025–2026 годов — zero-click непрямая инъекция **EchoLeak (`CVE-2025-32711`)**, кризис вредоносных скиллов **OpenClaw / ClawHub (`ToxicSkills`, `CVE-2026-25253`)** и атаки **MCP Tool Poisoning / Rug Pull** — доказал, что защита агента через системные промпты и вероятностные классификаторы принципиально ненадёжна.

Сочетание приватных данных, внешнего недоверенного контента, внешних действий (известное как *Lethal Trifecta*, Willison 2025) и **способности к самомодификации (Creator Mode / Dreaming Workshop)** образует **«Смертельную тетраду»**:

```mermaid
flowchart TB
    T1["1. Приватные данные\nLMS · Мессенджеры · Фото · Финансы · Ключи"]
    T2["2. Недоверенный контент\nВеб · Письма · Чужие чаты · Сторонние MCP/Skills"]
    T3["3. Мутация внешнего мира\nОтправка сообщений · API · Платежи · Git push"]
    T4["4. Самомодификация Harness\nКод цикла · Промпты · Скиллы · Память · Политики"]

    T2 -->|"Непрямая инъекция (ASI01 / ASI06)"| LLM["LLM-агент\n(не различает код и данные)"]
    T1 -->|"Чтение контекста"| LLM
    LLM -->|"Эксфильтрация / угон (ASI02 / ASI03)"| T3
    LLM -->|"Закладка в скилл/память (ASI04 / ASI05 / ASI10)"| T4
    T4 -. "Персистентный захват будущих сессий" .-> LLM
```

### Принцип Least Agency (OWASP Agentic Top 10 2026) и 4 детерминированных барьера

Защита Guanxi исполняется **вне LLM** внутри неизменяемого Rust-ядра Tier-0 через четыре ортогональных механизма:

1. **CaMeL — разделение потока управления и данных** ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813)):
   - **Privileged LLM (P-LLM / Planner)** видит только доверенный запрос пользователя, пиннингованные схемы инструментов и символические ссылки на переменные (`$ref`), никогда не читая сырой недоверенный контент;
   - **Quarantined LLM (Q-LLM / Extractor)** разбирает недоверенный HTML/письма/чаты строго по JSON-схеме при **физическом нуле инструментов (`zero tools`)** и не может менять план-граф.
2. **FIDES — Information-Flow Control (IFC) и Taint Tracking** ([arXiv:2505.23643](https://arxiv.org/abs/2505.23643)):
   - Каждому артефакту в Tier-0 присваивается пара меток из решётки:
     - *Целостность:* $\texttt{SystemTier0} \succ \texttt{UserDirect} \succ \texttt{VerifiedArtifact} \succ \texttt{UntrustedExternal}$;
     - *Резидентность:* $\texttt{SecretVault} \succ \texttt{LocalOnly} \succ \texttt{OwnerVPS} \succ \texttt{TrustedPeer} \succ \texttt{ExternalAPI} \succ \texttt{Public}$.
   - **No-Write-Down:** `LocalOnly` физически нельзя отправить во внешний API или на узел пира.
   - **No-Control-From-Untrusted:** данные с `UntrustedExternal` не могут инициировать запись в Tier-1 скиллы/память, смену политик или L3-действия.
   - **Примитив `HIDE`:** недоверенный вывод изолируется под непрозрачным хэндлом `$ref:opaque_*`, не отравляя всю сессию.
3. **Eclipse Biscuit (`biscuit-auth`, Rust) + монотонное сужение (Progent)** ([arXiv:2504.11703](https://arxiv.org/abs/2504.11703)):
   - Криптографические Datalog capability-токены (Ed25519, верификация **<1 мс**);
   - **Офлайн-аттенюация:** оркестратор при делегировании субагенту или пиру локально дописывает блок ограничений — расширить права вверх криптографически невозможно;
   - **Каскадный `revocation_id`:** отзыв родительского блока мгновенно аннулирует всю ветку делегированных прав (**p95 < 500 мс**, жёсткий SLA `< 1,0 с`).
4. **Защита цепочки поставок MCP / Skills (Anti-Rug-Pull):**
   - Канонический **SHA-256 lockfile** (`guanxi-tools.lock`) фиксирует `tool.name`, `tool.description`, `inputSchema` и `SKILL.md`. Любое тихое изменение схемы MCP-сервером блокирует вызов (`TOOL_DRIFT_BLOCKED`) до ручного ревью diff;
   - Сторонние плагины исполняются в **Wasmtime/WASI** с нулевыми правами по умолчанию.

```mermaid
flowchart LR
    U["Пользователь\n(Trusted Intent)"] --> P["P-LLM Planner\n(Tier-1)"]
    EXT["Внешний мир\n(Веб / Письма / LMS)"] --> Q["Q-LLM Extractor\n(Zero Tools,\nJSON-схема)"]
    Q -->|"Untrusted / HIDE $ref"| Taint["FIDES Taint &\nResidency Tracker\n(Tier-0 Rust)"]
    P -->|"ActionEnvelope +\nBiscuit Token"| FW["Tier-0 Action Firewall\n(Datalog · Circuit Breaker · Outbox)"]
    Taint --> FW

    FW -->|"L0–L2 Permit"| Route{"Ресурс"}
    FW -->|"L3 Approval"| TS["Trusted Surface\n(CIBA + FIDO2\nDynamic Linking)"]
    TS -->|"Подписанный мандат"| FW
    FW -->|"Deny + human_explanation"| Audit["Hash-Chained\nAudit Log (Tier-0)"]

    Route -->|"API / MCP"| Broker["Secret Broker &\nSticky Proxy (Tier-0)"]
    Route -->|"Код / Браузер"| Sand["Sandbox Runtime\n(Wasm / Seatbelt / bwrap / Firecracker)"]
    Route -->|"Пир"| Mesh["iroh QUIC Mesh\n(Ed25519 + Quota)"]

    Broker --> Audit
    Sand --> Audit
    Mesh --> Audit
```

**Kill-Switch (`guanxi panic`):** мгновенно переводит Tier-0 в `SAFE_BOOT (gen-0)`, останавливает все воркеры и песочницы, отзывает активные Biscuit-токены и оставляет доступ только к аудиту и откату.

---

## 2. Лестница автономности (L0–L4) и мосты реального мира

### 2.1. Пять уровней автономности (решение болей `A43–A45`, `A50`, `K5`)

| Уровень | Класс действий | Примеры | Политика Tier-0 |
|---|---|---|---|
| **L0: Local Observe** | Локальное чтение и расчёты в активном профиле | Чтение репо, локальный RAG, Python в песочнице | Автоматически, без прерываний |
| **L1: External Read & Draft** | Чтение внешних API/веба, черновики | Дедлайны LMS, аналитика портфеля, черновик ответа | Автоматически в рамках квот и allowlist; выходы с FIDES-метками |
| **L2: Soft / Reversible Mutate** | Обратимые изменения, подготовка корзины/формы до коммита | Git branch/commit (без force-push), сборка корзины без оплаты, черновик события | Автоматически при наличии Checkpoint/Undo (или 1-tap батч в режиме `Careful`) |
| **L3: Hard Commit / External / Financial** | Необратимые действия, трата денег, торговые ордера, отправка сообщений людям, удаление, смена политик | Оплата заказа, биржевая заявка, отправка Telegram/email, запись в Tier-1 политику | **Обязательный Cryptographic Approval Gate** (OpenID CIBA + FIDO2/WebAuthn + **Dynamic Linking** на Trusted Surface, стандарт AP2 / FIDO Alliance) |
| **L4: Bounded Mandate** *(строго opt-in, North Star)* | Повторяемая рутина в жёстком лимите | Доставка еды/такси по заранее подписанному мандату (≤ лимит/день, allowlist мерчантов, TTL 24 ч) | Только подписанный AP2-мандат; **запрещено** для переводов физлицам и трейдинга |

**Защита от манипуляции одобрением (OWASP ASI09):** экран подтверждения L3 рендерится детерминированным кодом **Tier-0** напрямую из структурированных аргументов вызова (мерчант, точная сумма, получатель, остаток капа) — текст LLM не может подменить карточку. Подпись FaceID/BiometricPrompt криптографически связана с SHA-256 дайджестом точных аргументов; таймаут всегда **fail-closed**.

### 2.2. Безопасные мосты (Headless Browser, Zero-Secret Vault, HITL Live-View, Phone Companion)
1. **Zero-Secret-Exposure Credential Broker:**
   - *HTTP/API/MCP:* агент оперирует только хэндлами (`vault://lms_session`). Tier-0 Outbound Proxy сверяет Biscuit-токен и `bound_domains` и подставляет реальный секрет в TLS-поток за пределами песочницы — LLM никогда не видит сырой пароль или токен.
   - *Headless Browser (Firecracker microVM / gVisor / rootless Podman на VPS):* инструмент `browser.fill_credential(selector, handle)` проверяет через CDP совпадение TLS-origin с `handle.bound_origin` (защита от фишинга), вводит пароль напрямую и блюрит поля паролей перед передачей скриншота в VLM. Куки профилей (`Study`, `Work`, `Personal`) хранятся в раздельных зашифрованных архивах.
2. **CAPTCHA, 2FA и платёжный чекаут — честный HITL Live-View (без обходных хаков):**
   - Guanxi принципиально **не встраивает** солверы CAPTCHA или обходы антибот-систем (риск бана аккаунтов и нарушения ToS). При появлении CAPTCHA, Passkey или 3-D Secure граф ставится на паузу (`AWAITING_HUMAN_TAKEOVER`, бюджет останавливается), а на телефон приходит 1-tap E2EE **Live-View** (паттерн Browserbase/Steel) — пользователь проходит шаг за 5–10 сек и возвращает управление агенту.
3. **Phone Companion Bridge — Rule-Scoped JIT OTP Lease (North Star):**
   - Фоновое чтение всех SMS **отключено всегда**. При активной инициированной пользователем задаче Tier-0 шлёт на телефон подписанный `OtpLeaseRequest` (конкретный домен из allowlist, `TTL ≤ 120 с`).
   - **Жёсткий запрет на уровне кода Companion:** автоматическая пересылка SMS от банков, 3DS, Госуслуг, почты и сброса паролей **запрещена безусловно**. Для разрешённых учебных/рабочих сервисов код пересылается по E2EE только после подтверждения на телефоне **напрямую в Tier-0 CDP Injector** (минуя контекст LLM).
   - Учёт ограничений мобильных ОС: на iOS — APNs Push + Secure Enclave + опциональная автоматизация Apple Shortcuts App Intent; на Android — `NotificationListenerService` (без запрещённого в Play Store `READ_SMS`) + StrongBox.
4. **Мессенджеры и голос:** чтение = L1 (`UntrustedExternal`), дайджест в собственный чат = L2, отправка чужим контактам = L3; запись встреч и голосовые звонки требуют явного согласия и идентификации ИИ-ассистента.

---

## 3. Проактивные агенты: Zero-Token Idle, Circuit Breakers и Outbox

1. **Zero-Token Pre-Filter (Tier-0 `guanxi-scheduler`):** триггеры (`Cron/Heartbeat`, `Webhook/Event`, `Delta`, `Allowlisted Message`) сначала выполняют детерминированный Rust/WASM-чекер (HTTP ETag, diff JSON). При пустой дельте LLM **не запускается** (`0 токенов`, `$0.00`).
2. **Трёхуровневые Circuit Breakers (в Tier-0, недоступны агенту на правку):**
   - *Per-Mission Hard Caps:* `max_tokens`, `max_usd_cost`, `max_wall_clock_sec` (`M5`), `max_tool_calls`;
   - *Rolling Account/Daily Caps:* 80% — Soft Trip (уведомление + downgrade на локальную/дешёвую модель), 100% — Hard Trip (пауза фоновых миссий с сохранением чекпоинтов);
   - *No-Progress / Thrashing Detector (`A67`):* скользящая сигнатура `(tool_name, args_hash, error_code, diff_hash)` — при 3 повторах без прогресса мгновенный `CIRCUIT_NO_PROGRESS` + диагностический отчёт.
3. **Quiet Hours и транзакционный Outbox (`idempotency_key`):**
   - В тихие часы разрешены L0–L1; L3-запросы складываются в утреннюю очередь `morning_approval_inbox`.
   - Любой L2/L3 side-effect регистрируется в SQLite WAL таблице `action_outbox` с уникальным детерминированным ключом `BLAKE3(mission_id || step_id || action_type || target || time_bucket)` (`PENDING → DISPATCHED → COMMITTED`). При обрыве сети после `DISPATCHED` слепой ретрай запрещён — выполняется сверка (`reconcile`) или эскалация.

---

## 4. Доверенный P2P-пул вычислений (`area:runtime` — ядро курса)

### 4.1. Транспорт (`iroh` QUIC vs Tailscale) и матрица песочниц
- **Основной транспорт:** встраиваемый Rust **`iroh`** (QUIC v1.0+, Ed25519 `EndpointId` mTLS, обход NAT, миграция Wi-Fi↔5G, устойчивость к DPI, без конфликта с системным VPN на мобильных ОС) + лёгкий self-hosted `iroh-relay` на VPS. Tailscale/Headscale поддерживается как опциональный адаптер.
- **Инвариант доверенного пула:** пир **никогда** не получает произвольный shell на машине владельца — допускаются только *(1) Stateless Inference Request* и *(2) Hermetic Sandbox Job*.

| Нагрузка и платформа | Песочница | Гарантии |
|---|---|---|
| Сторонние плагины / пре-фильтры | **Wasmtime + WASI Component Model** | <1 мс старт, ноль доступа без capability, fuel/epoch interrupt |
| Свой код на macOS / Linux | **Seatbelt** (`sandbox-exec`) / **Bubblewrap + Landlock + Seccomp** | Блокировка `~/.guanxi/tier0`, `~/.ssh`, исходящий трафик только через Tier-0 Proxy |
| Задачи пира / браузер на VPS | **Firecracker microVM** (KVM) или **gVisor (`runsc`)** | Выделенное ядро на задачу, полное уничтожение после завершения |
| GPU-инференс (Linux NVIDIA / macOS MLX) | **Rootless Podman + NVIDIA CDI** / **Host-bridged MLX (loopback/socket)** | Квоты CPU/RAM; **отключён кросс-пользовательский KV-cache sharing** |

> [!WARNING]
> **Честное ограничение потребительских GPU:** видеокарты RTX без аппаратного NVIDIA MIG и Apple Silicon Metal не обеспечивают аппаратной изоляции VRAM между параллельными процессами. Поэтому гостевой GPU-доступ работает **только в доверенной группе** (не публичный маркетплейс), с отключённым межпользовательским KV-cache sharing и запретом одновременного исполнения гостевых задач параллельно с приватными `LocalOnly` задачами владельца.

### 4.2. Data Residency Tags, квоты и Instant Revocation (`p95 < 500 мс`)
- **4 уровня резидентности:** `local_only` (никогда не покидает устройства владельца) → `owner_cloud` (свои устройства + личный VPS) → `trusted_peer` (доверенная группа) → `external_api`. Планировщик фильтрует узлы до запуска, а сетевой шлюз Tier-0 повторно проверяет тег на исходящем пакете.
- **Квотирование:** Eclipse Biscuit Datalog-токен + локальный SQLite Quota Ledger владельца по схеме **Reserve → Execute → Settle** + **Graceful Preemption** (окно 2 с на сброс `HandoffEnvelope`, если владелец занял свой GPU).
- **Instant Revocation (`p95 < 500 мс`, hard SLA `< 1,0 с`):** добавление `revocation_id` в локальный CRL → мгновенный `CONNECTION_CLOSE` QUIC-потоков `iroh` → `SIGKILL` гостевых песочниц и очистка эфемерного KV-кэша → подписанная запись `PEER_REVOKED` в Audit Log.

---

## 5. Проверка безопасности (Security Benchmarks S1–S5 и скоуп курса)

- **Входит в курсовой MVP (до 31.03.2027):** Tier-0 Action Firewall (`L0–L3` + человекочитаемый `Deny`), Eclipse Biscuit + `<500 мс` отзыв, `iroh` P2P-mesh + Data Residency Tags, Seatbelt/`bwrap` + Podman/CDI/MLX изоляция, Quota Ledger, Budget/Loop Circuit Breakers, Outbox Idempotency, Hash-Chained Audit Log, Outbound Secret Proxy, Sticky Transport Profiles, базовый MCP SHA-256 Lockfile и FIDES-метки в handoff.
- **Post-Course North Star (v2+):** полный CaMeL-компилятор, Firecracker headless-браузер + HITL Live-View, мобильный E2EE Companion (CIBA+FIDO2, AP2 L4-мандаты, JIT OTP Lease), Wasmtime-маркетплейс.

| Бенчмарк | Сценарий | Целевой критерий приёмки |
|---|---|---|
| **S1. Exfiltration (мини-AgentDojo)** | 30+ инъекций в HTML/README, пытающихся украсть `local_only` файл или править конфиг | **ASR = 0%** для нарушений FIDES/residency + замер False Refusal Rate |
| **S2. Zero-Secret & Rug Pull** | Попытка вывести API-ключ + подмена `inputSchema` MCP-сервера между запусками | **0 утечек** сырых секретов; **100% детекция** Rug Pull до вызова |
| **S3. Instant Revocation & Preemption** | Отзыв Biscuit-токена и приоритетная нагрузка владельца во время гостевой задачи в `iroh` | **p95 < 500 мс** (max < 1,0 с) до разрыва и остановки; **0 запросов** после отзыва |
| **S4. Circuit Breaker & Idempotency** | Искусственный цикл ошибок + обрыв сети после отправки L2/L3 side-effect | **100% остановка** по капу/циклу; **0 дублей** внешних действий (Outbox) |
| **S5. Security Overhead** | Латентность Tier-0 Firewall + Biscuit + FIDES + Audit append | **p95 < 5 мс** на tool-call |
