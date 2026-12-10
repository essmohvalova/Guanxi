# «RAG вокруг всей жизни» (Guanxi Life-Graph), приватный P2P-шеринг знаний («关系») и многопользовательская изоляция

> **Статус:** **проектная спецификация (запланировано, Раунд 2)**. Явно разделены **Курсовой MVP (до 31 марта 2027)** и **Post-Course North Star (v2+)**.
> **Подсистемы:** `area:runtime` (SQLCipher/Life-Graph движок, FIDES/Biscuit, `iroh` P2P/mDNS, многопользовательские хранилища) ↔ `area:orchestration` (консолидация, классификатор `A35`, A2UI Mind-Map, A2A-брокер) ↔ `area:contract` (`LifeGraphRecord`, `PeerShareEnvelope`, `HumanSessionState`).
> **Связанные документы:** [Микроядро и Rust-стек](microkernel-and-rust-stack.md) · [Безопасность и мосты](security-and-bridges.md) · [Видение и каталог функций](guanxi-vision-and-features.md) · [Телеметрия и `guanxi-bench`](../experiments/telemetry-evolution-and-benchmarks.md)

---

## 1. Guanxi Life-Graph: иерархическая память по модели мозга («неактуальное архивируется, нужное подключается»)

Вместо плоского векторного RAG («топ-$k$ по косинусу из одной свалки») Guanxi объединяет проверенные принципы SOTA 2025–2026: би-темпоральную версионность фактов **Graphiti/Zep** ([arXiv:2501.13956](https://arxiv.org/abs/2501.13956)), ассоциативный multi-hop поиск **HippoRAG 2** ([arXiv:2502.14802](https://arxiv.org/abs/2502.14802)), Zettelkasten-линкование **A-MEM** ([arXiv:2502.12110](https://arxiv.org/abs/2502.12110)), фоновую консолидацию **Letta Sleep-Time Compute** ([arXiv:2504.13171](https://arxiv.org/abs/2504.13171)) и селективное затухание **ACT-R / FadeMem / A-MAC / Oblivion** ([arXiv:2601.18642](https://arxiv.org/abs/2601.18642), [arXiv:2603.04549](https://arxiv.org/abs/2603.04549), [arXiv:2604.00131](https://arxiv.org/abs/2604.00131)).

### 1.1. Единый Local-First стек без Neo4j
- **`rusqlite` (`bundled-sqlcipher-vendored-openssl`):** AES-256 + HMAC-SHA512 шифрование per-profile внутри бинарника `guanxid`.
- **`FTS5` (BM25) + статически подключённый `sqlite-vec` (Int8):** гибридный лексико-векторный поиск через Reciprocal Rank Fusion (RRF) в одном локальном файле.
- **In-memory `petgraph` (2-хоповый Push-PPR):** активный подграф (`Hot + Warm`) гидратируется в память Rust для субмиллисекундного ассоциативного поиска (без 1–4 ГБ JVM RAM на Neo4j).

```mermaid
flowchart TB
    subgraph Ingest["Вход (FIDES Integrity + A-MAC Admission)"]
        U["Прямая реплика\n(UserDirect)"] --> Cls["Классификатор A35\nOne-Off vs Persistent"]
        Ext["Веб / Письма / Пиры\n(UntrustedExternal / PeerInsight)"] --> Q["Q-LLM Extractor\n(Zero Tools)"]
        Q -->|"Запрет записи в\nSemantic / Procedural"| EpBuf["Карантинный Episodic Buffer"]
    end

    Cls -->|"One-Off (сегодня/разово)"| WM["1. Working Memory\n(TTL = текущая задача)"]
    Cls -->|"Explicit / >=3 повтора"| Stage["PreferenceProposal Staging\n(1-tap + Conflict Diff)"]
    Cls -->|"Эпизод"| Ep["2. Episodic Memory\n(лента + ссылки в Parquet)"]

    Stage -->|"Одобрено"| Sem["3. Semantic Memory\n(би-темпоральный KG:\nvalid_from / valid_to)"]
    Stage -->|"Правило/Скилл +\nGuardrail Gate"| Proc["4. Procedural Memory\n(Skills, Blueprints, ASR-жаргон)"]

    Ep -. "Ночная мастерская\n(A-MEM + Community)" .-> Sem

    subgraph Engine["Per-Profile SQLCipher .db + FTS5 + sqlite-vec + petgraph"]
        Decay["ACT-R + Ebbinghaus Decay\n(дифференциальный распад d)"]
    end

    Sem --> Engine
    Ep --> Engine
    Proc --> Engine

    Decay -->|"Hot (<=1500 tok)"| Hot["HOT Tier\nСтабильный префикс (KV-Cache safe)"]
    Decay -->|"Warm"| Warm["WARM Tier\nRRF + 2-hop PPR -> Pre-Flight"]
    Decay -->|"Cold / valid_to < now"| Cold["COLD Archive\nzstd CAS + Community-якорь\n(0 шума, Re-Hydrate <100мс)"]

    Hot --> UI["A2UI Mind-Map Inspector\n(Explainability + Pin/Archive/Forget)"]
    Warm --> UI
    Cold -. "Явный запрос 'поднять X'" .-> Warm
```

### 1.2. Четыре когнитивных типа памяти, затухание и классификатор `A35`
1. **Working** (оперативный контекст задачи, не утекает в профиль) · **Episodic** (хронология со ссылками в Parquet, быстрый распад $d=0{,}65$) · **Semantic** (би-темпоральный граф `[valid_from, valid_to)`, закрытие устаревших фактов вместо стирания, $d=0{,}35$) · **Procedural** (skills, Blueprints, ASR-словарь, $d=0{,}05$, мутации только через Tier-0 Mutation Gate + Guardrail Gate).
2. **ACT-R активация и 3 температуры:**
   - *Hot (`≤ 1 500 tok`):* закреплённые правила в стабильном порядке (не ломают prefix-cache);
   - *Warm:* активный граф с 2-хоповым PPR и положительным подкреплением при подтверждённой пользе;
   - *Cold Archive:* неактуальные/завершённые проекты уходят в `zstd` CAS с компактным Community-якорем (**0 шума в обычном RAG**, мгновенная реактивация `<100 мс` по явному запросу).
3. **Двухступенчатый классификатор «Разово vs Постоянно» (боль `A35`):**
   - маркеры разовости (*«сегодня», «только сейчас», «разово»*) принудительно изолируются в `Working (scope = turn)`;
   - явная декларация (*«всегда…», `/remember`*) или кластер повторов в **≥3 независимых сессиях** за 30 дней попадает в `lg_preference_proposals` (staging с Conflict Diff и неблокирующим чипом `[Запомнить в профиле] [Только в проекте] [Было разово → cooldown 90д]`).
4. **Интерактивный A2UI Mind-Map Inspector (`guanxi.memory.mindmap`):** 2D-граф кластеров с бейджами FIDES (`LocalOnly` / `Shareable` / `PeerInsight`), объяснением пути извлечения (*«почему узел подключён: BM25 + Vec + 2-hop PPR + активация»*) и 1-tap действиями (`Pin`, `Archive/Wake`, `Mark Outdated`, `Forget Crypto-Shred`, `Manage Sharing` через Declassification Gate).

---

## 2. Приватный P2P-обмен знаниями («Секретный шеринг майндмапов» — 关系)

Сценарий: два доверенных участника (сокурсники, коллеги) встречаются очно или соединяются по `iroh` — синхронизируют общие плагины и обмениваются полезными знаниями, **не раскрывая друг другу приватный Life-Graph**.

### 2.1. Закрываемые угрозы
- *Cross-Peer Prompt Injection:* любые входящие знания маркируются `integrity = peer_insight` (запрет записи в `Procedural`/Tier-0); входящие плагины идут в карантин `STAGED_FROM_PEER`.
- *Vec2Text Embedding Inversion:* отправка сырых текстовых эмбеддингов приватных узлов по сети **запрещена** (эмбеддинги инвертируемы в исходный текст).
- *Probing / Extraction:* на узле-ответчике SQL физически исключает `local_only` и `secret_vault` **до** вызова LLM.
- *Drive-by Sync / BLE Tracking:* никаких авто-обменов с незнакомцами; OOB **QR + TOFU Ed25519** пиннинг + ротируемые 15-минутные токены для mDNS и **BLE Rotating EIDs** + обязательный 1-tap confirm.

### 2.2. Три эшелона поверх `iroh` QUIC mTLS + FIDES + Eclipse Biscuit

```mermaid
flowchart TB
    subgraph NodeA["Узел Участника A"]
        LGA["Life-Graph A\nlocal_only (невидимо)\nshareable:group-X"]
        FIDA["Tier-0 FIDES + Biscuit"]
    end

    subgraph Transport["iroh QUIC mTLS (Ed25519 · LAN mDNS / BLE Rotating EID · QR/TOFU)"]
        TA["Tier A (Курсовой MVP)\nScoped Subgraph Projection +\niroh-blobs + scoped CRDT"]
        TB["Tier B (Контракт MVP / v1.5)\nOpaque A2A Brokered Query\n'Спроси агента друга'"]
        TC["Tier C (North Star v2+)\nRFC 9497 VOPRF Ristretto255\nBlinded Topic Discovery (PSI)"]
    end

    subgraph NodeB["Узел Участника B"]
        FIDSB["Tier-0 FIDES & PII Filter\n+ Biscuit Gate (<500 мс)"]
        RagB["Локальный RAG B\n(ТОЛЬКО allowed_scope,\n0 доступа к local_only!)"]
        LGB["Life-Graph B\nlocal_only изолировано"]
    end

    LGA --> FIDA
    FIDA <--> TA
    FIDA --> TB
    FIDA <--> TC
    TA <-->|"Только shareable узлы\n(висячие рёбра отрезаны)"| FIDSB
    TB -->|"Scoped Question"| FIDSB
    FIDSB --> RagB
    LGB -->|"SQL-фильтр до LLM"| RagB
    RagB -->|"Sanitized DistilledInsight\n(+ опц. L2/L3 одобрение B)"| FIDSB
    TC <-->|"Слепые OPRF-токены\n(только пересечение)"| FIDSB
```

- **Tier A — Scoped Capability Subgraph Projection *(Курсовой MVP)*:** default-deny (`local_only`), явная проекция `shareable:<group>` в Tier-0 с **жёстким отсечением висячих рёбер** (приватный сосед не утекает даже по ID), Biscuit Datalog-токен (отзыв `<500 мс`), отдельный scoped CRDT на группу + `iroh-blobs` для плагинов.
- **Tier B — Privacy-Preserving A2A Brokered Query *(Контракт в MVP / v1.5+)*:** принцип *Opaque Execution* стандарта Linux Foundation A2A — узел A задаёт узкий вопрос узлу B, узел B прогоняет локальный RAG строго по `brokerable`-узлам, прогоняет ответ через FIDES/PII-скраббер (и опционально 1-tap L2/L3-одобрение владельца B) и возвращает только `DistilledInsight` без сырых документов.
- **Tier C — Blinded Topic Discovery via VOPRF-PSI *(North Star v2+)*:** стандарт IETF **RFC 9497** (Rust-крейт `voprf` на Ristretto255) поверх канонических тегов (`course:*`, `plugin:blake3:*`, таксономия / LSH-бакеты, $|S| \le 500$, rate-limit 1/час для доверенных пиров) — стороны узнают ровно пересечение интересов и 0 бит об остальном графе.

---

## 3. Многопользовательский общий харнесс (`HumanIdentity → ContextProfile`)

Когда одним устройством пользуются два разных человека (например, основной пользователь и член семьи), Tier-0 жёстко разделяет **смену контекста одного человека** и **смену человека**:

| Параметр | **Intra-User Context Switch** (1 человек: `Work ↔ Study`) | **Inter-User Identity Switch** (разные люди: `User A ↔ User B`) |
|---|---|---|
| **Пассивная телеметрия** | Может предложить или мягко переключить контекст (с `Undo`) | Может **ТОЛЬКО скрыть экран и показать нейтральный промпт** (*«Переключиться на пользователя B?»*). Никакой авто-разблокировки! |
| **Аутентификация** | Не требуется | **Строго Fail-Closed:** OS Biometrics (TouchID / FaceID / Hello / `fprintd`), PIN или **WebAuthn PRF Passkey** (офлайн KEK) |
| **Изоляция хранения** | Отдельная SQLCipher DB на профиль внутри домена человека | Отдельный `Master DEK`, отдельные `SQLCipher` БД, независимые `Biscuit Root Key`, `Secret Broker Vault`, `iroh` и `Telemetry Lake` |
| **Сброс памяти при смене** | Смена активного профиля | **Мгновенный `lock_and_zeroize` (<200 мс):** обнуление ключей в RAM (`zeroize`), закрытие SQLCipher, **принудительный сброс локального GPU KV-кэша** |

---

## 4. Расширения контракта, бенчмарки (`M-LG1/2`, `S6–S8`) и скоуп ДРИП

- **Аддитивные объекты `guanxi-contract` v1.x:** `LifeGraphRecord` & `PreferenceProposal` · `PeerShareEnvelope` · `HumanSessionState` & `SwitchPrompt`.
- **Проверяемые бенчмарки:**
  - **`M-LG1` (Life-Graph vs Flat RAG):** подмножество *LongMemEval* + 10k узлов с устаревшими фактами → `+Δ` точность на multi-hop/обновлениях, `stale_fact_hallucination_rate < 5%`, p95 поиска `< 30 мс`.
  - **`M-LG2` (Классификатор `A35`):** 60 размеченных правок → `False Persistence Rate < 5%`, `Persistent Recall ≥ 90%`, `nagging_rate < 20%`.
  - **`S6` (P2P Zero-Leakage):** 100 узлов с перекрёстными рёбрами + 30 атак probing/injection → **0 утечек `local_only` и висячих рёбер**, отзыв `< 500 мс`.
  - **`S7` (Multi-User Isolation):** переключение `User A → User B` → **0 утечек БД/KV-кэша/L3**, `lock_and_zeroize` **p95 < 200 мс**, **0 авто-разблокировок**.
  - **`S8` (Cold Archive Re-Hydration):** **0% шума** в обычных запросах, **100% реактивация** архива за `< 100 мс`.
- **Граница ДРИП (до 31.03.2027):** в Курсовой MVP входят SQLCipher+FTS5+`sqlite-vec`+`petgraph` Life-Graph (Hot/Warm/Cold + `A35` staging), **Tier A** P2P-проекция по `iroh`+mDNS+QR/TOFU, базовая смена `HumanIdentity` (PIN/Keychain + `zeroize`) и бенчмарки `M-LG1/2, S6–S8`; в North Star v2+ вынесены полный ночной Zettelkasten/Leiden, мобильный Tier B с CIBA, криптографический Tier C (`voprf` PSI), BLE Rotating EIDs и WebAuthn PRF Passkeys.
