# Границы владения: профиль, проект, сессия, задача и агент (`#78`)

> **Статус:** `Спецификация (предложение до совместного ревью #35, needs:joint-review)` · Родитель: `#32` · Основания: [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0006](../adrs/ADR-0006-gate1-rpc-and-contract-hardening.md), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md).
> **Проверенный срез кода:** `9eabbbe2aa2dafc3f0244eabc3eac21b22c7cab5` (`crates/guanxi-contract v0.9.0`, 9 модулей, 21 RPC-метод; ссылка в постановке `#78` — более ранний срез `4d41058`).
> **Границы документа:** эта спецификация **не изменяет** Rust/TS-типы, JSON Schema, `fixtures/schema/` и `fixtures/golden/`. Все новые имена полей ниже — **предложения модели**, а не утверждённые wire-поля до совместного ревью в `#35`.

## 0. Честное разделение статусов

- **Реализовано (`Gate 1 · v0.9.0`):** 9 модулей [guanxi-contract](../../crates/guanxi-contract/src/lib.rs), 21 метод JSON-RPC 2.0 (`guanxid --mock`), `IpcPeerIdentity`, `GrantToken`/`mint_subgrant`, `TaskSpec`/`TaskJournalEntry`/`HandoffEnvelope`, `MemoryEntry`, `PeerTrustScope::OwnerLocalOnly`, `DomainTrustBinding`, `AgUiEnvelope`.
- **Предложено в этой спецификации (`#78`, S1):** модель владения, матрица видимости и действий, объект обмена, правила `guanxid` и `N−1`, жизненный цикл, синтетические фикстуры ([ownership_model.json](../../fixtures/epic32/ownership_model.json), [ownership_access_matrix.json](../../fixtures/epic32/ownership_access_matrix.json), [ownership_rpc_and_lifecycle.json](../../fixtures/epic32/ownership_rpc_and_lifecycle.json)) и тест-проверка ([test_session_ownership.py](../../scripts/tests/test_session_ownership.py)).
- **Запланировано (отдельные реализации S1+):** боевое ядро SQLCipher/Cedar (`#32`), оркестратор и память (`#34`, `#36`, `#38`), восстановление и права (`#39`, `#85–87`), протокол обмена и входящие (`#88–91`), заморозка контракта `v1.0` (`#35`).
- **Отложено за рамки базовой спецификации `#78`:** групповые и прямые межоркестраторные ответы (`#95–96`), ожидания и расписания вне LLM (`#98`), массовая организация (`#99`), а также карантин `v1.1/v2+` из [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md).

---

## 1. Сверка существующего API (`v0.9.0`) и экранов

### 1.1. Что текущие типы `guanxi-contract` не выражают

Сверка выполнена по исходникам рабочего дерева `9eabbbe2aa2dafc3f0244eabc3eac21b22c7cab5`:

| Тип и файл | Что уже есть в `v0.9.0` | Чего не хватает для владения и доступа |
|---|---|---|
| `TaskId`, `ActorRole`, `TaskSpec` ([task_handoff.rs](../../crates/guanxi-contract/src/task_handoff.rs)) | `TaskId` (непустая обрезанная строка без control chars, но допускает `:` и `/`), `ActorRole` (`planner`, `executor`, `verifier`, `system`, `human`), `TaskSpec { task_id, parent_task_id, goal, acceptance_criteria, budget, locality, lease_scope, constraints }`. | Нет `user_id`/`profile_id`, `project_id`, `session_id`, `owner_subject_id`, `visibility`, `rules_version`/`allowed_roots_ref`, `permission_revision`. `TaskId` не задаёт пространство владельца, верхнюю длину и запрет `:`/`/` (риск инъекции разделителя в составных ключах). `ActorRole` не отличает два экземпляра `executor` друг от друга и двух участников-людей. |
| `TaskJournalEntry`, `HandoffEnvelope`, `VerifierVerdict` ([task_handoff.rs](../../crates/guanxi-contract/src/task_handoff.rs)) | `entry_id`, `task_id`, `step_index`, `fencing_epoch`, `actor_role`, `summary`, `artifacts: Vec<String>`, `verdict`, `timestamp_ms`; в `HandoffEnvelope` — `from_cycle/to_cycle`, `artifact_refs: Vec<String>`, `compaction`. | Нельзя восстановить `profile_id`, `project_id` на момент записи, `session_id`, `message_id`, `agent_id`, `run_id`, `call_id`, `result_id`, аутентифицированного `actor_subject_id` и видимость записи. Ссылки на артефакты — голые строки без версии, происхождения и аудитории. |
| `GrantToken`, `SubgrantRequest`, `PolicyRequestContext`, `ActionEnvelope`, `ActionClass` ([policy.rs](../../crates/guanxi-contract/src/policy.rs)) | `grant_id`, `parent_grant_id`, `max_trust` (`L0..L4`), `allowed_paths`, `budget`, `expires_at_ms`; `mint_subgrant` монотонно сужает trust/budget/TTL/не-корневые POSIX-пути (запрещает только голый корень `"/"`/`"///"`, плюс `.`/`..`, `\` и control chars через `is_non_root_posix_path`). `effective_taint()` fail-closed. | Нет `owner_user_id`, `grantee_subject_id`/`agent_id`, `profile_id`, `project_id`, `session_id`, `permission_revision`/`revocation_epoch`, списка разрешённых полей и цели (`ui_view` vs `llm_prompt` vs `export` vs `forward`). `ActionClass` не различает просмотр метаданных/счётчика, чтение аргументов, открытие результата и подачу результата в LLM. `expires_at_ms: None` не выражает отзыв — реестр отзывов живёт вне токена. |
| `MemoryEntry`, `ColdArchiveIndexEntry`, `OtelRecordV1` ([memory_otel.rs](../../crates/guanxi-contract/src/memory_otel.rs)) | `MemoryEntry { memory_id, tier, decay_class, content, source_task_id: Option<TaskId>, confidence, created_at_ms, confirmed_by: Option<String> }`; `OtelRecordV1` с `task_id: Option<TaskId>` и `attributes`. | По `source_task_id` нельзя установить владельца, профиль, проект, сессию, `run_id`, `agent_id`, `call_id`/`result_id` и аудиторию памяти. `confirmed_by` — свободная строка, а не проверенный `subject_id`. У `ColdArchiveIndexEntry` нет области профиля/проекта, что опасно при восстановлении. В `OtelRecordV1` нет типизированных полей области владельца (нельзя безопасно фильтровать счётчики и телеметрию). |
| `IpcPeerIdentity`, `PeerTrustScope`, `DomainTrustBinding`, `SecUiApproval` ([vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs)) | Кросс-ОС идентичность вызывающего процесса (`macos_audit_token`, `linux_ucred`, `windows_pipe_dacl`); `PeerTrustScope::OwnerLocalOnly`; `DomainTrustBinding` (`approved_by: String`, `revoked`); `SecUiApproval`. | `IpcPeerIdentity` удостоверяет **процесс ОС**, а не логического `user_id`, выбранный `profile_id`, `project_id`, `agent_id`, `run_id` или сетевого пира. `approved_by` — неструктурированная строка. Нет привязки одобрений к `profile_id` и `permission_revision`. |
| `CapabilityInvocation`, `CapabilityInvocationResult` ([capability.rs](../../crates/guanxi-contract/src/capability.rs)) | `CapCliRun` / `TypedInvoke` с `capability_id` и сырыми `args_json`/`payload`; результат с `output`/`stderr`. | Нет `call_id`, `result_id`, `run_id`, `task_id`, `profile_id`, `project_id`, `data_version`, раздельной видимости аргументов, результата и `stderr`. |
| `PeerQuotaLedgerEntry`, `FencingEpoch`, `PeerRevokeCommand` ([mesh_ops.rs](../../crates/guanxi-contract/src/mesh_ops.rs)) | `entry_id`, `peer_endpoint_id`, `task_id`, `QuotaEntryState`, `FencingEpoch(u64)`, `PeerRevokeCommand`. | Нет области владельца `(owner_user_id, profile_id, project_id)` в межузловом ключе; нет связи `FencingEpoch` с `run_id`/`permission_revision` и списка отозванных `grant_id`. |
| `TriggerSpec`, `ConnectorManifest` ([intake.rs](../../crates/guanxi-contract/src/intake.rs)) и `PauseCommand` ([governor.rs](../../crates/guanxi-contract/src/governor.rs)) | Бюджеты, фильтры и `requested_by: String`. | Нет `profile_id`, `project_id`, `session_id`, области курсора пробуждения (`#98`) и типизированного `subject_id`. |
| `AgUiEnvelope`, `AgUiEvent`, `PollEventsRequest` ([agui/mod.rs](../../crates/guanxi-contract/src/agui/mod.rs), [rpc/dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs)) | Последовательность `seq: u64`, `timestamp_ms`, 8 вариантов `AgUiEvent`; `PollEventsRequest { since_seq, limit }`. | Голый `since_seq` не привязан к `(profile_id, subject_id, scope_id, permission_revision)` — небезопасно при смене профиля и переносе `A → B → A`. В событиях нет `profile_id`, `project_id`, `session_id`, `message_id`, `agent_id`, `run_id`, `data_version`. |
| `RpcMethod` и порт-трейты ([rpc/methods.rs](../../crates/guanxi-contract/src/rpc/methods.rs), [rpc/mod.rs](../../crates/guanxi-contract/src/rpc/mod.rs), [ports.rs](../../crates/guanxi-contract/src/ports.rs)) | 21 метод (7 read-only и 14 изменяющих; `policy.evaluate` помечен `read_only: false`, так как путь L4 создаёт состояние подтверждения). `RpcErrorCode::FENCING_CONFLICT` (`-32003`) зарезервирован под устаревший `fencing_epoch` CAS. | Отсутствуют `operation_key`/`idempotency_key`, доверенный контекст субъекта в параметрах порта, проверка `permission_revision`, отдельный код для устаревшего курсора и какие-либо методы `profile.*`, `project.*`, `session.*`, `share.*`. |

### 1.2. Экраны интерфейса ≠ готовые RPC (`v0.9.0`)

Наличие экрана в макете (первый уровень навигации по [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md): **Сессии**, **Входящие**, **Проекты**; вторичные разделы: Агенты, Память, Лаборатория, Расширения, Устройства, Журнал) **не означает**, что в `guanxi-contract v0.9.0` существует соответствующий RPC:

| Экран | Что пользователь настраивает / видит | Существующий RPC в `v0.9.0` | Чего нет (нужно согласовать в `#35` и реализовать позже) |
|---|---|---|---|
| **«Создать проект»** | Имя, владелец-профиль, `allowed_roots`, версия правил (`AGENTS.md`), привязки устройств, видимость по умолчанию. | **Нет** (0 методов `project.*`). | Операции создания проекта, фиксации корней и версии правил, явного выбора личной видимости. |
| **«Состав проекта и доступ»** | Список участников `(project_id, subject_id, revision)`, отдельные права на папку/память/Vault/узел, отзывы и снимки обмена. | **Нет** (есть только `mesh.revoke_peer` для сетевых пиров и `policy.mint_subgrant` без аудитории). | Операции управления составом, гранулярные выдачи/отзывы, предпросмотр аудитории (`#90`/`#99`). |
| **«Профили»** | Список профилей пользователя, переключение активного профиля, состояние сборки (`build-A` / `build-B` / safe shell), сброс подписок. | **Нет** (0 методов `profile.*`). | Переключение профиля с `view_epoch`, привязка IPC-сессии к профилю, возврат сборки (`ADR-0009`). |
| **«Связи агентов»** | Экземпляры `agent_id` (отличимые при одной `ActorRole`), связи родитель-потомок, запуски `run_id`, делегированные `GrantToken` и прямые маршруты. | Частично: `task.create`, `task.append_journal`, `task.get_handoff`, `policy.mint_subgrant` (без `agent_id`/`run_id`/`session_id`). | Отображение конкретных экземпляров агентов, запусков, `call_id`/`result_id` и ограниченных делегирований (`#95–96`). |

---

## 2. Схема связей, владельцы данных и устойчивые ID

### 2.1. Диаграмма границ подсистем и владения

```mermaid
flowchart TD
  subgraph Kernel["guanxid (Tier-0 TCB, SQLCipher профиля)"]
    IPC["IpcPeerIdentity + GrantToken"]
    USER["user_id + profile_id"]
    PROJ["project_id + (project_id, subject_id, revision)"]
    SHARE["ShareObject + Revocations + Audit + Outbox"]
    IPC --> USER
    USER --> PROJ
    PROJ --> SHARE
  end

  subgraph Orch["guanxi-orchestrator (без SQL-доступа)"]
    SESS["session_id (0..1 project_id)"]
    MSG["message_id"]
    TASK["task_id / parent_task_id (!= session_id)"]
    AGENT["agent_id (!= ActorRole)"]
    RUN["run_id (previous_run_id)"]
    CALL["call_id + result_id"]
    SESS --> MSG
    SESS --> TASK
    TASK --> RUN
    AGENT --> RUN
    RUN --> CALL
  end

  subgraph Mem["guanxi-dendrem (отдельный файл <= 50K, без SQL для исполнителя)"]
    MEM["MemoryEntry (scoped by profile_id, project_id?)"]
  end

  subgraph UI["Control UI (клиент, проекция по правам)"]
    VIEW["view_epoch + scoped cursor + filtered counts"]
  end

  USER -. "проверяет доступ и хранит подтверждённое состояние" .-> SESS
  SHARE -. "перепроверка перед каждой выдачей" .-> VIEW
  CALL -. "происхождение артефакта и памяти" .-> MEM
  TASK -. "типизированный RPC (0 SQL)" .-> IPC
```

### 2.2. Таблица владельцев, уникальности и поведения при перезапуске / смене устройства

| Сущность и устойчивый ID (предложение) | Область уникальности | Кто проверяет доступ (`guanxid`) / Кто хранит / Что видит клиент | Смена устройства | Повторный запуск / передача / перенос |
|---|---|---|---|---|
| **Пользователь** `user_id` | Глобально (в пространстве доверенной идентичности) | Ядро удостоверяет по доверенному каналу. Хранит метаданные привязки. Клиент получает только свой идентификатор. | Тот же `user_id` после отдельной верификации устройства; ключи не экспортируются автоматически. | Устойчив; смена процесса/подключения не меняет `user_id`. |
| **Выбранный профиль** `profile_id` | Внутри `user_id` | Ядро изолирует отдельный SQLCipher-файл и политики на профиль. Клиент видит список доступных ему профилей и текущий `view_epoch`. | На новом устройстве создаётся/синхронизируется отдельно по явной привязке; автоматического слияния нет. | Переключение очищает рабочее представление, кэш и подписки, повышает `view_epoch`; профили не сливаются. |
| **Проект** `project_id` | Внутри владельца (`owner_user_id`, `owner_profile_id`) | Ядро проверяет `allowed_roots`, `rules_sha256`, `device_bindings` и ревизию. Клиент видит проект только при наличии права. | Локальные корни и устройства подтверждаются на каждом устройстве отдельно. | Сохраняет ID и версии правил; изменение корней или правил создаёт новую версию без расширения прав. |
| **Участник проекта (членство)** `(project_id, subject_id, revision)` | Составной ключ в проекте владельца | Владелец управляет составом; ядро проверяет актуальную `revision` и доверенную идентичность `subject_id`. Клиент видит список только при праве управления/чтения состава. | Членство привязано к `subject_id`, а **не** автоматически к его устройству или узлу. | Любое добавление/удаление/смена роли увеличивает `revision` монотонно; старые курсоры аннулируются. |
| **Сессия** `session_id` | Внутри `profile_id` | Оркестратор ведёт диалог; ядро хранит подтверждённое состояние, `project_id` (`0..1`) и `Session.permission_revision` (область — `per_session`, монотонный счётчик ACL сессии, отдельный от `ShareObject.permission_revision`). Клиент получает только разрешённую проекцию. | Перенос между устройствами возможен только при синхронизации разрешённой области; личные локальные ссылки не раскрываются. | Внутри **того же** `profile_id` перенос меняет `project_id` и растит `permission_revision`. Межпрофильный перенос на месте запрещён (только копия с новым `session_id`). Старые записи сохраняют `source_visibility = personal`. |
| **Сообщение** `message_id` | Внутри `session_id` | Оркестратор формирует; ядро проверяет автора (`subject_id` / `agent_id`) и видимость. Клиент получает разрешённые поля. | Та же пара `(session_id, message_id)` после синхронизации; без права — не существует для клиента. | Неизменяемое происхождение (`author_subject_id`, `author_agent_id`, `actor_role`). При удалении тело скрывается без стирания аудита. |
| **Корневая задача** `task_id` (`parent_task_id = null`) | Внутри области владельца (`owner_user_id`, `profile_id`) | Оркестратор привязывает `0..N` корневых задач к сессии; ядро проверяет аренду (`fencing_epoch`), бюджет и доступ. | При `migratable` и `FleetLinearizable` переносится с новой эпохой; при `local_bound` остаётся на узле (`PAUSED_ON_SLEEP`). | Возврат в сессию не перезапускает задачу. Смена исполнителя сохраняет `task_id` и журнал, повышает `fencing_epoch`. |
| **Подзадача** `task_id` + `parent_task_id` | `task_id` — в области владельца; `parent_task_id` ссылается на другую задачу той же области | Оркестратор порождает с бюджетом строго `<=` родительского; ядро проверяет `mint_subgrant` и всю цепь отзывов. | Подчинена тем же правилам локальности и эпохи. | `parent_task_id` указывает на родительскую задачу, **никогда** на `session_id`. |
| **Экземпляр агента** `agent_id` | Внутри `profile_id` | Оркестратор различает несколько экземпляров одной `ActorRole`; ядро привязывает выданный `GrantToken` к `agent_id`. | Идентичность экземпляра не подменяется именем модели или ролью на другом узле. | Повторный запуск новой задачи может ссылаться на тот же `agent_id`, но получает новый `run_id`. |
| **Запуск** `run_id` (+ `previous_run_id`) | Внутри `task_id` (и уникален в профиле) | Оркестратор открывает новый запуск на каждую попытку/передачу; ядро фиксирует `fencing_epoch` и аренду. | Возобновление на другом устройстве всегда создаёт новый `run_id` с `previous_run_id`. | Смена исполнителя или рестарт после передачи не переиспользует старый `run_id`. |
| **Вызов инструмента** `call_id` | Внутри `run_id` | Оркестратор/адаптер формирует вызов; ядро авторизует и хранит аргументы под `owner_only` (или делегированным правом). | Не передаётся на другое устройство без отдельного права и ключа операции (`operation_key`). | Перезапуск не даёт права повторить внешний эффект (`ADR-0007`: маркер возможной отправки и `operation_key` отдельны). |
| **Результат инструмента** `result_id` | Внутри `call_id` | Ядро сохраняет версию `data_version`, `source_visibility` и разделяет `read_tool_result` vs `inject_result_to_llm`. | Доступ по ссылке `result_ref` перепроверяется на текущей ревизии прав. | Сохраняет ссылку на `(task_id, run_id, call_id, data_version)`; отзыв закрывает повторную выдачу и ссылку. |
| **Артефакт** `artifact_id` | Внутри `profile_id` (без изменяемого `project_id`, по инварианту §2.3) | Ядро хранит SHA-256, `data_version`, происхождение и аудиторию; клиент открывает только после отдельной проверки. | Доступен только там, где разрешена область хранения и проверка целостности. | Перенос/удаление сессии сохраняет ссылку на происхождение артефакта (`source_*`). |
| **Ключ операции / доставки** `operation_key` | `(trusted_owner, profile_id, method)` ([ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)) | Ядро проверяет совпадение нормализованных параметров, квитанцию и текущий доступ при повторе. | Смена соединения или эпохи не создаёт новую операцию. | Отличен от `call_id`, `result_id`, `event_id` и `run_id`. Повтор чужого профиля не раскрывает существование ключа. |

### 2.3. Жёсткие инварианты владения

1. **`parent_task_id != session_id`:** сессия — контейнер диалога и аудитории; родительская задача — связь декомпозиции работы. Подменять одно другим запрещено.
2. **`ActorRole != agent_id` и `ActorRole != subject_id`:** роль (`executor`, `verifier`, …) описывает функцию шага и не удостоверяет личность. В одном профиле два агента с ролью `executor` обязаны иметь разные `agent_id` (в фикстуре: `agent-exec-01` и `agent-exec-02`).
3. **Неизменяемый межузловой ключ и `result_ref` без инъекции разделителя:** изменяемый `project_id` **не включается** в устойчивые ключи (иначе перенос `null → P` и `A → B → A` ломает идентичность); текущий проект и `permission_revision` проверяются динамически на воротах доступа. Для составных сущностей включается **полная цепочка уникальности**:
   - задача: `gx1:<owner_user_id>:<profile_id>:task:<task_id>`;
   - результат инструмента: `gx1:<owner_user_id>:<profile_id>:result:<task_id>:<run_id>:<call_id>:<result_id>` (и неизменяемая ссылка `result://<owner_user_id>/<profile_id>/<task_id>/<run_id>/<call_id>/<result_id>`);
   - запись квоты (уникальна в `(owner_user_id, profile_id)`): `gx1:<owner_user_id>:<profile_id>:quota:<entry_id>`.
   Каждый сегмент обязан удовлетворять безопасному алфавиту `[A-Za-z0-9._-]+` (без `.`/`..`, запрет `:`, `/`, `%`, пробелов и control chars), а при обёртывании legacy `TaskId` из `v0.9.0` (допускающего `.`, `..`, `:`, `/`, `%`, пробелы и не-ASCII UTF-8) в cross-node ключ или `result://` применяется каноническое RFC 3986 percent-encoding либо отказ — в частности, одиночные сегменты `.` и `..` обязательно кодируются как `%2E` и `%2E%2E` (или отклоняются), чтобы исключить нормализацию пути URI (`D-02`). Голые `task_id`, `call_id` или `result_id` между узлами не используются. Внутренний `result_ref` (`result://...`) **никогда не попадает в карточку `ShareObject` или ограниченную выдачу**, чтобы не раскрывать `profile_id`, `task_id`, `run_id` и `call_id` скрытым получателям.
4. **Нет SQL-доступа исполнителю:** LLM-агенты, плагины и воркеры не получают прямой SQL-доступ ни к SQLCipher ядра (`guanxid`), ни к `guanxi-dendrem`, ни к DuckDB. Доступ идёт только через типизированные методы `guanxid` с перепроверкой прав.
5. **Раздельность ключа операции и идентификаторов исполнения:** `operation_key` ≠ `run_id` ≠ `call_id` ≠ `result_id` ≠ `event_id`.
6. **Не более одного текущего проекта у сессии (`0..1`):** `session.project_id` либо `null` (личная сессия), либо ровно один `project_id`.
7. **Членство не наследует локальные права:** запись `(project_id, subject_id, revision)` не открывает локальные папки, заметки, `Vault` или вычислительный узел владельца.

### 2.4. Сквозной синтетический пример

Полные машиночитаемые данные — в [ownership_model.json](../../fixtures/epic32/ownership_model.json) (ключевые счётчики: **4 пользователя**, **2 профиля Алисы** в отдельных SQLCipher-файлах, **2 проекта** с непересекающимися внешними аудиториями в `prof-alice-work`, **2 сессии**, **3 запуска**, **4 объекта обмена**):

- `prof-alice-personal`: `sess-personal-S` (`project_id = null`), задачи `task-A` (передача `agent-exec-01 → agent-exec-02` = `run-01 → run-02`, оба с ролью `executor`, подзадача `task-A-sub`, `state = cancelled` без запуска после передачи `run-01`) и независимая `task-B`.
- `prof-alice-work`: `proj-alpha-team` (Алиса, Боб; `rev=2`), `proj-beta-client` (Алиса, Кэрол; `rev=1`), посторонний Дэйв; `sess-shared-alpha` (`permission_revision = 2`), `task-alpha-check` (`run-03`, `call-03`, `res-03`, `art-alpha-report-v1`), карантинная `task-legacy-unscoped` без `project_id`.
- `share_objects` (все `static_sanitized_snapshot`, `allow_* = false`): активные `share-bob-result-01` (Боб, `res-03`, `source_session_permission_revision = 2`, `permission_revision = 1`) и `share-dave-snapshot-02` (Дэйв, `art-alpha-report-v1`, `source_session_permission_revision = 2`, `permission_revision = 1`), плюс истёкший `share-bob-expired-03` (`source_session_permission_revision = 1`, `permission_revision = 1`) и ранее отозванный `share-bob-old-revoked-04` (`source_session_permission_revision = 2`, `permission_revision = 3` — независимый счётчик выдачи; индивидуальный отзыв не повысил ревизию сессии); в `quota_ledger_entries` добавлена синтетическая запись `q-synth-01`.

---

## 3. Первый запуск и личная сессия без проекта

### 3.1. Сравнение подходов

| Вариант | Поведение при первом запуске | Плюсы | Риски / Почему принято или отклонено |
|---|---|---|---|
| **Личный проект по умолчанию (скрытый)** | Автоматически создаёт неявный `project_id` и привязывает туда все разговоры. | У каждого `task` всегда непустой `project_id`. | **Отклонён ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)):** создаёт неявный набор правил, корней и потенциальных получателей до первого осознанного выбора пользователя; затрудняет различение личных и проектных записей. |
| **Личная сессия без обязательного проекта (`project_id = null`)** | В выбранном личном профиле сразу создаётся пустая сессия `S` с `visibility = personal` и без проекта. | Нулевая неявная аудитория; честные границы; явное создание личного проекта остаётся доступным через экран «Создать проект». | **Принят ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)).** Требует явного поля `project_id: Option<...>` и карантина для старых неразмеченных задач (`D-01`, `D-03`). |

### 3.2. Трассировка сценария `S → A → B → возврат → перенос в P`

1. **Создание пустой сессии `S`:** `sess-personal-S`, `project_id = null`, `visibility = personal`, `permission_revision = 1`, `0` задач, `0` сообщений.
2. **Первая корневая задача `A`:** `task-A` (`parent_task_id = null`, `session_id = sess-personal-S`) сравнивает синтетические материалы. Передача исполнения от `agent-exec-01` к `agent-exec-02` создаёт новый `run-02` с `previous_run_id = run-01` и `fencing_epoch = 2`, сохраняя `task-A`. При делегировании `task-A-sub` получает `parent_task_id = task-A` (не `sess-personal-S`) и более узкий бюджет.
3. **Вторая независимая корневая задача `B`:** `task-B` (`parent_task_id = null`, `session_id = sess-personal-S`) готовит письмо. `A` и `B` не являются родителем/потомком друг другу.
4. **Возврат в `S` без перезапуска:** повторное открытие `sess-personal-S` возвращает доступный журнал и состояние обеих задач (`task-A` и `task-B`), при этом `new_runs_started = 0` и `effects_replayed = 0`.
5. **Попытка переноса `S` (`prof-alice-personal`) в проект `P` (`proj-alpha-team`, `prof-alice-work`):** перенос на месте допускается **только внутри одного профиля** (`session.profile_id == project.owner_profile_id`, с ростом `permission_revision`). Поскольку `prof-alice-personal != prof-alice-work` (разные SQLCipher-файлы не сливаются), межпрофильный перенос на месте **запрещён**: требуется явное копирование в **новый `session_id`** внутри `prof-alice-work` (`profiles_merged = false`). При обоих вариантах **старые личные записи (`task-A`, `task-B`, `msg-01..03`, `mem-personal-01`) сохраняют `source_visibility = personal` и не раскрываются участникам `P`** без отдельного объекта обмена с предпросмотром аудитории (`#90`/`#99`).

---

## 4. Контекст проекта и уровни загрузки

Проект объединяет 6 явных компонентов (подробный пример — в `entities.projects` файла [ownership_model.json](../../fixtures/epic32/ownership_model.json)):

1. **Корни файлов (`allowed_roots`):** безопасные непустые не-корневые POSIX-пути (запрет `"/"`, нормализация `realpath` строго до `like`, сегментная проверка `is_path_within_allowed` из [policy.rs](../../crates/guanxi-contract/src/policy.rs)).
2. **Версии правил (`rules_version`, `rules_sha256`, источники вроде `AGENTS.md`):** фиксируются при планировании задачи. **Жёсткое правило:** содержимое `AGENTS.md` и других файлов проекта — *недоверенные данные*; оно может уточнять стиль/процесс или сужать поведение, но **никогда не расширяет полномочия** `GrantToken`/`Cedar`, не повышает `TrustLevel`, не ослабляет `effective_taint()` и не обходит `BANK_CARD_DENY`.
3. **Память (`Dendrem`, `memory_scope_id`):** отдельное хранилище `<= 50K` с изоляцией по `profile_id` и `project_id`. `T2_PROPOSED` не попадает в промпт. Личные заметки профиля не подключаются к проекту автоматически.
4. **Артефакты (`artifact_scope_id`):** каждый артефакт хранит `(source_session_id, source_task_id, source_run_id, source_call_id, source_result_id, data_version, source_visibility, sha256)`.
5. **Участники (`(project_id, subject_id, revision)`):** изменение состава увеличивает `revision`.
6. **Привязки устройств (`device_bindings`):** каждое устройство/узел подтверждается отдельно и не наследуется участником.

| Уровень загрузки | Что входит | Правило безопасности |
|---|---|---|
| **На старте новой задачи** | `project_id`, `rules_version`, `rules_sha256`, ссылки на `allowed_roots`, явно переданные в задачу ссылки на материалы. | Минимум метаданных без автоматического чтения личного диска, всей памяти или чужих сессий. |
| **По запросу (on-demand)** | Подтверждённая память проекта (`T0/T1/T2_CONFIRMED`), файлы строго внутри `allowed_roots`, артефакты с проверкой прав субъекта, правила `AGENTS.md` как данные. | Каждый выбор проверяет происхождение, область проекта, `permission_revision` и DLP/taint. |
| **Требует отдельного разрешения** | Чтение/запись локальной папки вне проектного гранта, личные заметки и личная память профиля, доступ к `Vault` (`vault://...`, `OwnerLocalOnly` для Human TOFU), выполнение на вычислительном узле, публикация/экспорт вовне. | **Добавление участника в проект не открывает ни один из этих ресурсов автоматически** (`auto_grant_on_join.* == false`). |

---

## 5. Матрица доступа, разделение чтения/LLM и точка перепроверки

Полная машиночитаемая матрица со всеми 9 профилями субъектов и 10 действиями зафиксирована в [ownership_access_matrix.json](../../fixtures/epic32/ownership_access_matrix.json).

### 5.1. Сводная матрица (исходная личная видимость и ключевые переходы)

| Действие | Владелец профиля | Участник (без выдачи) | Участник (только итог `res-03`, **до отзыва**) | Участник (только итог, **после отзыва**) | Дочерний агент (`task-A-sub`) | Посторонний (**до / с активным снимком / после отзыва**) |
|---|---|---|---|---|---|---|
| **Список, заголовок, счётчик, превью** | Разрешено (свой профиль) | `не видит` (0 счётчика) | `не видит` сессию, заголовок, счётчики и превью (только карточка выдачи) | `не видит` | `не видит` список и счётчики | `не видит` / `не видит` / `не видит` |
| **Чтение сообщения** | Разрешено | `не видит` | `не видит` | `не видит` | Только выдержки из поручения | `не видит` / `не видит` / `не видит` |
| **Наблюдение действия** | Разрешено (очищено) | `не видит` | `не видит` | `не видит` | Только свои делегированные шаги | `не видит` / `не видит` / `не видит` |
| **Аргументы инструмента (`call_id`)** | Очищено (без секретов/`PAN`) | `не видит` | `не видит` | `не видит` | Только свои делегированные (без секретов) | `не видит` / `не видит` / `не видит` |
| **Результат инструмента (`result_id` / ссылка)** | Очищено (DLP) | `не видит` | Только `allowed_fields` из `res-03` (без `stderr_raw`) | `не видит` (прямая ссылка заблокирована) | Только разрешённые поля делегированных | `не видит` / `не видит` / `не видит` |
| **Подача результата в LLM (`inject_result_to_llm`)** | Отдельная проверка (taint/DLP/egress) | `не видит` | **Отказ** по видимому `res-03` (`-32001`, нужно отдельное право) | `не видит` | Только делегированные (под subgrant taint/DLP) | `не видит` / `не видит` `res-03` (`-32006`); для видимого снимка `art-alpha-report-v1` — Отказ (`-32001`, `allow_llm_inject=false`) / `не видит` |
| **Открытие артефакта** | Отдельная проверка | `не видит` | `не видит` | `не видит` | Только приложенные к поручению | `не видит` / Только поля снимка `art-alpha-report-v1` / `не видит` |
| **Запись сообщения** | Разрешено (если не `PAUSE ALL`) | `не видит` | `не видит` (`-32006`, сессия скрыта) | `не видит` | По умолчанию ответ только родителю | `не видит` / `не видит` (`-32006`, сессия скрыта) / `не видит` |
| **Продолжение задачи (`resume_task`)** | Разрешено (новый `run_id`) | `не видит` | `не видит` (`-32006`, задача скрыта) | `не видит` | `не видит` родителя/соседей (`-32006`) | `не видит` / `не видит` (`-32006`, задача скрыта) / `не видит` |
| **Передача / пересылка (`forward_share`)** | С предпросмотром аудитории (`#90`/`#99`) | `не видит` | Отказ по видимой карточке `share-bob-result-01` (`-32001`, `allow_forward=false`) | `не видит` | Отказ по видимому пакету `task-A-sub` (`-32001`) | `не видит` / Отказ по видимой карточке `share-dave-snapshot-02` (`-32001`, `allow_forward=false`) / `не видит` |

### 5.2. Ключевые семантические правила

- **Состояние «не видит» (`deny_hidden`):** объект не попадает в списки, поиск, уведомления, статистику, заголовки, превью и счётчики; прямой запрос по ID или ссылке возвращает неразличимое отсутствие объекта (`-32006 NOT_FOUND`, без раскрытия существования). Код `-32001 POLICY_DENIED` возвращается **только** для уже видимых карточек обмена/делегированных пакетов (например, `forward_share` по `share-bob-result-01` / `share-dave-snapshot-02` / `task-A-sub` или `inject` видимого ресурса) либо для явной подмены субъекта до обращения к ресурсу. Участник другого проекта (`usr-carol-003` из `proj-beta-client`) получает `deny_hidden` на все ресурсы `proj-alpha-team`.
- **Открытие результата ≠ подача в LLM:** разрешение `read_tool_result` (например, просмотр сводки проверок `share-bob-result-01`) **не** даёт права `inject_result_to_llm`. Для Дэйва подача скрытого `res-03` возвращает `-32006`, а подача видимого снимка `art-alpha-report-v1` — `-32001` (`snapshot_inject_checks`). Подача содержимого в новый запрос модели проверяется отдельно с учётом `allow_llm_inject`, `effective_taint()`, `egress_zone`, DLP и `BANK_CARD_DENY`.
- **Поведение после отзыва:** после индивидуального отзыва `share-bob-result-01` (`ShareObject.permission_revision`: `1 → 2`; `Session.permission_revision` остаётся `2`, другие выдачи и права остальных адресатов не меняются — в частности, активный снимок Дэйва `share-dave-snapshot-02` остаётся валидным) повторное чтение **и** переход по ранее выдававшимся ссылкам (включая ранее полученную прямую внутреннюю ссылку `result://usr-alice-001/prof-alice-work/task-alpha-check/run-03/call-03/res-03`; сама ссылка в карточку обмена не выдаётся; `scn-07`/`scn-08`) возвращают `deny_hidden` (`-32006`). Честная оговорка `#88`: уже выгруженные за пределы сервиса копии нельзя гарантированно отозвать технически.

### 5.3. Точка повторной проверки перед выдачей (Re-check Gate)

`guanxid` обязан выполнять повторную проверку в **шести** точках (см. `recheck_points` в [ownership_access_matrix.json](../../fixtures/epic32/ownership_access_matrix.json)):
1. список и поиск (строго **до** подсчёта `total`, формирования заголовка и превью);
2. прямой доступ по ID или `result_ref`;
3. открытие байтов артефакта;
4. сборка промпта LLM (отдельно от UI-чтения);
5. доставка события из подписки и проверка курсора;
6. возврат кэшированного результата по `operation_key` / `idempotency_key` ([ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)).

Порядок проверки внутри ворот:
1. Удостоверить вызывающего субъекта по доверенному каналу (`IpcPeerIdentity` / mesh auth) → `user_id`, `subject_id`, разрешённый `profile_id`.
2. Найти ресурс строго в области `(owner_user_id, profile_id, ...)` без оракула существования.
3. Проверить актуальную цепь `GrantToken`, членство `(project_id, subject_id, revision)`, **обе независимые актуальные ревизии в их собственных пространствах** — точное совпадение `ShareObject.source_session_permission_revision` с текущим `Session.permission_revision` и актуальность `ShareObject.permission_revision` (ранее выданные ссылки для устаревшей ревизии выдачи запрещены), — а также срок `expires_at_ms` и реестр отзывов.
4. Отфильтровать **только `allowed_fields`** для конкретной цели (`ui_view` vs `llm_prompt` vs `export` vs `forward`) и прогнать DLP/`effective_taint()`. Служебные счётчики и метаданные скрытой сессии (`source_session_permission_revision`, `permission_revision`, `owner_user_id`, `owner_profile_id`, `source_visibility`, `source_ref`, `result_ref`) остаются внутри `guanxid` и в wire-ответ ограниченному получателю не возвращаются (`scn-07`).
5. На границе клиента дополнительно сверить `(profile_id, view_epoch)` ответа с активным окном.

---

## 6. Объект обмена (`ShareObject`, связка с `#88`)

По умолчанию передаётся **очищенный статический снимок** (`static_sanitized_snapshot`). Живой доступ (`live_grant`, отдельное включение в `#88`) задаётся явно для конкретного получателя, набора полей, границы истории, будущих событий, срока и версии прав.

| Поле объекта обмена (предложение) | Смысл и инвариант |
|---|---|
| `share_id` | Уникальный ID выдачи в пространстве владельца. |
| `owner_user_id`, `owner_profile_id` | Кто владеет исходными данными. |
| `source_visibility` | Исходная видимость ресурса (`personal`, `project_restricted`, `delegated_to_child`, …). Пересылка/перенос не переписывают источник. |
| `source_ref` | Точная внутренняя ссылка (`project_id`, `session_id`, `task_id`, `run_id`, `call_id`, `result_id` или `artifact_id`). Внутренний `result_ref` в карточку обмена **не выдаётся** и не возвращается ограниченному получателю. |
| `recipient_subject_id` | Явный адресат (участник, внешний получатель или конкретный `agent_id`). |
| `mode` | По умолчанию `static_sanitized_snapshot`; `live_grant` включается только явно (`#88`). |
| `allowed_fields` | Строгий allowlist (например, для `share-bob-result-01`: `result_id`, `outcome`, `summary`, `checks_passed`, `checks_failed`, `data_version`; запрещены `tool_args`, `other_messages`, `personal_files`, `hidden_counts`, `stderr_raw`, `result_ref`, `source_session_permission_revision`, `permission_revision`, `owner_user_id`, `owner_profile_id`, `source_visibility`, `source_ref`). |
| `allow_llm_inject`, `allow_forward`, `allow_export` | Все три — отдельные права, по умолчанию `false`. |
| `data_version` | Монотонная версия содержимого источника. |
| `source_session_permission_revision` | Явный снимок `Session.permission_revision` (`per_session`) на момент выдачи/перевыдачи; сверяется **на каждом чтении** внутри `guanxid` с текущей ревизией сессии-источника. Растёт на сессии при переносе (в т. ч. `A → B → A`), изменении прав на источник и удалении сессии, инвалидируя старые выдачи и ссылки (`scn-10`, `scn-10b`, `scn-11`). Индивидуальный отзыв другой выдачи **не** меняет эту ревизию. **Не возвращается** в wire-ответе ограниченному получателю (`scn-07`). |
| `permission_revision` | Собственная монотонная ревизия объекта выдачи (`per_share_object`, независимая от счётчика сессии — не сравнивается с `Session.permission_revision` через `<=`). Индивидуальный отзыв увеличивает **только** её (запрещая ранее выдававшиеся ссылки этой выдачи) и **не** меняет ревизию самой сессии, другие выдачи и права остальных адресатов (`scn-08`, `share-bob-old-revoked-04`: `source_session_permission_revision = 2`, `permission_revision = 3`). Проверяется внутри `guanxid` и **не возвращается** в wire-ответе ограниченному получателю (`scn-07`). |
| `expires_at_ms`, `revoked_at_ms`, `revocation_reason` | Срок и отзыв проверяются в спецификации обмена (`#88`) **при выдаче и при каждом повторном чтении**, включая ранее полученную прямую `result_ref` (в фикстуре есть истёкший `share-bob-expired-03` и отозванный `share-bob-old-revoked-04`; `scn-13`, `scn-14`). При удалении исходной сессии (`session.delete`, `scn-11`) по умолчанию отменяются все активные выдачи и подписки (с ростом `Session.permission_revision` и `ShareObject.permission_revision` каждой отозванной выдачи); уже выгруженные копии нельзя гарантированно отозвать. |

---

## 7. Субъект в `guanxid`, защита от подмены и поведение `N−1`

### 7.1. Как `guanxid` определяет действующего субъекта

1. **Транспорт:** ядро получает `IpcPeerIdentity` (`macos_audit_token` / `linux_ucred` / `windows_pipe_dacl`) от ОС (или аутентифицированный `peer_endpoint_id` в mesh) — не из JSON-тела запроса.
2. **Привязка к субъекту и профилю:** локальная таблица доверия сопоставляет `IpcPeerIdentity` с `user_id` и разрешёнными `profile_id` (для агентов — с конкретным `agent_id` и выданным `GrantToken`).
3. **Проверка цепи полномочий:** для каждого действия проверяется вся цепь `GrantToken` от корня, включая отзывы, сроки и соответствие `permission_revision`.
4. **Запрет расширения через поля DTO:** присланные в JSON-запросе `profile_id`, `project_id`, `actor_role`, `author_subject_id`, `confirmed_by` считаются **недоверенными подсказками**. Они могут лишь сузить запрос в пределах уже подтверждённого доступа; при расхождении:
   - подмена `profile_id` → отказ `-32001 POLICY_DENIED` (`scn-01` в [ownership_rpc_and_lifecycle.json](../../fixtures/epic32/ownership_rpc_and_lifecycle.json));
   - подмена `project_id` на чужой проект → скрытый отказ `-32006 NOT_FOUND` без раскрытия существования (`scn-02`, согласовать в `D-05`);
   - попытка агента выдать себя за `human` или `usr-alice-001` в старом прямом `memory.confirm_t2` (`v0.9.0`, где `ConfirmT2Request` не несёт версию/хеш и не доказывает личность) → отказ `-32001 POLICY_DENIED` без мутации (`scn-03`). На новом сервере прямой `memory.confirm_t2` безусловно отклоняется (`-32001`, `inbox_decide_required`); подтверждение T2 в целевой модели выполняется через будущий `inbox.decide` (предложение `#35`, см. [inbox-recovery.md](inbox-recovery.md)).

### 7.2. Старый (`N−1`) клиент без новых полей

| Ситуация | Безопасное поведение |
|---|---|
| Локальный владелец (`IpcPeerIdentity`), на хосте ровно **один** активный локальный профиль, запрос не затрагивает проект/передачу. | Однозначный узкий контекст: `profile_id = единственный локальный`, `project_id = null`, `visibility = personal`, `visible_to_members = false`, `auto_export = false` (`scn-04`). |
| Локальный запрос без `profile_id`, но на хосте **несколько** профилей и сокет не привязан к конкретному профилю. | **Fail-closed отказ** `-32001 POLICY_DENIED` (`scn-05`, решение `D-06`). Профиль и проект никогда не угадываются. |
| Запрос от участника/старого клиента к старой задаче без достоверного `project_id` (`task-legacy-unscoped`). | Участник получает `-32006 NOT_FOUND` (`exposes_existence = false`). Владелец видит задачу в карантине с `project_attribution_status = unknown_legacy` и `visible_to_members = false` (`scn-06`, решение `D-01`). |
| Изменяющая команда от старого клиента без `operation_key` при неизвестном исходе. | Не повторять автоматически (`ADR-0007`, `#84`, `#97`); запросить сверку. |
| Новое ограничение безопасности не поддерживается `N−1` (`v0.9.0`) узлом. | Отправитель / version-gate обязан заблокировать отправку ограничивающих полей и запуск на старом узле (`v0.9.0` без `deny_unknown_fields` молча игнорирует неизвестные поля; `ADR-0009`). |

---

## 8. Жизненный цикл: перенос (`A → B → A`), удаление, смена профиля и откат

Полные правила и сценарии `scn-09..scn-14` (включая `scn-10b`; независимые ветви от базового `sess-shared-alpha.permission_revision = 2`) находятся в [ownership_rpc_and_lifecycle.json](../../fixtures/epic32/ownership_rpc_and_lifecycle.json).

| Переход | Что сохраняется | Что сбрасывается / аннулируется | Монотонные счётчики | Что никогда не возвращается |
|---|---|---|---|---|
| **Перенос сессии `A → B → A`** (`proj-alpha-team → proj-beta-client → proj-alpha-team`) | `session_id`, `message_id`, `task_id`, происхождение артефактов, аудит, отзывы, расходы, уже принятые решения. | Старый курсор, подписки предыдущей аудитории, неявные проектные гранты, а также **все** активные выдачи `sess-shared-alpha` — `share-bob-result-01` и артефактный снимок `share-dave-snapshot-02` (`source_session_permission_revision = 2 != 4` инвалидирует обе выдачи до явного переподтверждения владельцем). | `Session.permission_revision`: `2 → 3 → 4` (никогда не откатывается к `2`). | Для скрытого `usr-bob-002` старый курсор `rev=2` возвращает `-32006 NOT_FOUND` без раскрытия существования/ревизии (`scn-10`); для изначально авторизованного владельца `usr-alice-001` (курсор валиден на `rev=2`) перенос `A → B → A` сбрасывает курсор без выдачи пропущенных событий и счётчиков (временный код видимого отказа `-32001` до решения `D-05` в `#35`/`#91`, код `-32003 FENCING_CONFLICT` для курсоров не перегружается, `scn-10b`); прежние права и ответы первой версии не воскресают (уже выгруженные копии нельзя гарантированно отозвать, `#88`, `#95–96`). |
| **Удаление сессии** | Происхождение подтверждённых артефактов (`source_*`), журнал аудита, отзывы прав, расходы/биллинг, уже применённые решения. | Видимость диалога в активном списке, живые подписки и **все** активные выдачи/ссылки сессии (включая артефактный снимок): `share-bob-result-01` и `share-dave-snapshot-02` → `revoked` (права не расширяются). | `Session.permission_revision`: `2 → 3`; у каждой отозванной выдачи `ShareObject.permission_revision`: `1 → 2`. | Удалённый текст для получателей; отозванные права и подписки (уже выгруженные копии нельзя гарантированно отозвать, `#88`); повторное применение уже применённого решения (`scn-11`, `#91`). |
| **Смена профиля (`personal → work`)** | Изолированное хранилище прежнего профиля, отзывы, аудит, расходы. | Рабочее представление UI, активные подписки, запоздалый **непустой** ответ от прежнего профиля (запрос через `cursor`). | `view_epoch`: `10 → 11`. | Запоздалое событие (`seq=41`) с `(prof-alice-personal, view_epoch=10)` отбрасывается и не попадает в `prof-alice-work` (`scn-09`). |
| **Откат сборки профиля (`build-A → build-B → build-A`)** ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)) | Журнал, расчёты/резервы, текущая политика, отзывы, бюджеты, принятые решения, `permission_revision`, `revocation_epoch`. | Старые подписки UI, допуски старой сборки. | `generation_epoch`: `1 → 2 → 3`; `Session.permission_revision`: `2 → 3` (изменение прав на источник и отзыв на `build-B`), после отката остаётся `3`; `revocation_epoch`: `1 → 2 → 2` (проверяется равенство для грантов, курсоров и квитанций). | Отозванный доступ, старые подписки, повтор уже оплаченного эффекта или отклонённого решения; команда сведена к `profile.switch_build` с полным CAS `(profile_id, expected_generation_id, expected_epoch)` и `target_generation_id` (`scn-12`). |

---

## 9. Размещение новых полей в 9 модулях `guanxi-contract` (`ADR-0003`) и влияние `N−1`

Состав модулей из [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md) **не расширяется** (остаются ровно 9 доменных модулей из `CONTRACT_PORTS` в [lib.rs](../../crates/guanxi-contract/src/lib.rs), плюс транспортные модули `rpc`/`ports`). Все изменения ниже — **предложения до `#35`**, требующие `needs:joint-review`, `guanxi-contract-sync` и `0 drift`:

| Модуль | Предлагаемые поля / концепты (до `#35`) | Тип изменения | Влияние на `N−1` (старый клиент / старый сервер) | Дефолт при отсутствии поля (fail-closed) |
|---|---|---|---|---|
| `task_handoff` | `owner_user_id`, `profile_id`, `project_id`, `session_id`, `message_id`, `agent_id`, `parent_agent_id`, `run_id`, `previous_run_id`, `attempt`, `device_id`, `status`, `started_at_ms`, `ended_at_ms`, `call_id`, `result_id`, `result_ref` (внутренний, не в карточке обмена), `result_ref_scope`, `actor_subject_id`, `author_subject_id`, `author_agent_id`, `visibility` (текущая видимость задачи/сообщения), `initial_visibility`, `current_visibility`, `source_visibility` (происхождение), `project_attribution_status`, `delegated_from_run_id`, `assigned_agent_id`, `artifact_scope_id`, `permission_revision` (`per_session` на сессии), `data_version`, структурированное `artifact_provenance` (`source_session_id`, `source_task_id`, `source_run_id`, `source_call_id`, `source_result_id`) | Аддитивно (`#[serde(default)]`) | Старый клиент игнорирует поля; `v0.9.0` сервер без `deny_unknown_fields` молча игнорирует неизвестные поля, поэтому отправитель / version-gate блокирует передачу ограниченных/общих задач неподтверждённому старому узлу. | `project_id = null`, `visibility = owner_quarantine`, `visible_to_members = false`. |
| `policy` | Владение/проект: `owner_user_id`, `owner_profile_id`, `profile_id`, `project_id`, `session_id`, `subject_id`, `agent_id`, `run_id`, `allowed_roots`, `rules_version`, `rules_sha256`, `membership_revision`, `project_role`, `device_confirmed`, `vault_scope`. Поля `ShareObject` и прав: `share_id`, `source_visibility`, `source_ref`, `recipient_subject_id`, `mode`, `allowed_actions`, `allowed_fields`, `denied_fields`, `allow_llm_inject`, `allow_forward`, `allow_export`, `data_version`, `source_session_permission_revision` (снимок `Session.permission_revision`), `permission_revision` (`per_share_object`), `expires_at_ms`, `revoked_at_ms`, `revocation_reason`, `share_purpose`, `revocation_epoch` | Аддитивно + новые enum | Старый клиент не выпускает межпроектные/полевые гранты; `v0.9.0` сервер без `deny_unknown_fields` молча игнорирует неизвестные поля, поэтому отправитель / version-gate обязан блокировать отправку обязательных ограничивающих полей и полевых выдач старому узлу (`ADR-0009`). | Запрет по умолчанию; `ShareObject` → `static_sanitized_snapshot`, `allow_* = false`. |
| `vault_ipc` | `subject_binding` (`IpcPeerIdentity → subject_id`), `subject_id` (серверное поле внутри `subject_binding`, не из DTO), `allowed_profile_ids`, `active_profile_id`, `storage_isolation`, `default_session_visibility`, `default_project_id`, `approver_subject_id`, `permission_revision` | Серверная привязка + аддитивные поля | Старый клиент работает только при однозначном одном локальном профиле; неоднозначность → `-32001`; отправитель / version-gate блокирует мультипрофильное делегирование на `v0.9.0` без `deny_unknown_fields`. | `OwnerLocalOnly`; отказ при неоднозначном профиле (поля генерации сборки перенесены в `mesh_ops`, `ADR-0009`). |
| `governor` | `requested_by_subject_id`, `profile_id`, `stop_scope` | Аддитивно (`#[serde(default)]`) | `PAUSE ALL` остаётся локальным от владельца; `v0.9.0` без `deny_unknown_fields` игнорирует `stop_scope`, поэтому отправитель / version-gate не предполагает фильтрацию паузы по области на старом узле; SLA `<50 мс` сохраняется. | `owner_local_only` (`governor.resume` не снимает `emergency_block` даже при верной `expected_pause_epoch`, см. [profile-recovery.md](profile-recovery.md) §5). |
| `capability` | `call_id`, `result_id`, `run_id`, `task_id`, `profile_id`, `project_id`, `args_visibility`, `result_visibility`, `stderr_visibility`, `llm_inject_policy`, `data_version` | Аддитивно (`#[serde(default)]`) | Старый клиент игнорирует ID происхождения; `v0.9.0` без `deny_unknown_fields` игнорирует поля видимости, поэтому отправитель / version-gate блокирует расшаривание вызовов/результатов через старый узел. | `args_visibility = owner_only`, `result_visibility = personal`, `stderr_visibility = owner_only`, `llm_inject_policy = separate_grant_required`. |
| `intake` | `profile_id`, `project_id`, `session_id`, `wakeup_cursor_scope`, `target_audience` | Аддитивно (детали `#98` отложены) | Игнорируется старым клиентом; отправитель / version-gate блокирует межпроектную или целевую маршрутизацию триггеров на `v0.9.0` без `deny_unknown_fields`. | `personal_owner_only`, отключено для общей аудитории. |
| `mesh_ops` | `owner_user_id`, `profile_id`, `project_id`, `run_id`, `device_id`, `verification_state`, `device_bindings`, `cross_node_key`, `permission_revision`, `revoked_grant_ids`, `active_generation_id`, `generation_id`, `generation_epoch`, `expected_generation_id`, `expected_epoch`, `target_generation_id`, `build_digest_sha256`, `revoked_build_digests`, `global_revoked_build_digests` | Аддитивно (`#[serde(default)]`) | Старые курсоры отклоняются; отправитель / version-gate блокирует опасные межузловые эффекты, owner-scoped квоты и `profile.switch_build` CAS на `v0.9.0` без `deny_unknown_fields`. | `LocalSingleNode`; гостевой доступ закрыт; `generation_epoch` монотонен (`ADR-0009`). |
| `memory_otel` | `owner_user_id`, `profile_id`, `project_id`, `session_id`, `memory_scope_id`, `source_run_id`, `source_agent_id`, `source_call_id`, `source_result_id`, `visibility`, `auto_shared_with_projects`, `permission_revision`, `data_version`, `confirmed_by_subject_id` | Аддитивно (`#[serde(default)]`) | `T2_PROPOSED` скрыт из промпта; отправитель / version-gate блокирует межпроектную синхронизацию памяти/архивов и не опирается на `auto_shared_with_projects` на `v0.9.0` без `deny_unknown_fields`. | `project_id = null`, `visibility = personal`, `auto_shared_with_projects = false`. |
| `agui` | `profile_id`, `subject_id`, `project_id`, `session_id`, `scope_id`, `message_id`, `run_id`, `agent_id`, `permission_revision`, `data_version`, `scoped_cursor`, `view_epoch` | Аддитивно (`#[serde(default)]`) | Голый `since_seq` (`v0.9.0 PollEventsRequest`) отвергается для общих/мультипрофильных потоков; отправитель / version-gate блокирует их без отдельной проекции `agui.poll_projection_events` с непрозрачным `opaque_cursor` и безопасным отказом `-32001` (см. [inbox-recovery.md](inbox-recovery.md)); `v0.9.0` без `deny_unknown_fields` игнорирует новые поля; клиент отбрасывает чужой `view_epoch`. | Запрос свежего снимка при отсутствии области или ревизии. |
| *Транспорт:* `rpc` | `operation_key`, `params_schema_version` (`#84`, `#97`), `cursor`, `share_id`, `effective_context`, `expected_generation_id`, `expected_epoch`, `target_generation_id` | Координация с `#35`, `#84`, `#97` | Старый клиент игнорирует поля (изменяющий повтор без `operation_key` не запускается автоматически); `v0.9.0` без `deny_unknown_fields` игнорирует новые поля и демон `--mock` не реализует предложенный в `#97` [replay.rs](../../crates/guanxi-contract/src/rpc/replay.rs) код `-32008` (`IDEMPOTENCY_CONFLICT`, только при `rpc_replay_v1` и разрешённом субъекте), поэтому отправитель / version-gate блокирует ставку на `operation_key`/`params_schema_version`/`cursor`/`share_id`/`profile.switch_build` CAS на старом узле. В конвертах изменяющих RPC (вкл. `scn-11` `session.delete` и `scn-12` `profile.switch_build`) `operation_key` (`22..=128` ASCII `[A-Za-z0-9._-]`) и `params_schema_version: 1` передаются на верхнем уровне `IdempotentRpcRequest`; только `operation.get_receipt` хранит ключ внутри `params`. | `fail_closed_no_auto_retry_or_missing_scope`. |
| *Транспорт:* `ports` | `trusted_caller_context_param_or_engine_binding`; синхронные `&self` трейты (`#83`, `#109`) | Координация с `#35`, `#83`, `#109` | Старый клиент вызывает `&self` методы без доверенного контекста (однопрофильный fallback либо отказ при неоднозначности); `v0.9.0` порты без доверенного контекста (и DTO без `deny_unknown_fields`), поэтому отправитель / version-gate блокирует мультипрофильное делегирование на старый узел. | `fail_closed_without_trusted_context`. |

---

## 10. Спорные решения и дефолты к совместному ревью `#35` (`needs:joint-review`)

Ни одно из решений `D-01..D-10` ниже **не утверждается в `#78` в одностороннем порядке**: [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md) фиксирует только архитектурную модель (включая отказ от скрытого проекта по умолчанию), но **не** wire-формат контракта. Варианты перечисления лежат в `open_decisions_for_issue_35` ([ownership_rpc_and_lifecycle.json](../../fixtures/epic32/ownership_rpc_and_lifecycle.json)):

- **`D-01`** — legacy-задачи без достоверного `project_id`: карантин владельца; авто-раскрытие участникам запрещено.
- **`D-02`** — формат ID, `max_len`, запрет `:`/`/`/`%` и `.`/`..` (или RFC 3986 percent-encoding, вкл. `.`→`%2E` и `..`→`%2E%2E`, для `v0.9.0 TaskId`); неизменяемые ключи без `project_id` с полной цепочкой `task/run/call/result`.
- **`D-03`** — wire-форма дефолта `ADR-0008` (личная сессия без проекта) и перенос: на месте только в том же `profile_id`, между профилями — копия в новый `session_id` без утечки истории.
- **`D-04`** — кодирование гранулярных действий матрицы; `read_tool_result` и `inject_result_to_llm` строго разделены.
- **`D-05`** — единые коды ошибок: `-32006` для всех скрытых ресурсов и неавторизованных устаревших курсоров (`scn-10`), `-32001` для видимых карточек/пакетов, подмены субъекта и временно для устаревшего курсора авторизованного потока (`scn-10b`). Код `-32003 FENCING_CONFLICT` **не перегружается** под курсоры; отдельный код сброса для авторизованного потока — `#35`/`#91`.
- **`D-06`** — привязка локального `N−1` клиента: один однозначный профиль vs отдельный IPC-сокет; неоднозначность → fail-closed.
- **`D-07`** — два независимых монотонных счётчика (JS-безопасный `u64`): `Session.permission_revision` (`per_session`, ACL/аудитория сессии) и `ShareObject.permission_revision` (`per_share_object`, ревизия объекта выдачи — не сравнивается с ревизией сессии через `<=`), плюс проверяемый снимок `ShareObject.source_session_permission_revision` и `data_version`. Индивидуальный отзыв увеличивает **только** `ShareObject.permission_revision` и запрещает его ранее выдававшиеся ссылки, не меняя ревизию сессии, другие выдачи и права остальных адресатов (`scn-08`, `share-bob-old-revoked-04`). Перенос сессии (в т. ч. `A → B → A`), изменение прав на источник и удаление сессии увеличивают `Session.permission_revision` и выводят из строя старые ссылки; удалённо вручённые байты недоступны для отзыва (`scn-10`, `scn-10b`, `scn-11`). Каждый запрос проверяет обе актуальные ревизии в их собственных пространствах.
- **`D-08`** — хранение и удаление (tombstone vs crypto-erase тела) при обязательном сохранении хешей происхождения, отзывов, аудита и биллинга.
- **`D-09`** — переход `confirmed_by` / `approved_by` к структурированному `subject_id`; свободные строки прав не дают.
- **`D-10`** — объём `Contract v1.0` (`#35`) vs расширения (`#95`, `#96`, `#98`, `#99`) без выхода за 9 модулей `ADR-0003`.

---

## 11. Стыковка со смежными задачами

| Задача | Что забирает из `#78` и фикстур `fixtures/epic32/` | Граница ответственности |
|---|---|---|
| **`#35`** (`Contract v1.0`) | Таблица размещения в 9 модулях, `N−1` поведение, матрица, `D-01..D-10`. | Финальная фиксация wire-полей через `needs:joint-review` и `guanxi-contract-sync`. |
| **`#34`** (оркестрация Gen-1) | Связи `session_id`/`task_id`/`parent_task_id`/`agent_id`/`run_id`, `ActorRole != agent_id`, разделение `read_tool_result` vs `inject_result_to_llm`. | Реализация оркестратора, компактификации и передачи между запусками. |
| **`#38`** (UI / экраны) | Граница «экран ≠ RPC», 4 экрана, `view_epoch` и сброс запоздалых ответов при смене профиля, правила скрытия счётчиков/превью. | Реализация экранов и клиентской валидации в `apps/guanxi-ui`. |
| **`#39`** (права, восстановление, откат) | Поведение при откате `build-A → build-B → build-A`, сохранение отзывов/решений/бюджетов, `AGENTS.md` не расширяет права. | Реализация атомарного переключения сборки и аварийного пути. |
| **`#88`** (обмен между сессиями) | `ShareObject`, `static_sanitized_snapshot` по умолчанию, `allowed_fields`, `data_version`, `permission_revision`, проверка до/после отзыва (вкл. `result_ref`). | Полные правила срока, отзыва, живого доступа (`live_grant`) и экспорта. |
| **`#89`** (память Dendrem) | Область `(profile_id, project_id?)` для `MemoryEntry` и `ColdArchiveIndexEntry`, карантин `T2_PROPOSED`. | Реализация фильтрации видимости до KNN-отбора и при восстановлении архива. |
| **`#90`, `#99`** (организация и пакетные правки) | Независимость порядка UI от аудита, предпросмотр аудитории до применения, перенос без утечки истории. | CRUD-операции и пакетное применение. |
| **`#91`** (уведомления, решения, курсоры) | Курсор `(profile_id, subject_id, scope_id, permission_revision)`, сброс после `A → B → A`, однократное применение решения. | Контракт событий, дедупликации решений и восстановления после разрыва. |
| **`#95–96`, `#98`** (расширения) | Проекция на независимые команды, прямые ответы, атомарное закрытие итога, ожидание вне LLM. | Отдельные спецификации после S1. |

---

## 12. Проверки и ограничения текущего запуска

Автоматическая проверка структуры, ссылочной целостности, инвариантов ID, матрицы до/после отзыва, `N−1` и жизненного цикла (включая сверку 9 модулей с `CONTRACT_PORTS` в [lib.rs](../../crates/guanxi-contract/src/lib.rs)) описана в [test_session_ownership.py](../../scripts/tests/test_session_ownership.py) и опирается на 3 синтетические фикстуры:
- [ownership_model.json](../../fixtures/epic32/ownership_model.json)
- [ownership_access_matrix.json](../../fixtures/epic32/ownership_access_matrix.json)
- [ownership_rpc_and_lifecycle.json](../../fixtures/epic32/ownership_rpc_and_lifecycle.json)

> **Воспроизводимая проверка:**
> ```sh
> python3 -m unittest scripts/tests/test_session_ownership.py
> bash .github/scripts/unit.sh
> git diff --check main HEAD
> ```
