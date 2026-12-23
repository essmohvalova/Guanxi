# Обмен контекстом между сессиями и поручения между командами

> **Статус:** `Спецификация (дизайн #32; без реализации в продукте, без новой БД, сервиса или UI)`.
> - **Действует сейчас (`v0.9.0`):** 9 доменных модулей в [lib.rs](../../crates/guanxi-contract/src/lib.rs), 8 синхронных `&self` портов в [ports.rs](../../crates/guanxi-contract/src/ports.rs), 21 RPC-метод в [methods.rs](../../crates/guanxi-contract/src/rpc/methods.rs). В этой задаче они **не меняются**.
> - **Обязательный минимум `P0`:** Часть I — `#88` (локальный срез на двух сессиях к `#35`, совместное ревью `area:contract` + `needs:joint-review`).
> - **Дополнительное расширение `P1`:** Часть II — `#95` (не блокирует приёмку `P0`).
> - **Связанные решения:** [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [contract-v1-spec.md](contract-v1-spec.md). Группы и A2A вынесены в [agent-groups.md](agent-groups.md).
> - **Фикстуры и проверки:** [sharing_context.json](../../fixtures/epic32/sharing_context.json), [sharing_delegation.json](../../fixtures/epic32/sharing_delegation.json), [test_sharing.py](../../scripts/tests/test_sharing.py).

**Предусловия (из `#78` и `#84`):** сессия принадлежит профилю (`0..1` текущий проект, `0..N` корневых задач, раздельные `agent_id`/`run_id`, TTL). Монотонная ревизия доступа из [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md) разделена для `#78/#88` на **две независимые ревизии в собственных пространствах**: `session_revision` (растёт при переносе сессии включая `A → B → A`, изменении прав на источник и удалении сессии; инвалидирует все ранее выданные ссылки/гранты) и `grant_revision` (растёт только при индивидуальном отзыве конкретного объекта выдачи и запрещает только его ранее выданные ссылки/курсоры, **не** меняя `session_revision`, другие выдачи и права остальных адресатов). Каждый запрос проверяет **обе** актуальные ревизии в их собственных пространствах. Для изменяющих операций действует долговечный `operation_key` с проверкой параметров и fail-closed при устаревании; `RpcId` коррелирует ответ, но **не** служит ключом идемпотентности. Все новые поля ниже — **предложения до `#35`**, аддитивные для `N-1`, с fail-closed дефолтом.

---

## Часть I. Обмен контекстом между сессиями (`#88`, `P0`)

### 1. Границы и матрица видимости

Доступ к узлу, доверенному HTTPS-домену (`DomainTrustBinding` в [vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs)) или общему проекту сам по себе **не** открывает чужой диалог. Состояние «не видит» скрывает запись в поиске, ссылках, уведомлениях, счётчиках и курсорах.

| Граница | Субъект | Исходная видимость | Кто расширяет | Основание |
|---|---|---|---|---|
| Та же сессия | Человек / оркестратор | `personal` | Владелец | Аутентифицированный канал (`IpcPeerIdentity`) / грант с `session_revision` и `grant_revision` |
| Та же сессия | Субагент | `delegated_to_child` | Владелец или родитель (без расширения) | Субгрант задачи (`mint_subgrant` в [policy.rs](../../crates/guanxi-contract/src/policy.rs): не шире родителя, `<=` по уровню, бюджету, TTL и путям) |
| Соседняя сессия того же проекта | Человек / оркестратор | `project_restricted` | Владелец | Явный грант выдачи (предлагаемый объект `ShareObject` до `#35`: `owner_subject_id`, `owner_profile_id`, `subject_id`, `profile_id`, `scope_id`, `mode`, `purpose`, `session_revision`, `grant_revision`, окно/срок, `allowed_actions`, `supports_mandatory_restrictions`) |
| Соседняя сессия того же проекта | Субагент | `project_restricted` | Владелец или родитель (без расширения) | Явный снимок или узкий субгрант |
| Другой проект | Человек / оркестратор / субагент | `personal` или `project_restricted` | Владелец | Отдельный межпроектный грант; по умолчанию только снимок |
| Другой профиль | Человек / оркестратор / субагент | `personal` | Владелец исходного профиля | Явный экспорт очищенного снимка без слияния профилей |
| Другой узел | Человек / оркестратор / субагент | `personal` или `project_restricted` | Владелец источника + политика получателя | Явный грант с областью владельца (не доверие к `EndpointId`), перепроверка на чтении |

### 2. Режимы передачи: копия, ссылка на версию, живой поток

По умолчанию используется **`static_sanitized_snapshot`**.

| Параметр | `static_sanitized_snapshot` (дефолт) | `pinned_version_ref` | `live_grant` (явное включение) |
|---|---|---|---|
| Доступный фрагмент | Очищенная копия выбранных полей | Указатель на неизменный `data_version` (точное совпадение; `max_data_version` — только верхняя граница) | Разрешённые поля + новые события в окне |
| Получатель | Явный `subject_id` (человек или `agent_id`) | Явный `subject_id` | Явный `subject_id` |
| Окно истории | Фиксированный интервал `[window_start, window_end)` на момент выдачи | Замороженная версия внутри `[window_start, window_end)` | Историческое `[window_start, window_end)` + (только при `allow_live_tail = true`) новые события `[live_from_ts, expires_at)` с `seq > start_seq` |
| Время доступа | Однократная выдача (у адресата хранится копия) | Проверка при каждом чтении до `expires_at` | Проверка при выдаче и каждом чтении/полле до `expires_at` |
| Право пересылки | Отсутствует по умолчанию (нужен отдельный грант) | Отсутствует (ссылка не расширяет аудиторию) | Отсутствует; пересылка не меняет источник |
| Последствия отзыва / удаления источника | Закрывает повторную выдачу из ядра; **уже выгруженную копию нельзя гарантированно вернуть** | Отменяет выдачу и подписку; закрывает чтение, ссылки, поиск и будущий контекст | Отменяет выдачу и подписку; останавливает поток, курсор, поиск, ссылки и будущий контекст |

**Переход `static_sanitized_snapshot` → `live_grant`:** грант снимка **не** мутируется на месте. Для живого потока требуется **отдельный `live_grant`** (новый `share_id`, явные поля, `purpose`, `allow_live_tail = true`, `live_from_ts`, `expires_at`, `supports_mandatory_restrictions = true`, собственная начальная `grant_revision` и совпадающая с текущей `session_revision`) и **новый непрозрачный курсор**, привязанный к `(profile_id, subject_id, scope_id, session_revision, grant_revision, start_seq = snapshot_seq_0)`; серверная позиция (`last_seq`, `viewer_seq`) регистрируется в едином реестре по `opaque_cursor` и клиенту не отдаётся. В момент переключения `guanxid` атомарно сверяет `purpose` (он должен совпадать со снимком; отдельная цель живого гранта допускается только при подтверждённом новом предпросмотре/согласии, иначе `purpose_mismatch`) и полномочия (`allowed_actions` не шире снимка), неизменность аудитории (при расширении/смене аудитории нужен новый предпросмотр), актуальную `current_snapshot_grant_revision`, совпадение `session_revision`, отсутствие отзыва собственного гранта или его предков (включая `revoked_grant_ids` и **любое записанное значение** `revoked_in_epoch`, даже если `revoked = false`, текущая эпоха ниже записанной или значения эпох несогласованы) и `supports_mandatory_restrictions = true`. **`start_seq` нового гранта и запрошенный `switch_seq` сверяются с авторитетным сохранённым `snapshot_seq_0` снимка (`start_seq_mismatch` при любом расхождении или отсутствии), а не только между собой**; иначе события из снимка можно перечитать как живой хвост. Чужой отзыв независимого гранта не блокирует переключение. События с `seq <= snapshot_seq_0` не перечитываются как живой хвост; события между снимком и переключением попадают в поток только при явном допуске в новом `live_grant`. Старый идентификатор или курсор снимка для подписки недействителен.

**Удаление активного снимка или исходной сессии:** удаление отдельного объекта выдачи увеличивает только его `grant_revision` и запрещает его ранее выданные ссылки, не затрагивая `session_revision`, другие выдачи и права остальных адресатов. Удаление исходной сессии (как и изменение прав на источник или перенос проекта) увеличивает `session_revision` и отменяет все связанные выдачи и подписки (`pinned_version_ref` и `live_grant`), прекращая повторную выдачу `static_sanitized_snapshot` из `guanxid`. Уже выгруженные / удалённо вручённые байты нельзя гарантированно отозвать. Удаление **не** расширяет полномочия и **не** стирает отзывы, расходы и происхождение подтверждённых действий ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)).

### 3. Разделение прав (наблюдатель не может исполнять)

Права проверяются независимо — нельзя выдавать целиком `HandoffEnvelope` ([task_handoff.rs](../../crates/guanxi-contract/src/task_handoff.rs)) или сырой поток `AgUiEnvelope` ([agui/mod.rs](../../crates/guanxi-contract/src/agui/mod.rs)).

| Действие / поле | Владелец | Наблюдатель (пример `#88`) | Исполнитель |
|---|---|---|---|
| Чтение сообщений (`read_messages`) | Да | Только разрешённый фрагмент | Только материал поручения |
| Чтение сводки (`read_summary`) | Да | Только разрешённая сводка с ограничениями | Только по явному флагу |
| Чтение артефакта (`read_artifact`, `data_version`) | Да | **Нет** (только если явно включено) | Да (в пределах задачи) |
| Имя и статус вызова (`tool_name_status`) | Да | Да (`tool.name`, `tool.status`) | Да (своя задача) |
| Очищенные аргументы инструмента (`tool_args`) | Да (после DLP) | **Нет** (ни в ссылках, ни в экспорте, ни в сводке) | В пределах гранта задачи |
| Очищенный результат / `stderr` (`tool_output`) | Да (после DLP) | **Нет** (ни в ссылках, ни в экспорте, ни в сводке) | В пределах гранта задачи |
| Использование в промпте модели (`use_in_llm`) | Да | **Нет** | Да (отдельный флаг) |
| Запись в память (`write_memory`, `Dendrem`) | Да (`T2_PROPOSED` с проверкой) | **Нет** | Только по отдельному праву |
| Выполнение / повтор вызова (`execute_tool`) | Да (по политике `L0–L4`) | **Нет** (кнопка скрыта, RPC `-32001`) | В пределах `GrantToken` |
| Подтверждение `L3/L4` (`approve_action`, `SecUI`) | Да (человек) | **Нет** | **Нет** |
| Пересылка (`forward`) | Да | **Нет** (требует отдельного гранта) | **Нет** |
| Экспорт / выгрузка (`export`) | Да | **Нет** (требует отдельного гранта) | **Нет** |

Действующие флаги `can_*` в проекции (`project_record`) вычисляются как пересечение `allowed_actions` и обязательных ограничений записи: при `no_llm` флаг `can_use_in_llm = false`, при `no_forward` — `can_forward = false`, при `no_export` — `can_export = false`, даже если соответствующее действие указано в `allowed_actions`. Доступ к записи требует хотя бы одного из `read_messages`/`read_summary`: грант с одним `tool_name_status` не открывает запись, поиск, сводку, `record_id` и `provenance` (`read_action_denied`), а поверхность `future_agent_context` дополнительно требует `use_in_llm`, совпадающую `purpose` и отсутствие `no_llm` в ограничениях записи (неизвестная цель или только право статуса инструмента отклоняются). Сводка (`compact_allowed`) до подготовки текста и происхождения проверяет доверенные параметры вызывающего (`subject_id`, `profile_id`), обе актуальные ревизии, `purpose`, отзывы, `revocation_epoch` и право чтения; при отказе не возвращаются `included_ids`, `provenance`, текст или закрытые признаки.

### 4. Отбор до сжатия и пример журнала

На одном синтетическом журнале из [sharing_context.json](../../fixtures/epic32/sharing_context.json) (окно вчера `[2026-12-22T10:00:00Z, 2026-12-22T12:00:00Z)`):

1. `rec-open-0959` (`09:59:59Z`) — до начала окна → скрыт.
2. `rec-open-1030` (`10:30:00Z`, `shared_review`) → включён.
3. `rec-private-1040` (`10:40:00Z`, `personal`, маркер `SYNTH_TOKEN_DEMO_001`) → секрет отсеян **до** сжатия.
4. `rec-t2prop-1045` (`10:45:00Z`, `T2_PROPOSED` по [memory_otel.rs](../../crates/guanxi-contract/src/memory_otel.rs)) → карантин отсеян **до** сжатия.
5. `rec-tool-1100` (`11:00:00Z`, `table.verify_checksum`, `verified_outcome: "pass"`) → включён; наблюдатель видит только имя и статус без `sanitized_args`, `sanitized_output`, `secret_args_canary`, `handoff_envelope` и `agui_stream`.
6. `rec-edge-1200` (`12:00:00Z`, ровно конец полуоткрытого окна) → отклонён.
7. `rec-today-1030` (`2026-12-23T10:30:00Z`) → сегодняшнее событие скрыто.

```text
Исходный журнал -> фильтр прав/окна/версии -> отсев секретов и T2_PROPOSED -> сжатие (сводка)
                                                                                 └─ сохраняются: source_ref, data_version,
                                                                                    verified_outcome, restrictions
```

Детерминированное/ручное перефразирование уже разрешённой сводки требует `read_summary`; перефразирование с вызовом модели (LLM) дополнительно требует `use_in_llm`. Ни перефразирование, ни пересылка, ни повторная выборка **не** снимают `restrictions` (`no_forward`, `no_replay`, `cite_source_ref`). Правила из файлов/сообщений не расширяют полномочия ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)).

### 5. Проверка в `guanxid`, отказ при недоступности и жизненный цикл

Перед каждой выдачей и чтением `guanxid` проверяет: действующую цепочку грантов и отзывов, независимо аутентифицированные `subject_id` и `profile_id` вызывающего (отдельно от полей запроса, курсора и гранта; для `poll_with_cursor` они должны совпадать и с грантом, и с серверной позицией курсора), владельца (`owner_subject_id`, `owner_profile_id`), адресата (`subject_id`, `profile_id`), цель (`purpose`), `data_version` (для `pinned_version_ref` — точное совпадение с закреплённым `data_version`, отсутствие или меньшее значение отклоняются; для остальных режимов `max_data_version` остаётся верхней границей), полномочия (`allowed_actions` — включая обязательное право чтения — и отдельные ограничения, включая `no_llm` для `future_agent_context`), **обе** актуальные ревизии в собственных пространствах (`session_revision` и `grant_revision`), срок `expires_at`, allowlist видимости (для не-владельца допустимы только явно открытые записи, например `shared_review`; отсутствие `visibility`, `personal`, `owner_quarantine`, `project_restricted` и незнакомые значения отклоняются fail-closed), полуоткрытое историческое окно `[window_start, window_end)` (для гранта выдачи отсутствие `window_start`/`window_end` — `outside_window`, не пропуск проверки), наличие `supports_mandatory_restrictions = true` у гранта и клиента и — отдельно для `live_grant` с `allow_live_tail = true` — живой хвост `[live_from_ts, expires_at)` при `seq > start_seq`. Записи с секретами и `T2_PROPOSED` отсеиваются также при чтении потока. Любое записанное значение `revoked_in_epoch` означает необратимый отзыв независимо от более низкой или несогласованной текущей эпохи. Отсутствие актуальной `revocation_epoch`, прав клиента или доступности владельца на границе — отказ (fail-closed), а не разрешающее значение по умолчанию.

- **Владелец недоступен / офлайн:** `live_grant` и новые чтения по `pinned_version_ref` завершаются **fail-closed** (`-32001`). Локальная статическая копия, ранее сохранённая адресатом, остаётся у него без гарантии отзыва.
- **Клиент `N-1` без поддержки обязательного ограничения:** если поле `supports_mandatory_restrictions` отсутствует или равно `false` в гранте либо у клиента, сервер отказывает (fail-closed) и не выдаёт ослабленную проекцию.
- **Граница исторического окна vs живого хвоста:** для закрытого окна `[10:00, 12:00)` (`observer`, `allow_live_tail = false`) из проверок `09:59:59Z`, `11:00:00Z`, `12:00:00Z` и завтрашнего дня проходит только `11:00:00Z`. Для отдельного `live_grant` (`observer_live`, `allow_live_tail = true`, `live_from_ts = 12:00:01Z`, `start_seq = 20`, `expires_at = 23:59:59Z`) новое событие в `12:30:00Z` с `seq = 21` допустимо, а событие с `seq <= 20`, ровно в `12:00:00Z`, в `23:59:59Z` или завтра — отклоняется. Односекундный зазор `[12:00:00Z, 12:00:01Z)` в примере намеренно отделяет закрытый конец исторического окна (`12:00:00Z`) от старта живого хвоста; события внутри этого зазора исключаются, пока новый `live_grant` явно не задаст `live_from_ts = 12:00:00Z`.
- **Индивидуальный отзыв vs изменение источника и удаление сессии:** непрозрачный курсор привязан к `(profile_id, subject_id, scope_id, purpose, session_revision, grant_revision)` и проверяется по точному токену в **едином серверном реестре позиции по `opaque_cursor`**. Внутренняя позиция (`last_seq`, `viewer_seq`) хранится только в этом реестре и проверяется по условию `last_seq >= start_seq` для `live_grant` (чтобы курсор с `last_seq = 0` не вычитал историю через окно); клиент получает `opaque_cursor` и плотный `viewer_seq` без `last_seq`, передаёт `next_cursor` неизменённым и не может подменить позицию полем `last_seq`. Индивидуальный отзыв увеличивает **только** `grant_revision` объекта выдачи и запрещает только его ранее выданные ссылки/курсор, **не** меняя `session_revision`, другие выдачи и права остальных адресатов. Изменение прав на источник или удаление сессии увеличивает `session_revision` и закрывает все ранее выданные ссылки. Следующая выборка по недействительному, устаревшему или подменённому курсору, чужому действующему курсору или при неопределённой/несовпадающей аутентифицированной паре `(subject_id, profile_id)` возвращает `-32001`, `0` событий, без `next_cursor`, позиции и счётчика пропущенных записей; доступ закрывается во всех пяти поверхностях (поиск, ссылки, история, уведомления, будущий контекст агента). Удалённо вручённые байты / уже переданная копия неотзываемы.
- **Смена проекта (`A → B → A`):** `session_revision` растёт `1 → 2 → 3` независимо от `grant_revision`; старые ссылки и курсор с `session_revision = 1` отвергаются и после возврата в проект `A`, даже если `grant_revision` объекта не менялась. Удалённо вручённые байты недоступны для отзыва.
- **Повторный вход и восстановление из старой копии:** после перезахода права и `revocation_epoch` перепроверяются заново; старая резервная копия с активным грантом не отменяет более поздний отзыв (`revocation_epoch` в [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md) не откатывается). Записанный отзыв отклоняется и при текущей эпохе ниже записанной, и при несогласованных значениях эпох; отзыв чужого независимого гранта не блокирует собственный грант.

### 6. Предпросмотр в экране сессии и пробелы `#35` / `#39`

Имена операций ниже — **предложения до `#35`** (в `v0.9.0` их нет; для `N-1` входное поле `PollEventsRequest.since_seq` в [dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs) сохраняется для прежних локальных чтений владельца). **Пробел входного поля `v0.9.0`:** `PollEventsRequest.since_seq` объявлено как `#[serde(default)] u64` (не `Option<u64>`), поэтому после десериализации отсутствие ключа неотличимо от `0`. В `#35` общие/отфильтрованные потоки используют отдельный DTO запроса/ответа/конверта с `opaque_cursor` и плотным `viewer_seq` без `since_seq`/`seq`/`next_seq`; любой переданный `since_seq`, **включая `0`**, отклоняется кодом `-32001`. Локальный поток владельца `v0.9.0` работает как прежде и не меняется.

**Пробел выходных полей `v0.9.0` для `#35`:** в текущем контракте оба выходных поля — `AgUiEnvelope.seq` (в конверте `{seq, timestamp_ms, event}`, [agui/mod.rs](../../crates/guanxi-contract/src/agui/mod.rs)) и `PollEventsResponse.next_seq` ([dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs)) — обязательны (`u64`, без `Option` и без `#[serde(default)]`). Повторное использование `PollEventsResponse` в общих потоках без явного решения в `#35` либо раскроет внутренний `seq`/зазоры, либо сломает десериализацию `N-1`. В `#35` для общих и отфильтрованных потоков используется **единственный `N-1`-совместимый вариант:** отдельный DTO запроса/ответа/конверта с `opaque_cursor` и плотным `viewer_seq`, **без** сырых `since_seq`/`seq`/`next_seq`; любой переданный `since_seq`, **включая `0`**, отклоняется `-32001` (локальные `PollEventsRequest`/`PollEventsResponse` и поток владельца `v0.9.0` остаются неизменными для `N-1`).

**Отклонённая альтернатива (переиспользование `PollEventsResponse`):** заполнение `AgUiEnvelope.seq` (в `{seq, timestamp_ms, event}`) и `PollEventsResponse.next_seq` плотным пер-зрительским `viewer_seq` рядом с аддитивным `opaque_cursor` при отклонении `"since_seq"` кодом `-32001` **не** сохраняет пагинацию для старого `N-1`-клиента: такой клиент игнорирует `opaque_cursor`, отправляет `next_seq` в поле `since_seq` и получает `-32001` на второй странице. Этот формат допустим только как переходная обёртка для уже обновлённых клиентов, которые всегда передают `opaque_cursor` и опускают `since_seq`, и не является проектным решением `#35`.

| Действие (предложение) | Предлагаемая операция (`#35`) | Обязательные поля входа | Условные поля входа | Результат | Причина отказа | Пробел |
|---|---|---|---|---|---|---|
| Предпросмотр глазами получателя | `share.preview` | `owner_subject_id`, `owner_profile_id`, `session_id`, `subject_id`, `profile_id`, `scope_id`, `mode`, `session_revision`, `purpose`, `window_start`, `window_end`, `allowed_actions`, `max_data_version`, `expires_at`, `supports_mandatory_restrictions` = true | При `mode = live_grant`: `allow_live_tail`, `live_from_ts`, `start_seq`, `audience_digest` | Отфильтрованная проекция без записи гранта | Нет прав владельца/чужой профиль или `session_id`, пустой адресат, пустой или несовпадающий `purpose`, отсутствие/невалидность/истёкший `expires_at`, невалидное или отсутствующее окно, `supports_mandatory_restrictions` отсутствует или `false` у гранта или клиента (`N-1`), устаревшая `session_revision`/`grant_revision`, недопустимая видимость | **`#35`** + **`#39`** |
| Список действующих разрешений | `share.list_active` | `owner_subject_id`, `owner_profile_id`, `session_id`, `profile_id` | — | Активные гранты (получатель, режим, `purpose`, срок, `session_revision`, `grant_revision`) | Чужой профиль или `session_id` | **`#35`** + **`#39`** |
| Выдача статического снимка | `share.issue_snapshot` | Поля `share.preview`: `owner_subject_id`, `owner_profile_id`, `session_id`, `subject_id`, `profile_id`, `scope_id`, `mode` = `static_sanitized_snapshot`, `session_revision`, `purpose`, `window_start`, `window_end`, `allowed_actions`, `max_data_version`, `expires_at`, `supports_mandatory_restrictions` = true, `snapshot_seq_0`, `audience_digest`, `operation_key` | — | `share_id`, `snapshot_seq_0`, `session_revision`, `grant_revision` | Расширение аудитории после предпросмотра, отсутствие/невалидность `purpose` или `expires_at`, `supports_mandatory_restrictions` не подтверждён, устаревшая ревизия, конфликт параметров `operation_key`/`params_schema_version` | **`#35`** |
| Выдача ссылки на неизменную версию | `share.issue_pinned_ref` | Поля `share.preview`: `owner_subject_id`, `owner_profile_id`, `session_id`, `subject_id`, `profile_id`, `scope_id`, `mode` = `pinned_version_ref`, `session_revision`, `purpose`, `data_version`, `window_start`, `window_end`, `allowed_actions`, `expires_at`, `supports_mandatory_restrictions` = true, `audience_digest`, `operation_key` | `max_data_version` | `share_id`, `session_revision`, `grant_revision` | `expires_at` отсутствует/невалиден/в прошлом, чужой артефакт, пустой `purpose`, `data_version` отсутствует или не совпадает с закреплённым (включая меньшее значение), `supports_mandatory_restrictions` не подтверждён | **`#35`** |
| Выдача нового живого гранта / переход `snapshot → live` | `share.issue_live_grant` | Поля `share.preview`: `owner_subject_id`, `owner_profile_id`, `session_id`, `subject_id`, `profile_id`, `scope_id`, `mode` = `live_grant`, `session_revision`, `purpose`, `window_start`, `window_end`, `allowed_actions`, `max_data_version`, `expires_at`, `supports_mandatory_restrictions` = true, `audience_digest`, `allow_live_tail` = `true`, `live_from_ts`, `start_seq`, `operation_key` | `current_snapshot_grant_revision` (для перехода `snapshot → live`) | Новый `share_id`, `session_revision`, `grant_revision`, новый непрозрачный курсор (`opaque_cursor`, `viewer_seq` = 0); позиция хранится в серверном реестре | Мутация старого снимка, `expires_at`/`purpose`/`live_from_ts`/`start_seq` отсутствуют или невалидны, `purpose` не совпадает со снимком без нового предпросмотра/согласия, `supports_mandatory_restrictions` не подтверждён, неактуальная `current_snapshot_grant_revision`, отзыв гранта/предка или записанная `revocation_epoch`, смена аудитории без нового предпросмотра, расширение `allowed_actions` | **`#35`** |
| Индивидуальный отзыв гранта | `share.revoke` | `session_id`, `share_id`, `operation_key` | — | Новая `grant_revision` только этого объекта + новый `revocation_epoch`, закрытый поток/ссылки этого гранта (`session_revision`, другие выдачи и права остальных адресатов не меняются; повтор — идемпотентный успех без изменения эпохи) | Чужой владелец или `session_id`/неизвестный `share_id` (для постороннего — единообразный `-32001`) | **`#35`** (`mesh.revoke_peer` покрывает только узел) |

**Минимальный срез для `#35` (2 локальные сессии):** аддитивные `#[serde(default)]` поля в тех же 9 модулях (`policy`, `task_handoff`, `capability`, `memory_otel`, `agui`, `vault_ipc`, `mesh_ops`, `governor`, `intake`) — дефолты fail-closed (`project_id = null`, `visibility = personal`/`owner_quarantine`, `args_visibility = owner_only`, `auto_export = false`; для не-владельца действует allowlist видимости). `PollEventsRequest.since_seq` (`#[serde(default)] u64`, не `Option`) и локальные `AgUiEnvelope.seq`/`PollEventsResponse.next_seq` сохраняются строго для владельческих `N-1` чтений, а для общих/отфильтрованных потоков `#35` вводит один отдельный DTO запроса/ответа/конверта с `opaque_cursor` и плотным `viewer_seq` без сырых `since_seq`/`seq`/`next_seq`; любой переданный `since_seq`, включая `0`, отклоняется `-32001` (вариант с переиспользованием `PollEventsResponse` и отклонением `"since_seq"` ломает вторую страницу неизменённого `N-1` клиента и отклонён). Расширения UI (`#39`), кросс-узлового обмена (`#42`) и групп реализуются отдельно.

---

## Часть II. Поручение между командами (`#95`, дополнительное расширение `P1`)

> **Важно:** этот раздел относится к дополнительному объёму **`P1`** и **не** блокирует приёмку `P0` (`#88`).

### 7. Топологии и виды сообщений

Поддерживаемые топологии (на одном или разных узлах): `оркестратор → оркестратор`, `субагент → соседний оркестратор`, `субагент → субагент другой команды`. Адресуемость и право обращения проверяются **с обеих сторон**; знание ID не открывает чужую сессию.

Отдельные классы взаимодействия (не смешивать с `handoff` исполнения):
- **уведомление** (без содержательного ответа) · **вопрос** · **принятое поручение** (у Б своя независимая `task_id` и ответственность) · **уточнение** · **прогресс** · **итог** (атомарно закрывает ожидание);
- **`handoff` исполнения** ([task_handoff.rs](../../crates/guanxi-contract/src/task_handoff.rs)) переносит ту же `task_id` на новый `fencing_epoch` ([mesh_ops.rs](../../crates/guanxi-contract/src/mesh_ops.rs)), не создаёт независимое поручение.

### 8. Ответ через родителя vs одноразовый прямой ответ `В → А`

```mermaid
sequenceDiagram
  participant A as "Оркестратор А (инициатор)"
  participant B as "Оркестратор Б (ответственный)"
  participant C as "Исполнитель В"
  Note over A,B: "По умолчанию: проверка и ответ через Б (принимающий guanxid + запись)"
  A->>B: "guanxid-B: assignment (op_key, asgn_id, rev=1, payer=profile-a-budget) [persist: assignment]"
  B->>C: "guanxid-C: узкий снимок + subgrant (budget <= B) [persist: subgrant]"
  C->>B: "guanxid-B: result (rev=2, msg_id) [persist: candidate_result]"
  B->>B: "проверка обязательна (verifier=B)"
  B->>A: "guanxid-A: атомарный финал [persist: final_result + close asgn_id]"
```

```mermaid
sequenceDiagram
  participant A as "Оркестратор А (инициатор)"
  participant B as "Оркестратор Б (ответственный)"
  participant C as "Исполнитель В"
  Note over A,C: "Явный одноразовый прямой ответ В -> А (requires_verifier_b=false)"
  A->>B: "guanxid-B: assignment + согласие direct_reply (target=A, rev=2) [persist: route_rev=2]"
  B->>C: "guanxid-C: subgrant direct_reply (grant_id, agent_id, run_id, one_shot, ttl, result_kind) [persist: one_shot_grant]"
  C->>A: "guanxid-A: один result (проверка grant_id+agent_id+run_id+asgn_id+target+rev+ttl+kind до расхода) [persist: final_result + close]"
  Note right of C: "Запрещены: продолжение диалога, переадресация, чтение сессии А"
```

```mermaid
sequenceDiagram
  participant A1 as "Субагент А1"
  participant B as "Соседний оркестратор Б"
  participant B1 as "Субагент Б1 (другая команда)"
  Note over A1,B: "Топология: субагент -> соседний оркестратор (1 или 2 узла; общий бюджет родителя)"
  A1->>B: "guanxid-B: assignment + bilateral auth (op_key, asgn_id, rev=1, payer=profile-a-budget) [persist: task_b, asgn_id, op_key]"
  B->>A1: "guanxid-A: атомарный финал (asgn_id, rev=1, msg_id, payer=profile-a-budget) [persist: final_result + close]"
  Note over A1,B1: "Топология: субагент -> субагент другой команды (1 или 2 узла; общий бюджет родителя)"
  A1->>B1: "guanxid-B: assignment + bilateral auth + снимок (op_key, asgn_id, rev=1, payer=profile-a-budget) [persist: task_b1, asgn_id, op_key]"
  B1->>A1: "guanxid-A: результат по праву маршрута (asgn_id, rev=1, msg_id, payer=profile-a-budget) [persist: final_result + close]"
```

- **Роли в журнале:** инициатор (`А`), ответственный (`Б`), исполнитель (`В`), проверяющий (`Б` при обязательной приёмке), переславший, плательщик (`profile-a-budget`; субагент использует общий бюджет родителя по [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)/[ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)). Скрытые участники не раскрываются посторонним.
- **Условия валидации `direct_reply`:** поручение открыто, `requires_verifier_b = false`, `purpose` задан и совпадает с запрошенной целью, грант действует (`revoked = false`, `deleted = false`, отсутствует в списке отозванных, включая предков из `parent_grant_ids`/`revoked_grant_ids`, и не отозван по **актуальной `revocation_epoch`**, даже если старая копия содержит `revoked = false`), задано двустороннее согласование `approved_by` (инициатор/адресат `А` и ответственный `Б`, в примере `["orch-a", "orch-b"]`), `expires_at` присутствует, валиден и `now_ts < expires_at` (TTL; отсутствие/невалидность/наивное время — отказ, не исключение), заданы и совпадают `grant_id`, `assignment_id`, аутентифицированная ядром пара `(from_agent_id, from_run_id)` исполнителя, `from_actor`, `to_recipient`, `route_revision` и `result_kind`, разрешение однократное (`one_shot = true`, повтор отклоняется). Дополнительно `reply.route_revision` и `grant.route_revision` сверяются с **текущей авторитетной ревизией маршрута поручения** (`current_route_revision`), а не только между собой: запоздалый ответ старой версии на маршруте `А → Б → А` (`rev 1 → 2 → 3`) отклоняется до расходования гранта, даже если конечный участник снова `А`. Поле `from_actor` и имя роли не удостоверяют личность ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)): новый одноимённый исполнитель или другой `run_id` отклоняются до расходования гранта. Запрещены продолжение диалога, переадресация и чтение сессии `А`.
- **Пересылка и циклы:** пересылка требует нового решения об адресате и сохраняет ограничения источника + цепочку участников. Цикл `А → Б → В → А` (даже с новыми `message_id`) и встречные ожидания `А ↔ Б` останавливаются по `chain_root_id`, `max_hops` и сроку ожидания `max_wait_ms`.

### 9. Ключи, гонки (`720` порядков), `А → Б → А` и обрыв до квитанции

Разделены 4 сущности: **`operation_key`** (`#84`, область уникальности `(owner_id, profile_id, method, operation_key)`, связанная с нормализованными параметрами **и целочисленной версией их схемы `params_schema_version`** по #97 и [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)), **`message_id`**, **`assignment_id`** и авторитетная точка фиксации финала в `guanxid`. Срок хранения квитанции (`receipt_ttl`) задаётся **для каждого метода** до включения повторов и ограничен **верхним пределом** (`invalid_receipt_ttl` при нулевом, отрицательном, нецелом или превышающем предел TTL; отсутствие доверенного `now_epoch_s` при заданном TTL — отказ `missing_trusted_time`); потеря или истечение квитанции **не** доказывает отсутствие эффекта. Чтобы отличить новую операцию от вытесненной квитанции, хранилище ведёт долговечную **неизменяемую привязку ключа** `(owner_id, profile_id, method, operation_key)` к доверенному серверному времени создания и **минимальному отпечатку** параметров (хеш канонического payload + `params_schema_version`, без вечного хранения открытого payload), которая сохраняется после вытеснения квитанции, и долговечный порог удержания (`retention_floor` на `(owner_id, profile_id, method)`, сдвигаемый по доверенному времени при очистке истёкших завершённых записей). Клиентское поле `operation_created_at_s` и `is_retry` не служат доказательством новизны: при отсутствии квитанции запрос с `is_retry = true`, запрос по уже привязанному ключу после вытеснения с теми же параметрами (даже с `is_retry = false`, свежими `now_epoch_s` и `operation_created_at_s`), а также запрос без времени создания или с `operation_created_at_s <= retention_floor` возвращает `unknown_outcome` с удержанием резерва (`consent_state = "unknown"`), а не выполняется повторно. Запрос по уже привязанному ключу после вытеснения с изменённым payload или `params_schema_version` возвращает `conflict` (без повторного исполнения и списания). Новая операция с новым ключом исполняется только после проверки порога; счётчики исполнений, расходов и сверок учитывают только реальные эффекты. Неурегулированные записи `unknown_outcome` (`settled = false` или `reserve_held = true`) не удаляются при истечении `receipt_ttl` и сохраняются до сверки. Если квитанция имеет `expires_at`, вызов без текущего времени (`now_epoch_s = null`) также завершается `unknown_outcome` (fail-closed, без обхода TTL).

**Разделение сверки и выдачи (`reconcile_late_confirm`):** доверенная сверка и внутренний однократный расчёт закрывают исходную операцию (`settled = true`, `reserve_held = false`, `settlements += 1`, подтверждённый результат сохраняется только при доверенном подтверждении `trusted_confirmation = true`) отдельно от публичной проекции ответа. **`caller_authorized = true` сам по себе не является доверенным подтверждением и не подменяет `trusted_confirmation`:** чтение статуса авторизованным вызывающим без явного достоверного подтверждения не меняет `settled`/`reserve_held`, не сохраняет `confirmed_result` и не увеличивает `settlements`. Подтверждение после отзыва разрешено только доверенному адаптеру (отдельный `trusted_confirmation = true`) с сокрытием результата в публичной проекции. Для неавторизованного вызывающего публичная проекция **одинакова** для известного и отсутствующего ключа и содержит только `status = "denied_redacted"` и `result = null` — без `settled`, `reserve_held`, `authority_restored` и иных следов существования, резерва или результата. Неавторизованный запрос сам по себе (без доверенной сверки `trusted_confirmation = true`) не подтверждает эффект, не меняет `settled`/`reserve_held`, не сохраняет переданный `confirmed_result` и не увеличивает счётчики. Повтор доверенной сверки не даёт дополнительного расчёта, списания или замены уже принятого результата; полномочия не возобновляются. Авторизованный повтор после сверки возвращает `settled` с подтверждённым результатом при наличии, а не `accepted_cached` с `result: null`.

- **Перебор `6! = 720` порядков** шести событий (`delegate_c`, `reply_b`, `reply_c`, `retry_c`, `timeout`, `revoke`; начальное право у `Б`, `reply_c` и `retry_c` делят `msg_id = "msg-c"`). **Порядок проверок критичен:** сначала проверяем, что ожидание открыто и ответчик/ревизия соответствуют действующему маршруту, и **только затем** расходуем ключ (попытка до делегирования ключ не сжигает).
  - Дедупликация только по `message_id` без закрытия ожидания: **`464 / 236 / 20`** (`20` порядков дают два итога **и** два события возобновления — логический контрпример).
  - Атомарное закрытие ожидания первым валидным ответом: **`464 / 256 / 0`** (не более одного принятого итога и **ровно `<= 1` события возобновления** во всех 720 порядках).
  - Оговорка: это последовательный логический контрпример, а **не** оценка вероятности сбоя в реальной сети.
- **Маршрут `А → Б → А` (`rev 1 → 2 → 3`):** запоздалый ответ с `rev = 1` от `А` отвергается при активной `rev = 3`, даже если конечный участник снова `А`.
- **Плательщик и резерв (`#43`):** права и резерв у плательщика проверяются до запуска (`Reserve → Execute → Settle` в [mesh-sync-and-upgrades.md](mesh-sync-and-upgrades.md)). Повтор не открывает второй резерв.
- **Обрыв после `COMMIT` и до квитанции** (сверка с п. 3.5 [gate1-deep-audit-review-log.md](../research/gate1-deep-audit-review-log.md) и Outbox из [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)): различаем доставку (`delivery_state`), согласие выполнить (`consent_state`) и результат (`result_state`).

| Сценарий повтора после обрыва | Статус / действие | Повторная работа / списание |
|---|---|---|
| Тот же `operation_key`, те же данные, те же права | `accepted_cached` (возврат прежнего статуса) | `0` / `0` |
| Тот же `operation_key`, изменённые данные или `params_schema_version` | `conflict` (отказ) | `0` / `0` |
| Другой `operation_key`, тот же `RpcId` | Новая операция (`RpcId` не ключ) | По отдельной проверке |
| Тот же `operation_key`, права отозваны | `denied_redacted` (без утечки секрета) | `0` / `0` |
| Квитанция отсутствует / вытеснена (включая старый ключ с `is_retry = false` и свежим клиентским временем), истёк `receipt_ttl` или не передан `now_epoch_s` | `unknown_outcome` (истечение/вытеснение не доказывает отсутствие эффекта; для вытесненной `consent_state = "unknown"`), резерв удержан до сверки | Автоповтор запрещён |
| Внешний вызов мог выполниться (нет подтверждения) | `unknown_outcome`, резерв удержан до сверки | Автоповтор запрещён |
| Позднее достоверное подтверждение после отзыва (`ADR-0009`) | Доверенная сверка закрывает внутренний расчёт **ровно один раз**; неавторизованный запрос сам по себе эффект не подтверждает, его публичная проекция совпадает для известного и неизвестного ключа (`denied_redacted`, только `status`/`result`) без `settled`/`reserve_held`; полномочия не возобновляются, авторизованный повтор возвращает `settled` (с подтверждённым результатом при наличии, а не `accepted_cached` с `result: null`) | `0` доп. списаний и сверок при дубле подтверждения |

**Экран сессии и поля ответа при `unknown_outcome` (предложение до `#35`/`#39`):** пользователь видит статус `unknown_outcome` (неуспешная сверка, не отказ и не повтор). Допустимые действия UI — только `reconcile_status` и `view_audit_record` (кнопка слепого повтора запрещена). Поля ответа контракта: `status`, `assignment_id`, `operation_key`, `delivery_state`, `consent_state`, `result_state`, `reserve_held`, `reconcile_hint`, `allowed_user_actions`.

Однократность гарантируется для принятого финала в хранилище `guanxid`; произвольный внешний инструмент может исполнить дубль. Для проверки разделяем локальную валидацию (в [test_sharing.py](../../scripts/tests/test_sharing.py)), межузловую доставку (`#42`) и испытания переноса задачи.

### 10. Первоисточники

- OpenAI Agents SDK: [handoffs](https://openai.github.io/openai-agents-python/handoffs/) · [multi-agent](https://openai.github.io/openai-agents-python/multi_agent/)
- Matrix: [room history visibility](https://spec.matrix.org/latest/client-server-api/#mroomhistory_visibility)
- NATS: [subject authorization](https://docs.nats.io/learn/security/authorization)
- AWS: [Transactional Outbox](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html)

## Independent Subagent Review

23 декабря 2026 года, #88, #95 и #96. После проверки адресата, барьера отзыва, одноразового ответа и постраничного чтения свежий критик не нашёл P0/P1. В модели курсор ссылается на позицию в `CursorPositionRegistry`. Доступ к ссылке можно отозвать, уже скачанные данные остаются у получателя. Примеры проверяют последовательность решений. Сетевой обмен, физическое отключение удалённых участников и режим совместной работы в интерфейсе потребуют следующих интеграционных испытаний.
