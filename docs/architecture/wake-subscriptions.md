# Подписки, расписания, ожидание без LLM и учёт KV-кэша (`#98` [S1 · P1])

> **Статус:** `Запланировано (спецификация #98 [P1], не блокирует приёмку P0, не реализовано в v0.9.0)` · **Граница:** планировщик, живые ключи API, аналитическое хранилище и миграции в `#32` **не** реализуются. Согласованные правила повторов — `#84`, права чтения и отзывы — `#88`, карточки решений — `#91`.
> **База (`v0.9.0`, реализовано):** [intake.rs](../../crates/guanxi-contract/src/intake.rs) (`TriggerKind`, `TriggerSpec`, `ConnectorManifest`, `CONNECTOR_MAX_DAILY_TOKENS = 100_000`), [memory_otel.rs](../../crates/guanxi-contract/src/memory_otel.rs) (`OtelRecordV1`, `guanxi.v1.*`), [governor.rs](../../crates/guanxi-contract/src/governor.rs) (`GOVERNOR_*_SLA_MS`, `PauseCommand`, `ResourceSnapshot`), [deepseek-anthropic-caching.md](../external/deepseek-anthropic-caching.md), [harness-memory-and-ui.md](harness-memory-and-ui.md).
> **Основания:** [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md).
> **Фикстуры и тесты:** [events_wake_subscriptions.json](../../fixtures/epic32/events_wake_subscriptions.json), [test_events.py](../../scripts/tests/test_events.py). *Примечание:* в этом изолированном срезе `docs/README.md` не меняется; регистрация в карте проекта остаётся шагом интеграции.

---

## 1. Три вида пассивного ожидания вне LLM

Курсор, расписание и ключ пробуждения хранятся в `guanxid` вне модели ([ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)).

| Вид ожидания | Источник | Zero-token фильтр | Действие при срабатывании | Срок | Владелец | Плательщик | Лимит частоты | Условие остановки |
|---|---|---|---|---|---|---|---|---|
| Разовое ожидание (`one_shot_wait`) | `local_event` (напр., 2 рецензии) | `review_state in {approved, changes_requested}` для `task_id` | 1 пробуждение зависимого хода (`wakeup_key`) | `expires_at_ms` | `owner_user_id` / `profile_id` | `payer_subject_id` в `BudgetEnvelope` | Макс. 1 запуск на исход | Все ожидаемые исходы получены, тайм-аут или отмена |
| Подписка (`event_subscription`) | `file_watch` / `webhook` / `local_event` (только разрешённые `#88`) | Расширение/хеш/dedup без вызова LLM | Коалесцированная запись во входящие + 1 уведомление | `expires_at_ms` | `owner_user_id` / `profile_id` | `payer_subject_id` + дневная подквота коннектора `<= 100K` | `min_interval_ms` + батч `max_batch` | Отписка, отзыв `#88`, завершение задачи, исчерпание бюджета |
| Расписание (`cron_schedule`) | `cron` (IANA TZ) | `has_new_results == true` до запуска LLM | 1 плановый запуск (`scheduled_run_id`) или `0` LLM при пустой дельте | `end_at_ms?` (при `null` — потолок `profile_max_wait_ms`; при отсутствии обоих и `profile_max_wait_ms` — отказ `-32001` до регистрации) | `owner_user_id` / `profile_id` | `payer_subject_id` в `BudgetEnvelope` | `overlap_policy` + `catchup_window_ms` | Пауза, отмена, смена `schedule_version`, исчерпание бюджета |

### Четыре раздельных этапа (0 LLM в покое)

1. **Запись во входящие (`inbox`):** факт сохраняется в SQLCipher профиля без вызова модели.
2. **Накопление и фильтрация событий:** проверка `zero_token_filter`, дедупликация и сравнение с курсором вне LLM.
3. **Уведомление без модели:** обновление UI/счётчиков и запись события в очередь без токенов.
4. **Запуск нового хода LLM:** отдельный шаг после pre-wake гейта (раздел 4). **Генерация сводки** и **прогрев KV-кэша** учитываются как самостоятельные обращения к LLM со своими `usage`-записями. Локальные тики таймера считаются отдельно от вызовов и токенов модели.

### Виртуальные часы (3 базовых сценария)

| Сценарий | Виртуальное окно | Локальных проверок таймера | Вызовов LLM от ожидания | Входных / выходных токенов от ожидания | Исход |
|---|---|---|---|---|---|
| 24ч сна без новых данных (вкл. перезапуск на 12ч) | `0 → 86_400_000 мс` | `96` (каждые 15 мин) | `0` | `0 / 0` | Курсор сохранён; LLM не вызывалась |
| Пришёл ожидаемый ответ | `0 → 600_000 мс` | `1` | `0` до запуска хода | `0 / 0` (сам ход учитывается отдельно) | 1 пробуждение (`answered`), повтор подавлен |
| Тайм-аут ожидания | `0 → 3_600_000 мс` | `4` | `0` | `0 / 0` | 1 завершение (`timed_out`), поздний ответ не будит |

---

## 2. Регистрация без потери ответа, гонки и единственное возобновление

Чтобы ответ, пришедший во время постановки ожидания, не потерялся, действует порядок **register-before-read**:

1. В одной транзакции профиля записать ожидание `(wait_id, expected_sources, cursor_floor, permission_revision, expires_at_ms, wakeup_key, state = "armed")`; `cursor_floor` — внутреннее серверное состояние и не является wire-полем DTO.
2. Сразу после фиксации прочитать уже пришедшие разрешённые события с `seq > cursor_floor` (до сна).
3. На исходе атомарным CAS перевести `state: armed → completed_answered | completed_timed_out | cancelled` и записать событие в Outbox (`operation_key` из `#84`, состояния доставки `not_sent | maybe_sent | acked`).

| Ситуация | Переход и инвариант |
|---|---|
| Одновременные ответ и тайм-аут (`answer_first` или `timeout_first`) | Побеждает первый CAS; второй получает `already_closed`; **ровно 1 исход и 1 возобновление** на `wait_id` |
| Сбой после фиксации исхода до запуска LLM (`delivery_state = not_sent`) | Восстановление читает Outbox с `delivery_state = not_sent`, перепроверяет pre-wake гейт (права, адресат, эпоха, исходный резерв) и запускает ход **один раз** |
| Сбой после маркера возможной отправки (`delivery_state = maybe_sent`) | По правилу [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md) **не повторять** без доказуемой защиты от дублей у получателя в действующем окне; иначе оставить исход `unknown`, удерживать резерв бюджета и запросить сверку. При позднем подтверждении получателя (`recipient_confirmed = true`) ожидание закрывается (`settled_after_confirmation`, если локально не было выдачи) без второго хода LLM, даже если локальный статус уже `completed_answered`/`completed_timed_out`. В stand-in `not_sent` переводит истёкшее `armed`-ожидание в `completed_timed_out`/`acked`, тогда как `maybe_sent` (даже с `recipient_dedup`) не авто-подтверждает после `expires_at_ms` (`cancelled`/`expired`/`unknown`, `wakeups_dispatched = 0`). Прямые вызовы `deliver_answer` и `trigger_timeout` учитывают те же сохранённые `delivery_state`, `reserved_budget` и `permission_revision`, что и `recover_outbox`: без паузы `maybe_sent` без активной дедупликации возвращает `held_unknown_reserve`/`unknown` (`wakeups_dispatched = 0`), `acked` с финальным ACK (`ack_scope = "final"`, `dispatched = true` либо без признака промежуточного кворума) возвращает `already_acked` для `armed`-ожидания; промежуточный ACK сообщения кворума (`ack_scope = "message"`, `outcome = "awaiting_quorum"`, `dispatched = false`) подтверждает только это сообщение (`duplicate_suppressed` при его повторе), оставляет ожидание `armed`, сохраняет проверки `reserved_budget`/`permission_revision` и **не** блокирует следующий ответ кворума (`deliver_answer`/`recover_outbox`) или тайм-аут (`tick_sleep`/`trigger_timeout` → `completed_timed_out`, `ack_scope = "final"`), а `not_sent` удерживает сохранённый резерв и ревизию (включая `budget_exhausted` и `revoked` без явных аргументов) |
| Повтор сообщения после перезапуска | Подавлен по `wakeup_key` (`duplicate_suppressed`); **не** открывает заново закрытую карточку `#91` и не запускает второй ход |
| Повторная регистрация того же `wait_id` (включая рестарт) | Не заменяет сохранённый исход/дедупликацию (`state`, `wakeups_dispatched`, `seen_wakeup_keys`); второй ход не создаётся |
| Тайм-аут ожидания | Переводит `armed → completed_timed_out` и уведомляет без LLM; сам по себе тайм-аут не запускает LLM-ход и не списывает токены |
| Уведомление агенту | Пробуждение сообщает о факте, но **не** выражает согласие пользователя (`L3`/`L4`/`T2_PROPOSED` остаются в `#91`) |
| Устаревший курсор / перенос `A → B → A` | Курсор привязан к `(profile_id, subject_id, scope_id, permission_revision)`; при несовпадении — сброс на свежий снимок (`#91`), без показа пропущенных событий и счётчиков |
| Передача на другой узел (`SleepHandoff`) | Новый владелец фиксирует выросшую `fencing_epoch` до подтверждения передачи ([ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)); старый узел получает `-32003` (`FENCING_CONFLICT`) |

---

*Граница среза `#32`:* полная модель восстановления outbox реализуется и проверяется отдельно в `#92` / `#84`; в [test_events.py](../../scripts/tests/test_events.py) удерживаются только минимальные консервативные инварианты ожидания и восстановления `#98`.

## 3. Расписания: TZ/DST, пропуски, пересечения и анти-шторм

Модель опирается на семантику [Temporal Schedules](https://docs.temporal.io/schedule):

- **Часовой пояс и DST:** хранится IANA TZ (напр., `America/New_York`, `Europe/Moscow`). При переходе вперёд (несуществующее время, напр., `2026-03-08 02:30`) по политике `shift_to_next_valid` запуск сдвигается на величину пропуска DST (PEP 495: `02:30 EST` = `07:30 UTC` → `03:30 EDT`) либо пропускается при политике `skip`. При переходе назад (двусмысленное время, напр., `2026-11-01 01:30`) по умолчанию (`dst_fall_back_policy = run_once_first_utc`) запуск создаётся **один раз** по первому UTC-вхождению (`fold = 0`); `run_once_second_utc` берёт второе вхождение, а `skip` пропускает запуск в двусмысленном окне.
- **Идентификатор планового запуска:** `scheduled_run_id = (schedule_id, schedule_version, scheduled_for_utc_ms)`.
- **Пропуски (`miss_policy` + `catchup_window_ms`):** `skip` (*fail-closed дефолт `N−1` при отсутствии поля*, не догонять), `run_latest_only` (рекомендуемый явный анти-шторм — запускает только последний пропуск внутри окна, но при `max_catchup_runs <= 0` даёт `0` запусков и не отменяет активный запуск) или `bounded_catchup` (строго ограниченное число запусков `max_catchup_runs` внутри окна; при `<= 0` — ноль запусков). Неизвестный `miss_policy` отклоняется fail-closed (`invalid_miss_policy`, `0` запусков, `cancelled_active = false`). Пропуски старше `catchup_window_ms` отбрасываются с меткой `missed_outside_window`.
- **Пересечения (`overlap_policy`):** `skip` (*по умолчанию*), `buffer_one`, `buffer_all` (с жёстким лимитом очереди `max_catchup_runs`; при активном пересечении имеют приоритет над `miss_policy = "skip"`, удерживая пропуски в буфере), `cancel_other`, `terminate_other`, `allow_all` (только с явным лимитом параллелизма `max_concurrent_runs`). При пустом списке запусков активное выполнение не отменяется (в том числе для `cancel_other`/`terminate_other`).
- **Смена версии (`schedule_version`):** при изменении расписания старые запланированные запуски получают отказ `stale_schedule_version` на pre-wake проверке.
- **Анти-шторм:** всплеск из `N` событий за окно коалесцирования схлопывается в одну ограниченную сводку (`coalesced_count = N`) вместо `N` отдельных ходов LLM.

---

## 4. Pre-wake гейт, `PAUSE ALL`, отзывы и время ожидания

Непосредственно перед запуском хода LLM выполняются 4 проверки по порядку:

1. **Состояние ожидания/версия и фактические часы:** `state == armed`, актуальный `schedule_version`, срок `now_ms < expires_at_ms` по фактическим виртуальным часам (не по времени старого сообщения inbox). Просроченный `completed_answered` до запуска хода отклоняется без вызова LLM, правок и списания бюджета; `completed_timed_out` сам по себе ход не запускает. Перед любым запуском заново проверяются права, задача, `permission_revision`, `schedule_version` и общий резерв бюджета.
2. **Governor (`PAUSE ALL`):** при `governor_paused == true` пробуждение (включая просроченное `deliver_answer` с `now_ms >= expires_at_ms`, прямой `trigger_timeout` и `recover_outbox` с `not_sent` для просроченного `armed`-ожидания) **не** запускает LLM и не теряется — паркуется с `parked_by_governor` (привязано к `pause_epoch`, `#84`), **удерживая требуемый `reserved_budget`** (без сброса в `0`) и сохраняя точное событие `(event_kind, wakeup_key, source_id, topic, filter_match, reserved_budget, outbox_rev, pause_epoch, fencing_epoch)` в `parked_event`. `event_kind` передаётся в `trigger_timeout` явно (по умолчанию `"timeout"` независимо от наличия `wakeup_key`, ключ по умолчанию `timeout:<wait_id>`; `deliver_answer` делегирует с `event_kind = "answer"`). Отрицательный/`bool`/нецелочисленный `reserved_budget` отклоняется (`-32602`) во всех входах (`deliver_answer`, `trigger_timeout`, `recover_outbox`). При `resume_parked` проверяются `expected_pause_epoch`, `attempt_epoch` активного outbox (`not_sent`/`maybe_sent`), валидность `entry["reserved_budget"]`, наличие сохранённого `parked_event` (отсутствие при отсутствии ранее выполненного пробуждения даёт `no_parked_event`; повтор уже исполненного ключа — `duplicate_suppressed`, включая `woken_timed_out`) и точное совпадение `wakeup_key` и явно переданных полей (`source_id`, `topic`, `filter_match`); при несовпадении возвращается `-32008` с сохранением паузы, события и резерва. После валидного снятия паузы восстанавливается **только сохранённое событие**: `event_kind == "timeout"` возобновляется через `trigger_timeout` как без outbox, так и при `outbox` в состоянии `not_sent` на `armed`-ожидании (чтобы фильтры `topic`/`expected_sources` не глушили тайм-аут; проверяются `saved_outbox_rev` и `entry["permission_revision"]`, удерживается `max(parked, outbox)` резерв, а при `woken_timed_out` outbox переходит в `acked`/`timed_out`), тогда как `maybe_sent` остаётся в ветке `recover_outbox` (`held_unknown_reserve`/`expired`, `outcome = "unknown"`). Все 4 проверки (включая `budget_remaining >= reserved_budget`) выполняются заново. При отказе не-park гейта в `trigger_timeout` флаги `parked_by_governor`/`parked_event` сбрасываются. Повтор события с тем же `wakeup_key` во время паузы идемпотентен только при точном совпадении параметров (включая `event_kind` и `reserved_budget`); иначе — `-32008` с сохранением паузы, события и резерва. Другой `wakeup_key` не перезаписывает сохранённое событие и не меняет удерживаемый резерв.
3. **Права `#88` и задача:** подписка не отозвана, `permission_revision` актуален, задача не `Completed`/`Cancelled`. При отзыве или отписке старое ожидание закрывается без вызова модели.
4. **Общий резерв бюджета (`BudgetEnvelope`):** атомарное резервирование по родительским и дочерним лимитам ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)). При исчерпании (включая `0 < budget_remaining < reserved_budget` после снятия паузы Governor) — `budget_exhausted` без старта хода и списания бюджета.

**Разделение модели и боевой системы:** локальная state-machine модель в [test_events.py](../../scripts/tests/test_events.py) проверяет контракты `#98` на синтетических фикстурах и не заменяет боевой планировщик, SQLCipher outbox, живые API-провайдеры или мониторинг `#39`/`#44`/`#46`.

**Время ожидания и лимит задачи (предложение к `#35`):** разделять `passive_wait_ms` (время в `PausedOnSleep` / пассивной очереди, ограничено отдельным `expires_at_ms` и по умолчанию **не** расходует `max_wall_time_ms` выполнения при `counts_toward_wall_time = false`) и `active_work_ms` (всегда списывается из `BudgetEnvelope.max_wall_time_ms`).

---

## 5. KV-кэш: `BP1=1h` / `BP2=5m` против реальных провайдеров

В `#34` ([harness-memory-and-ui.md](harness-memory-and-ui.md), [deepseek-anthropic-caching.md](../external/deepseek-anthropic-caching.md)) предложена схема `BP1=1h` + `BP2=5m`. Ниже — сверка с официальной документацией без домыслов о TTL. **Срок кэша модели никогда не продлевает права чтения и сроки ожидания.** Поддержка формата Anthropic не означает поддержку режимов TTL.

| Параметр | Claude API ([docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)) | DeepSeek `/anthropic/messages` ([API](https://api-docs.deepseek.com/guides/anthropic_api/), [KV](https://api-docs.deepseek.com/guides/kv_cache/)) | Локальный сервер (`mlx_lm.server`, `llama-server`) |
|---|---|---|---|
| Запрошенный TTL | `5m` (по умолчанию) или `1h` через `cache_control` | `cache_control` **игнорируется**; клиент не задаёт TTL | Не управляется контрактом; выгрузка VRAM (`SIGTERM → 1 500 мс → SIGKILL`) очищает кэш |
| Фактический TTL | `5m` / `1h`; каждый hit продлевает TTL | **`unknown`** (официально: автоматическое хранение «от нескольких часов до нескольких дней» без жёсткого SLA) | **`unknown`** (зависит от бэкенда и давления VRAM) |
| Порядок границ | До 4 breakpoints; строгий порядок `Tools → System → Messages`; **`1h` строго перед `5m`** | Автоматический префиксный кэш с 0-го токена | Зависит от реализации сервера |
| Коэффициенты (справка из доков) | Запись `1.25×` (`5m`), `2.0×` (`1h`); чтение `0.1×` | Зависит от тарифа провайдера; `cache_creation_input_tokens = 0` | Локальные ресурсы (CPU/VRAM), `$0` API |
| Счётчики `usage` | `input_tokens` (uncached), `cache_creation_input_tokens`, `cache_read_input_tokens` | `input_tokens` (uncached), `cache_read_input_tokens`, `cache_creation_input_tokens = 0`; в потоке брать **только итоговый `message_delta.usage`** | `unknown`, если сервер явно не отдаёт число cached prompt-токенов |
| Холодный старт | Полный промах префикса + платная запись | Автоматический промах + заполнение префикса на диске | Промах + локальный prefill |

### Синтетические примеры разбора `usage`

| Провайдер / режим | Входной `usage` | `total_input` | `cache_read_ratio` | Примечание |
|---|---|---|---|---|
| DeepSeek Messages (поток) | `message_start`: `100/0/0`; финал **`message_delta.usage`**: `input=300, cache_read=700, cache_create=0` | **`1000`** | **`70%` (`0.70`)** | `message_start` **не** складывается с `message_delta.usage` |
| DeepSeek (нет счётчика `cache_read`) | `input=300`, `cache_read=null` | `unknown` | **`unknown`** | Нельзя молча подставлять `0%` |
| Claude API (`1h + 5m`, тёплый) | `input=120, cache_read=2400, cache_create=0` | `2520` | `95.24%` | `1h` до `5m` валидно; TTL хранятся раздельно по границам (`BP1=1h`, `BP2=5m`) |
| Claude API (`1h`, холодный старт) | `input=500, cache_read=0, cache_create=1000` | `1500` | `0%` | `cache_creation_input_tokens > 0` — платная запись, а не чтение из кэша |
| Нулевой знаменатель (`0/0/0`) | `input=0, cache_read=0, cache_create=0` | `0` | **`unknown` (`null`)** | Не `0%`; деление на ноль запрещено, показывается неизвестное значение |
| Claude API (`5m` перед `1h`) | — | Ошибка валидации | — | Недопустимый порядок TTL |
| Локальный `mlx_lm.server` (без счётчика) | Нет поля cache usage | `unknown` | **`unknown`** | Показывается честно как `unknown` |

**Повторное использование после отзыва `#88`:** после отзыва доступа переиспользовать можно только открытый префикс (системную шапку и разрешённые блоки). Хвост с закрытыми данными пересобирается заново без переноса отозванного содержимого — даже если TTL кэша провайдера не истёк.

---

## 6. Мониторинг `#39`, маппинг `TriggerSpec` / `OtelRecordV1` и экспорт `#46`

Для экрана `#39` (разрез по `(session_id, task_id, agent_id)`) нужны раздельные поля: `passive_wait_ms`, `active_work_ms`, `wakeup_latency_ms` (`actual_start_ms - trigger_ready_ms`), `llm_turns_count`, `uncached_input_tokens`, `cache_read_tokens`, `cache_write_tokens`, `input_tokens_total`, `cache_read_ratio` (`null`/`unknown` при отсутствии счётчика или нулевом знаменателе), `cost_usd_micros`.

Правила честного агрегирования:
- транспортные повторы с тем же `operation_key`/`usage_event_id` не удваивают расход; реальная повторная генерация имеет собственный `usage_event_id`;
- потоковые итоги не суммируются между `message_start` и `message_delta`;
- пропуски счётчиков отображаются как `unknown`, не `0`;
- если хотя бы один включённый в `direct_*`/`subtree_*` event имеет `usage_complete != "true"`, отсутствует или некорректен любой счётчик, соответствующий итог и доля чтения кэша — `unknown` (`null`), а не частичная сумма; известный `direct_*` остаётся известным только когда все его собственные события полны;
- родительские суммы разделяют `direct_*` (только сам узел) и `subtree_*` (вместе с потомками), чтобы исключить двойной учёт.

**Форма `usage_complete` на границе wire → нормализованное значение:** в `OtelRecordV1.attributes` (`otel_sanitized_sample`) это строка `"true"`/`"false"`, а в `rollup_sample` — JSON-bool. Преобразование выполняется точным сравнением: `"true"` → `true`, `true` → `true`; `"false"` и любое иное/отсутствующее значение → `false`/`unknown`. Использовать truthiness строки нельзя: `"false"` не должна становиться `true` (иначе неполный расход ошибочно суммируется).

### Соответствие контракту `v0.9.0` и пробелы к `#35` / `#36`

| Сущность | Поля `v0.9.0` (реализовано) | Предлагаемые аддитивные поля (`#[serde(default)]`, `#35`/`#36`) |
|---|---|---|
| `TriggerSpec` ([intake.rs](../../crates/guanxi-contract/src/intake.rs)) | `trigger_id`, `kind` (`TriggerKind`: тег `cron`/`file_watch`/`webhook`/`local_event` с `expression`/`path_glob`/`route_id`/`topic`), `max_budget`, `zero_token_filter`, `enabled` (`daily_token_subquota` живёт на `ConnectorManifest`) | **Строго серверные поля (недоверяемые от клиента, инвариант `ADR-0008`/`#89`):** `owner_user_id`, `profile_id`, `payer_subject_id`, `permission_revision`, `schedule_version` (и привязка `project_id?`/`session_id?`) заполняются **только** `guanxid` из доверенного IPC-канала и серверного состояния; клиентские значения игнорируются/отклоняются. **Остальные аддитивные wire-поля:** `connector_id?`, `wakeup_key`, `expected_sources?`, `timezone?`, `dst_spring_forward_policy?`, `dst_fall_back_policy?`, `miss_policy?`, `catchup_window_ms?`, `max_catchup_runs?`, `overlap_policy?`, `max_concurrent_runs?`, `min_interval_ms?`, `max_batch?`, `expires_at_ms?`, `end_at_ms?`, `profile_max_wait_ms?`, `counts_toward_wall_time`, `stop_condition`, `target_audience`. **`cursor_floor` не является wire-полем:** это внутреннее серверное состояние курсора. **Fail-closed дефолты при отсутствии (`N−1`):** `owner_user_id`/`profile_id`/`payer_subject_id = None` (отказ `-32001`), `permission_revision = 0`, `schedule_version = 0`, `connector_id = None` (нет внешней подквоты), `dst_spring_forward_policy = shift_to_next_valid`, `dst_fall_back_policy = run_once_first_utc`, `miss_policy = skip`, `max_catchup_runs = 0` (`skip`/ограниченный догон; при `<= 0` и `run_latest_only` возвращает `0` запусков), `max_concurrent_runs = 1`, `expires_at_ms = None` и `end_at_ms = None` → принудительный верхний лимит ожидания политики профиля (`profile_max_wait_ms`); если `profile_max_wait_ms` отсутствует, `null` или `<= 0`, ожидание **отклоняется** до регистрации (`-32001`, `missing_wait_ceiling`), бесконечное ожидание запрещено, `counts_toward_wall_time = false`, `stop_condition = "pause_or_cancel_or_revoke_or_budget_exhausted"`, `target_audience = personal_owner_only` |
| `GovernorPort` / `PauseAck` / `ResumeAck` ([governor.rs](../../crates/guanxi-contract/src/governor.rs), [wire_shape.rs](../../crates/guanxi-contract/src/rpc/wire_shape.rs)) | `PauseAck`: `paused`, `phase_reached`, `gate_latency_ms`, `active_leases_parked`; `ResumeAck`: `paused`, `resumed_at_ms`; `governor.resume` отклоняет непустые `params` (`validate_no_params_shape`) | `pause_epoch: u64` в `PauseAck` и `ResumeAck` (`#[serde(default)]`, дефолт `0` — не подтверждает пробуждение при сверке); опциональный `expected_pause_epoch` при согласовании смены формы `governor.resume` (совместимость `N−1` с `validate_no_params_shape` через флаг в `system.version`) |
| `OtelRecordV1` ([memory_otel.rs](../../crates/guanxi-contract/src/memory_otel.rs)) | `schema_namespace = "guanxi.v1"`, `event_name` (`guanxi.v1.*`, без `gen_ai.*`), `trace_id`, `task_id?`, `model_id`, `input_tokens`, `output_tokens`, `cached_tokens: u64` (не опциональное; может быть `> input_tokens`), `latency_ms`, `cost_usd_micros`, `timestamp_ms`, `attributes` (`BTreeMap`) | `attributes` ключи `guanxi.v1.*` (или опциональные поля `#36`): `parent_task_id?` (отсутствует в `OtelRecordV1` `v0.9.0`; нужен для `rollup_sample` и берётся из дерева задач `guanxi-orchestrator` / `task_handoff`), `session_id`, `agent_id`, `run_id`, `usage_event_id`, `llm_turns_count`, `cache_write_tokens`, `cache_ttl_effective` (`"5m" \| "1h" \| "unknown"`), `passive_wait_ms`, `active_work_ms`, `wakeup_latency_ms`, `usage_complete` (wire-строка `"true" \| "false"` в `attributes`; нормализуется в bool для `rollup_sample` точным сравнением с `"true"`), `rollup_scope` (`"direct" \| "subtree"`). Поле `input_tokens_total` в `rollup_sample` вычисляется как `input_tokens + cached_tokens + cache_write_tokens` при `usage_complete == "true"` (в wire) / `usage_complete is true` (нормализованный bool). **Правило `cached_tokens: u64` и `N−1`:** при отсутствии `usage_complete` (`N−1`), значении `usage_complete != "true"` (или нормализованном `false`), отсутствии или некорректном/отрицательном `guanxi.v1.cache_write_tokens` итог и доля чтения кэша **обязаны** отображаться как `unknown` (`null`), а не `0%` |

В фикстуре [events_wake_subscriptions.json](../../fixtures/epic32/events_wake_subscriptions.json) доверенные серверные поля каждого определения в `wait_definitions` явно отмечены списком `trusted_server_fields`; `cursor_floor` помечен как `internal_server_only_fields` и не является wire-полем (`cursor_floor_is_wire = false`).

**Источники данных для `#39` (разделение модулей):**
- `guanxid` (Tier-0): таймеры сна и ожидания (`passive_wait_ms`, `wakeup_latency_ms`), `pause_epoch`, `permission_revision`, списания и резервы `BudgetEnvelope`, квитанции `operation_key`.
- `guanxi-orchestrator`: `active_work_ms`, `llm_turns_count`, разбор `usage` провайдеров (итоговый `message_delta.usage`, `cache_write_tokens`, `usage_complete`), привязка `(session_id, agent_id, run_id, usage_event_id)`.
- `guanxi-contract`: схема `OtelRecordV1` / `guanxi.v1.*` (без `gen_ai.*`), валидация диапазонов и `N−1` → запись в `zstd`-Parquet (`#36`) → очищенный экспорт (`#46`).

**Передача в `#46`:** только очищенная статистика `guanxi.v1.*` ([duckdb-parquet.md](../external/duckdb-parquet.md)) без сырых промптов, тел webhook, секретов и неразрешённых межпрофильных счётчиков. Старые клиенты `v0.9.0` не получают целевую маршрутизацию триггеров без подтверждённого флага поддержки (`#78`, fail-closed `personal_owner_only`).

---

## 7. Передача в `#34`, `#35`, `#36`, `#39`, `#44`, `#46` (измеренное vs предполагаемое)

| Получатель | Что проверено сейчас (доки / код / фикстуры) | Что предполагается и проверяется там |
|---|---|---|
| `#34` | Claude `1h` до `5m`, DeepSeek игнорирует `cache_control`, поток = `message_delta.usage` | Реальная доля попаданий кэша на задачах и стоимость прогрева |
| `#35` | `v0.9.0` `TriggerSpec`/`OtelRecordV1`/`GovernorPort` не содержат `pause_epoch`, `schedule_version`, `wakeup_key`, `counts_toward_wall_time` | Совместное ревью (`needs:joint-review`), `N−1`, `0 drift` |
| `#36` | Схема `guanxi.v1.*` без `gen_ai.*` | Хранение сегментов `zstd`-Parquet, агрегаты `direct`/`subtree` |
| `#39` | Формулы `total_input` и `unknown` | Отображение сна, задержки пробуждения, кэша и `parked_by_governor` в UI |
| `#44` | Синтетическая модель в [test_events.py](../../scripts/tests/test_events.py): 24ч сна, гонка ответ/тайм-аут + `PAUSE ALL`, DST (включая `dst_fall_back_policy=skip`), пропуски/отзыв, `terminate_other`, `300/700 → 1000/70%`, холодный старт с `cache_creation_input_tokens > 0`, нулевой знаменатель и `unknown` в rollup | Реальные прогоны сна macOS/Linux и сетевых обрывов (`SleepHandoff`) |
| `#46` | Граница очистки `guanxi.v1.*` | Экспорт отчётного пакета без сырых данных и секретов |

### Первоисточники

- Claude API — Prompt Caching: https://platform.claude.com/docs/en/build-with-claude/prompt-caching
- DeepSeek API — Anthropic API compatibility (`cache_control`, `message_delta.usage`): https://api-docs.deepseek.com/guides/anthropic_api/
- DeepSeek API — Context Caching (KV cache): https://api-docs.deepseek.com/guides/kv_cache/
- Temporal — Schedules (catchup window, overlap policies): https://docs.temporal.io/schedule
