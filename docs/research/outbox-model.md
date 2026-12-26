# Модель сбоев Outbox и повторов RPC (`#92`)

> **Статус на 23 декабря 2026 года.** Проверена модель с раздельными файлами для отправителя и получателя на macOS arm64. Семь тестов прошли. Применение тех же проверок к работающему демону, SQLCipher и сетевому транспорту остаётся за #102, #107, #109, #110 и интеграционными прогонами.

Документ задаёт минимальную конечную модель частичных сбоев, таблицу переходов и резервов, а также схему воспроизводимого отчёта до реализации рабочего Outbox в `guanxid`.

## 1. Основания и границы

- **Архитектурные решения:** [ADR-0006](../adrs/ADR-0006-gate1-rpc-and-contract-hardening.md) (бюджет ответа до мутации), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md) (локальная транзакция, устойчивый маркер `MaybeSent` до первого байта, безопасный повтор), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md) (оркестратор без SQL-доступа, `task_id`/`run_id`/`previous_run_id`), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md) (отмена до допуска, поздний ACK после отзыва, защита от отката снимка `A → B → A`), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md) (непустая выборка, честные знаменатели и воспроизводимость).
- **Стыковка с контрактом (`v0.9.0`, без правок `crates/guanxi-contract/`):**
  - ориентиры типов: `FencingEpoch`, `LeaseScope`, `QuotaEntryState` в [mesh_ops.rs](../../crates/guanxi-contract/src/mesh_ops.rs); `TaskId`, `HandoffEnvelope` в [task_handoff.rs](../../crates/guanxi-contract/src/task_handoff.rs); `RpcErrorCode` (`-32700`, `-32601`, `-32603`, `-32001`, `-32003`, `-32006`, `-32007`) в [rpc/mod.rs](../../crates/guanxi-contract/src/rpc/mod.rs); `VersionResponse` в [dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs); строгий `result ^ error` в [envelopes.rs](../../crates/guanxi-contract/src/rpc/envelopes.rs);
  - спецификация `#84` ([rpc-replay.md](../architecture/rpc-replay.md)): ключ `(trusted_owner_user_id, trusted_profile_id, method, operation_key)`, `(params_schema_version, request_digest)`, аддитивный срез `#97` в [replay.rs](../../crates/guanxi-contract/src/rpc/replay.rs) (константы `IDEMPOTENCY_CONFLICT` `-32008`, `OPERATION_GET_RECEIPT_METHOD` = `operation.get_receipt`, `RPC_REPLAY_V1_CAPABILITY` = `rpc_replay_v1`, `VersionCapabilitiesResponse`; runtime-покрытие минимального среза ограничено `task.create`, `task.append_journal` и `operation.get_receipt`, полная матрица 21 метода не покрыта; заморозка `Contract v1.0` в `#35` не объявлена);
  - контекст и смежные документы: [gate1-deep-audit-review-log.md](gate1-deep-audit-review-log.md) (п. 3.5), [evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md), [bench/README.md](../../bench/README.md).
- **Честные ограничения модели:**
  1. Это локальный pure-`std` стенд на временных файлах без сети, реальных платежей, пользовательских данных и демона `guanxid`.
  2. Принудительная остановка дочернего процесса (`Child::kill`, `SIGKILL` на Unix) **не заменяет** проверку потери питания и поведения ФС/диска.
  3. Успешный тестовый получатель с атомарной проверкой ключа **не переносится** автоматически на произвольный внешний сервис.
  4. Для компактности дайджеста параметров в модели используется `canon-v1` + `fnv1a64` (ключи отсортированы в `BTreeMap`, транспортные поля исключены, дубли ключей и числа `> MAX_SAFE_JS_INT` отклоняются с `-32700`). В текущем срезе `#102` ([atomic.rs](../../crates/guanxid/src/storage/atomic.rs)) `atomic_receipts.canonical_payload` хранит и сравнивает напрямую канонические байты JSON из `canonicalize_replay_request_payload` без отдельного хеш-столбца; криптографический SHA-256 не заявляется как уже внедрённый для квитанций `#102`.

## 2. Идентификаторы, файлы и инварианты

Идентификаторы разделены и не зависят от будущей SQL-схемы:

| Идентификатор | Роль | Переживает перезапуск / смену эпохи |
|---|---|---|
| `operation_key` | Ключ логической операции (в модели 128-бит из `SplitMix64`, в проде CSPRNG `>= 128` бит) | Да; сохраняется инициатором до первой записи в сокет, переживает передачу `run_id` при неизменном `task_id` |
| `event_id` | Событие Outbox | Да; создаётся **только** при `requires_delivery = true` (для `task.append_journal` фиктивного события нет) |
| `attempt_id` | Конкретная попытка отправки (`att-1`, `att-2`, …) | Да; новый ID на каждый повтор |
| `rpc_id` | Корреляция JSON-RPC 2.0 | Нет; исключён из ключа уникальности и `request_digest` |
| `fencing_epoch` | Монотонное владение исполнением | Входит в предусловия `request_digest`; рост **после** `COMMIT` конфликт при идентичном повторе не вызывает. В этой модели `SenderStore.fencing_epoch` и `ReceiverStore.highest_epoch` глобальны на экземпляр/файл (без отдельных таблиц эпох на событие или `dedup_key`); более узкая область относится к `#102`/`#107` |
| `permission_revision` | Ревизия прав/отзывов | Перепроверяется перед lookup квитанции (`get_receipt`, `admit_rpc`), перед отметкой `MaybeSent` и на последней точке допуска перед внешним байтом (`wire.emit_checked` / `has_durable_maybe_sent`: `ev.permission_revision == profile_perm_rev(owner, profile)`); при росте ревизии без глобального отзыва старый канал получает `-32001` без `receipt_state`, а внешний кадр отклоняется с `0` байт |

Файлы стенда создаются внутри отдельной директории `0o700` (файлы `0o600` на Unix) с атомарной записью `*.staging` → `sync_all` → `rename` → `fsync` родительского каталога (`#[cfg(unix)]`):

- `client.log` — журнал намерений инициатора (`operation_key`, `method`, `params_schema_version`, `request_digest`, `task_id`, `run_id`, `previous_run_id`).
- `sender.log` — состояние ядра-отправителя (квитанции, события Outbox с `(owner_user_id, profile_id)` и `active_attempt_id`, попытки, резервы, отзывы, `profile_perm_revisions` по `(owner_user_id, profile_id)`, маркеры отсутствующих в откаченном снимке событий `missing_revoked_events`/`missing_cancelled_events`/`missing_settled_events`, журнал, `generation`, глобальная эпоха `fencing_epoch`). Новый `operation_key` с пустым, уже существующим или отмеченным в `missing_*` `event_id` отклоняется с `-32008` без перезаписи. Все мутации выполняются на клоне до фиксации; при сбое `commit_with_guard` или сохранения заморозки в `check_rollback_against_guard` память `self` не загрязняется, а экземпляр блокируется (`poisoned_commit`, не сериализуется) до повторного открытия `SenderStore::open`. В `ClientIntentStore`, `WireLog` и `ReceiverStore` обновление памяти также отложено до успешной записи (при сбое после `rename`, например `fsync` каталога, достоверным считается переоткрытый файл).
- `receiver.log` — состояние внешнего получателя (ключи дедупликации, `attempts_received`, `effects_applied`, глобальный на файл `highest_epoch`, не разделённый по `dedup_key`/ресурсу, журнал применений; поиск дублей использует `rsplit_once(':')`, поэтому `:` внутри `dedup_key` безопасен).
- `wire.log` — внешний журнал кадров, который переоткрывает с диска `sender.log` и `guard.log` и **отклоняет** любой байт без живой активной записи `MaybeSent` (требуются `!poisoned_commit`, `!frozen_rollback`, согласованность с `guard.log`, `EventState::MaybeSent`, `ReserveState::Held`, отсутствие отмены/отзыва, `ev.permission_revision == profile_perm_rev(owner, profile)`, совпадение `fencing_epoch` с `ev.fencing_epoch` и `sender.fencing_epoch`, `ev.active_attempt_id == attempt_id`, `ev.active_worker_id == att.worker_id` и `AttemptState::MaybeSent`).
- `guard.log` — независимый монотонный ориентир (`high_water_gen`, `min_perm_revisions` и `revoked_profiles` по `(owner_user_id, profile_id)`, `revoked_events`, `cancelled_events` с признаком `released_pre_dispatch`, `settled_events` с `(charged_units, acked_attempt_id)`) для обнаружения отката или рассогласования `sender.log` (в том числе при равном `generation`). Каждый `commit_with_guard` сначала атомарно записывает `next_gen` и монотонные факты в `guard.log`, и только затем обновляет `sender.log`; проверка рассогласования выполняется на входе в `admit_rpc`, `get_receipt`, `mark_maybe_sent`, `attempt_transfer_owner`, `apply_ack`, `cancel_before_dispatch`, `revoke_event_or_profile`, `bump_profile_perm_revision`, `mark_needs_reconciliation`, `insert_in_progress_receipt`, `wire.emit_checked` и `recover_after_crash`.

**Соответствие `ReserveState` и `QuotaEntryState`:** в `mesh_ops.rs` есть `Reserved | Settled | Released | Revoked`. В модели отсутствующее событие Outbox (до вставки, до `COMMIT`, переполнение очереди, RPC без доставки) означает резерв `none`; активное событие Outbox использует `held | settled | released`. Отзыв **до** `MaybeSent` переводит резерв в `released`; отзыв **после** `MaybeSent` оставляет `held` до позднего подтверждения (один переход в `settled` без возврата прав).

## 3. Таблица переходов и резервов

| Граница / событие | Квитанция (`receipt_state`) | Событие (`event_state`) | `delivery_state` | Резерв | Внешние байты | Допустимый переход после перезапуска |
|---|---|---|---|---|---|---|
| Намерение сохранено в `client.log` до RPC | `absent` | нет | — | `none` | `0` | Отправить RPC с сохранённым `operation_key` |
| Отказ до допуска (очередь заполнена) | `rejected_pre_commit` (`-32007`) | нет | — | `none` | `0` | Повторить позже с тем же `operation_key` |
| Остановка `before_insert` | `absent` | нет | — | `none` | `0` | Повтор RPC с тем же `operation_key` |
| Остановка `before_commit` (`*.staging` отброшен при `open`) | `absent` (`0` частичных) | нет | — | `none` | `0` | Повтор RPC с тем же `operation_key` |
| Локальный `COMMIT` без доставки (`task.append_journal`) | `committed` | нет (без фиктивного Outbox) | — | `none` | `0` | Повтор возвращает квитанцию (`replayed: true`), 0 дублей |
| Локальный `COMMIT` с доставкой / остановка `after_commit` | `committed` | `pending` (ровно `1` команда) | `not_sent` | `held` | `0` | Назначить отправку (проверка прав, эпохи, отмены, резерва) |
| Попытка отправить кадр без записи `MaybeSent` | `committed` | `pending` | `not_sent` | `held` | `0` (отказ) | Сначала устойчиво зафиксировать `MaybeSent` |
| Смена `permission_revision` после `MaybeSent` без глобального отзыва | `committed` | `maybe_sent` | `maybe_sent` | `held` | `0` (отказ) | `wire.emit_checked`, `mark_maybe_sent` (для старой и новой ревизии) и `attempt_transfer_owner` (`stale_permission_revision`, без роста `fencing_epoch` и барьера получателя) отказывают; резерв остаётся `held` до сверки или позднего ACK от прежней попытки (`SettledNow` без возврата старой ревизии) |
| Отмена до допуска (пока `pending`) | `committed` | `cancelled_pre_dispatch` | `not_sent` | `released` | `0` | Терминальное состояние; отправка запрещена (`-32001`) |
| Отзыв прав до допуска (пока `pending`) | `committed` | `revoked_pre_dispatch` | `not_sent` | `released` | `0` | Терминальное состояние; отправка запрещена (`-32001`) |
| Остановка `after_mark_before_byte` | `committed` | `maybe_sent` | `maybe_sent` | `held` | `0` | `dedup_supported`: новый `attempt_id`, 1 эффект (при `StaleEpochRejected` — `needs_reconciliation`, `held`, без ложного `RetriedAndAcked`); `no_dedup_safe`: `needs_reconciliation`, `held`, `0` байт |
| Потеря ACK (`after_effect_before_ack`), `dedup_supported` | `committed` | `maybe_sent` → `acked` | `maybe_sent` → `acked` | `held` → `settled` | `2` | Повтор даёт `2` попытки / `1` применение (`2/1`), 1 списание |
| Потеря ACK (`after_effect_before_ack`), `no_dedup_safe` | `committed` | `needs_reconciliation` | `maybe_sent` | `held` | `1` | Автоповтор запрещён: `1` попытка, `1` эффект, ждём сверки |
| Потеря ACK (`after_effect_before_ack`), контроль `no_dedup_blind_retry` | `committed` | `maybe_sent` → `acked` | `maybe_sent` → `acked` | `held` → `settled` | `2` | Отрицательный контроль: `2` попытки / `2` применения (`2/2`), дубль зафиксирован |
| Запоздалый ACK при действующих правах | `committed` | `acked` | `acked` | `settled` | `1` | Повторный ACK — no-op (`1` списание) |
| Поздний ACK после отзыва + дубль позднего ACK | `committed` | `acked` | `acked` | `settled` | `1` | `1` списание, права **не** восстанавливаются, чтение → `-32001` без `receipt_state` |
| Остановка `after_ack` | `committed` | `acked` | `acked` | `settled` | `1` | `0` новых попыток, `0` новых байт, `0` новых эффектов |
| Гонка исполнителей с барьером эпохи | `committed` | `maybe_sent` / `acked` | `maybe_sent` / `acked` | `held` / `settled` | по эпохе | `receiver.log` фиксирует `new_epoch` **до** подтверждения передачи; старый `(worker_id, epoch, attempt_id)` отклоняется даже при приходе первым. В одноэпохальной модели перенос разрешён лишь для одного активного (`pending \| maybe_sent`) события (`transfer_requires_single_active_event`) |
| Перенос `MaybeSent` без барьера у получателя | `committed` | `needs_reconciliation` | `maybe_sent` | `held` | без нового | Перенос заблокирован (`transfer_blocked_without_barrier`) |
| Сбой сохранения заморозки в `check_rollback_against_guard` | `-32001` без состояния квитанции | `rollback_freeze_persist_failed` | заблокировано | сохраняется | 0 новых | Повторный допуск возможен только после переоткрытия и проверки |
| Отмена после `Acked` или `RevokedPreDispatch` | расчёт не изменяется | сохраняется | сохраняется | сохраняется | 0 новых | В тестовой модели флаг cancelled отражает сам запрос отмены. Он не отменяет завершённую операцию |
| Сбой записи в `commit_with_guard` | первичный ответ `-32603` / `storage_unavailable` (`admit_rpc`; `-32603` в `mark_maybe_sent`); повторные вызовы заблокированы (`-32001` без `receipt_state`) | без изменений в памяти | без изменений | без изменений | `0` новых | Память `SenderStore` не содержит незафиксированной мутации; экземпляр заблокирован (`poisoned_commit`, `commit_failed_reopen_required`) до `SenderStore::open` (если `guard.log` уже ушёл вперёд, переоткрытие замораживает снимок) |
| Истечение TTL квитанции / окна дедупликации | `expired_ttl` | `needs_reconciliation` | `maybe_sent` | `held` | без нового | Автоповтор запрещён (контроль `no_dedup_blind_retry` даёт `2/2`) |
| Откат снимка (`A → B → A`) или рассогласование `guard.log` ↔ `sender.log` (включая равный `generation`) | заморожено (`-32001` без `receipt_state`) | `acked` (если было в `guard`, с `acked_attempt_id` и `AttemptRecord.state = acked` при наличии попытки в снимке) / `snapshot_rollback_frozen` (отсутствующие в снимке сохраняются в `missing_settled_events`/`missing_revoked_events`/`missing_cancelled_events`) | `acked` (если в `guard`) / как в снимке | `settled` / `held` / `released` (`released` — при `cancelled_event` с `released_pre_dispatch = true` или для уже имевшихся в снимке `cancelled_pre_dispatch`/`revoked_pre_dispatch`; после `MaybeSent` отмена сохраняет `held`) | `0` новых | Отзывы, `ev.revoked`, `ev.cancelled` (и `released` при отмене до допуска), `profile_perm_revisions`, `settled` и `AttemptRecord.state = acked` (если попытка есть в снимке) восстановлены; `admit_rpc`, `get_receipt`, `mark_maybe_sent`, `attempt_transfer_owner`, `apply_ack` и `wire.emit_checked` запрещены |
| `apply_ack` на недопустимом состоянии / поддельный или устаревший `attempt_id` | без изменений | отклонён / `stale_rejected` | без изменений | без изменений | `0` | ACK допустим лишь для `maybe_sent \| needs_reconciliation` (или дубля на `acked`) при точном совпадении `(event_id, attempt_id, worker_id, fencing_epoch)` и `ev.active_attempt_id == attempt_id`; при повторе тем же воркером старая попытка отклоняется как `StaleRejected`; при `pending`, `cancelled_pre_dispatch`, `revoked_pre_dispatch`, `snapshot_rollback_frozen` и `frozen_rollback` — отказ |
| `attempt_transfer_owner` на отменённом/отозванном событии, при устаревшем `permission_revision` или без резерва `held` | без изменений | без изменений | без изменений | без изменений | `0` | Отказ до повышения `fencing_epoch` и барьера получателя (`event_cancelled_or_revoked` / `stale_permission_revision` / `reserve_not_held`); законный поздний ACK прежнего воркера остаётся допустимым |
| Конкурентный дубль RPC / подмена параметров или `task_id` | `in_progress` / `-32008` | не дублируется | без изменений | без изменений | `0` новых | Один эффект; смена `params_schema_version`, предусловия или `task_id` → `-32008` |
| Чужой профиль / отозванный доступ / устаревший `permission_revision` / недоступность прав | `-32006 (absent)` / `-32001` (без `receipt_state`) | скрыто | скрыто | скрыто | `0` | Нулевой оракул: права и ревизия проверяются **до** lookup |
| Старый сервер без `rpc_replay_v1` | `-32601` → локальное `unsupported_server` | неизвестно | неизвестно | без изменений | `0` новых | Слепой повтор изменяющего RPC запрещён |

## 4. Сценарии и тесты в `crates/guanxid/tests/outbox_model.rs`

1. `child_process_six_fault_points_and_disk_recovery` — пересоздание дочернего процесса (`current_exe()` + `--exact outbox_child_worker`) с передачей и чтением `ENV_SEED`, убийство через `Child::kill()` с подтверждением статуса (`SIGKILL = 9` на Unix, `!success()` + код на других ОС) без `sleep()` во всех 6 точках (`before_insert`, `before_commit` как на пустом `sender.log`, так и поверх уже зафиксированной записи `ev-base`, `after_commit`, `after_mark_before_byte`, `after_effect_before_ack`, `after_ack`), переоткрытие временных файлов, проверка `*.staging` до `open()` и восстановление.
2. `ack_loss_three_modes_and_negative_control_duplicate_detection` — одна и та же точка обрыва `after_effect_before_ack` в трёх режимах (`dedup_supported` → `2/1`, `no_dedup_safe` → `1` попытка + `held`, контроль `no_dedup_blind_retry` → `2/2` с обязательным обнаружением дубля), задержка и дубликат ACK, а также `:` внутри `dedup_key` (`rsplit_once(':')`).
3. `rpc_reply_loss_receipt_recovery_conflict_authz_and_old_server` — потеря ответа RPC отдельно от ACK, `task.append_journal` без фиктивного Outbox, передача `run-1 → run-2` (повтор с `run-2` / `previous_run_id: run-1`) при неизменном `task_id`/`operation_key`, рост эпохи после `COMMIT`, конфликт `-32008` (включая подмену `task_id` в `RpcInput` и дайджесте, а также коллизию `event_id` у нового `operation_key`), `-32700` на дубль ключей и `> MAX_SAFE_JS_INT`, `in_progress`, чужой профиль (`-32006` с `absent`), отозванные права для `absent`/`in_progress`/`committed`/`expired_ttl` (`-32001` без `receipt_state`), рост `permission_revision` (`1 → 2`) без глобального отзыва с отказом `-32001` без `receipt_state` в `get_receipt`, fail-closed при недоступности метаданных прав, переполнение очереди до допуска, переоткрытие `sender.log` перед чтением квитанции доставки и старый сервер (`-32601` → `unsupported_server`).
4. `no_wire_byte_without_durable_mark_cancel_revoke_and_late_ack` — отказ `wire.log` на кадр без устойчивой отметки, при несовпадении `operation_key`, после отмены (`cancelled_pre_dispatch`), отзыва до и после `MaybeSent`, после `Acked`, для устаревшей попытки после повтора (`att-1` → `att-2`) и при росте `permission_revision` (`1 → 2`) после `MaybeSent` без глобального отзыва (`0` внешних байт, отказ `mark_maybe_sent` на обе ревизии, отказ `attempt_transfer_owner` с `stale_permission_revision` без роста эпохи и барьера получателя, резерв `held`, `-32001` без `receipt_state` в `get_receipt` для старой ревизии, а законный поздний ACK прежней попытки и его дубль рассчитываются один раз без возврата старой ревизии); отказ `apply_ack` на `pending`/`cancelled_pre_dispatch`/`revoked_pre_dispatch` и поддельном `attempt_id` на `maybe_sent`, отмена и отзыв до допуска (`released` + отказ `mark_maybe_sent`), изоляция отзыва и `profile_perm_revisions` по `(owner_user_id, profile_id)`, поздний ACK и его дубль после отзыва (`1` списание, права не возвращаются, запись в `guard.log`).
5. `worker_race_epoch_change_key_expiry_and_snapshot_rollback` — передача владения с предварительной фиксацией `highest_epoch` в `receiver.log` (отклонение старого исполнителя даже при приходе первым), отказ переноса при наличии второго активного (`Pending | MaybeSent`) события (`transfer_requires_single_active_event` без повышения эпохи и с последующим переносом после расчёта второго события), повтор тем же `worker_id` и `fencing_epoch` (`att-1` → `att-2`, поздний ACK от `att-1` отклонён как `StaleRejected`), отказ передачи отозванного `MaybeSent` (без роста эпохи; законный поздний ACK прежнего воркера засчитывается один раз) и отменённого/завершённого события, удержание `needs_reconciliation` при `StaleEpochRejected` в восстановлении `maybe_sent`, блокировка переноса без барьера, истечение TTL квитанции и окна дедупликации (включая негативный контроль `2/2`), откат снимка `A → B → A` (включая прямые вызовы `get_receipt`/`admit_rpc`/`mark_maybe_sent`/`attempt_transfer_owner`/`apply_ack`/`wire.emit_checked` без `recover_after_crash`, ветку `mark_maybe_sent` + `revoke`, ветку `cancel_before_dispatch` до допуска → `released` и после `MaybeSent` → `held` с сохранением `missing_cancelled_events`, отсутствие события в снимке с сохранением в `missing_settled_events`/`missing_revoked_events`, прерванную запись между `guard.log` и `sender.log` и рассогласование при равном `generation`) с восстановлением `ev.revoked`, `ev.cancelled`, `profile_perm_revisions`, отзывов, `settled`, `acked_attempt_id`, `AttemptRecord.state = acked` (при наличии попытки в снимке) и `delivery_state`, а также сбой записи в `commit_with_guard` (`sender.log.staging` и `guard.log.staging` каталоги; первичный код `-32603` / `storage_unavailable` в `admit_rpc` и `-32603` в `mark_maybe_sent`) с проверкой неизменности памяти, блокировки `poisoned_commit` до `SenderStore::open`, заморозки при опережении `guard.log` и неизменности памяти в `WireLog`, `ReceiverStore` и `ClientIntentStore` при сбое записи.
6. `seeded_scenario_suite_is_deterministic_and_non_empty` — два независимых прогона с `MODEL_SEED = 202_612_230_092` (`202612230092` в JSON), проверка идентичной пошаговой трассы `steps` и дайджеста, непустой выборки (`7` сценариев: `6` точек сбоя + RPC-only replay), посещения всех `6` точек и срабатывания негативного контроля дубля.

## 5. Воспроизведение и конфигурация

- **Команда запуска:**

```bash
cargo test -p guanxid --test outbox_model -- --nocapture
```

- **Фиксированная конфигурация модели:**
  - `MODEL_VERSION = "outbox-model-v1"`
  - `STORE_HEADER = "guanxi_outbox_model=1"`
  - `MODEL_SEED = 202_612_230_092` (`202612230092` в JSON, `SplitMix64`, кросс-платформенно детерминированный)
  - `CI_TIMEOUT = 5 s` (ожидание маркера готовности `OUTBOX_READY:<point>` и выхода после `Child::kill()`)
  - `DEFAULT_RESERVE_UNITS = 100`
  - `DEFAULT_QUEUE_CAP = 4`
  - `MAX_SAFE_JS_INT = 9007199254740991`
  - Зависимости: только `std` (0 новых записей в `Cargo.toml`/`Cargo.lock`).
### Фактический результат

- 23 декабря 2026 года. Apple M5 Pro, macOS 27.2.1 arm64, rustc 1.100.1, cargo 1.100.1. Выполнено на коммите `837bd75a15a7f6e05e27b07a4ccc9bd882092dfe`. Версия стенда определяется также Git blob `3b100f8576445fbf1f8a65b1bc4bf7d2454a9fd0`.
- Команда `cargo test -p guanxid --locked --test outbox_model -- --nocapture`. Прошли 7 из 7 тестов. При повторном запуске совпали последовательность шагов и контрольное значение. Встроенный положительный контроль выявил дубль.
- На этом стенде отдельно не моделировался сбой физического носителя. Проверка падения процесса не эквивалентна отключению питания. Не проверен отдельным тестом отказ записи при заморозке откатившегося файла.

~~~json
{
  "model": "outbox-model-v1",
  "seed": 202612230092,
  "samples": 7,
  "fault_points": 6,
  "dup_control_detected": true,
  "digest": "fnv1a64-c69cf8f3fbe58969",
  "steps": [
    "before_insert:dedup_supported:no_op:none:none:0:0:0",
    "before_commit:no_dedup_safe:no_op:none:none:0:0:0",
    "after_commit:no_dedup_blind_retry:retried_and_acked:acked:settled:1:1:1",
    "after_mark_before_byte:dedup_supported:retried_and_acked:acked:settled:2:1:1",
    "after_effect_before_ack:no_dedup_blind_retry:duplicate_effect_observed:acked:settled:2:2:2",
    "after_ack:no_dedup_blind_retry:no_op:acked:settled:1:1:1",
    "rpc_only:false:true:0"
  ]
}
~~~

## 6. Схема машинопроверяемого вывода

Тест `seeded_scenario_suite_is_deterministic_and_non_empty` печатает одну JSON-строку в `stderr` (при `--nocapture`) без записи в дерево репозитория:

```json
{
  "model": "outbox-model-v1",
  "seed": 202612230092,
  "samples": 7,
  "fault_points": 6,
  "dup_control_detected": true,
  "digest": "fnv1a64-<16-hex>",
  "steps": [
    "<fault>:<mode>:<outcome>:<event_state>:<reserve_state>:<sender_attempts>:<recv_attempts>:<recv_effects>",
    "rpc_only:<first_replayed>:<second_replayed>:<outbox_events>"
  ]
}
```

Это **схема вывода** для машинопроверяемой части теста. Фактический прогон `#92` от 23 декабря 2026 года на коммите `837bd75a15a7f6e05e27b07a4ccc9bd882092dfe` (`7/7`, `digest = fnv1a64-c69cf8f3fbe58969`) зафиксирован выше в §5 («Фактический результат»); повторные прогоны на других ревизиях фиксируются отдельно. Потребители (`#44`, `#49`) проверяют:

1. `samples > 0` и `fault_points == 6`;
2. `dup_control_detected == true` (если стенд не поймал дубль в негативном контроле `2/2`, прогон недействителен);
3. совпадение `digest` при повторном прогоне с тем же `seed`.

## 7. Что перенести на боевой `guanxid` (`#44`, `#49`, `#79`, `#100`, `#102`, `#107`)

- Заменить тестовые файлы на одну транзакцию SQLCipher (`locking_mode=EXCLUSIVE` до WAL, `temp_store=MEMORY`) и CSPRNG `operation_key >= 128` бит (в `#102` [atomic.rs](../../crates/guanxid/src/storage/atomic.rs) используется одна SQLCipher-транзакция с прямым байтовым сравнением `atomic_receipts.canonical_payload`, без отдельного SHA-256 столбца).
- Повторить все 6 точек сбоя на реальном процессе `guanxid` и с отдельным локальным HTTP/IPC-приёмником (включая проверку потери питания на отдельной машине или VM, а не только `SIGKILL`).
- Подтвердить перепроверку `permission_revision`, отзывов и `fencing_epoch` на последней точке допуска, удержание резерва при истечении TTL квитанции/окна дедупликации и независимый монотонный ориентир против отката `A → B → A`.
- Дополнить проверку очередью с ограниченными слотами/байтами (`#100`), полным покрытием матрицы `#84` сверх среза `#97` (`-32008` `IDEMPOTENCY_CONFLICT` и `operation.get_receipt` уже определены в [replay.rs](../../crates/guanxi-contract/src/rpc/replay.rs) и используются в `#102`), заморозкой `Contract v1.0` (`#35`) и интеграционными этапами `#33`–`#53`.
