# Outbox dispatch: `#107` и стык с `#105`/`#106`

## Границы

- Доменная логика находится в `crates/guanxid/src/storage/dispatch.rs`; операции типизированы и
  выполняются только над уже открытым `StorageTx` владельца рабочего соединения.
- Второе подключение к файлу профиля не открывается. Получатель в тестах — отдельный
  SQLCipher-профиль с собственными короткими транзакциями; его вызовы выполняются строго
  после `COMMIT` маркера попытки, вне транзакции отправителя.
- Payload не копируется: событие привязано к существующим `atomic_receipts`/`atomic_outbox`
  (`outbox_event_id`). Таблицы `#102` не изменены по схеме; их `CHECK` по-прежнему допускает
  только `not_sent`/`acked`.
- `get_receipt` проецирует `maybe_sent`, если есть маркер попытки без доверенного ACK и без
  доказанного отсутствия эффекта (`cancelled`, `rejected_no_effect`, `reconciled_no_effect`),
  согласованно с `count_prior_ambiguous_attempts`. На чистой базе `#102` без таблиц dispatch
  прежнее поведение сохраняется.
- Узкая граница `DispatchGuard` описывает tx-методы `verify_attempt` (#106-сторона),
  `mark_possible_send`, `check_coverage`, `confirm_usage`, `cancel_reservation` (#105-сторона).
  Без реализации границы и без успешной проверки защищённая отправка отклоняется. Отдельные
  модульные тесты `dispatch/tests.rs` используют локальный тестовый адаптер и синтетический ledger.
- Стык `#105 × #106 × #107` реализован во внутреннем модуле
  `crates/guanxid/src/storage/dispatch/integration.rs` (`RealDispatchGuard`,
  `FinalFirstByteBarrier`, `LeaseEpochBarrier`, `RealDispatchService`). При первом запуске
  `RealDispatchGuard::verify_attempt` вызывает реальный `finalgate::admit_in_tx` в той же
  транзакции `StorageTx`, что и `mark_attempt_tx` (с проверкой
  `mark.now_ms <= PolicyClock::now_ms()` до очереди, на входе и выходе
  `RealDispatchHandler::execute_tx`, а также откатом через `Err(DeadlineExpired)` в начале
  `verify_attempt` и `verify_retry_in_tx` до проверок повтора при откате часов);
  `budgets::mark_possible_send` выполняется
  ровно один раз (без дублирования в `RealDispatchGuard::mark_possible_send`). При повторе
  выполняются проверки `#106` + `budgets::check_coverage` без нового резерва и без повторного
  `mark_possible_send`; после неоднозначного исхода без `idempotency_confirmed == true` повтор
  отклоняется (`retry_not_idempotent`), событие уходит в `manual_reconcile`, резерв удерживается.
  В `RealDispatchGuard::verify_retry_in_tx` ожидаемые предметные отказы (`atomic_authority`,
  эпоха `restore`, привязка/HMAC/версия `domain_trust_bindings`, грант/Cedar, блокировка бюджета,
  покрытие/дедлайн/политика) преобразуются через `classify_retry_deny_error` (поверх
  `finalgate::decode_storage_error`, плюс пока не имеющие экспортируемых enum коды `restore:*`,
  `DomainDenyCode::BindingMissing` -> `"domain trust binding missing"` и инварианты
  `budgets::check_coverage`) в
  `Ok(Verification::Denied(code))`, чтобы встроенное восстановление истёкшего lease
  (`marked` -> `maybe_sent`) и переход события в `manual_reconcile` с удержанием `PossibleSend`
  фиксировались в SQLCipher без вызова транспорта; реальные ошибки БД/схемы/целостности и откат
  часов (`PolicyClock` и `budgets::ensure_monotonic` `"trusted time moved backwards"`)
  по-прежнему возвращают `Err` с полным откатом транзакции.
  Регистрация `ActiveLease` в `LeaseEpochBarrier` выполняется внутри сериализованного
  обработчика `RealDispatchHandler::execute_tx` с уникальным `token` (при откате `COMMIT`
  снимается только собственная запись через `remove_lease_by_token`), а `DispatchCommand::Mark`
  вызывает `clear_expired_leases(mark.now_ms)` на `Refused` и перед `register_lease` на `Marked`,
  чтобы встроенное восстановление истёкшего lease внутри `mark_attempt_tx` синхронизировалось с
  `LeaseEpochBarrier`; завершение, отмена,
  сверка или восстановление истёкшего lease снимают активный lease и поднимают
  `closed_attempt_floor`, а `record_epoch` копирует минимум в локальный `u64` до обращения к
  `active_leases`. Для `DispatchCommand::SetAuthority` обновление барьера разделено: до `COMMIT`
  выполняется только монотонный запрет (`record_authority_pre_commit`, сохраняющий
  `max_revoked_revision` и выставляющий `unconfirmed_unrevoke = true` при `revoked = false`), а
  снятие `unconfirmed_unrevoke` и продвижение `revoked = false` происходят строго после
  подтверждённого `COMMIT` в `ProfileTxHandler::on_committed` (`commit_authority`,
  `PendingAuthorityCommit` сбрасывается в начале каждого `execute_tx`); при неопределённом или
  неудавшемся `COMMIT` барьер остаётся в консервативно закрытом состоянии. После `COMMIT` `FinalFirstByteBarrier` под одним барьером проверяет
  совпадение неизменяемых фактов, владение/lease/epoch (включая `closed_attempt_floor`),
  ревизию и отзыв `atomic_authority`, доступность барьера эпохи получателя,
  дедлайн/`dedup_until_ms`, `AdmissionGate`, `ControlRevocationBarrier` и
  `PolicyStore::with_active_snapshot_locked` до первого байта. Управляющий отзыв гранта в
  `RealDispatchService::revoke_grant` (и аналогично в `storage::finalgate` и
  `local_profile::protected_dispatch`) проходит через общий адаптер
  `grants::revoke_grant_with_context` (`grants::command::revoke_grant_atomic`) с доверенным
  `TrustedContext`, устойчивым раздельным `OperationKey` и правом `grant.revoke` в
  `atomic_authority`: состояние отзыва, очищенный аудит, общая квитанция `atomic_receipts` и
  событие `grant.revoked` фиксируются в одной транзакции, повтор с тем же ключом и нагрузкой
  идемпотентен без дублей, несовпадение даёт `idempotency_conflict` без побочных эффектов, а
  `control_revocations.record_grant` сохраняет монотонный отказ до `COMMIT`.
  `settle_ack_checked_tx` вызывает `guard.confirm_usage` до мутации таблиц dispatch/atomic,
  поэтому спор/перерасход `#105` атомарно коммитится в той же SQLCipher-транзакции вместе с
  `dispatch_attempts.state = 'disputed'`, `dispatch_events.state = 'manual_reconcile'` (с
  удержанием резерва, очисткой lease и без записи в `dispatch_settlements`/`atomic_outbox`/
  `atomic_receipts`) и блокировкой счетов `#105`; последующие `reconcile_no_effect` и ACK с
  меньшей суммой отклоняются. В `settle_ack_inner` валидные по scope ACK (прошедшие
  `ack_matches_attempt`) также передаются в `guard.confirm_usage` в ветках `load_settlement`
  (`Settled`) и `ATT_DISPUTED`: повтор проверяется по `confirmation_id` и полному
  `BudgetUsage` в `#105` (расхождение по `usd_micros`, `tokens`, `wall_time_ms`, `steps` или
  `confirmation_id` фиксирует `ConflictingConfirmation`, консервативную положительную дельту,
  `last_error_code = 'budget_disputed'` без отката `dispatch_settlements` и блокировку счетов;
  несовпадение `result_sha256` или `attempt_id` возвращает `conflicting_settlement`), а более
  дорогие ACK после `ATT_DISPUTED` поднимают консервативный максимум в `#105` с возвратом
  `Disputed("attempt_disputed")`. `finalgate/facts.rs` и вызов `build_trusted_budget_context` не
  менялись.
- В `mark_attempt_tx` и `settle_ack_tx`/`settle_ack_checked_tx` усилен SQL CAS по сроку
  (`deadline_ms`), эпохе (`fencing_epoch`), резерву (`reservation_id`, `reservation_state`) и
  полям владения (`lease_owner`, `lease_epoch`, `lease_expires_ms`).
- `#102` ACK остаётся `#[cfg(test)]` и не используется как доказательство в `#107`.
- `#108` (реальное поколение/откат) и `#109` (вход в процесс) не подключены.

## Переходы

- Регистрация события: `pending`/`waiting_dependency`; привязка к полному scope операции
  `(owner_id, profile_id, method, operation_key)`, событию `event_id` и цепочке
  `(chain_id, chain_seq)`. Повторная регистрация идемпотентна при совпадении всех параметров
  (включая `dedup_window_ms`, `base_backoff_ms`, `max_backoff_ms` и `generation`);
  подтверждённое событие не оживляется.
- Маркер: сначала проверяется активный `in_flight` lease (чужой исполнитель получает
  `lease_held` без изменения назначения, даже при исчерпании попыток или истечении дедлайна);
  диагностические переходы (`update_event_diag`) не трогают `in_flight` и проверяют поля
  lease по CAS. Восстановление истёкшего lease также проверяет владелец/эпоху/срок и
  `lease_expires_ms <= now_ms`. Затем выполняется условная запись назначения, номера попытки,
  срока, получателя, `action_sha256`, резерва, текущего `generation` (с CAS по прежнему
  `event.generation`, поэтому зарегистрированные в старом поколении события переходят в новое
  после проверки `DispatchGuard`) и неизменяемой попытки в одной транзакции. Повтор доказанного
  `RejectedNoEffect { retryable: true }` или `ConfirmedNotSent` (при
  `attempt_no < max_attempts`, `now_ms < deadline_ms` и `next_attempt_ms < deadline_ms`) при
  `prior_outcome_ambiguous == false` (текущая попытка в состоянии `rejected_no_effect` или
  `cancelled` с тем же резервом и scope) переиспользует удерживаемый резерв без обязательного
  dedup/coverage-окна (`dedup_until_ms = None`), сохраняя проверки `verify_attempt`, лимита
  попыток, дедлайна и backoff. Повтор после
  неоднозначного исхода разрешён только при актуальной проверке и подтверждённом действующем
  dedup/coverage-окне того же эффекта и тарификации; исходный срок не продлевается, срок lease
  ограничивается сверху `dedup_until_ms`, а `dedup_until_ms` передаётся в `AttemptView` для
  проверки в `FirstByteBarrier` до первого байта. Иначе
  событие переходит в `manual_reconcile`, резерв удерживается.
- После `COMMIT` маркера одноразовая `MarkedAttempt` (без `Clone`/serde) проходит финальный
  barrier и ровно один вызов транспорта. Отказ barrier до первого байта даёт
  `NotSentProof`, позволяющий отменить попытку и освободить резерв (только при действующем
  lease `lease_expires_ms > now_ms` и отсутствии более
  ранних неоднозначных попыток; истёкший lease отклоняется с `lease_expired`); после возможной
  передачи освобождение без доказательства запрещено.
- Наблюдения: `record_outcome_tx` проверяет `lease_expires_ms > now_ms` и фиксирует
  `lease_expires_ms` в SQL CAS во всех ветках (истёкший lease отклоняется с `lease_expired`
  без изменения попытки и освобождения резерва до `recover_tx`/сверки). Подтверждённое
  отсутствие отправки (`ConfirmedNotSent`) при доступном повторе в пределах лимитов
  (`attempt_no < max_attempts`, `now_ms < deadline_ms`, `next_attempt_ms < deadline_ms`)
  удерживает резерв (в том числе `#105` `PossibleSend`) и переводит попытку в `cancelled`, а
  событие — в `retry_wait`; при недоступном повторе резерв освобождается только при отсутствии
  более ранних неоднозначных попыток. Явный отказ получателя без эффекта —
  backoff с `retry-after` и детерминированным jitter; при постоянной ошибке, исчерпании
  попыток или дедлайне резерв освобождается, только если нет более ранних неоднозначных
  попыток (иначе событие уходит в `manual_reconcile` с удержанием резерва). Неоднозначный
  исход — `unknown` с удержанием резерва. Исчерпание попыток и постоянная ошибка блокируют
  только свою цепочку; независимые цепочки продолжают работу.
- ACK: только доверенная сверка по полному scope (операция, событие, попытка, executor,
  epoch, reservation, получатель, действие, эффект, тарификация, `confirmation_id`,
  `result_sha256`). ACK старой попытки сохраняется как свидетельство и не завершает новую.
  Поддельный/чужой/противоречивый ACK отклоняется/фиксируется как спор без списания.
  Достоверный поздний ACK, в том числе после отзыва прав, одной транзакцией завершает
  событие, квитанцию, outbox и расчёт ровно один раз через `WorkClass::Settlement`, не
  раскрывая результат и не возвращая доступ. Повторный ACK идемпотентен.
- Диагностика: `inspect_events_tx` возвращает нетерминальные события (включая `blocked`,
  `unknown`, `manual_reconcile`) раньше терминальных (`acknowledged`, `cancelled`,
  `reconciled_no_effect`), чтобы незавершённые строки не терялись за первыми 100 завершёнными.
  `inspect_events_page_tx` добавляет ограниченную keyset-пагинацию (`EventCursor`,
  `EventFilter::All | NonTerminal`) по `(chain_id, chain_seq, event_id)`.
- Сверка отсутствия эффекта (`reconcile_no_effect_tx`) освобождает резерв только по
  доверенному доказательству, при отсутствии активного lease (`in_flight` требует совпадения
  владельца/эпохи и `lease_expires_ms <= now_ms`), отсутствии более ранних неоднозначных
  попыток и совпадении удерживаемого резерва (с CAS по lease и резерву); попытка в состоянии
  `cancelled` допускается к сверке, только если резерв события всё ещё `held` (например, после
  удержанного `ConfirmedNotSent`). Смена epoch
  сохраняет идентичность операции; устаревший epoch отклоняется CAS и контролируемым
  получателем. Поколение dispatch монотонно (возврат `2→1` отклонён); запросы со старым
  поколением отклоняются.

## Проверка

Команда проверки набора `#107`:

```sh
cargo test -p guanxid storage::dispatch
```

Сквозные тесты `storage::dispatch::integration_tests` написаны на реальных
`atomic`, `trust` (HMAC), `grants`/Cedar `#85`, `budgets` `#105`, `finalgate` `#106`,
`dispatch` `#107`, отдельном SQLCipher-получателе и рестарте (включая негативные контроли
окна смены эпохи, обхода допуска/резерва/барьера получателя, отзыва после `COMMIT`,
завершения попытки между `Mark` и `FinalFirstByteBarrier` для `Ambiguous` и `settle_ack`,
неподтверждённого повтора, повтора после `ConfirmedNotSent` с `None` и `Some` evidence без
преждевременной отмены `#105`, позднего ACK после отзыва, атомарного спора/блокировки при
перерасходе с проверкой отказа последующих `reconcile_no_effect` и меньшего ACK после рестарта,
повторных и конфликтующих ACK после `Settled` (по `usd_micros`, `confirmation_id`, `tokens`,
`wall_time_ms`, `steps` и `result_sha256`, плюс игнор подменённого scope) и более дорогих ACK
после `Disputed` (`real_integration_conflicting_and_duplicate_acks_invoke_budget_confirm_usage`),
порядка `2, 1, 1, 3`, сверки отсутствия эффекта, отказа `mark.now_ms > PolicyClock::now_ms()`
и отката `PolicyClock` без отзыва действующего lease и без коммита `blocked` на `pending`,
синхронизации `LeaseEpochBarrier` при встроенном восстановлении истёкшего lease в `mark_attempt_tx`
с отказом `Refused` и последующим откатом `PolicyClock`
(`real_integration_inline_expiry_recovery_syncs_lease_barrier_on_clock_rollback`),
`real_integration_expired_lease_retry_denials_commit_manual_reconcile` (два воркера, просроченная
аренда + отзыв полномочий/гранта, подмена HMAC привязки, смена версии при отзыве привязки
(`preflight_mismatch`), блокировка
бюджета с переходом в `manual_reconcile`/`maybe_sent`/удержанием `PossibleSend`, и негативные
контроли отката SQL на `"trusted time moved backwards"` и `schema_version = 99`),
`real_integration_set_authority_barrier_monotonic_until_on_committed` (запрет расширения
`SetAuthority(revoked=false)` до подтверждённого `on_committed`, сброс незафиксированного
обновления при неопределённом `COMMIT` и сохранение `max_revoked_revision`),
обновлённого `real_integration_retry_facts_budget_expiry_caps_deadline` (`Refused("deadline_expired")`
и `manual_reconcile` вместо отката в `unknown`/`retry_wait`),
и восстановления старого снимка).

Проверяются: сквозной маркер/расчёт, проекция `maybe_sent` через реальный `get_receipt`,
потеря ACK с покрытием и без, поздний ACK после отзыва, упорядоченный поток 2/1/1/3 и
независимая цепочка, временный/постоянный отказ (включая освобождение резерва без прошлых
неоднозначных попыток и удержание при наличии прошлой неоднозначной попытки), границы
backoff и дедлайна, исчерпание попыток, сохранение активного lease при проверке второго
исполнителя (исчерпание/дедлайн), полнота сравнения при идемпотентной регистрации, истечение
ключа/dedup-окна, ACK старой попытки/подделка/сбой сохранения ACK, барьер epoch 7→8, переход
зарегистрированного события между поколениями 1→2, имитация возврата поколения A→B→A и
восстановление старого SQLCipher-снимка без оживления подтверждённых операций, отмена до
первого байта, запрет сверки отсутствия эффекта при активном lease и сверка после истечения/
восстановления, а также детские процессы с жёсткой остановкой до/после фиксации маркера и
после первого байта, а также регрессии переполнения сдвига backoff, `retry_after_ms` на границе
`JS_MAX_SAFE_INTEGER` (без отката доказанного `no-effect`), `prior_outcome_ambiguous` при
повторе из `retry_wait` после более ранней неоднозначной попытки, отказ `record_outcome_tx` и
`abort_confirmed_not_sent_tx` по истёкшему lease (`lease_expired`) без освобождения резерва,
а также ограничение `lease_expires_ms <= dedup_until_ms` и передача `dedup_until_ms` в
`AttemptView` для проверки в `FirstByteBarrier`, повтор `RejectedNoEffect { retryable: true }`
без dedup-окна (`dedup_window_ms = 0`, `coverage_enabled = false`) при сохранении требования
покрытия после более ранней неоднозначной попытки, исключение `rejected_no_effect` из проекции
`MaybeSent` в `get_receipt` и видимость/keyset-пагинация нетерминальных событий за пределами
первых 100 строк (`inspect_events_tx`/`inspect_events_page_tx`). Отдельно сверяются число
попыток (dispatch), применений (получатель),
списаний получателя и синтетического ledger.

## Ограничения текущей реализации

- В `crates/guanxid/src/storage/dispatch/integration.rs` реальные `#105`/`#106` tx-операции и
  проверка политики/допуска подключены через `RealDispatchGuard`, `FinalFirstByteBarrier`,
  `LeaseEpochBarrier` и `RealDispatchService` без сетевых вызовов. Отдельные тесты
  `storage::dispatch::tests` используют локальный тестовый адаптер и синтетический ledger.
- Переключение на `budgets::bind_admitted_grant` внутри `finalgate` остаётся на стороне `#106`.
- Настоящее переключение поколения/откат сборки (`#108`), вход в процесс (`#109`) и сетевой/
  групповой контур (`#42`–`#44`) не входят в текущую копию; смена и возврат поколения/эпохи
  имитированы на рабочем SQLCipher и контролируемом получателе.
- Параллельная гонка исполнителей проверяется через условную запись/lease в очереди
  писателя и перехват между `COMMIT` и `FinalFirstByteBarrier`; отдельный многопоточный
  stress-стенд не добавлялся.
