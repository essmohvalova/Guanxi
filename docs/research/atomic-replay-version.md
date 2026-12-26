# Версия задачи при повторе `task.append_journal`

`expected_task_version` — временное внутреннее предусловие испытательного среза `#102` для `task.append_journal`. Заморозки версии и публичного изменения контракта здесь нет. Отдельное предложение для совместного ревью `#35` по кандидату `#97` собрано ниже.

## Что проверяется сегодня

Открытый тест `fixture_wire_replay_expected_task_version` работает с временным тестовым буфером и временным файлом SQLCipher. Он проверяет отказ без записи для исходной golden-фикстуры без `expected_task_version`, запись через диспетчер `#83`, чтение квитанции после переоткрытия, повтор с новым RPC `id` без второго эффекта и `IdempotencyConflict` при `expected_task_version = 2`. Канонические байты сравниваются напрямую с сохранёнными в SQLCipher. Повторная сериализация одного типизированного `TaskJournalEntry` теряет неизвестное поле `expected_task_version` и меняет канон. Исходный конверт `IdempotentRpcRequest` восстанавливается из сохранённых сырых байтов, меняется только `id`. Затем `canonicalize_replay_request_payload` применяется к сырым `params` с нормализацией дефолтов `#97`.

При потере ответа сервер проверяет права перед выдачей квитанции `operation.get_receipt`. Слепого повтора неопределённой команды нет. Сегодняшняя проверка держит состояние только на время прогона. Будущий долгоживущий клиент обязан сохранить исходные `method`, `operation_key`, `params_schema_version` и полный `params` вместе с `expected_task_version` в защищённом состоянии инициатора до отправки.

Подтверждение outbox в `#102` остаётся только тестовой имитацией для проверки очистки. Отдельный доверенный расчёт из `#107` появится позже. Тогда достоверно подтверждённое исполнение после отзыва будет сверяться по исходному событию, попытке, операции и резерву и учитываться однократно, без восстановления полномочий и без выдачи результата. В `#102` передача, разрешение на действие после отзыва, доставка, расчёт и API из `#107` не внедряются, внутреннее подтверждение не отдаётся настоящему потребителю.

## Предложение для совместного ревью `#35` и `#97`

- Прежние `TaskJournalEntry` и `AppendJournalAck` остаются без изменений. Старый клиент и golden-фикстура не несут `expected_task_version`, и `rpc_replay_v1` не доказывает поддержку версии. Нужен отдельно согласованный DTO или явная возможность в согласовании метода с opt-in.
- Источник подтверждённого `task_version` для следующей операции `task.create`, append или разрешённого авторитетного чтения нужно обсудить отдельно. Вычислять его из `step_index` или `epoch` нельзя. В этой проверке доверенная начальная версия известна тестовому ядру. До согласования молчаливого понижения защиты нет.
- Повтор меняет только RPC `id`. Восстановление исходного конверта и сравнение канонических байтов с сохранёнными в SQLCipher дают ту же проверку без отдельного хэша. Изменение только `expected_task_version` под прежним ключом даёт `IdempotencyConflict`.
- В срезе `#102` ([atomic.rs](../../crates/guanxid/src/storage/atomic.rs)) `prepare_append_journal_frame` проверяет форму параметров через `validate_method_params_shape(RpcMethod::TaskAppendJournal, Some(params))` так же, как `task.create`, до канонизации и до любой записи в БД. Это закрывает оба пути — обычный (`AtomicProfile::submit_append_journal`) и защищённый (`append_journal_in_protected_tx`) — и отклоняет объектно-кодированный `actor_role`, не-объектный `verdict` и не-строковый `verdict.outcome`.
- Очистка `exec_cleanup_outbox` намеренно остаётся ограниченной `topic = 'task.journal.appended'`, `delivery_state = 'acked'` и `(owner_id, profile_id)`. Общая таблица `atomic_outbox` хранит события иных доменов (например `domain_trust.binding_changed` в `#103` и `domain_trust.dispatch_requested` в `#107`), у каждого из которых собственные правила авторизации, расчёта и хранения подтверждений. Поскольку `cleanup_confirmed_outbox` проверяет только право `task.append_journal`, расширять удаление без доказанной междоменной безопасности нельзя; квитанции `atomic_receipts` и их `canonical_payload` при уборке сохраняются без изменения схемы и побайтового сравнения ключей.
- Проверка чувствительных данных в журнале: `atomic_journal` хранит только 4 мета-колонки (`task_id`, `chain_seq`, `entry_id`, `step_index`), `atomic_outbox.payload_json` — только `task_id`, `entry_id`, `chain_seq`, `step_index`, `fencing_epoch`, а `atomic_receipts.result_json` для `task.append_journal` — только `AppendJournalAck` без `summary`/`artifacts`/`verdict`. Канонические байты сырых параметров находятся в зашифрованном SQLCipher-столбце `atomic_receipts.canonical_payload` (нужны для выявления `IdempotencyConflict`); сам `atomic.rs` не выполняет DLP-сканирование текста запроса, поэтому секреты и токены выдачи прав не должны попадать в `summary` или поля `TaskSpec`.
- В текущем дереве подключён только opt-in тестовый профиль `#109` ([local-profile.md](local-profile.md), `bootstrap v2/v3`); `#34`, заморозка `Contract v1.0` (`#35`) и интеграционные этапы `#33`–`#53` остаются отдельными. Тест не доказывает клиентское долговременное хранение, безопасность или производительность.

## Основание и воспроизведение

- [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)
- Кандидат `#97` — [contract-v1-spec.md](../architecture/contract-v1-spec.md)
- Тест `fixture_wire_replay_expected_task_version` в [tests.rs](../../crates/guanxid/src/storage/atomic/tests.rs)
- Команда — `cargo test -p guanxid storage::atomic::tests::fixture_wire_replay_expected_task_version -- --exact`
