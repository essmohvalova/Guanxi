# Локальный тестовый профиль `guanxid` (`#109`, opt-in `v1`/`v2`/`v3`)

- **Задача:** `#109 [S1 · P0]` (родитель `#32`).
- **Решения:** [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md).
- **Смежные материалы:** [OS, Tier-0 TCB и Cedar](../architecture/os-security-vault-governor.md), [заметки #80](cedar-policy-80-notes.md), [заметки #85](policy-decision-85-notes.md), [хранилище #79](storage-sqlcipher-build-and-memlock.md), [версия задачи при повторе #102](atomic-replay-version.md).
- **Область кода:** `crates/guanxid/src/local_profile.rs`, `crates/guanxid/src/local_profile/atomic_rpc.rs`, `crates/guanxid/src/local_profile/protected_rpc.rs`, минимальные дополнения в `crates/guanxid/src/storage/atomic.rs` и `crates/guanxid/src/storage/trust.rs`, процессные тесты `crates/guanxid/tests/local_profile.rs` и `crates/guanxid/tests/local_profile/*.rs`.

## Границы и доверие

Это **не production-режим** и не полная приёмка `#109` (в этой копии ещё нет стыка `#107` между `dispatch`, `finalgate` и `epochlink`). Доверенная граница — процесс-родитель, который создаёт два наследуемых канала и передаёт синтетический bootstrap. Из этого не следует production-идентичность пользователя: подтверждённый субъект — синтетический тестовый токен из bootstrap, а не доказательство личности.

Режим `bootstrap v1` (полностью изолирован, без изменений поведения):

1. открытие изолированного временного SQLCipher-профиля через `ProfileStorage` (`#79`);
2. локальную загрузку стандартной политики `#85` через `stage_and_validate` и `PolicyStore::publish` с sanity-check;
3. ограниченный NDJSON-вход через уже соединённый наследуемый локальный канал;
4. `system.health`, единственный положительный `policy.evaluate` для фиксированного синтетического `ActionEnvelope`, и авторизованный `system.shutdown` с явным `id`.

Режим `bootstrap v2` (строго **opt-in**, без изменения `crates/guanxi-contract`, `packages/contract-ts`, golden-фикстур, `rpc.rs`, CLI-флагов и `--mock` Gate 1):

- подключает `storage::atomic` (`#102`) к `--local-test-profile` для `task.create`, `task.append_journal`, `task.get_handoff` и `operation.get_receipt` на реальном SQLCipher, реальной однопоточной очереди `ProfileWriter` и реальной проверке Cedar;
- разделяет `operation_key` и RPC `request_id`, а также запрещает повторное использование одного ключа между `task.create` и `task.append_journal` (`IDEMPOTENCY_CONFLICT`);
- сверяет повторы по каноническим байтам сырых параметров (`canonicalize_replay_request_payload`), хранимым в зашифрованном SQLCipher `atomic_receipts.canonical_payload` (в `atomic_journal`, `atomic_receipts.result_json`, `atomic_outbox`, `HandoffEnvelope` и логах тело/сводка и секреты отсутствуют);
- сохраняет `expected_task_version` строго как внутреннее обязательное предусловие среза `#102` (не публичный DTO v0.9);
- создаёт задачи с `fencing_epoch = 1`, `object_version = 1`, `deliver_events = 0` (`0` записей Outbox без доставки, без списания бюджета);
- проверяет доверенный профиль, полномочия, `expected_task_version` и эпоху внутри SQLCipher `IMMEDIATE`-транзакции по затронутым строкам; `task.get_handoff` перепроверяет права без записи;
- отклоняет подмену профиля, владельца, эпохи, полномочий, `deliver_events`, `object_version` и секретных полей в top-level (`-32600`) и `params` (`-32602`), а также не делает тихого отката в `MockEngine`.

Вне границ `v1`/`v2` (и **не реализуется** без `#107`): реальный транспорт доставки и settlement (`#107`), `epochlink` для `#108`, внешняя сеть и реальные платежи, снятие `--mock` в UI/моделях (`#41`), новые сетевые слушатели и TCP. Доменные механизмы `#103`–`#106` и `#108` подключаются только в отдельном opt-in режиме `bootstrap v3` (см. ниже).

## CLI и каналы

`--local-test-profile` — строго одиночный Unix-флаг. Он несовместим с `--mock`, `--stdio`, `--socket`, `--tcp`, `--ready-file`, `--help`, `--version`, позиционными аргументами и повтором самого флага; на не-Unix платформах парсер безопасно отказывает, cross-OS сборка сохраняется. В этом режиме не создаётся `MockEngine`, не вызывается `prepare_transport`, не создаётся ready-file и никаких слушателей.

Наследуемые каналы:

- **stdin (fd 0):** анонимный pipe (`fstat` → `S_ISFIFO`), ровно один ограниченный bootstrap-кадр. Читается через безопасное дублирование дескриптора в `File` и отдельный поток с `recv_timeout`; глобальный `stdin().lock()` не удерживается на пути завершения. Ошибка пустого, оборванного, лишнего, слишком большого ввода или таймаут (2 с) ведут к отказу до готовности.
- **stdout (fd 1):** уже соединённый безымянный локальный `AF_UNIX`/`SOCK_STREAM` socketpair. Дескриптор дублируется через `stdout.as_fd().try_clone_to_owned()` и проверяется через `BorrowedFd` (`fstat` → `is_socket()`, `getsockopt(SOL_SOCKET, SO_TYPE) == SOCK_STREAM`) и `UnixStream::from(OwnedFd)` без повторного владения fd 1 и без `RawFd`/`getsockname`/`getpeername` `unsafe`. Безымянность обоих концов и семейство `AF_UNIX` проверяются переносимо для Darwin/macOS и Linux через `UnixStream::local_addr()` / `peer_addr()` и `SocketAddr::is_unnamed()` (включая отказ для именованных Unix-сокетов, Linux abstract-сокетов, `SOCK_DGRAM`, TCP и файлов).

Служебные сообщения (готовность и очищенные ошибки) пишутся только в `stderr`; в RPC-канал уходят только ответы JSON-RPC 2.0. Ключ и сырой bootstrap не логируются.

## Bootstrap-кадр

Формат: 2 байта длины payload (big-endian, `1..=128`), затем payload и обязательный EOF канала (любые лишние байты отклоняются):

| Смещение | Поле |
| --- | --- |
| `0..4` | magic `GXLP` |
| `4` | версия `1` (`bootstrap v1`) или `2` (opt-in `bootstrap v2`) |
| `5` | режим: `0` = `CreateNew`, `1` = `OpenExisting` |
| `6` | субъект: `0` = отсутствует, `1` = подтверждён |
| `7` | длина nonce (`8..=32`) |
| `8..40` | синтетический 32-байтный ключ SQLCipher (не все нули, zeroize) |
| `40..40+nonce_len` | nonce: только `[a-z0-9]`, без разделителей пути |
| далее | длина субъекта `0..=32`, затем субъект `[a-z0-9]` (`4..=32` при подтверждении) |
| только для версии `2` | `authority_flags` (1 байт: `0x01` enable, `0x02`/`0x04`/`0x08` отзыв `create`/`append`/`get_handoff`), `fault_target` (1 байт), `fault_code` (1 байт, только test-only opt-in) |

Ключ и профиль не принимаются из RPC, CLI, env или файла с ключом. Подтверждённый субъект и профиль связываются с соединением один раз из bootstrap и не могут быть подменены данными запроса. Внутренние хуки сбоев `LocalTestFault` (`pub(crate)`) не входят во внешний API, CLI или RPC и неактивны без явного `bootstrap v2`.

При `OpenExisting` в режиме `bootstrap v2` схема `storage::atomic` не мигрируется молча и отозванные полномочия не переоткрываются: неполная/отсутствующая схема и ошибки ключа/владельца/повреждения ведут к отказу до готовности.

## Изолированный профиль и политика

Путь не принимается целиком: из проверенного nonce выводятся фиксированные имя каталога `guanxi-local-test-profile-<nonce>` под канонической ОС-временной директорией и фиксированный файл `profile.db`, а также `ProfileId` `local-test-<nonce>`. Каталог создаётся эксклюзивно с `0700`, проверяются владелец, права, отсутствие симлинков и нахождение под ОС-временной директорией. `CreateNew` отказывает при существующем каталоге; `OpenExisting` разрешён только для ранее созданного этим путём профиля.

`ProfileStorage::open` используется с `ProfileResolver`, `StorageKey` и защитой `#79`; дополнительно проверяются целостность (`verify_integrity`) и метка тестового профиля `_guanxi_local_test_profile` внутри SQLCipher (значение `guanxi-local-test-profile-v1`, profile_id и nonce). Нет reset, удаления чужих файлов и fallback на mock/plaintext. Второй владелец, неверный или недоступный ключ, повреждение и ошибка политики дают явный отказ до готовности.

Стандартный 16-правильный Cedar-бандл `#85` поднимается локально: `standard_policy_bundle_candidate` → `stage_and_validate` → `PolicyStore::publish` (версия `local-test-policy-v1` в памяти процесса), затем sanity-check на реальном `DecisionPolicyEvaluator`/Cedar для фиксированного `ActionEnvelope` (`browser.input`, `L2`, `ZeroEgress`, `clean_user_intent`, правило `permit_browser_input_clean`). Готовность публикуется в `stderr` только после открытия профиля, проверки метки/целостности, политики и sanity-check; в JSON есть `mode: "local-test-profile"`, `mock_mode: false`, `policy_version`, `policy_generation`, `subject_confirmed`, `contract_version`, `pid` и предупреждение о тестовой границе доверия.

## Ограниченный RPC

- `system.health` — безопасный ответ `HealthResponse` (`mock_mode: false`), доступен и без подтверждённого субъекта.
- `system.version` — **только** при активном opt-in `bootstrap v2` (`FLAG_ATOMIC_ENABLE` и успешно запущенном `AtomicSession`): возвращает существующий `VersionCapabilitiesResponse` с `ports: []` (полные порты v0.9 вроде `task.acquire_lease` и `policy.mint_subgrant` здесь не включены) и `capabilities: ["rpc_replay_v1"]`, без секретов и данных профиля; дополнительные top-level поля (`-32600`), непустые/override `params` (`-32602`) и примитивные `params` (`-32600`) отклоняются, уведомления не получают ответ, явный `id: null` отвечает с `id: null`. На `bootstrap v1` и на `bootstrap v2` без `FLAG_ATOMIC_ENABLE` (replay не активен) `system.version` остаётся закрыт с `METHOD_NOT_FOUND` (`-32601`), и `rpc_replay_v1` не рекламируется. `--mock` не изменён и не рекламирует `capabilities`.
- `rpc_replay_v1` на тестовом `bootstrap v2` **не** обещает общедоступную совместимость `v1.0` с универсальным DTO `TaskJournalEntry`: `expected_task_version` остаётся обязательным внутренним предусловием тестового среза `#102` до совместного ревью в `#35`. Клиент обязан проверять `VersionCapabilitiesResponse::allows_idempotent_replay_send(method, client_opt_in)` с явным opt-in, не понижать защиту при ошибке/отсутствии метода и читать `operation.get_receipt` до повтора после неопределённого ответа.
- `policy.evaluate` — только один фиксированный корректный синтетический `ActionEnvelope`; запрос сверяется на точное равенство и проходит через реальный `DecisionPolicyEvaluator`/Cedar. Без подтверждённого субъекта или при любом изменении конверта — отказ `POLICY_DENIED`.
- `system.shutdown` — только запрос (не уведомление) при подтверждённом субъекте; без подтверждения (с `id` и без него) и для уведомления — ни остановки, ни эффекта. Валидные уведомления не получают ответ и не исполняются.
- Остальные методы, включая `capability.list`, `task.acquire_lease` и `vault.resolve_ref`, закрыты с `METHOD_NOT_FOUND` (`-32601`) до проверки формы `params` (после отказа по лишним top-level полям `-32600` и запрещённым override-ключам в `params` `-32602`); fallback в `MockEngine` отсутствует. На `bootstrap v1` и на `bootstrap v2` без `FLAG_ATOMIC_ENABLE` `operation.get_receipt` и unkeyed `task.create`/`task.append_journal` возвращают `METHOD_NOT_FOUND` (`-32601`), а запросы с top-level `operation_key`/`params_schema_version` отклоняются строгой проверкой лишних top-level полей с `INVALID_REQUEST` (`-32600`).
- Подмена профиля/полномочий через DTO отклоняется: любые дополнительные top-level поля (`-32600`), неизвестные поля `params`/`context` и запрещённые ключи `profile*`, `key`, `auth`, `subject`, `principal`, `owner` и т.п. (`-32602`). Отказ не завершает сеанс: последующий `system.health` и валидный запрос продолжают работать.
- NDJSON обрабатывается через `dispatch_frame_encoded`/`parse_json_unique`, с лимитом `MAX_FRAME_BYTES`, абсолютным дедлайном неполного кадра, тайм-аутами чтения/записи и санитизацией ошибок.

Владение профилем сохраняется до завершения сеанса; корректный `shutdown`/EOF закрывает `ProfileStorage` (или `AtomicProfile::shutdown_drain` в режиме `bootstrap v2`) и освобождает блокировку владельца для законного повторного `OpenExisting`.

## Процессные проверки

`crates/guanxid/tests/local_profile.rs` сохраняет без изменений все десять базовых сценариев `bootstrap v1`: `positive_policy_evaluate_shutdown_restart_and_isolated_profile`, `absent_subject_denies_policy_and_shutdown_while_session_continues`, `shutdown_requires_confirmed_request_with_explicit_id`, `rejects_profile_and_authority_override_in_top_level_and_params`, `rejects_unsupported_method_and_notification_without_mock_fallback`, `second_owner_denied_until_first_releases_profile`, `unavailable_wrong_key_and_corruption_fail_before_ready`, `invalid_bootstrap_inputs_fail_closed_without_ready`, `invalid_inherited_channels_fail_closed_without_ready`, `incompatible_cli_flags_fail_without_starting_local_profile`.

Модули `bootstrap v2`, подключённые из `tests/local_profile.rs`:

- `crates/guanxid/tests/local_profile/atomic_common.rs` — общие хелперы `bootstrap v2`, RPC и прямой инспекции SQLCipher (включая `inspect_budget_remaining`);
- `crates/guanxid/tests/local_profile/atomic_faults.rs` — рестарт с `task.create`/`task.append_journal`/`task.get_handoff`/`operation.get_receipt` и раздельными ключами (`op_key != request_id`), сбой после `COMMIT` до ответа, сбои и `disk full` до `COMMIT` с проверкой 0 частичных строк в SQLCipher, конфликты изменённого сырого поля и смены метода, TOCTOU (смена версии и отзыв права до `COMMIT`), реальная гонка двух потоков на одном ключе через `Barrier`, а также `stage2_negotiated_replay_client_receiver_restart_and_n_minus_1` (согласование `system.version` через `VersionCapabilitiesResponse`/`allows_idempotent_replay_send`, потеря ответа после `COMMIT`, рестарт, повторное согласование, чтение квитанции до повтора, внутреннее `expected_task_version`, проверка N−1 против `v1`, `bootstrap v2` без `FLAG_ATOMIC_ENABLE` и `--mock --stdio`, в том числе keyed `task.create` → `-32600`, unkeyed `task.create` → `-32601` и `0` таблиц `atomic_%` на `v1`/неактивном `v2`, отсутствие opt-in, отсутствующий субъект и 0 лишних эффектов);
- `crates/guanxid/tests/local_profile/atomic_negative.rs` — подмена `profile_id`/эпохи/полномочий в DTO с проверкой нетронутой БД B, отсутствующий субъект, чужой владелец, монотонный отзыв `create`/`append`/`get_handoff`, сбой Cedar с очищенной причиной в `stderr`, отсутствие отката в mock, проверки `system.version` на активном `bootstrap v2` (ответ, `null`/`{}`, `id: null`, уведомление, отказ по override/непустым/невалидным `params`) и отказ до готовности (второй владелец, неверный ключ, битая БД, v1→v2 без схемы, невалидный `bootstrap v2`), гигиена секретов/токенов в ответах, БД, Outbox и `stderr`.

Все дочерние процессы и каталоги убираются RAII-guard'ами с конечными тайм-аутами.

## Защищённая операция (`bootstrap v3`, opt-in)

Изолированный **opt-in** режим `bootstrap v3` (`crates/guanxid/src/local_profile/protected_rpc.rs`, тесты `crates/guanxid/tests/local_profile/protected_flow.rs`) сохраняет поведение `v1`, `v2`, `crates/guanxi-contract`, `rpc.rs`, CLI-флагов и `--mock`:

- **Кадр `bootstrap v3`:** длина payload до `160` байт (`v1`/`v2` сохраняют прежний лимит `128`), после субъекта передаются отдельный 32-байтный синтетический HMAC-ключ (`!= 0` и `!= sqlcipher_key`), флаги `0x01` (enable), `0x02` (отзыв binding), `0x04` (отзыв grant), `0x08` (отзыв `domain.send` в `PolicyStore`), `0x10` (отозванная сборка `#108`), `0x20` (устаревший независимый якорь свежести), код сбоя (`1` = аварийный выход `86` после SQLCipher `COMMIT` и `fsync` локального приёмника до ответа), `expected_restore_epoch` (`>= 1`), и независимый якорь `(anchor_binding_version, anchor_row_seq)`.
- **Минимальное согласие в `storage/trust.rs`:** добавлен строго закрытый `#[cfg(unix)] pub(crate) fn L4GrantConsent::for_local_test_profile`, требующий приватный по конструктору `LocalTestConsentProof` (фиксированные `local-test-*` профиль, `binding_id`, `origin`, `method`, `path_prefix`, `PersonalPii`, `OwnerLocalOnly`, `version = 1`).
- **Реальные домены:** `storage::trust` (`#103`), `storage::grants` (`#104`), `storage::budgets` (`#105`), `storage::finalgate::FinalAdmissionService` (`#106`), `storage::restore` (`#108`) с 7-компонентными каноническими артефактами в `<profile_dir>/restore-objects/<profile_id>` и фиксированным немаршрутизируемым origin `https://local-test.example` (`receiver.jsonl`, `0600`, `O_NOFOLLOW`).
- **Инварианты `OpenExisting` и разбора bootstrap:** перед `restore::boot_begin_tx` выполняется предпроверка через `restore::load_confirmed_tx`: если профиль уже в подтверждённом валидном состоянии `#108`, отказ из-за флагов отзыва при `subject = None`, несовпадения `expected_restore_epoch`, ошибки ключа/контекста или неверного `HMAC` откатывается до `boot_begin_tx` и не сжигает бюджет попыток загрузки; при `revoked_build`, `Protected`, повреждённых артефактах или неподтверждённой загрузке выполнение переходит в `boot_begin_tx` (отдельная транзакция), сохраняя переход `revoked_build` → `Protected` (`generation_epoch = 2`, `admission_open = 0`, `last_reason = "revoked_build"`). Открытие без субъекта (`subject = None`) при успехе публикует реальные `restore_generation_epoch`/`restore_mode` при `subject_confirmed: false`, `service: None`, `channel: None` и `evaluator: None`. В `parse_bootstrap` проверяется `payload.len() < expected_len` до среза субъекта (ошибка усечённого кадра вместо panic).
- **Проверки отказов в `protected_flow.rs`:** отзыв гранта (`profile`) и отзыв привязки (`s3rvb`) разведены по разным профилям; в процессе, выполнившем `submit_control_revoke_binding`, барьер `ControlRevocationBarrier` (`finalgate.rs`) возвращает `POLICY_DENIED` (`reason: "revoked"`), а после перезапуска со старым якорем `trust::verify_domain_binding_record` возвращает `POLICY_DENIED` (`reason: "hmac_or_binding_invalid"`). Фиксируются реальные версии записей, `post_commit_held: false`, `0` резервов и пустой приёмник.
- **Граница реализации без `#107`:** в этой копии нет стыка `storage::dispatch` с `finalgate` и `epochlink`, поэтому второй `DispatchGuard` и обходной settlement не добавлялись. Внутренний метод `local_test.protected.submit` возвращает `reservation_state: "possible_send"` и `settlement_status: "pending_dispatch_integration_107"`; повтор того же `operation_key` после сбоя и рестарта отклоняется с `FENCING_CONFLICT` (`already_marked_reconciliation_required`) и даёт `1` запись приёмника и `1` резерв (`spent = 0`, `1` запись `atomic_outbox` только от `#103` `domain_trust.binding_changed`). Новых замеров производительности или задержек в этом документе нет.
- **Остаётся до слияния `#107`:** подключение `DispatchGuard` к `finalgate`/`budgets`, `epochlink` для `#108`, сквозной перевод `possible_send` → `acked`/`settled` через `dispatch::settle_ack_tx` и проверка `1` Outbox-записи доставки на команду с доставкой (и `0` без доставки) в одном процессе.
