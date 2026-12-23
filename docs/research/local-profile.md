# Локальный тестовый профиль `guanxid` (`#109`, часть 1)

- **Задача:** `#109 [S1 · P0]` (родитель `#32`), намеренно узкий срез части 1.
- **Решения:** [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md).
- **Смежные материалы:** [OS, Tier-0 TCB и Cedar](../architecture/os-security-vault-governor.md), [заметки #80](cedar-policy-80-notes.md), [заметки #85](policy-decision-85-notes.md), [хранилище #79](storage-sqlcipher-build-and-memlock.md).
- **Область кода:** `crates/guanxid/src/local_profile.rs`, минимальные подключения в `cli.rs`, `main.rs`, `lib.rs`, `rpc.rs`, процессные тесты `crates/guanxid/tests/local_profile.rs`.

## Границы и доверие

Это **не production-режим** и не окончательная приёмка `#109`. Доверенная граница — процесс-родитель, который создаёт два наследуемых канала и передаёт синтетический bootstrap. Из этого не следует production-идентичность пользователя: подтверждённый субъект — синтетический тестовый токен из bootstrap, а не доказательство личности.

Срез проверяет только:

1. открытие изолированного временного SQLCipher-профиля через `ProfileStorage` (`#79`);
2. локальную загрузку стандартной политики `#85` через `stage_and_validate` и `PolicyStore::publish` с sanity-check;
3. ограниченный NDJSON-вход через уже соединённый наследуемый локальный канал;
4. `system.health`, единственный положительный `policy.evaluate` для фиксированного синтетического `ActionEnvelope`, и авторизованный `system.shutdown` с явным `id`.

Отложено в части 2/3 и не реализуется здесь: операции, задачи `task.create`/`task.append_journal`/`task.get_handoff`, ключи операций, квитанции, commit/crash-восстановление (`#102`), полномочия и отзыв, Outbox, деньги и доставка, реальное восстановление bootstrap (`#103`–`#108`), снятие `--mock` в UI/моделях (`#41`), сетевые слушатели и TCP.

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
| `4` | версия `1` |
| `5` | режим: `0` = `CreateNew`, `1` = `OpenExisting` |
| `6` | субъект: `0` = отсутствует, `1` = подтверждён |
| `7` | длина nonce (`8..=32`) |
| `8..40` | синтетический 32-байтный ключ SQLCipher (не все нули, zeroize) |
| `40..40+nonce_len` | nonce: только `[a-z0-9]`, без разделителей пути |
| далее | длина субъекта `0..=32`, затем субъект `[a-z0-9]` (`4..=32` при подтверждении) |

Ключ и профиль не принимаются из RPC, CLI, env или файла с ключом. Подтверждённый субъект и профиль связываются с соединением один раз из bootstrap и не могут быть подменены данными запроса.

## Изолированный профиль и политика

Путь не принимается целиком: из проверенного nonce выводятся фиксированные имя каталога `guanxi-local-test-profile-<nonce>` под канонической ОС-временной директорией и фиксированный файл `profile.db`, а также `ProfileId` `local-test-<nonce>`. Каталог создаётся эксклюзивно с `0700`, проверяются владелец, права, отсутствие симлинков и нахождение под ОС-временной директорией. `CreateNew` отказывает при существующем каталоге; `OpenExisting` разрешён только для ранее созданного этим путём профиля.

`ProfileStorage::open` используется с `ProfileResolver`, `StorageKey` и защитой `#79`; дополнительно проверяются целостность (`verify_integrity`) и метка тестового профиля `_guanxi_local_test_profile` внутри SQLCipher (значение `guanxi-local-test-profile-v1`, profile_id и nonce). Нет reset, удаления чужих файлов и fallback на mock/plaintext. Второй владелец, неверный или недоступный ключ, повреждение и ошибка политики дают явный отказ до готовности.

Стандартный 16-правильный Cedar-бандл `#85` поднимается локально: `standard_policy_bundle_candidate` → `stage_and_validate` → `PolicyStore::publish` (версия `local-test-policy-v1` в памяти процесса), затем sanity-check на реальном `DecisionPolicyEvaluator`/Cedar для фиксированного `ActionEnvelope` (`browser.input`, `L2`, `ZeroEgress`, `clean_user_intent`, правило `permit_browser_input_clean`). Готовность публикуется в `stderr` только после открытия профиля, проверки метки/целостности, политики и sanity-check; в JSON есть `mode: "local-test-profile"`, `mock_mode: false`, `policy_version`, `policy_generation`, `subject_confirmed`, `contract_version`, `pid` и предупреждение о тестовой границе доверия.

## Ограниченный RPC

- `system.health` — безопасный ответ `HealthResponse` (`mock_mode: false`), доступен и без подтверждённого субъекта.
- `policy.evaluate` — только один фиксированный корректный синтетический `ActionEnvelope`; запрос сверяется на точное равенство и проходит через реальный `DecisionPolicyEvaluator`/Cedar. Без подтверждённого субъекта или при любом изменении конверта — отказ `POLICY_DENIED`.
- `system.shutdown` — только запрос (не уведомление) при подтверждённом субъекте; без подтверждения (с `id` и без него) и для уведомления — ни остановки, ни эффекта. Валидные уведомления не получают ответ и не исполняются.
- Остальные методы, включая `system.version`, закрыты (`METHOD_NOT_FOUND`); fallback в `MockEngine` отсутствует.
- Подмена профиля/полномочий через DTO отклоняется: любые дополнительные top-level поля (`-32600`), неизвестные поля `params`/`context` и запрещённые ключи `profile*`, `key`, `auth`, `subject`, `principal`, `owner` и т.п. (`-32602`). Отказ не завершает сеанс: последующий `system.health` и валидный запрос продолжают работать.
- NDJSON обрабатывается через `dispatch_frame_encoded`/`parse_json_unique`, с лимитом `MAX_FRAME_BYTES`, абсолютным дедлайном неполного кадра, тайм-аутами чтения/записи и санитизацией ошибок.

Владение профилем сохраняется до завершения сеанса; корректный `shutdown`/EOF закрывает `ProfileStorage` и освобождает блокировку владельца для законного повторного `OpenExisting`.

## Процессные проверки

`crates/guanxid/tests/local_profile.rs` запускает настоящий `CARGO_BIN_EXE_guanxid` с приватными временными синтетическими профилями, анонимным pipe и socketpair. Десять сценариев: `positive_policy_evaluate_shutdown_restart_and_isolated_profile`, `absent_subject_denies_policy_and_shutdown_while_session_continues`, `shutdown_requires_confirmed_request_with_explicit_id`, `rejects_profile_and_authority_override_in_top_level_and_params`, `rejects_unsupported_method_and_notification_without_mock_fallback`, `second_owner_denied_until_first_releases_profile`, `unavailable_wrong_key_and_corruption_fail_before_ready`, `invalid_bootstrap_inputs_fail_closed_without_ready`, `invalid_inherited_channels_fail_closed_without_ready`, `incompatible_cli_flags_fail_without_starting_local_profile`. Покрыты положительный `policy.evaluate` с проверкой DTO v0.9 и правила Cedar, готовность только после открытия/политики, законная остановка и restart, отсутствующий субъект, неавторизованный `system.shutdown` с id и без id, подмена профиля/ключа/auth в top-level и params, неподдержанные методы и уведомления без mock-fallback, второй владелец, недоступный/неверный ключ, повреждение, частичный/пустой/лишний/слишком большой bootstrap и тайм-аут, недопустимые каналы (файл, TCP, именованный Unix-сокет с серверного и клиентского концов, `UnixDatagram`), несовместимые флаги, отсутствие утечки ключа в stderr/профиль. Все дочерние процессы и каталоги убираются RAII-guard'ами с конечными тайм-аутами.

Сборку, `cargo test -p guanxid --tests` и ревью выполняет диспетчер; в этом срезе проверки не запускались.
