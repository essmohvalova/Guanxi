# Доменная часть возврата сборки профиля (`#108` / `#87`)

Статус: реализованы первый доменный этап (`storage::restore`) и второй этап интеграции с
очередью `#102` (`storage::restore::service`: атомарный rollback с квитанцией, `restore_journal`,
`Outbox`, проверками прав/политики Cedar и воспроизводимым замером с очередью). Вне этой задачи
остаются барьер отправки `#107`, собранный режим `#109`, внешний `emergency_block`, UI Tauri,
подписанный аварийный экран и подписанный слой TUF/Keychain.

## Границы доверия и политики

- `TrustedChannel` передаёт аутентифицированные профиль и владельца из доверенного канала
  отдельно от параметров запроса. Владелец фиксируется при `init_tx` и сверяется при каждом
  вызове; чужой профиль отклоняется по `main._guanxi_storage_meta`, чужой владелец — до
  изменения состояния.
- `TrustedRecoveryAuthority` — текущий проверенный локальный индекс/решение, которое подаёт
  авторизованный слой доверия. Он закрепляет полный SHA-256 канонического конверта (включая
  идентификаторы, совместимость и все 7 частей состава), SHA-256 сборки, версию метаданных,
  отзывы сборок и запреты плагинов. Реализация TUF/Keychain и подписи здесь не заявляется.
- Доверенный источник обязан всегда передавать свежий индекс перед исполнением; один и тот же
  индекс не меняется задним числом. Версия индекса монотонна: при любом успешном принятии
  доверенного индекса (включая идемпотентный `prepare_tx`, успешный `load_confirmed_tx`,
  подтверждение и защитные сценарии `boot_begin_tx` с более новым индексом) в той же
  транзакции сохраняется максимальная версия; меньшая версия не записывается. Откат версии
  индекса отклоняется как `metadata_rollback`.
- В пределах одного экземпляра `TrustedRecoveryAuthority` отзыв digest сборки действует на все
  закреплённые им сборки (то есть глобален в рамках этой authority). Адаптер должен собирать и
  передавать authority с учётом профиля, чтобы отзывы и закрепления не смешивались между
  профилями.
- `PreparedBuild` передаёт точные байты 7 частей (`theme`, `layout`, `ui_components`,
  `features`, `plugins`, `dependency_versions`, `settings`). Байты каждой части обязаны
  совпадать с каноническим JSON соответствующего поля манифеста; произвольные пути из
  манифеста не принимаются (`deny_unknown_fields`, фиксированный тип частей).
- Объекты публикуются отдельно от SQL в `<trusted_root>/restore-objects/<profile_id>/<sha256>`
  без перезаписи: временный файл `0600` (`O_NOFOLLOW | O_CLOEXEC`) с проверкой `(dev, ino)` и
  `fsync`, затем на Apple (`renameatx_np` с `RENAME_EXCL`) и Linux (`renameat2` с
  `RENAME_NOREPLACE`) атомарное переименование без замены через проверенный `dirfd` каталога
  (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`) и синхронизация каталога — `nlink` остаётся `1`, окно
  краха `hard_link → remove_file` устранено, при ошибке системного вызова отката на `hard_link`
  нет (fail closed). На остальных Unix-платформах без этих API (и на Windows) сохраняется
  `hard_link` с no-clobber-семантикой и проверкой идентичности временного файла перед удалением
  (на Unix). При ошибке внешней SQL-транзакции файлы не откатываются и остаются неиспользуемыми
  неизменяемыми объектами; активная и последняя проверенная версии не меняются.
- Отказ при `nlink != 1` и отсутствие автоматической очистки hardlink:
  `guard::verify_private_unix_meta` строго отклоняет `nlink != 1` (`artifact_unsafe`) на Unix при
  любом чтении и публикации (`read_artifact`, `prepare_tx`, `switch_tx`, `boot_begin_tx`,
  `confirm_boot_tx`, `load_confirmed_tx`) без изменения или удаления ссылок. Автоматическая
  очистка чужих или предположительно собственных унаследованных hardlink (включая распознавание
  временных имён `.restore-tmp-*` и `try_recover_own_temp_hardlink`) полностью исключена, так как
  по имени нельзя доказать принадлежность ссылки. Ограничение fallback-платформ: на Unix без
  `renameatx_np`/`renameat2` прерывание между `hard_link` и удалением свежесозданного временного
  файла может оставить `nlink = 2`, из-за чего последующее чтение и подготовка этого объекта
  будут отклоняться до ручной/внешней очистки. На Windows сохраняется `hard_link` no-clobber
  fallback; прерывание до удаления временного файла может оставить лишний временный файл (без
  Unix-проверки `nlink`).
- Чтение отклоняет символические ссылки, hardlink/посторонние права (Unix), неверный размер,
  смену inode между `lstat` и открытием, нехватку и несовпадение SHA-256. Возвращается только
  собственное проверенное содержимое (`VerifiedGeneration`), без выдачи сырых путей. Нет
  сети, запуска плагинов/кода, восстановления защищённых данных или отката БД.
- Повторный старт процесса обязан вызвать `boot_begin_tx` до любого допуска. `check_epoch_tx`
  выполняет только fencing-проверку эпохи/поколения и закрытого допуска; он не заменяет
  обязательный `boot_begin_tx`/`confirm_boot_tx` и не проверяет доверенный индекс.

## Таблицы и API

В профильной БД создаются только таблицы с префиксом `restore_`: `restore_meta`,
`restore_boot`, `restore_build`, `restore_artifact`. Модуль не меняет
`_guanxi_storage_meta`, защитные и независимые таблицы, не начинает и не завершает
транзакции. Все публичные функции работают внутри внешней `&mut StorageTx<'_>`, возвращают
`Result<_, StorageError>` и при ошибке требуют отката внешним владельцем через `?`.

```rust
pub fn init_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    builtin_safe: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError>;

pub fn prepare_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    build: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<PreparedGeneration, StorageError>;

pub fn switch_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    request: &SwitchRequest,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError>;

pub fn state_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<RestoreState, StorageError>;

pub fn check_epoch_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    expected_generation_id: &str,
    expected_epoch: u64,
) -> Result<(), StorageError>;

pub fn load_confirmed_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<VerifiedGeneration, StorageError>;

pub fn boot_begin_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<BootDecision, StorageError>;

pub fn confirm_boot_tx(
    tx: &mut StorageTx<'_>,
    channel: &TrustedChannel,
    root: &Path,
    generation_id: &str,
    attempt_epoch: u64,
    attempt_sequence: u64,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError>;
```

`init_tx` создаёт схему и регистрирует `builtin_safe` с пустыми плагинами, `SafeMode`, эпохой
`1`, закрытым допуском. `prepare_tx` проверяет закреплённый конверт, происхождение, отзывы,
запреты плагинов, совместимость и байты 7 частей, публикует объекты и регистрирует сборку, не
меняя указатели `active`/`verified`. Повторная подготовка той же неизменяемой сборки
идемпотентна и также поднимает watermark версии индекса; конфликтующая запись отклоняется.

`switch_tx` выполняет полный CAS по владельцу, профилю, `expected_generation_id`,
`expected_epoch` и `target_generation_id`, проверяет целевую сборку и файлы, увеличивает
`generation_epoch` на 1 (включая `A → B → A`, с защитой от переполнения), сохраняет
`verified_generation_id` до подтверждённого старта и закрывает допуск. `check_epoch_tx`
отклоняет старую эпоху/поколение, закрытый допуск и защищённый режим; внешний
`emergency_block` вызывающая сторона сочетает отдельно, модуль его не сбрасывает.
`load_confirmed_tx` повторно проверяет активную сборку и при успехе сохраняет актуальный
watermark версии индекса в той же транзакции.

`boot_begin_tx` обязателен после каждого открытия процесса до любого `check_epoch_tx`: он
закрывает унаследованный допуск, сверяет файлы активной сборки, сохраняет устойчивый маркер
попытки до загрузки и возвращает проверенные байты либо переводит профиль в `SafeMode`
(`builtin_safe`, без плагинов) при повреждении/отзыве/недоступности, либо в `Protected` без
активации, если безопасная сборка сама не прошла проверку. Защитные переходы с более новым
индексом сохраняют максимальную версию индекса.

`confirm_boot_tx` принимает только подтверждение текущей попытки и поколения: обязательны
совпадающие `generation_id`, `attempt_epoch` и `attempt_sequence` из собственного решения
`boot_begin_tx`, поэтому запоздалое подтверждение предыдущего запуска той же generation/epoch
отклоняется и не открывает допуск новому запуску. Дополнительно `confirm_boot_tx` заново
выполняет `verify_stored_build` (целостность файлов, закрепления, отзывы и запреты) с
переданными `root` и `authority`: повреждение или отзыв между `boot_begin_tx` и
`confirm_boot_tx` не открывают допуск. Успех открывает допуск, фиксирует `verified` и повышает
watermark индекса. После трёх незавершённых попыток повторы останавливаются переходом в
безопасный/защищённый режим; `Protected` не выдаёт содержимое и не активирует сборку, эпоха
меняется один раз на переходе.

## Проверки

```bash
cargo test -p guanxid --test restore -- --list
cargo test -p guanxid --test restore
cargo test -p guanxid --test restore -- --nocapture
cargo test -p guanxid --test restore measure_prepared_switch_tx_and_full_path_with_durable_commit -- --nocapture
cargo clippy -p guanxid --tests -- -D warnings
cargo fmt --check
```

Интеграционный таргет `crates/guanxid/tests/restore.rs` использует только синтетические
данные, реальный SQLCipher, уникальные временные каталоги и дочерние процессы `current_exe`
без деструкторов (код завершения `77`). Он проверяет: содержимое всех 7 артефактов `A`, `B`
и возврата к `A`; монотонность эпохи и отказ старой эпохи; CAS двух команд и неизменность
второго профиля; отказы для чужого профиля/владельца, несовместимой, отозванной, повреждённой,
отсутствующей и подменённой ссылкой сборок; запрет плагинов и откат метаданных; отложенный
допуск и подтверждение попытки; отказ запоздалого подтверждения по старой `attempt_sequence`
с неизменным состоянием `Started`; повторную проверку повреждения и отзыва внутри
`confirm_boot_tx`; сохранение watermark новее после идемпотентного `prepare_tx`,
`load_confirmed_tx` и защитного `boot_begin_tx` с проверкой отказа stale authority после
повторного открытия; сохранность независимых таблиц (`emergency_block`, бюджеты, Outbox,
аудит); сбой записи с откатом транзакции; перезапуск с тем же SQLCipher-файлом и аварии
до/после коммита, после подготовки и при старте с проверкой верхней границы попыток.
Для проверки потери ответа используется простая тестовая таблица-свидетель в той же
транзакции; второй ledger не реализуется.

## Замер и что остаётся второй части

Тест замера печатает через `--nocapture` сырые `raw_ms` и `p50/p95/p99/max` отдельно для
времени `with_transaction` (включая устойчивый `COMMIT`) и полного пути до наблюдения
зафиксированного указателя. Внутри измеряемого окна после переключения проверяется
`admission_closed` (допуск закрыт самим переключением), а не fencing по эпохе. Отдельная
проверка вне окна измерения: после успешных `boot_begin_tx` + `confirm_boot_tx` с открытым
допуском подтверждается, что старая эпоха/поколение отклоняются именно `fencing_conflict`.
Параметры стенда: 2 подготовленные сборки, 7 частей, 1 прогрев, 20 измерений, строгая
проверка `max < 1 с` и счётчики превышений на каждый путь. Ошибки измерения прерывают прогон
(паника), таймаут как механизм отсутствует (`timeouts=none`), поэтому нулевые константы
`errors/timeouts` не выдаются. Этот доменный замер не включает очередь `#102`, ожидание
исполнителя и полный порог `#108` и не заявляется как полноценное измерение с очередью.
Числа появляются только в выводе реального запуска; в документе они не придумываются.

Вторая часть (`#102`/`#108` — выполнено в `storage::restore::service`):

- `RestoreProfile` и зарезервированный диспетчер `RestoreControlDispatcher` направляют откат
  поколения (`profile.restore.switch`) строго в очередь `ProfileWriter` по классу
  `WorkClass::Control` с доверенным `SourceId::trusted_core(...)` без обходных путей.
- В одной SQLCipher-транзакции выполняются проверка актуальной политики Cedar через
  `RestorePolicyGate` (`PolicyStore::active_snapshot_for_scope` и `is_request_revoked`, только
  чтение без отката Cedar) и `schema::load_state` (профиль, схема и владелец) **до**
  `atomic::begin_command` (что исключает оракул существования ключа, конфликта нагрузки и версии
  схемы при отозванной политике, отозванном `atomic_authority` или чужом владельце), затем
  `atomic::begin_command`, проверка `metadata_rollback`, повтор по квитанции либо
  `switch_tx_with_build`, запись `restore_journal` (append-only, `UNIQUE(operation_key)`,
  `UNIQUE(outbox_event_id)`, `UNIQUE(new_epoch)`), `atomic::plan_command_usage`,
  `atomic::write_command_receipt`, `atomic::plan_outbox_event`/`atomic::write_outbox_event`
  (`profile.generation.switched`, `not_sent`) и `atomic::commit_command_usage`. Непосредственно
  перед возвратом результата в обеих ветках (`Replay` и `Fresh`) повторно проверяются
  `verify_command_access` и `RestorePolicyGate::verify_policy` (при отказе на ветке `Fresh`
  транзакция откатывается целиком).
- Откат не откатывает `atomic_budget`, открытые резервы, отзывы `atomic_authority`, прежние
  `atomic_receipts`/`atomic_outbox`/`atomic_journal`, внешний `emergency_block` и `PolicyStore`.
  После свежего отката, повтора или неясного `COMMIT` допуск не открывается
  (`admission_open = false`): при `RollbackOutcome::Uncertain` диспетчер (и `run_simple` при любом
  `SubmitOutcome::UncertainOutcome`) закрывает `AdmissionGate` для новых допусков (`NewCommand` и
  др.), а `RestoreHandler` при `Ok` любой мутирующей команды (`Rollback`, `BootBegin`,
  `ConfirmBoot`) без `on_committed` (`FailedDuringCommit`) защёлкивает `uncertain_commit` и
  отклоняет `check_epoch`/`boot_begin`/`confirm_boot` до перезапуска/сверки с
  `boot_begin_tx`/`confirm_boot_tx`. При повторе перепроверяются текущие права и политика, а поле
  `epoch_still_current` отражает соответствие квитанции текущей эпохе.
- Для N−1 баз, созданных на первом этапе без `restore_journal`, таблица создаётся через
  `migrate_journal_tx` / при запуске `RestoreProfile::start`.
- Новые автотесты в `crates/guanxid/tests/restore/atomic_rollback.rs` и
  `crates/guanxid/tests/restore/queue_measure.rs` (подключены в `tests/restore.rs`; исходные 22
  теста не менялись; в `crates/guanxid/tests/restore/rejections.rs` оставлены 2 Unix-теста:
  проверка `nlink = 1` без оставшихся временных файлов и отказ при temp-именованной второй
  ссылке на теме зафиксированной сборки `A` при подготовке новой доверенной `B` с той же темой
  без удаления ссылки). Команда замера с очередью:

```bash
cargo test -p guanxid --test restore measure_queued_rollback_normal_and_concurrent_strict_lt_1s -- --nocapture
```

Замер использует монотонные часы `Instant` в обычном (0 фоновых потоков) и конкурентном (4
потока `Background`/`NewCommand` на том же `ProfileWriter`) режимах с таймаутом `1 с` и печатает
оба конца интервалов (`full`, `admission_wait`, `queue`, `total_wait_to_tx`, `handler`, `commit`,
`reply`), объём, запуски, `p50/p95/p99/max`, счётчики и долю превышений, `timeouts`, `uncertain`,
ошибки и снимок метрик `WorkClass::Control`; превышение `1 с` роняет тест. Результаты контрольной серии приведены ниже.

Что остаётся вне этого этапа: барьер отправки `#107`, собранный режим `#109`, внешний
`emergency_block` и канал `Stop`, запуск Tauri UI/плагинов, подписанный аварийный экран и
подписанный TUF/Keychain-слой.

## Измерение переключения в очереди #108

Ревизия `3761f19b540b1e05630afb1af2411f8f42f19366`, Apple M5 Pro, 24 ГиБ, macOS 27.2.1 arm64,
Rust 1.100.1, Cargo 1.100.1, тестовая сборка без `--release`. Внешние модели не задействованы.
Две подготовленные сборки, семь частей артефактов. Для повторения запустить пять раз из корня репозитория.

```bash
cargo test -p guanxid --locked --test restore measure_queued_rollback_normal_and_concurrent_strict_lt_1s -- --nocapture --test-threads=1
```

В каждом режиме один прогрев и 20 наблюдений за запуск. Для каждой колонки взята
порядковая статистика по 100 значениям в наносекундах из [пяти запусков](restore-queue-samples.json).
Для p50, p95 и p99 это 50-е, 95-е и 99-е значения по возрастанию.
Суффикс `_ms` в имени метрики соответствует выводу теста. Числа в поле `ns` указаны в наносекундах.

| Режим | Интервал | p50, мс | p95, мс | p99, мс | Максимум, мс |
|---|---|---:|---:|---:|---:|
| Обычный | полное время | 1,251584 | 1,589042 | 1,834375 | 1,984416 |
| Обычный | очередь | 0,008708 | 0,020292 | 0,022500 | 0,024834 |
| Обычный | транзакция с фиксацией | 1,236917 | 1,560875 | 1,790625 | 1,946333 |
| 4 потока | полное время | 1,274750 | 1,613292 | 1,763958 | 1,823041 |
| 4 потока | очередь | 0,041125 | 0,058292 | 0,102125 | 0,127584 |
| 4 потока | транзакция с фиксацией | 1,222125 | 1,531208 | 1,674500 | 1,717750 |

Полное время идёт от приёма команды до получения ответа после фиксации.
Очередь считается от резервирования места до начала транзакции.
Транзакция включает обработчик и фиксацию. Все три интервала измеряются монотонными часами.
В каждом режиме 0 из 100 полных интервалов достигли 1 с (0 %), без таймаутов,
неопределённых результатов и ошибок отката. При конкуренции завершилось 57 фоновых операций,
принято 0 новых команд, 60 команд отклонено по эпохе,
0 отказов по очереди.
Это короткое локальное испытание. В него не входят время запуска интерфейса,
доставка внешнему получателю и подтверждение остановки на других узлах.

## Стык `#108 ↔ #106` и `#108 ↔ #107` (`storage::restore::epoch_link`)

Внутренний `pub(crate)` модуль `crates/guanxid/src/storage/restore/epoch_link.rs` связывает
монотонную эпоху `#108` с финальным допуском `#106` и доставкой `#107` на одном `ProfileWriter`
и одной транзакции SQLCipher, без расширения публичного API `guanxid`, без правок
`guanxi-contract` и схемы RPC, без второго writer, без второго механизма отката и без кеширования
эпохи в памяти:

- `verify_admission_epoch_tx` — единое транзакционное чтение актуальной эпохи `#108` через
  `schema::load_state` и `check_epoch_tx`, подключённое одним вызовом в `finalgate::admit_in_tx`
  сразу после `verify_command_access`. Незапущенный профиль без таблиц `restore_*`, без ожидаемой
  эпохи и без следов истории (`_guanxi_dispatch_meta`/`dispatch_events` с `generation > 1`,
  `profile.restore.switch` в `atomic_authority`/`atomic_receipts`, `profile.generation.switched`
  в `atomic_outbox`) получает `Ok(None)`. Отсутствующая миграция при переданной ожидаемой эпохе,
  частичная схема, расхождение с `_guanxi_dispatch_meta.generation`, закрытый допуск и режим
  `Protected` отклоняются.
- `admit_with_epoch_in_tx` — `pub(crate)`-обёртка над `finalgate::admit_in_tx`, привязывающая
  финальный допуск `#106` к `ExpectedGeneration { generation_id, generation_epoch }`.
- `sync_dispatch_generation_if_present_tx` — синхронизирует `_guanxi_dispatch_meta.generation`
  через `dispatch::advance_generation_tx` в той же транзакции при `Rollback` и `BootBegin` в
  `RestoreHandler` (если таблицы `dispatch` созданы) и отклоняет частичную схему или ситуацию,
  когда поколение `dispatch` опережает эпоху `restore`.
- `advance_dispatch_generation_checked_tx` — вызывается из
  `RealDispatchService::advance_generation` и не позволяет опережать
  `restore_meta.generation_epoch` (или обходить частичную/удалённую схему `#108` с историей
  восстановления), сохраняя прежнее поведение на неинициализированных legacy-профилях без истории
  восстановления и низкоуровневый `dispatch::advance_generation_tx` для `sync_*` и негативных
  тестов. При успешном `AdvanceGeneration` обновляется `LeaseEpochBarrier` (`min_generation` и
  проверка поколения в `FinalFirstByteBarrier`), поэтому попытка старого поколения отклоняется до
  первого байта (`stale_generation`).
- `EpochCheckedDispatchGuard` — адаптер `DispatchGuard`, переиспользующий то же чтение эпохи и
  проверяющий `dispatch_events.generation == active_epoch` в `verify_attempt`,
  `mark_possible_send` и `check_coverage`; `new` требует инициализированную схему `restore_*`,
  а `new_for_dispatch` (используется в `RealDispatchService` поверх `RealDispatchGuard`) сохраняет
  совместимость только для полностью неинициализированных legacy-профилей без истории.
  Ветка повтора `RealDispatchGuard::verify_retry_in_tx` дополнительно вызывает
  `verify_admission_epoch_tx` по аналогии с `finalgate::admit_in_tx`. `confirm_usage` и
  `cancel_reservation` остаются делегированными, чтобы уже начатые доставки можно было рассчитать
  или сверить после отката и закрытого допуска.

В `crates/guanxid/src/storage/restore/epoch_link_tests.rs` собраны сквозные тесты на реальных
`storage::atomic`, `budgets`, `trust`, `grants`, `finalgate`, `dispatch`, `restore` и
`PolicyStore`/Cedar поверх одного SQLCipher `ProfileWriter`:
`abba_rejects_old_epoch_consent_preserves_revocation_block_and_cedar_across_reopen`
(включая выдачу действующего гранта до отзыва, отзыв на `PolicyStore` и в SQLCipher и раздельные
проверки обоих после переоткрытия),
`dispatch_blocks_old_epoch_preserves_unknown_reconcile_and_accounting_across_reopen`
(включая неначатое и неопределённое события, повторный `ACK`, сверку, учёт и раздельные проверки
отзыва на `PolicyStore` и в SQLCipher после переоткрытия),
`missing_or_partial_restore_migration_cannot_bypass_epoch_gate`,
`queued_rollback_lt_1s_halts_old_epoch_finalgate_and_dispatch` и
`real_dispatch_service_enforces_epoch_link_on_first_launch_and_retry` (прогон реальных
`RealDispatchService`/`RealDispatchGuard` через `EpochCheckedDispatchGuard::new_for_dispatch`
на первом запуске, `retry_wait`, `unknown`, несинхронизированном/синхронизированном закрытом
допуске `A(2)→B(3)`, `A(2)→B(3)→A(4)` и режиме `Protected`).

## Проверка после подключения доставки

В [протоколе #110](local-acceptance-32.md) приведён повторный замер на сборке
с проверкой эпохи при доставке и с локальным каналом #109.
[Исходные значения](restore-queue-32.json) относятся к переключению подготовленной сборки профиля
в очереди команд. Длительность самой проверки допуска перед первым байтом отдельно не измерялась.

Аварийная остановка через внешний канал, интерфейс Tauri, запуск плагинов
и подписанный аварийный экран остаются за пределами этого испытания.
