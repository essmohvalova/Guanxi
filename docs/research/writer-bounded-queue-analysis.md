# Ограниченная очередь записи `ProfileWriter`, справедливый планировщик и расчёт дефолтов (`#32` / `#100`)

- **Статус**. Локальная реализация и тест с SQLCipher. Сквозная интеграция с RPC и долговечным Outbox остаётся в #102, #107 и #109.
- **Область:** `crates/guanxid/src/storage/writer.rs`, реэкспорт в `crates/guanxid/src/storage/mod.rs`, тесты `crates/guanxid/tests/writer_queue.rs`.
- **Границы:** `crates/guanxi-contract`, 21 `RpcMethod`, CLI, `MockEngine`, `Cargo.toml`, `Cargo.lock`, `transport.rs` и `rpc.rs` не изменялись. Слой `ProfileWriter` — это очередь допуска **до** `COMMIT` в памяти, а не долговечный Outbox (`#102`/`#107`/`#109`).

Связанные документы:
- [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md) — единственный владелец файла SQLCipher, ограниченные очереди, честные исходы;
- [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md) — независимый путь закрытия допусков (`<50 мс`) и отзыв;
- [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md) — nearest-rank `p50`/`p95`/`p99`/`max`, раздельные знаменатели и отсечка;
- [sqlcipher-sqlite-vec.md](../external/sqlcipher-sqlite-vec.md) и [storage-sqlcipher-build-and-memlock.md](storage-sqlcipher-build-and-memlock.md) — контракт `#79`.

## 1. Путь от `transport.rs` / `rpc.rs` до `ProfileStorage::with_transaction`

Интеграция с живым диспетчером запланирована отдельно (`#109`). На текущем этапе (`#100`) зафиксирован и реализован внутренний шлюз хранения:

1. Транспорт ([transport.rs](../../crates/guanxid/src/transport.rs)) читает кадр не больше `MAX_FRAME_BYTES` (`1 MiB`), диспетчер ([rpc.rs](../../crates/guanxid/src/rpc.rs)) валидирует JSON и бюджет ответа.
2. Доверенный слой ядра формирует `WorkSpec` (`ProfileId` от резолвера, `SourceId::peer` или `SourceId::trusted_core`, `WorkClass`, `OperationKey`, опциональный `OrderingKey`, `CoalescePolicy`, `deadline`, `extra_buffer_bytes`).
3. **Проверка до копирования больших данных:** вызывающий вызывает `WriterHandle::try_reserve(spec, declared_payload_bytes)` (либо `reserve_wait`: ожидание учитывается по подтверждённому `SourceId` и пулу под `max_pending_waiters` и `WAITER_SLOT_BYTES`). До выделения/копирования payload проверяются: живость писателя, совпадение `ProfileId`, авторизация `Control`/`Settlement`, `AdmissionGate`, просрочка, `checked_add` (`payload + extra_buffer_bytes + ENTRY_OVERHEAD_BYTES`), лимиты команды (`payload + extra_buffer_bytes <= max_single_command_bytes`), профиля, пула, класса и `SourceId`. При отказе — 0 копий, 0 резервов, 0 эффектов, учёт в `PreAdmissionMetrics` (включая отдельный счётчик `waiter_timed_out`). Прямиком доступный permit (в `try_reserve` и в начальной проверке `reserve_wait`) не зависит от квоты ожидания. Если `reserve_wait` пришлось бы парковать отправителя с `extra_buffer_bytes > 0`, он отклоняется до парковки с `QueueError::InvalidWorkSpec` (счётчик `invalid_work_spec`): неучтённых выделенных буферов в ожидании нет, а без парковки `extra_buffer_bytes` по-прежнему входит в расчёт размера и лимит команды.
4. Получив `AdmissionPermit`, вызывающий копирует ограниченный буфер (`<= declared_payload_bytes`) и передаёт его вместе с `permit` в `submit_reserved`. Произвольный SQL или замыкания с неучтённым размером API не принимает.
5. `ProfileWriter::spawn` забирает `ProfileStorage` по значению в один поток-писатель. Каждое чтение и запись проходят исключительно через `ProfileStorage::with_transaction` (одно `Connection`, `locking_mode = EXCLUSIVE` до WAL, без обхода и без второго соединения).

## 2. Классы, резервы, справедливый выбор и зависимости

- **Непересекающиеся пулы:**
  - `Normal` (`DeliveryAssign`, `NewCommand`, `Background`) — общий лимит `256` команд / `8 MiB`, плюс подлимиты классов (`64`/`2 MiB`, `192`/`6 MiB`, `64`/`1 MiB`).
  - `SettlementReserve` (`Settlement`) — выделенный резерв `64` команды / `2 MiB` (не расходуется потоком `NewCommand`).
  - `ControlReserve` (`Control`) — выделенный резерв `16` команд / `256 KiB` (не расходуется `NewCommand` и не блокируется `max_sources` пиров).
- **Идентификация:** `SourceId::peer("core")` и `SourceId::trusted_core("core")` различаются в `Eq`/`Ord`/`Hash`. `Control` и `Settlement` принимают только `SourceId::trusted_core`.
- **Ожидание (`reserve_wait`):** учёт ведётся отдельно от `sources` и `max_sources` Normal по подтверждённому `SourceId` и пулу (`Normal`, `ControlReserve`, `SettlementReserve`); запись `SourceId` удаляется после освобождения её последнего ожидающего. При `M = max_pending_waiters`:
  - `M = 0` — парковка запрещена (`TooManyWaiters`), немедленный permit работает;
  - `M = 1` — один общий слот для совместимости малых конфигураций;
  - `M = 2` — 1 общий защищённый слот для `Control`/`Settlement`, потолок `Normal` — 1;
  - `M >= 3` — защищённый резерв `C = max(2, M / 8)`, делится на `Control = ceil(C / 2)` и `Settlement = floor(C / 2)`; потолок `Normal` — `M - C`. На один `SourceId`: `max(1, floor((M - C) / 2))` для `Normal` и `max(1, floor(M / 2))` всего. При `M = 64`: `C = 8` (`4` + `4`), `Normal <= 56`, на источник `Normal <= 28` (резерв `28` другим источникам), всего на источник `<= 32`. Обычный пир не может занять критичный резерв; `Control`/`Settlement` могут использовать свободный остаток, оставляя защищённый резерв другого доверенного пула. Все проверки выполняются до изменения счётчиков; освобождение ровно один раз (успех, timeout, `AdmissionClosed`/остановка, ошибки); байты ожидающих — `pending_waiters * WAITER_SLOT_BYTES`.
- **Порядок выбора:** `Control` проверяется перед каждым выбором (round-robin по `SourceId`). Далее цикл `CLASS_SCHEDULE = [Settlement, DeliveryAssign, Settlement, NewCommand, Background]` со строгим round-robin по `SourceId` внутри класса.
  - Верхние границы ожидания ходов (при пустом `Control` и полностью насыщенных остальных классах): `Settlement` — `<= 2` чужих хода (`<= 1` ход `NewCommand`), `DeliveryAssign` / `NewCommand` / `Background` — `<= 4` хода.
  - Внутри одного класса при `K` активных `SourceId` каждый источник обслуживается не реже одного раза за `K` ходов (для `2` пиров — не более `1` хода соседа).
- **FIFO зависимых операций (`OrderDomain`):** `Control`, `Settlement` и `Work` (`DeliveryAssign | NewCommand | Background`) имеют раздельные домены `order_queues[(domain, OrderingKey)]` с монотонным `enqueue_seq`. Зависимые операции в одном домене идут строго FIFO; поток `NewCommand` не может заблокировать `Control` или `Settlement` по общему `OrderingKey`. Отсутствие тупиков следует из строгой монотонности `enqueue_seq` (минимальный `enqueue_seq` в домене всегда стоит в голове своей `(class, source_id)` очереди).
- **Коалесинг:** `CoalescePolicy::ReplacePending` разрешён **только** для `WorkClass::Background` с `is_recoverable_background() == true` и без `ordering_key` (чтобы замена не нарушала FIFO зависимых операций). Подтверждённые и `in_flight` записи не вытесняются; при замене новый `permit` проверяется до удаления старого элемента (поэтому при 100%-ном заполнении `Background` новый запрос отклоняется до вытеснения), старый получает `CancelledBeforeStart(CoalescedSuperseded)`. В метриках `coalesced_replaced` учитывается отдельно и **не** входит в `cancelled_before_start`.

## 3. Политики просрочки, отключения, повторного стопа и неопределённости

| Событие | `DeliveryAssign` / `NewCommand` / `Background` | `Control` / `Settlement` |
| --- | --- | --- |
| `deadline` истёк до входа | `RejectedPreAdmission(DeadlineExpired)` | `RejectedPreAdmission(DeadlineExpired)` |
| `deadline` истёк в очереди | Отмена до старта (`DeadlineExpired`), замер ожидания/timeout/overrun попадает в метрики | Не вытесняются автоматически после приёма, чтобы не потерять стоп/отзыв/расчёт |
| `Drop` `SubmitHandle` в очереди | Немедленная отмена (`PeerDisconnected`), освобождение слота, байтов и пустой записи `SourceId` | Отсоединение ожидающего; операция остаётся в очереди до устойчивой фиксации |
| `wait_timeout` после старта (или для `Control`/`Settlement` в очереди) | `UncertainOutcome(TimeoutAfterDispatch)` | `UncertainOutcome(TimeoutAfterDispatch | WaitTimedOutControlStillQueued)` |
| Сбой `execute_tx` до `COMMIT` | `RolledBackBeforeCommit` | `RolledBackBeforeCommit`, `AdmissionGate` -> `ClosedPersistFailed` |
| Сбой внутри `COMMIT` (`callback_completed == true`) | `UncertainOutcome(FailedDuringCommit)` | `UncertainOutcome(FailedDuringCommit)`, `AdmissionGate` -> `ClosedPersistFailed` |
| Паника в потоке-писателе (`execute_tx` или `on_committed`) | `UncertainOutcome(WriterPanickedDuringExecution)`, остановка (`writer_alive = false`) и отмена очереди | То же + `AdmissionGate` -> `ClosedPersistFailed` (если шёл стоп и `COMMIT` ещё не подтверждён) |

- **Повторный стоп (`AdmissionGate`):** `close_admissions()` атомарно ставит `open = false` без ожидания писателя и будит `reserve_wait` (плюс ограничение шага ожидания `5 мс` против гонки пробуждения `Condvar`). Повторные вызовы монотонны и идемпотентны (не открывают шлюз и увеличивают `stop_requests`). Устаревший `control_stop_epoch` (`<= persisted_stop_epoch` или `< stop_epoch`) отвергается на `submit_reserved` без изменения состояния шлюза; запоздалый сбой уже вытесненной/зафиксированной эпохи не сбрасывает `open` и не искажает `phase`/`durably_persisted`. Флаг `durably_persisted` становится `true` **строго после** `Ok` из `ProfileStorage::with_transaction` (`COMMIT`) и не выдаётся при `ClosedPendingPersist` / `ClosedPersistFailed`. Повторное открытие `reopen_if_persisted` требует `SourceId::trusted_core` и совпадения уже зафиксированного `stop_epoch`.
- **Метрики (`QueueMetricsSnapshot`):** по каждому `WorkClass` публикуются `depth`, `in_flight`, `reserved_commands`, `bytes`, `oldest_wait_ns`, `max_gap_ns`, `sample_count`, `total_wait_observations`, точные nearest-rank `ceil(p * N)` (`p50`/`p95`/`p99`) через целочисленную арифметику и `wait_max_ns` (без отбрасывания выбросов), `timeouts`, `overruns` (`wait_ns >= threshold`), `overrun_ratio`, `response_lost`, `uncertain_outcomes`, `coalesced_replaced` (отдельно от `cancelled_before_start`). `PreAdmissionMetrics` считается отдельно (включая `waiter_timed_out`, чтобы сумма частных счётчиков совпадала с `total_rejected`). Полей для тел команд, ключей и секретов в структуре нет.

## 4. Аналитическое обоснование дефолтов (поток vs всплеск)

> Для сравнения ниже принята модельная длительность одной транзакции 3,505 мс из [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md). Измерения на Mac приведены отдельно в разделе 5.

Если на команду приходится одна транзакция, расчётная пропускная способность составляет 1 / 0,003505 ≈ 285,3 команды/с. При трёх транзакциях на команду и одной служебной транзакции в секунду получаем (285,3 − 1) / 3 ≈ 94,8 команды/с.

- **Равномерный поток** (`λ = 200 команд/с`, `ρ = λ / μ ≈ 0,70`, интервал `5 мс`): очередь остаётся в диапазоне `0..=1`, ожидание в очереди порядка `0..3,5 мс`, расход памяти `~1` команда.
- **Одновременный всплеск** той же средней интенсивности (`B = 200` команд в `t = 0` при `T_tx = 3,505 мс`):
  - При пустой очереди без ограничения входа последняя команда ждёт (B − 1) × 3,505 мс. Для 200 команд это 697,495 мс, для 143 команд 497,71 мс, для 144 команд 501,215 мс. Цель в этом примере составляет 500 мс ожидания.
  - С дефолтом `new_command_max_commands = 192`, `per_source_normal_max_commands = 32` и `per_source_normal_max_bytes = 512 KiB`: один агрессивный пир отсекается на `32` командах (`108,655 мс` / `~109 мс` ожидания), оставляя `160` слотов другим пирам (и не захватывая 100% ни одного обычного класса: `32 < 64 < 192` и `512 KiB < 1 MiB < 2 MiB < 6 MiB`; одиночные команды `> 512 KiB` до `max_single_command_bytes = 1 MiB` требуют явного `WriterConfig`); при пустой очереди без параллельного снятия задач из семи пакетов по `32` команды (`224` всего) проходят `192`, если они суммарно занимают не более `6 MiB` и каждый пакет укладывается в лимит источника, `32` получают явный отказ до приёма (`QueueFull`), а резервы `Settlement` (`64`/`2 MiB`) и `Control` (`16`/`256 KiB`) остаются нетронутыми.
- **Когда ограничивать вход:**
  1. Устойчивое приближение `λ` к `μ` (`ρ >= 0,8`) — снижать допуск на границе IPC/планировщика до накопления очереди.
  2. Для одиночного всплеска при пустой очереди используем (B − 1) × T_tx. В этом примере порог превышен при B ≥ 144. Накопленная работа, длительность реальной транзакции и конкуренция классов меняют этот порог.
  3. Суммарная расчётная ёмкость пулов составляет 8 МиБ + 2 МиБ + 256 КиБ = 10,25 МиБ. Учёт 512 байт на команду входит в лимиты пулов; отдельно учитываются 64 × 256 байт для ожидающих, итого 10,265625 МиБ по расчётной модели. В дефолтной политике ожидания из 64 слотов 8 защищены для `Control`/`Settlement` (`4` + `4`), `Normal` ограничен 56 слотами и 28 на источник. Квоты в байтах ожидания на источник отдельны от квот команд: у обычного пира по умолчанию до 512 КиБ на команды плюс максимум 28 × 256 = 7168 Б на ожидание. Общий лимит на один и тот же `SourceId` (по умолчанию `32 + 32 + 16 = 80` команд и `512 КиБ + 1 МиБ + 256 КиБ = 1,75 МиБ` суммарно) действует и для пары доверенных классов `Control` и `Settlement`. `ENTRY_OVERHEAD_BYTES` и `WAITER_SLOT_BYTES` — консервативные учётные единицы лимитов, а не измеренная жёсткая граница фиксированных накладных расходов или RSS: реальные аллокации, потоки и остальная память процесса могут отличаться.

## 5. Имена новых тестов и команды проверки

Интеграционные тесты в [writer_queue.rs](../../crates/guanxid/tests/writer_queue.rs) (реальная SQLCipher `ProfileStorage`):

1. `single_owner_writer_rejects_second_storage_open_and_foreign_profile_or_control`
2. `limits_exact_plus_one_oversize_overflow_waiters_and_pre_copy_check`
3. `two_peers_fairness_dependency_fifo_settlement_progress_and_control_priority`
4. `two_peers_round_robin_prevents_starvation_within_bounded_turns`
5. `cancel_before_start_vs_before_commit_timeout_disconnect_and_reconcile_by_key`
6. `background_coalescing_never_evicts_committed_or_inflight_and_rejects_non_background`
7. `admission_gate_fast_stop_disk_full_commit_fail_repeated_stop_and_restart`
8. `writer_panic_marks_faulted_returns_uncertain_and_drains_queued`
9. `stream_vs_burst_default_calibration_and_metrics_privacy` (поток: ожидание завершения каждой предыдущей команды и интервал не менее `12 мс` между отправками; пик: одновременная очередь через `StallGate` на отдельной служебной команде `Control` без засорения `NewCommand`; проверяются детерминированные границы глубины, учёта байтов, минимальной задержки пика из `service_delay` и фактически поставленных команд, сохранность метрик и приватность)
10. `on_committed_panic_and_persist_stop_panic_fail_closed`
11. `source_quota_too_many_sources_reserve_caps_and_large_wait_timeout`
12. `waiter_source_and_pool_quotas_protect_trusted_pools_and_release_exactly_once`
13. `submit_reserved_metadata_panic_releases_quota_and_single_control_slot`

Модульные тесты в [writer.rs](../../crates/guanxid/src/storage/writer.rs):

- `oldest_wait_uses_oldest_admitted_at_after_background_coalesce`
- `nearest_rank_uses_exact_ceil_and_handles_empty`
- `source_id_separates_peer_and_trusted_core_with_same_name`
- `writer_config_validates_defaults_and_catches_overflow`
- `waiter_policy_handles_zero_one_two_and_default_limits`
- `waiter_accounting_tracks_source_and_pool_and_removes_empty_entries`
- `admission_gate_repeated_stop_and_no_false_success_before_commit`
- `default_per_source_caps_leave_headroom_and_preserve_custom_contract`

Для проверки из корня репозитория через `agent-dev` используются команды

```text
cargo fmt --check
cargo clippy -p guanxid --all-targets -- -D warnings
cargo test -p guanxid --test writer_queue -- --nocapture
cargo test -p guanxid
bash .github/scripts/unit.sh
git diff --check main HEAD
```

### Ограничения реализации и проверки

На Mac с Apple M5 Pro, 24 ГиБ, macOS 27.2.1 arm64, rustc 1.100.1, код `08c47cf097bcea6fe35ee1c0c4f1629651847f59`, 23 декабря 2026 года выполнены `cargo test --locked -p guanxid --no-fail-fast -- --nocapture` и восемь повторов `cargo test --locked -p guanxid --test writer_queue` попеременно с 8 и 1 тестовыми потоками. Все 11 тестов очереди прошли во всех 9 прогонах. Clippy для guanxid с запретом предупреждений прошёл.

Эти замеры и указанный SHA относятся к 11 тестам, существовавшим на том коммите; регрессия ожидающих и её модульные проверки добавлены позднее и в эти замеры не входят.

В первом прогоне `stream_vs_burst_default_calibration_and_metrics_privacy` сравнил два временных профиля SQLCipher. В каждом 24 команды NewCommand, искусственная задержка обработки 3 мс, без вызова моделей. Время в таблице измерено до начала обслуживания. Начальная запись схемы относится к другому классу.

| Подача команд | Пик команд в учёте | p50, мс | p95, мс | p99 и максимум, мс |
| --- | ---: | ---: | ---: | ---: |
| Интервал 12 мс | 1 | 0,021584 | 0,033208 | 0,055292 |
| Без паузы между командами | 24 | 49,106375 | 98,611250 | 103,624333 |

Все команды подтверждены. При 24 наблюдениях p99 совпадает с максимумом. Эта короткая серия показывает влияние всплеска на ожидание. Для оценки устойчивой пропускной способности и накопления очереди нужны отдельные прогоны #113.

- `FailAtCommitDeferredFk` / `stop-fk` проверяют реальный отказ SQLCipher на этапе `COMMIT` через отложенный FK (`DEFERRABLE INITIALLY DEFERRED`); сценарий `DiskFull` моделируется возвратом `StorageError::Database { code: 13, .. }` из тестового обработчика до `COMMIT` (реальное заполнение диска/квоты ОС на CI не создаётся).
- Тестовые типы `#92` не линкуются и не импортируются.
- Подключение живого `transport.rs`/`rpc.rs` и долговечного Outbox относится к `#102`/`#107`/`#109`.


## 6. Повторная проверка #100 после ограничения ожидающих

23 декабря 2026 года на том же Mac, версия кода `24ef3a6217fd0af165a1e9ae8d4729abb3a4e848`. Весь `cargo test --locked -p guanxid` прошёл, 104 теста. Все 13 сценариев `writer_queue` прошли в основном прогоне и ещё восемь раз попеременно с 8 и 1 тестовыми потоками. Отдельно проверены освобождение места при панике чтения метаданных, возраст фоновой команды после объединения и пределы по источнику. Свежий независимый критик не нашёл P0/P1. К результатам этого прогона затем добавлена правка блокировки хранилища из #79.

Показатели p50, p95 и p99 относятся к последнему окну наблюдений. Максимум и доля превышений относятся ко всему времени работы писателя. Сравнение распределений между запусками требует одинаковых окон. Длительная нагрузка остаётся в #113.

### Уточнение теста `stream_vs_burst_default_calibration_and_metrics_privacy` (после падения PR #145)

На GitHub Linux в PR #145 исходный вариант теста упал с `burst p95 (76558200) must exceed stream p95 (109077325)`: фиксированный сон `12 мс` без ожидания завершения предыдущей команды не гарантирует отсутствие накопления при `synchronous = FULL`, а прямое сравнение двух независимых измерений времени не является детерминированным.

Исходная таблица замеров на Mac выше сохранена без переименования. В `crates/guanxid/tests/writer_queue.rs` (без изменения production-кода и SLA):
- для потока выполняется фактическое ожидание `Committed` каждой предыдущей команды с выдержкой не менее `12 мс` между отправками и проверкой нулевого остатка в `NewCommand` и профиле;
- для пика писатель удерживается через существующий `StallGate` на отдельной команде класса `Control` (`SourceId::trusted_core("burst-gate")`), поэтому все `24` команды `NewCommand` одновременно оказываются в очереди без засорения метрик целевого класса (`peak_total_commands = 25` с учётом служебной `Control`, глубина `NewCommand = 24`);
- вместо случайного порядка между `stream p95` и `burst p95` проверяются детерминированные нижние границы ожидания пика (nearest-rank `ceil(p * N) - 1` умножить на `service_delay = 3 мс`: `33 / 66 / 69 мс` для `p50 / p95 / p99` при `24` одновременно поставленных командах), `max_gap_ns >= service_delay`, монотонность процентилей внутри каждой серии, нулевые отказы до приёма, точное освобождение счётчиков и отсутствие тел команд/ключей/секретов в `Debug`-выводе метрик.

Повторить измерение можно командой `cargo test --locked -p guanxid --test writer_queue stream_vs_burst -- --nocapture`.
