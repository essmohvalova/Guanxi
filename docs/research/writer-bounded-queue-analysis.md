# Ограниченная очередь записи `ProfileWriter`, справедливый планировщик и расчёт дефолтов (`#32` / `#100`)

- **Статус:** Код и интеграционные тесты реализованы; прогон на `macOS arm64` через `agent-dev` ожидается (в этой среде shell-команды не запускались, измеренные числа не приписываются).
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
3. **Проверка до копирования больших данных:** вызывающий вызывает `WriterHandle::try_reserve(spec, declared_payload_bytes)` (либо `reserve_wait` с учётом `max_pending_waiters` и `WAITER_SLOT_BYTES`). До выделения/копирования payload проверяются: живость писателя, совпадение `ProfileId`, авторизация `Control`/`Settlement`, `AdmissionGate`, просрочка, `checked_add` (`payload + extra_buffer_bytes + ENTRY_OVERHEAD_BYTES`), лимиты команды (`payload + extra_buffer_bytes <= max_single_command_bytes`), профиля, пула, класса и `SourceId`. При отказе — 0 копий, 0 резервов, 0 эффектов, учёт в `PreAdmissionMetrics` (включая отдельный счётчик `waiter_timed_out`).
4. Получив `AdmissionPermit`, вызывающий копирует ограниченный буфер (`<= declared_payload_bytes`) и передаёт его вместе с `permit` в `submit_reserved`. Произвольный SQL или замыкания с неучтённым размером API не принимает.
5. `ProfileWriter::spawn` забирает `ProfileStorage` по значению в один поток-писатель. Каждое чтение и запись проходят исключительно через `ProfileStorage::with_transaction` (одно `Connection`, `locking_mode = EXCLUSIVE` до WAL, без обхода и без второго соединения).

## 2. Классы, резервы, справедливый выбор и зависимости

- **Непересекающиеся пулы:**
  - `Normal` (`DeliveryAssign`, `NewCommand`, `Background`) — общий лимит `256` команд / `8 MiB`, плюс подлимиты классов (`64`/`2 MiB`, `192`/`6 MiB`, `64`/`1 MiB`).
  - `SettlementReserve` (`Settlement`) — выделенный резерв `64` команды / `2 MiB` (не расходуется потоком `NewCommand`).
  - `ControlReserve` (`Control`) — выделенный резерв `16` команд / `256 KiB` (не расходуется `NewCommand` и не блокируется `max_sources` пиров).
- **Идентификация:** `SourceId::peer("core")` и `SourceId::trusted_core("core")` различаются в `Eq`/`Ord`/`Hash`. `Control` и `Settlement` принимают только `SourceId::trusted_core`.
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

> Ниже приведена **аналитическая** оценка на базе модели [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md) (`T_tx ≈ 3,505 мс` на одну транзакцию). Это **не** измеренные данные `macOS arm64`; фактический прогон сравнения поток vs всплеск выполняет пользователь через тест `stream_vs_burst_default_calibration_and_metrics_privacy`.

При одной транзакции на команду предел пропускной способности одного писателя составляет `μ ≈ 1 / 0,003505 ≈ 285 команд/с` (для `3` транзакций на команду из модели `ADR-0007` — `~94,8 команд/с`):

- **Равномерный поток** (`λ = 200 команд/с`, `ρ = λ / μ ≈ 0,70`, интервал `5 мс`): очередь остаётся в диапазоне `0..=1`, ожидание в очереди порядка `0..3,5 мс`, расход памяти `~1` команда.
- **Одновременный всплеск** той же средней интенсивности (`B = 200` команд в `t = 0` при `T_tx = 3,505 мс`):
  - Без ограничения входа последняя команда ждёт `(B - 1) × T_tx ≈ 697 мс` — выше целевого SLA `500 мс` для `NewCommand` (`142` команды дают `≈ 494 мс`).
  - С дефолтом `new_command_max_commands = 192` и `per_source_normal_max_commands = 64`: один агрессивный пир отсекается на `64` командах (`~221 мс` ожидания), оставляя `128` слотов другим пирам; при всплеске от 4 пиров по `64` команды `192` принимаются (`<= 6 MiB`), `64` получают явный отказ до приёма (`QueueFull`), а резервы `Settlement` (`64`/`2 MiB`) и `Control` (`16`/`256 KiB`) остаются нетронутыми.
- **Когда ограничивать вход:**
  1. Устойчивое приближение `λ` к `μ` (`ρ >= 0,8`) — снижать допуск на границе IPC/планировщика до накопления очереди.
  2. Одиночный всплеск `B > μ × SLA_wait` (для `T_tx = 3,505 мс` и `SLA = 500 мс` — `B > 142`).
  3. Суммарный объём очереди приближается к байтовому потолку (`8 MiB + 2 MiB + 256 KiB + 64 × 256 B = 10,27 MiB`; `ENTRY_OVERHEAD_BYTES = 512 B` на команду входит внутрь лимитов пулов, а не добавляется сверх них).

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
9. `stream_vs_burst_default_calibration_and_metrics_privacy` (интервал потока `12 мс` при `3 мс` задержки и оценке `~3,5 мс` `COMMIT` SQLCipher `synchronous = FULL`, `ρ ≈ 0,54`)
10. `on_committed_panic_and_persist_stop_panic_fail_closed`
11. `source_quota_too_many_sources_reserve_caps_and_large_wait_timeout`

Модульные тесты в [writer.rs](../../crates/guanxid/src/storage/writer.rs):

- `nearest_rank_uses_exact_ceil_and_handles_empty`
- `source_id_separates_peer_and_trusted_core_with_same_name`
- `writer_config_validates_defaults_and_catches_overflow`
- `admission_gate_repeated_stop_and_no_false_success_before_commit`

Команды проверки для запуска пользователем из корня worktree через `/Users/yuzuru/.local/bin/agent-dev`:

```text
cargo fmt --check
cargo clippy -p guanxid --all-targets -- -D warnings
cargo test -p guanxid --test writer_queue -- --nocapture
cargo test -p guanxid
bash .github/scripts/unit.sh
git diff --check main HEAD
```

### Ограничения реализации и проверки

- Прогон тестов, clippy, `rustfmt` и `unit.sh` в текущей сессии не выполнялся (запрещён shell; ожидается запуск пользователем).
- `FailAtCommitDeferredFk` / `stop-fk` проверяют реальный отказ SQLCipher на этапе `COMMIT` через отложенный FK (`DEFERRABLE INITIALLY DEFERRED`); сценарий `DiskFull` моделируется возвратом `StorageError::Database { code: 13, .. }` из тестового обработчика до `COMMIT` (реальное заполнение диска/квоты ОС на CI не создаётся).
- Тестовые типы `#92` не линкуются и не импортируются.
- Подключение живого `transport.rs`/`rpc.rs` и долговечного Outbox относится к `#102`/`#107`/`#109`.
