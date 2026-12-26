# Проверка ограничений сборки SQLCipher и `sqlcipher_mlock` (`#32` / `#79`)

- **Дата:** `2026-12-23`
- **Ветка / база:** `9eabbbe2aa2dafc3f0244eabc3eac21b22c7cab5`
- **Область:** `store` (раунды исправления 1–5: `crates/guanxid/src/storage/`, `crates/guanxid/tests/storage_profile.rs`, `bench/storage_mlock_probe.c`, `.cargo/config.toml`, `docs/external/sqlcipher-sqlite-vec.md`, `docs/external/README.md`)
- **Статус проверок:** на `macOS arm64` (`2026-12-23`, раунд 4) прошли `7` тестов `storage_profile`, общий `cargo test -p guanxid --locked`, вывод `STORAGE_BUILD_INFO` и проба `bench/storage_mlock_probe.c` (`8` `start`, `7` дочерних, `6` `exit`, `2` `SIGKILL`, `0` `call`, нулевые счётчики; независимый положительный контроль `mlock`+`munlock` дал `2` `call`). `cargo clippy -p guanxid --all-targets --locked -- -D warnings` упал на `err_expect` в `crates/guanxid/src/storage/key.rs:480,484` — исправлено в раунде 5 (`.expect_err(..)`). Повторные локальные измерения приведены в §4. Для каждой другой ОС нужна отдельная проверка.

## 1. Факты, подтверждённые по `Cargo.lock` и исходникам зависимостей

- `Cargo.lock` присутствует в корне и фиксирует:
  - `rusqlite 0.44.0` (`libsqlite3-sys 0.41.0`)
  - `sqlcipher-src 421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2` (нативная зависимость `libsqlite3-sys 0.41.0`)
  - `sqlcipher-src 422.0.0+sqlcipher-4.22.0-sqlite-3.55.0-libtomcrypt-1.18.2` (только транзитивно через `sqlite-wasm-rs 0.7.1`, не для нативных платформ)
  - `openssl-src 400.1.0+4.1.0` (`openssl-sys 0.9.119`)
  - `zeroize 1.9.2`
- Изменения API `rusqlite 0.44.0`, учтённые в `storage/mod.rs`:
  1. `impl ToSql` использует `fn to_sql(&self, a: rusqlite::types::Assign<'_>) -> rusqlite::Result<()>` с делегированием `v.to_sql(a)`.
  2. `ffi_err.extended_code` является `NonZero<i32>`, используется `.get()`.
- По исходникам зависимостей:
  - `libsqlite3-sys/build.rs` (строки 378–389) поддерживает переменную окружения `LIBSQLITE3_FLAGS`.
  - `sqlcipher.c` (строки 111697–111725, 111875) для нативного `SQLCipher 4.21.0` требует `-DOMIT_MEMLOCK` для **исключения** пути `sqlcipher_mlock`.

## 2. Что исправлено в раундах 1–5

1. **Репозиторный [.cargo/config.toml](../../.cargo/config.toml):** задаёт `[env] LIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK", force = true }` намеренно, чтобы внешние переменные окружения не сбросили `-DOMIT_MEMLOCK`. **Граница:** Cargo ищет `.cargo/config.toml` только вверх от текущего каталога запуска, поэтому вызов `cargo --manifest-path` извне корня репозитория его не подхватит, а кэшированный `libsqlite3-sys` требует `cargo clean -p libsqlite3-sys`.
2. **Надёжный NDJSON-интерпозер [storage_mlock_probe.c](../../bench/storage_mlock_probe.c):**
   - Кэширует `GUANXI_MLOCK_LOG` в статическом буфере в `constructor` (без повторных вызовов `getenv`) и кэширует указатели `dlsym(RTLD_NEXT, ...)` на Linux.
   - Использует атомарный `O_APPEND` + `write()` (`O_CLOEXEC`, режим `0600`) и форматирование на стеке без `malloc`/`snprintf` (async-signal-safe).
   - Пишет события `"start"` (в `constructor`, с `pid` и `ppid`), немедленное `"call"` на каждый перехваченный вызов **до** обращения к реальной функции (счётчик не теряется при `SIGKILL`) и `"exit"` (в `destructor`).
   - Перехватывает `mlock`, `munlock`, `mlockall`, `munlockall`, а на Linux также `mlock2` и `mmap` с флагом `MAP_LOCKED` (не `mmap64`, не сырые syscalls и не Windows `VirtualLock`). На Linux при `dlsym(...) == NULL` выставляет `errno = ENOSYS` и возвращает `-1` (для рекурсивного `mmap` во время `dlsym` на 64-битном Linux предусмотрен `syscall(SYS_mmap, ...)`).
   - Сохраняет и восстанавливает `errno`; при слишком длинном `GUANXI_MLOCK_LOG` или ошибке `open()`/`write()` пишет диагностику в `STDERR_FILENO` и завершается с `_exit(98)`.
3. **Защита `storage/`:**
   - `allocator.rs`: `zeroing_realloc` с `n_byte < 0` возвращает `NULL` без освобождения исходного буфера (`n_byte == 0` зануляет и освобождает).
   - `guard.rs`: слоты in-process реестра резервируются до `acquire_os_lock` (с откатом при ошибке OS lock); `ensure_private_parent_dir` на Unix отклоняет симлинк-каталог и проверяет `uid == euid` и `(mode & 0o077) == 0` у ближайшего родительского каталога (возвращает `(dev, ino)`).
   - `key.rs`: `StorageKey::from_passphrase*` (и повторно `encode_for_sqlite3_key`) отклоняет пустые/полностью нулевые пароли (`EmptyKey`) и SQLCipher raw-key литералы (`x'<hex>'`/`X'<hex>'`, включая обрамлённые ASCII-пробелами и до первого `\0`) с `StorageError::InvalidKey`.
   - `mod.rs`: разделяет `preflight_target_identity` (только метаданные до `OwnerGuard::acquire`, без чтения содержимого и sidecar) и `preflight_target_after_lock` (сверка `(dev, ino)`, размер `>= 16`, заголовок и sidecar строго под блокировкой — устраняет гонку `OpenExisting` в окне `CreateNew`/`NewDbCleanupGuard`); проверяет `busy == 0`, `log >= 0`, `checkpointed >= log` у `PRAGMA wal_checkpoint(PASSIVE)`; требует полные 16 байт в `ensure_file_header_not_plaintext`; сверяет `parent_inode` и права `canon_parent` после `canonicalize` и `open_with_flags`; взводит `NewDbCleanupGuard` до `owner_guard.register_created_inode`; отклоняет любой `-journal` sidecar в `OpenExisting` до SQLite; проверяет `PRAGMA journal_mode == wal` до `SELECT count(*) FROM sqlite_schema;`; сохраняет `validate_cipher_memory_security` (`== 0`, без тихого сброса в `OFF`); расширяет `tx_authorizer` защитой от затенения `_guanxi_storage_meta` через `TEMP`-таблицы/представления/триггеры/индексы/виртуальные таблицы.
4. **Тесты [storage_profile.rs](../../crates/guanxid/tests/storage_profile.rs):**
   - Исправлен `wait_for_line`: пропускает служебные строки `libtest` до точного совпадения маркера готовности, немедленно завершается с ошибкой на `EOF`/ошибке чтения (без busy loop), сохраняет `HELPER_TIMEOUT` и дренирует остальной `stdout` через `std::io::copy(..., io::sink())` (совместимо с `--test-threads=1`).
   - Добавлен безопасный вывод `STORAGE_BUILD_INFO` под `--nocapture` (без ключей, путей и маркеров).
   - Расширены проверки `tx_authorizer` (`ATTACH`, `DETACH`, `PRAGMA`, `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`, `REINDEX`, `ANALYZE`, `load_extension`, `DELETE`/`UPDATE`/`INSERT`/`ALTER TABLE`/`DROP TABLE`, `CREATE TEMP TABLE`/`VIEW _guanxi_storage_meta`) с проверкой `SQLITE_AUTH` (`code: 23`) и неизменности `_guanxi_storage_meta`.
   - Фаза `CreateNew` в тесте синтетического маркера вынесена в отдельный дочерний процесс `create_with_marker` с изоляцией `TMPDIR`/`SQLITE_TMPDIR`/`TEMP`/`TMP`, проверкой stdout/stderr, пустого temp-каталога, отсутствия `-shm` и активного `-wal`.
   - Добавлены тесты `passphrase_open_reopen_and_raw_literal_rejection` и `open_existing_during_create_new_window_returns_already_owned` (детерминированная проверка через удержание `.gxlock` на 0-байтном файле + конкурентный цикл с `Barrier`).
5. **Синхронизация документации:** исправлена инвертированная формулировка про `OMIT_MEMLOCK` и обновлена [sqlcipher-sqlite-vec.md](../external/sqlcipher-sqlite-vec.md) под `Cargo.lock` (`4.21.0` для нативной сборки, `4.22.0` только в `sqlite-wasm-rs`).
6. **Точечные исправления раунда 4:**
   - `storage/mod.rs`: вынесен `set_db_config_bool`; для `OpenExisting` включается `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE = 1` до завершения всех проверок (сбрасывается в `0` только на успешном пути), чтобы отказ по метаданным/ключу не запускал чекпоинт и удаление `-wal`. В `tx_authorizer` для `SQLITE_ALTER_TABLE` запрещается схема `temp` (`arg1` и `db_name`), т.к. SQLite передаёт в `arg2` старое имя таблицы; добавлен unit-тест `tx_authorizer_blocks_load_extension_and_temp_alter_with_controls`.
   - `tests/storage_profile.rs`: исправлен `E0308` (`tmp.join(&format!(...))`); добавлен `scan_dir_for_marker` в `reopen_read_marker` при активном `-wal` до `close()`; в тесте отказов создаются `index_subject (val TEXT UNIQUE)` и `TEMP TABLE tmp_shadow`, проверяются `REINDEX sqlite_autoindex_index_subject_1;` и `ALTER TABLE [temp.]tmp_shadow RENAME TO _guanxi_storage_meta;` на `code: 23`, а `load_extension` проверяется на отказ без утечки сырого SQL (`Database { code: 1 | 23 }` либо `TransactionFailed("sqlite wrapper error")`); в `process_kill_before_and_after_commit_and_corrupted_copy_check` проверено сохранение файлов `db` и активного `-wal` байт-в-байт при `ProfileMismatch` и `IncompatibleSchema`.
7. **Исправления раунда 5:**
   - `crates/guanxid/src/storage/key.rs`: заменены `.err().expect(...)` на `.expect_err(...)` в тесте `passphrase_rejects_raw_key_literals_and_encodes_normal_values` (`StorageKey` редактирует `Debug` как `StorageKey([REDACTED])`), чтобы устранить падение `clippy::err_expect`.
   - Синхронизированы [docs/external/README.md](../external/README.md) (нативные версии SQLCipher/`rusqlite`/`openssl-src`/`zeroize` в строке SQLCipher), [sqlcipher-sqlite-vec.md](../external/sqlcipher-sqlite-vec.md) и настоящий отчёт по фактическим итогам раунда 4 (`2026-12-23`, `macOS arm64`).

## 3. Подтверждённые результаты раунда 4 (`2026-12-23`, `macOS arm64`)

- **Тесты:** `7` тестов `storage_profile` и общий `cargo test -p guanxid --locked` прошли.
- **Инструментальный замер `bench/storage_mlock_probe.c`:** изолированная динамическая библиотека счётчика подставлена **только** в `storage_profile` и независимый положительный контроль:
  - `storage_profile`: `8` уникальных `"event":"start"`, `7` дочерних процессов, `6` `"event":"exit"`, `2` `SIGKILL` (только `"start"`), **0** `"event":"call"` и нулевые значения всех счётчиков вызовов;
  - независимый положительный контроль (`mlock` и `munlock`): **`2` `"event":"call"`**.
- **Подтверждённые поля `STORAGE_BUILD_INFO`:**
  - `sqlcipher_version=4.21.0 community`
  - `sqlite_version=3.54.1`
  - `cipher_provider=openssl`
  - `actual_cipher_memory_security=0`
  - `omit_memlock_in_compile_options=false`
  - `zeroizing_allocator_installed=true`
  - `actual_locking_mode=exclusive`
  - `actual_journal_mode=wal`
  - `actual_temp_store=2`
  - `actual_synchronous=2`
  - `actual_cache_size=-1024`
  - `actual_wal_autocheckpoint=64`
- **Важно про `compile_options`:** значение `omit_memlock_in_compile_options=false` означает лишь отсутствие подстроки `OMIT_MEMLOCK` в `PRAGMA compile_options`. **`PRAGMA compile_options` не доказывает и не опровергает передачу флага `-DOMIT_MEMLOCK` при компиляции**; фактическое отсутствие вызовов блокировки памяти подтверждается только инструментальным интерпозером.

## 4. Повторная проверка и границы измерений

На macOS arm64 после пятого раунда, 23 декабря 2026 года, повторно прошли `cargo test -p guanxid --locked` и `cargo clippy -p guanxid --all-targets --locked -- -D warnings`. Проба заново зафиксировала 8 стартов, 7 дочерних процессов, 6 штатных завершений и 0 перехваченных вызовов. Контрольная программа выполнила 2 вызова. В тесте `storage_profile` прошли 7 из 7 сценариев.

Фактические значения при открытии профиля приведены ниже. В списке `PRAGMA compile_options` нет строки OMIT_MEMLOCK. Сам список не доказывает отсутствие вызовов. Для этого проверялись флаг сборки и счётчик вызовов.

~~~text
sqlcipher_version=4.21.0 community sqlite_version=3.54.1 cipher_provider=openssl
actual_cipher_memory_security=0 omit_memlock_in_compile_options=false zeroizing_allocator_installed=true
actual_locking_mode=exclusive
actual_journal_mode=wal
actual_temp_store=2
actual_synchronous=2
actual_cache_size=-1024
actual_wal_autocheckpoint=64
actual_page_size=4096
actual_foreign_keys=1
actual_trusted_schema=0 attached_limit=0 schema_version=2 mlock_measurement_status=unmeasured_in_process_use_bench_storage_mlock_probe
~~~

<details><summary>Все 54 значения PRAGMA compile_options</summary>

~~~text
ATOMIC_INTRINSICS=1
COMPILER=clang-21.0.0
DEFAULT_AUTOVACUUM
DEFAULT_CACHE_SIZE=-2000
DEFAULT_FILE_FORMAT=4
DEFAULT_FOREIGN_KEYS
DEFAULT_JOURNAL_SIZE_LIMIT=-1
DEFAULT_MMAP_SIZE=0
DEFAULT_PAGE_SIZE=4096
DEFAULT_PCACHE_INITSZ=20
DEFAULT_RECURSIVE_TRIGGERS
DEFAULT_SECTOR_SIZE=4096
DEFAULT_SYNCHRONOUS=2
DEFAULT_WAL_AUTOCHECKPOINT=1000
DEFAULT_WAL_SYNCHRONOUS=2
DEFAULT_WORKER_THREADS=0
DIRECT_OVERFLOW_READ
ENABLE_API_ARMOR
ENABLE_COLUMN_METADATA
ENABLE_DBSTAT_VTAB
ENABLE_FTS3
ENABLE_FTS3_PARENTHESIS
ENABLE_FTS5
ENABLE_LOAD_EXTENSION
ENABLE_RTREE
ENABLE_STAT4
EXTRA_INIT=sqlcipher_extra_init
EXTRA_SHUTDOWN=sqlcipher_extra_shutdown
HAS_CODEC
HAVE_ISNAN
MALLOC_SOFT_LIMIT=1024
MAX_ATTACHED=10
MAX_COLUMN=2000
MAX_COMPOUND_SELECT=500
MAX_DEFAULT_PAGE_SIZE=8192
MAX_EXPR_DEPTH=1000
MAX_FUNCTION_ARG=1000
MAX_LENGTH=1000000000
MAX_LIKE_PATTERN_LENGTH=50000
MAX_MMAP_SIZE=0x7fff0000
MAX_PAGE_COUNT=0xfffffffe
MAX_PAGE_SIZE=65536
MAX_SCHEMA=10000000
MAX_SQL_LENGTH=1000000000
MAX_TRIGGER_DEPTH=1000
MAX_VARIABLE_NUMBER=32766
MAX_VDBE_OP=250000000
MAX_WORKER_THREADS=8
MUTEX_PTHREADS
SOUNDEX
SYSTEM_MALLOC
TEMP_STORE=2
THREADSAFE=1
USE_URI
~~~

</details>

### Ограничения

1. **Внешние runner, CI и кросс-ОС (незакрыты):** подготовлена автоматизированная проверка [check_storage_probe.py](../../bench/check_storage_probe.py) и негативные тесты данных [test_storage_probe.py](../../bench/tests/test_storage_probe.py), подключённые в [.github/scripts/unit.sh](../../.github/scripts/unit.sh) (Linux/macOS; на прочих ОС печатается явный статус `UNVERIFIED` без зачёта успеха) и условным шагом `macos-latest` в [.github/workflows/ci.yml](../../.github/workflows/ci.yml) после `cargo check --workspace --all-targets`. На macOS arm64 26.12.2026 обёртка проверила SQLCipher 4.21.0 community и SQLite 3.54.1. При `RUST_TEST_THREADS=1` два дочерних процесса сначала не распознавали сигнал готовности из-за префикса libtest. После переноса сигналов на отдельные строки прошли все 7 тестов. У восьми процессов 0 вызовов блокировки, контроль показал 2 вызова. Все 21 тест валидатора прошли. Параметры сборки в CI выводятся в строке `STORAGE BUILD`, итог в `STORAGE PROBE PASSED`. Проверки Linux и macOS на GitHub учитываются по результатам соответствующих запусков. Для `windows-latest` в `S1` предусмотрена только сборка (`cargo check`); runtime-проверка, `VirtualLock` и DACL `.gxlock` вынесены в `#53`, измерения не проводились. Следующие этапы (`#33`, `#36`, финальная приёмка `#79`/`#32`) остаются открытыми.
2. **Пределы пробы и известные `P2`-ограничения:** интерпозер не покрывает `mmap64` и сырые syscalls; отсутствие маркера в БД/WAL/temp/логах не доказывает отсутствие следов во всей RAM/swap; `SIGKILL` не заменяет потерю питания; `map_sqlite_error` сводит не-`SqliteFailure` ошибки обёртки `rusqlite` к `TransactionFailed("sqlite wrapper error")` без кода (сырой SQL не утекает); `busy_timeout` не перечитывается в `StorageBuildInfo`; `StorageKey::from_raw_bytes([u8; 32])` принимает массив по значению (копия вызывающего вне `Zeroizing`); `create_tmp`/`helper_tmp` проверяются после выхода дочернего процесса.

## 5. Команды проверки (из корня репозитория на Mac через `agent-dev`)

1. Пересборка и базовые проверки:
   - `cargo clean -p libsqlite3-sys`
   - `cargo test -p guanxid -- --nocapture`
   - `cargo fmt --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `bash .github/scripts/unit.sh`
   - `git diff --check main HEAD`
2. Инструментальная проверка `mlock` на собранном тестовом бинарнике `storage_profile`:
   - Автоматизированный скрипт (stdlib Python >= 3.11, без новых зависимостей, без глобальных изменений окружения и без подмены продукта): `python3 bench/check_storage_probe.py` (при необходимости чистой пересборки `libsqlite3-sys` — флаг `--clean-libsqlite3-sys`). Скрипт проверяет `.cargo/config.toml` (`force = true`, токен `-DOMIT_MEMLOCK`, отсутствие `-UOMIT_MEMLOCK`, `-U OMIT_MEMLOCK`, `-DOMIT_MEMLOCK=...` и `-D OMIT_MEMLOCK=...`), нативную ветку `sqlcipher-src` в `Cargo.lock`, находит ровно один executable через `cargo test --locked -p guanxid --test storage_profile --no-run --message-format json` из корня репозитория (вместе с `build-script-executed` для `libsqlite3-sys` и проверкой существования `build_dir`; `invoked.timestamp` остаётся справочным полем отчёта, без `--clean-libsqlite3-sys` переиспользуется кэш `libsqlite3-sys`), компилирует [storage_mlock_probe.c](../../bench/storage_mlock_probe.c) во временном каталоге, прогоняет положительный C-контроль (ожидает перехват `mlock` и `munlock`, на Linux также `mmap(MAP_LOCKED)`; ложный ноль отклоняется) и только затем запускает `storage_profile --test-threads=1 --nocapture` (`7 passed; 0 failed; 0 ignored; 0 filtered out;`, строгое чтение ровно одной строки `STORAGE_BUILD_INFO` как отдельной или с точным префиксом `libtest` `test open_create_reopen_rejects_all_failure_modes_without_mutating_existing_db ... ` без произвольного префикса и без опоры на `PRAGMA compile_options` для `OMIT_MEMLOCK`, 8 уникальных `pid` с 6 `exit` и 2 `SIGKILL` только со `start`, `0` событий `call` и `0` по всем 6 счётчикам). Модульные и негативные тесты валидатора: `python3 -m unittest bench/tests/test_storage_probe.py -v` (также подхватываются шагом `4` в `unit.sh`). Фактические результаты запуска `check_storage_probe.py` и `test_storage_probe.py` в настоящий документ ещё не вносились — требуются прогоны на целевых ОС.
   - Ручной эквивалент на macOS:
     - `cc -dynamiclib -O2 -Wall -Wextra -o /tmp/libgx_mlock_probe.dylib bench/storage_mlock_probe.c`
     - `GUANXI_MLOCK_LOG=/tmp/mlock_mac.ndjson DYLD_INSERT_LIBRARIES=/tmp/libgx_mlock_probe.dylib <test-binary> --test-threads=1`
   - Критерий по NDJSON: 8 уникальных `pid` с `"event":"start"` (7 дочерних с `ppid` == родительский `pid`), `"event":"exit"` для 6 штатно завершившихся процессов (у 2 `crash_*` — только `"start"` после `SIGKILL`), **0** строк `"event":"call"` и `0` по всем счётчикам (`mlock_calls`, `munlock_calls`, `mlock2_calls`, `mlockall_calls`, `munlockall_calls`, `mmap_locked_calls`) в каждой строке.
3. Сверка `STORAGE_BUILD_INFO` (`sqlcipher_version`, `sqlite_version`, `cipher_provider`, `compile_options`, `actual_cipher_memory_security`).

## 6. Повторное открытие профиля при параллельном запуске процессов

23 декабря 2026 года, macOS 27.2.1 arm64, Apple M5 Pro, Rust 1.100.1, debug. Для каждого варианта заново запускался один и тот же тестовый бинарник `storage_profile`, по семь тестов на запуск. Сетевых обращений и моделей в тестах нет.

| Код | 8 тестовых потоков | 1 тестовый поток |
| --- | ---: | ---: |
| `35c4ad36f56bd1c491a7067182d51f830e738f5d` | 67 из 70 | 25 из 25 |
| `4864f16096053b42f79937b548b0a42ed75334bf` | 70 из 70 | 25 из 25 |

На исходной версии два раза вернулся `AlreadyOwned` при открытии после принудительной остановки процесса и один раз при проверке версии схемы. Дополнительная трассировка во временной копии локализовала отказ в `flock(LOCK_EX | LOCK_NB)`. На Unix дубликат дескриптора может удерживать блокировку после закрытия исходного. Сценарий подтверждён через `try_clone`. Происхождение каждой конкретной копии дескриптора в аварийных прогонах не установлено.

Процесс-владелец явно снимает блокировку перед освобождением записи реестра. Две регрессии в `guard.rs` проверяют живой дубликат и защиту от освобождения блокировки процессом с другим PID. Во второй проверке различие PID моделируется. Независимый ревьюер после исправления не нашёл P0/P1. Серия относится только к этому Mac.

Для воспроизведения запустить `cargo test --locked -p guanxid --test storage_profile --no-run --message-format json`, взять поле `executable` тестовой цели. Выполнить этот бинарник 70 раз с `--test-threads=8` и 25 раз с `--test-threads=1`, сохраняя каждый код завершения. Отдельно запустить `cargo test --locked -p guanxid --lib storage::guard` для проверок владения.
