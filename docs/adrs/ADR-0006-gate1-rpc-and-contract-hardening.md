# ADR-0006: Инварианты обработки RPC, недоверенных данных и границ после аудита Gate 1

- **ID:** `ADR-0006`
- **Date:** `2026-12-22`
- **Status:** `Proposed`
- **Author:** `@MattoYuzuru`
- **Area:** `area:contract`
- **Related RFC / Issue:** [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), [ADR-0001](ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0002](ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0005](ADR-0005-evals-budget-and-gate1-freeze.md), [Лог аудита Gate 1](../research/gate1-deep-audit-review-log.md), PR `#65`

## Context

После закрытия инженерного периметра Gate 1 (`v0.9.0`, [ADR-0005](ADR-0005-evals-budget-and-gate1-freeze.md)) был проведён сквозной аудит безопасности, корректности, производительности и CI-харнесса всего монорепозитория ([лог аудита Gate 1](../research/gate1-deep-audit-review-log.md): 65 первичных находок, 4 декомпозиции монолитов, 16 раундов независимого критика и совместное ревью PR `#65`).

Аудит выявил системный класс проблем на границе подсистем (`guanxi-contract` ↔ `guanxid` ↔ `guanxi-orchestrator` ↔ `packages/contract-ts` ↔ `scripts/fitness_lib`): рассинхронизация валидаторов между сервером и клиентом, небезопасный разбор недоверенного JSON (дубли ключей, массивные DTO, map-enum), нарушение атомарности при переполнении `MAX_FRAME_BYTES`, преждевременное вытеснение/исчерпание TCP/UDS-соединений, квадратичные алгоритмы (`O(N^2)` HTML-сканер и `O(P × C)` проверка путей в `mint_subgrant`), неполная каноничность Punycode/IDNA и утечки сырых данных в сообщения об ошибках и `Debug`-логи.

Настоящий ADR фиксирует долгосрочные инженерные инварианты, принятые по итогам харденинга, и остаётся в статусе `Proposed` до завершения совместного ревью (`needs:joint-review`, `@essmohvalova` ↔ `@MattoYuzuru`).

## Decision

1. **Трёхуровневая ответственность за валидацию DTO (`guanxi-contract` / `guanxid` / `guanxi-orchestrator`):**
   - **Уровень 1 (JSON / Wire Shape):** `guanxi_contract::parse_json_unique` + `guanxi_contract::rpc::wire_shape` (`validate_method_params_shape`, `validate_method_result_shape`).
   - **Уровень 2 (Serde):** строгая десериализация типов контракта с сохранением аддитивных `N-1` полей.
   - **Уровень 3 (Domain `validate()`):** семантические инварианты реализуются однократно в `crates/guanxi-contract` и обязательны к вызову как на сервере (`guanxid`), так и в типизированных методах `GuanxidRpcClient`: `MemoryEntry::validate()`, `ResourceSnapshot::validate()`, `AgUiEnvelope::validate()`, `HandoffEnvelope::validate()` (в `get_handoff()`), `CapabilityManifest::validate()` (в `list_capabilities()`), плюс проверка корреляционных ID, `limit`, карантина `T2_PROPOSED` и аттенуации `mint_subgrant`.
   - `GuanxidRpcClient::call_raw` намеренно остаётся без уровней 1–3 для негативных протокольных тестов (`ADR-0005`). Единая унификация через общий trait `Validate` / матрицу DTO вынесена в отдельную задачу после Gate 1.

2. **Запрет дублирующихся ключей JSON и проверка формы DTO:**
   - Входной и выходной JSON на границе NDJSON-транспорта разбирается через `guanxi_contract::parse_json_unique` (`UniqueJsonValue`, отклоняющий дубликаты ключей на любой глубине с сохранением 128-уровневого лимита `serde_json`).
   - Конверты `RpcRequest`, `RpcResponse`, `RpcSuccessResponse`, `RpcErrorResponse`, `RpcErrorObject` и `StructuredPanelNode` используют map-only `Deserialize` без дублей.
   - `wire_shape` итеративно (`O(1)` стек) отклоняет позиционные массивы для структур и map-кодированные unit-enum (`{"allow": null}`), сохраняя неизвестные поля `N-1`.

3. **Предкоммитная гарантия размера ответа (`MAX_FRAME_BYTES = 1 MiB`):**
   - Диспетчер `crates/guanxid/src/rpc.rs` вычисляет точный оставшийся бюджет сериализуемого `"result"` (`ok_result_byte_budget(resp_id)`) с учётом фактического сериализованного `RpcId` (включая длинные и JSON-экранированные строковые ID), JSON-RPC обёртки и `\n` через zero-alloc `CountWriter`.
   - Все мутирующие методы `MockEngine` (`memory.confirm_t2`, `memory.put`, `task.create`, `task.append_journal`, `task.acquire_lease`, `policy.mint_subgrant`, `policy.evaluate` L4, `vault.resolve_ref`, `governor.pause_all`, `governor.resume`, `mesh.revoke_peer`, `system.shutdown`) проверяют вместимость ответа **строго до мутации состояния** через внутренние `*_with_budget` методы (без изменения публичных порт-трейтов контракта).
   - Дополнительно для `memory.put`/`memory.confirm_t2` и всех 6 продюсеров AG-UI (`prepare_checked_agui_event`) сохраняется резерв читаемости будущими запросами под `u64::MAX` и худший случай JSON-экранированного `confirmed_by` (`512` байт). Для `mesh.revoke_peer` при нехватке места под сырой `peer_endpoint_id` выполняется детерминированный fallback на ограниченный SHA-256 `display_id`.
   - **Семантика метрик задержки (`elapsed_ms`, `gate_latency_ms`):** предкоммитная проверка для `PeerRevokeAck` (`mesh.revoke_peer`), `PauseAck` (`governor.pause_all`) и `ResumeAck` (`governor.resume`) резервирует максимальную сериализованную ширину числового поля (`MAX_SAFE_JS_INT`), а фактическое значение `elapsed_ms` / `gate_latency_ms` / `resumed_at_ms` вычисляется **строго после** завершения мутации состояния (отзыв пира, хеширование длинного ID, установка `governor_paused = true`, парковка задач и запись AG-UI событий), сохраняя одновременно точность измерения SLA (`< 500 мс` / `< 50 мс`) и невозможность превысить `result_budget`.

4. **Управление лимитами и жизненным циклом RPC-соединений (`crates/guanxid/src/transport.rs`):**
   - Accept-цикл (`run_accept_loop_with_tracker`) вызывает `listener.accept_split()` **до** захвата permit из `Semaphore(max_connections)`, чтобы само достижение лимита без нового ожидающего клиента никогда не вытесняло активное или idle-соединение (в частности при `max_connections = 1`).
   - В каждый момент в accept-loop ожидает не более одного принятого сокета (ограниченный ресурсный бюджет), который немедленно закрывается при `shutdown`.
   - При исчерпании слотов и наличии ожидающего нового подключения `IdleConnTracker` вытесняет старейшее 0-байтное Stage-1 idle-соединение, при этом готовые данные в буфере/сокете всегда побеждают сигнал вытеснения; `idle_connection_timeout` (`120 с`) остаётся строго больше `mid_frame_timeout` (`10 с`).

5. **Монотонное ограничение прав при делегировании (`crates/guanxi-contract/src/policy.rs`):**
   - `mint_subgrant` обеспечивает строгую монотонную аттенуацию (`max_trust`, JS-безопасный `budget`, `expires_at_ms` и `allowed_paths`), запрещает самоделегацию (`grant_id == parent_grant_id`), симметрично валидирует пути родителя и запроса и выполняется в `guanxid` **до** проверки коллизии `grants.contains_key` (исключая оракул существования `"root"`).
   - Проверка вложенности путей централизована в `guanxi_contract::policy::allowed_paths_are_attenuated()` поверх приватного итеративного arena-backed сегментного trie (`AllowedPathTrie`, `O(total_bytes)` по времени и `O(1)` по стеку) и используется совместно сервером (`mint_subgrant`) и клиентом (`GuanxidRpcClient::mint_subgrant`). Пустой `parent.allowed_paths` разрешает строго пустой `child.allowed_paths`.

6. **Переиспользование общих валидаторов контракта:**
   - Валидация безопасности `StructuredPanel`, `BANK_CARD_DENY`, `wire_shape`, `parse_json_unique`, `is_canonical_https_origin` и `allowed_paths_are_attenuated` живёт исключительно в `crates/guanxi-contract`. Клиентский дубликат HTML-precheck (289 LOC) и клиентская копия `AllowedPathTrie` удалены из `crates/guanxi-orchestrator`.

7. **Канонизация доверенных HTTPS-назначений (`crates/guanxi-contract/src/vault_ipc/{origin,idna_tables,idna_tables_data}.rs`):**
   - `is_canonical_https_origin` в Gate 1 реализует детерминированное pure-`std` подмножество IDNA на базе Unicode 16.0.0: строгая схема `https://`, запрет `:443`/IP-литералов/спец-TLD RFC 6761/6762/8375 (с сохранением `.example`/`.example.com`), точное декодирование RFC 3492, правила дефисов RFC 5891 §4.2.3.1 (`-` на краях и `--` в поз. 3–4 до и после декодирования), запрет ведущих комбинируемых символов RFC 5891 §4.2.3.2 (вся категория `M`: `Mn`/`Mc`/`Me`), точная проверка UAX #15 NFC (включая исключения, каноническое упорядочивание, первичные композиты и алгоритмический Hangul), запрет Unicode `Lu` (`ch.is_uppercase()`, включая математические омоглифы `U+1D400`/`U+2102`) и не-тождественного `ch.to_lowercase()`, разделителей меток (`.`, `U+3002`, `U+FF0E`, `U+FF61`), `170/170 Cf`, PUA и невидимых символов.
   - **Воспроизводимость и разделение данных/логики (`0 drift`):** статические таблицы Unicode 16.0.0 вынесены в автогенерируемый файл `idna_tables_data.rs` отдельно от ручных алгоритмов UAX #15 в `idna_tables.rs` и воспроизводятся генератором `scripts/generate_idna_tables.py` (`python3 scripts/generate_idna_tables.py --check` / `--write`; требует Python 3.14+ с `unicodedata.unidata_version == "16.0.0"`, проверяется в `scripts/tests/test_generate_idna_tables.py`).
   - **Явно задокументированные ограничения Gate 1:** полные таблицы `DISALLOWED`/`UNASSIGNED` RFC 5892 и полный Unicode `CaseFolding` (включая строчные Cherokee `U+13F8..=U+13FD` / `U+AB70..=U+ABBF` и совместимые замены вроде `U+017F`/`U+00B5`; заглавные Cherokee `U+13A0..=U+13F5` уже отклоняются через `is_uppercase()`), правило Bidi RFC 5893, контекстные правила `CONTEXTO` (при этом `ZWJ`/`ZWNJ` уже безусловно заблокированы как `Cf`) и Public Suffix List (PSL) не входят в pure-`std` подмножество и подлежат отдельной оценке (`idna`/PSL) в S1 (`#32`/`#33`/`#35`).
   - Паритет Rust ↔ Node.js закреплён общим набором `fixtures/idna_origin_parity.json` (проверяется в `golden_fixtures.rs` и `packages/contract-ts/test/idna_parity.mjs`).

8. **Ограничения вычислительной сложности и потребления ресурсов:**
   - 6-битный `O(N)` HTML-автомат (`<= 5N` шагов) + бинарный поиск по 118 `KNOWN_HANDLERS` (`agui/sanitizer.rs`).
   - Потоковый zero-alloc `BANK_CARD_DENY` на стековых буферах (`vault_ipc/bank_card.rs`) с лимитом `MAX_CVV_ZW_SKIP = 8`.
   - Ограничение преаллокации `Card.children` до `MAX_PANEL_NODES = 512` (`agui/panel_parser.rs`) при сохранении десериализации `513`/`depth=60` для `validate()`.
   - Однопроходные `CountWriter`/`BoundedVecWriter`/`BoundedWriter`, `partition_point` + кэш байтов AG-UI, явные лимиты `MockState` (`64 MiB` задач/памяти, `16 MiB` AG-UI, SHA-256 хеширование длинных `revoked_peers`, `MAX_PENDING_CANONICALIZE = 8`).
   - Линейный `O(N)` парсер CommonMark-ссылок и бэктиков (`scripts/fitness_lib/markdown_links.py`, `checks.py`) и разрешение вложенных `mod` по Rust Reference (`scripts/fitness_lib/crate_boundaries.py`).

9. **Исключение чувствительных данных из ошибок и логов:**
   - Константа `REDACTED_DEBUG = "<redacted>"` и ручные `Debug`/`Display` на `MemoryEntry`, `RpcErrorObject`, `PortError`, `PolicyRequestContext`, `PolicyError`, `OtelRecordError`, `RpcValidationError`, `UnknownRpcMethodError`, `PanelValidationError`, `CapabilityInvocation`/`CapabilityInvocationResult`.
   - Санитизация источников ошибок в `guanxid` (`sanitize_serde_error`, статические коды/тексты, `format_bounded_untrusted`, проверка `contains_bank_card_input` в `safe_approval_reason`).

## Rejected Alternatives

- **Сохранение клиентского HTML-precheck (`1_048_576` шагов) вместо починки `agui/sanitizer.rs`:** отклонено — оставляло сервер `guanxid` и UI уязвимыми к `O(N^2)` ReDoS и давало ложные отказы на 3.6 KiB обычного текста `"a<b c ".repeat(600)`. Наивная 1-битная мемоизация также отклонена после доказательства `O(N^2)` на `"a<b/d=".repeat(k)`.
- **Принудительное `deny_unknown_fields` на конвертах и DTO вместо `parse_json_unique` + `wire_shape`:** отклонено — нарушает инвариант обратной/прямой совместимости `N-1` (аддитивные поля `v1.0` должны безопасно игнорироваться клиентами `v0.9`).
- **Оценка размера ответа только под `u64::MAX` без учёта фактического `RpcId`:** отклонено — при строковом `id` ~500 KB (или JSON-экранированном ID) предварительная проверка проходила, состояние мутировалось (`T2_PROPOSED -> T2_CONFIRMED`), а сериализация кадра падала с `-32007`.
- **Захват `Semaphore(max_connections)` и вызов `evict_oldest()` до `accept_split()`:** отклонено — при заполнении лимита (особенно `max_connections = 1`) закрывало единственного активного/idle-клиента без какого-либо нового входящего подключения. Снижение `idle_connection_timeout < mid_frame_timeout` также отклонено как ломающее живучесть постоянных соединений.
- **Добавление внешних крейтов `idna`/`psl`/`unicode-normalization` в `crates/guanxi-contract` на этапе Gate 1:** отклонено — нарушает ограничение PR `#65` на ноль новых зависимостей в минимальном контрактном крейте; выбран компактный pure-`std` Unicode 16.0.0 NFC + `M`-табличный слой с явным планом оценки крейта `idna` в S1.
- **Поддержание отдельного `AllowedPathTrie` в `guanxi-orchestrator` и `O(P × C)` цикла в `guanxi-contract`:** отклонено — оставляло квадратичную сложность на сервере под `Mutex<MockState>` и дублировало критичную логику безопасности.
- **Перевод `scripts/arch_fitness.py` на `cargo metadata --offline --locked`:** отклонено — падало в чистом macOS-окружении (`rc=101`, некэшированный `wasi`), а `--filter-platform` терял Windows-зависимости; выбран оффлайн-разбор `Cargo.lock` + `.cargo/config(.toml)` + лексический сканер с трекингом вложенных `mod`.
- **Отклонение `mesh.revoke_peer` при `peer_endpoint_id.len() > 256` на сервере или клиенте:** отклонено — fail-open при отзыве скомпрометированного пира; вместо этого длинные ID хешируются SHA-256 и сокращаются до `display_id` только при формировании AG-UI/переполненного ACK.

## Risks and Rollback

- **Риск (ограниченное подмножество IDNA):** pure-`std` валидатор в `origin.rs` не покрывает полные RFC 5892/5893/PSL. **Смягчение:** ограничения явно документированы в `origin.rs` и `gate1-deep-audit-review-log.md`; в S1 запланирован отдельный Issue и ADR по оценке крейта `idna` (п. 3.2 ревью).
- **Риск (обслуживание Python-сканера Rust и таблиц Unicode):** рост сложности ручного лексера `crate_boundaries.py` и автогенерируемых таблиц `idna_tables_data.rs` (отделены от ручных алгоритмов в `idna_tables.rs`). **Смягчение:** зафиксированы воспроизводимый stdlib-генератор и 0-drift проверка `scripts/generate_idna_tables.py --check` (`test_generate_idna_tables.py`) плюс исчерпывающие регрессионные корпуса (`test_arch_fitness.py`, `fixtures/idna_origin_parity.json`, 0 расхождений `idna_tables_data.rs` с Unicode 16.0.0); оценка перехода на готовый парсер Rust вынесена в отдельный Issue (п. 3.4).
- **Риск (частичная потеря ответа при обрыве сети после коммита мутирующего RPC):** предкоммитная проверка `MAX_FRAME_BYTES` устраняет детерминированный `-32007` после мутации, но не сетевой разрыв во время записи сокета. **Смягчение:** проектирование ключей идемпотентности и восстановления мутирующих RPC вынесено в совместный Issue S1 (п. 3.5).
- **Откат:** все изменения локализованы внутри `guanxi-contract`, `guanxid`, `guanxi-orchestrator` и `scripts/fitness_lib` без смены версии схемы `v0.9.0` и без миграции персистентных данных; откат возможен стандартным `git revert` соответствующего коммита с проверкой `bash .github/scripts/unit.sh`.

## Acceptance Criteria

- [x] Закрыты все 65 первичных находок аудита (`F-01..F-65`), 4 декомпозиции монолитов и 16 раундов первичного критика (`docs/research/gate1-deep-audit-review-log.md`).
- [x] Закрыты все 6 технических замечаний совместного ревью PR `#65` (`1.1` accept-before-permit, `1.2` по-запросный бюджет `ok_result_byte_budget` для всех мутаторов, `1.3` `HandoffEnvelope::validate()` + `CapabilityManifest::validate()`, `1.4` Unicode 16.0.0 leading combining marks + точный NFC + общий Rust/Node `fixtures/idna_origin_parity.json`, `1.5` общий `AllowedPathTrie` в `guanxi-contract::policy`, `1.6` стек вложенных `mod` в `crate_boundaries.py`).
- [x] Документы `docs/research/gate1-deep-audit-review-log.md` и `docs/adrs/ADR-0006-gate1-rpc-and-contract-hardening.md` зарегистрированы в `docs/README.md` и `docs/adrs/README.md`.
- [x] `bash .github/scripts/unit.sh` (включая `scripts/arch_fitness.py`, `scripts/tests`, `node --test packages/contract-ts/test/*.mjs`, `cargo test --workspace`, `generate_contract --check`), `python3 scripts/generate_idna_tables.py --check`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` и `git diff --check main HEAD` проходят локально в чистом `git worktree` с кодом `0`.
- [ ] Все обязательные GitHub Actions jobs (`Repository checks`, `Unit tests` на `ubuntu-latest`, `Cross-OS check` на `macos-latest` и `windows-latest`, `PR policy`) пройдены на финальном SHA PR `#65` (сверяется и фиксируется в описании PR `#65` после push).
- [x] Пройдены повторные циклы независимого ревью (`Gemini Neon (XHigh)`, чистый контекст, Ralph Loop `R17..R25` и `R26..R27` до `VERDICT: GO` с `0` критических/существенных замечаний) после обоих раундов ревью `@essmohvalova` (`1.1–1.6`, `2.1–2.2`, `4.1–4.4`).
- [ ] **Joint-Review Gate (`area:contract`, `needs:joint-review`):** получено подтверждение `@essmohvalova` на PR `#65`, согласованы отложенные Issues (`3.1..3.5`) и принято решение о переводе `ADR-0006` из `Proposed` в `Accepted`.

## Independent Subagent Review

- **Первичный аудит (`2026-12-21..22`, `R1..R16`, 3 домена Scope A/B/C + post-CI Win32 & PR Policy):** все домены доведены до `VERDICT: GO` на коммите `da475a3` (подробная сводка по раундам — в [gate1-deep-audit-review-log.md](../research/gate1-deep-audit-review-log.md#4-раунды-независимого-ревью-r1r16-до-совместного-ревью-pr-65)).
- **Совместное ревью партнёра (`2026-12-22`, `@essmohvalova` + 3 независимых субагента):** `CHANGES_REQUESTED` (`0 P0`, `0 P1`, `6 P2` технических замечаний + `2 P2` документационных + `5` тем на вынесение в Issues). Все 8 обязательных пунктов закрыты.
- **Финальный Ralph Loop (`2026-12-22`, `Gemini Neon (XHigh)`, 11 раундов `R17..R27` с чистым read-only контекстом):**
  - *Цикл 1 (`R17..R25`, по пунктам `1.1–1.6`, `2.1–2.2`):* закрыты 29 подтверждённых находок (`R17..R24`: `ch.is_uppercase()` для Unicode `Lu` омоглифов, детерминизм и покрытие pending-accept shutdown в `transport.rs`, `Array.from(label)` и полярность `expected_valid` в `idna_parity.mjs`, точность диапазонов Cherokee и счётчиков в доках, а также полная закалка Rust-лексера/резолвера в `crate_boundaries.py` против `rustc 1.100.1`; 1 гипотеза `R17-03` эмпирически опровергнута на `rustc`). Раунд **`R25` → `VERDICT: GO` (`0 P0 / 0 P1 / 0 P2 / 0 P3`)**.
  - *Цикл 2 (`R26..R27`, по повторному ревью `@essmohvalova` на `b386a5d`, пункты `4.1–4.4`):* закрыты `5` подтверждённых находок `R26` в `scripts/generate_idna_tables.py` (покомпонентная защита от symlink/junction/`..`/drive-relative, single-ownership `fd` + не-POSIX `fstat`, `0o644` через `fchmod`, диагностика CRLF/EOF-LF), `.gitattributes` (`idna_tables_data.rs text eol=lf`), `scripts/tests/test_generate_idna_tables.py` и `ADR-0006`. Раунд **`R27` завершился вердиктом `VERDICT: GO` (`0 P0 / 0 P1 / 0 P2 / 0 P3`)** (подробности — в [gate1-deep-audit-review-log.md](../research/gate1-deep-audit-review-log.md#6-раунды-независимого-критика-по-исправлениям-совместного-ревью-r17r27)).
