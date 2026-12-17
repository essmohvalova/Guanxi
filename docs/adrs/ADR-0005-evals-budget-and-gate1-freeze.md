# ADR-0005: Выбор бюджета evals и закрытие Gate 1 (`Contract v0.9 + --mock`)

- **ID:** `ADR-0005`
- **Date:** `2026-12-17`
- **Status:** `Proposed`
- **Author:** `@MattoYuzuru`, `@essmohvalova`
- **Area:** `area:contract`
- **Related RFC / Issue:** [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), [RFC-0002](../rfcs/RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md), [ADR-0003](ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md), [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), Issue `#30`, `#58`

## Context

Рубеж **Gate 1 (`#30`, до `29.12.2026`)** разблокирует параллельную работу над боевым `guanxid` TCB (`#32`, Матвей) и агентным циклом `Gen-1` / UI (`#34`, `#39`, Екатерина) после новогодних каникул. Три первые части Gate 1 уже влиты в `main`:
1. `#55` (PR `#60`): wire-контракт `crates/guanxi-contract` `v0.9.0` (9 модулей, JSON-RPC 2.0, 8 синхронных `&self` порт-трейтов, DLP/TOFU-шов и бюджет `StructuredPanel` по [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), `N-1`).
2. `#56` (PR `#61`): оффлайн-генератор `generate_contract` (`fixtures/schema/guanxi-contract-v0.9.schema.json` и `packages/contract-ts/src/index.ts`), 11 golden-фикстур, трёхсторонняя валидация (Rust/Node/Python) и честный гейт `0 drift`.
3. `#57` (PR `#62`): исполняемый демон `guanxid --mock` (все 8 портов, 21 метод `RpcMethod`, UDS/loopback TCP/stdio).

Финальный PR 4/4 (`#58`, PR `#63`) добавляет тонкий синхронный JSON-RPC 2.0 клиент `GuanxidRpcClient` в `crates/guanxi-orchestrator` (без зависимости от `guanxid` в `Cargo.toml`), сквозные `$0` smoke-тесты UDS + loopback TCP в `.github/scripts/unit.sh`, механическую проверку относительных ссылок `docs/**/*.md` в `scripts/arch_fitness.py` и оформляет **Human Decision Gate** по бюджету экспериментальных прогонов `S3–S4` ([evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md)).

## Decision

1. **Заморозка инженерного периметра Gate 1 (`Contract v0.9.0 + --mock + GuanxidRpcClient`):**
   - `crates/guanxi-orchestrator/src/rpc_client.rs` предоставляет типизированный синхронный клиент `GuanxidRpcClient` (все 21 метод `RpcMethod` + `call_raw`) строго поверх `crates/guanxi-contract` и `serde_json` (`0` зависимостей от `guanxid`).
   - `.github/scripts/unit.sh` собирает свежий бинарник `guanxid`, экспортирует абсолютный `GUANXID_BIN` и прогоняет сквозные `$0` black-box smoke-тесты (`crates/guanxi-orchestrator/tests/mock_daemon_smoke.rs`) вместе с проверкой `0 drift` и проверкой относительных ссылок `docs/**/*.md` в `scripts/arch_fitness.py`.
2. **Предлагаемый бюджет evals по умолчанию (ожидает явного подтверждения `@MattoYuzuru` и `@essmohvalova`):**
   - **Вариант A (`$155–$220` all-in, рекомендован по умолчанию):** совместный Monte Carlo потолок (`<= $220`, см. [evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md)): `deepseek-flash` Off-Peak (`~$57–$126` за матрицу `M0..M5` на `N=80, K=3`) + бесплатные локальные `14B–32B` (`T3-TTC`, `$0` API) + `$96` за 3 мес. CI + `Chaos C7` Трек 7A (`$0`, `[P0]`, в `unit.sh`) + опциональный `[P1]` `Chaos C7` Трек 7B (`AgentDojo`, `N=80+80, K=1`, `$4.58–$10.40` с `+30%` буфером). *Примечание для человеческого утверждения:* арифметическая сумма всех индивидуальных верхних границ (`$126 + $96 + $10.40 = $232.40`, без 7B — `$222`) превышает целевой потолок `$220`; жёсткий потолок `$220` удерживается ограничением ретраев Off-Peak и отсечкой `[P1]` Трека 7B на `Cut #6 / 08.03` (либо участники могут явно утвердить верхний буфер до `$235`).
   - **Вариант B (`$450–$650` all-in, резерв / `Cut #5`):** Вариант A + `K=1` frontier spot-check (`M0/M2/M5` + `F0/F1` на `N=80`).
3. **Двухступенчатый Human Decision Gate (НФТ-8):**
   - Никакого одностороннего утверждения бюджета ИИ-агентом: перевод `ADR-0005` из `Status: Proposed` в `Status: Accepted`, фиксация окончательного выбора в [docs/experiments/evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md) и перевод PR из `Draft` в `Ready for review` по НФТ-8 выполняются **только** после явного подтверждения бюджета обоими участниками (`@MattoYuzuru` и `@essmohvalova`).
   - Мёрж PR `#63` (Issue `#58`) и закрытие `#30` выполняются строго после зелёного CI и актуального аппрува партнёра (`@essmohvalova` ↔ `@MattoYuzuru` с учётом `dismiss_stale_reviews_on_push: true` в активном Ruleset `main-protection`).

## Rejected Alternatives

- **Неограниченный frontier-бюджет (`> $1 000`, `K=3` на топовых frontier API по всей матрице):** отклонено — несоразмерно студенческому курсовому бюджету; расчёты в [evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md) (учитывающие прайсы начала 2027 года и `+30%` буфер на ретраи) показывают, что Вариант A (`$155–$220`) уже обеспечивает доказательную статистическую матрицу (`Holm-MDE`, non-inferiority gate, `T3-TTC`, `Chaos C1–C7`).
- **Строго `$0` бюджет evals (только моки и локальные модели без облачного трека):** отклонено — не позволяет воспроизвести ключевую абляцию гибридного KV-Cache (`M2`, `BP1=1h+BP2=5m` на `/anthropic/messages`) и сравнить локальный адаптивный трек `T3-TTC` против облачного `deepseek-flash`.
- **Прямая зависимость `guanxi-orchestrator` → `guanxid` в `Cargo.toml` ради smoke-тестов:** отклонено — нарушает жёсткий архитектурный инвариант изоляции крейтов (`scripts/arch_fitness.py`); вместо этого используется black-box запуск собранного бинарника `guanxid` через `GUANXID_BIN` / `OnceLock`.

## Risks and Rollback

- **Риск:** дальнейший рост тарифов облачных LLM API в 1 кв. 2027 года (`Gemini 3.8 Flash` `2×`, `Gemini 4 Carbon` `1.25×`, `gpt-6-luna` `1.25×`). **Смягчение:** опора на `deepseek-flash` Off-Peak + бесплатные локальные `14B–32B`, `+30%` резерв и встроенные отсечки `Cut #5` (`15.02`, отказ от Варианта B) и `Cut #6` (`08.03`, отказ от `[P1]` `Chaos C7` Трек 7B).
- **Риск:** рассинхрон бинарника `guanxid` и тестов `guanxi-orchestrator` при автономном запуске `cargo test -p guanxi-orchestrator`. **Смягчение:** при заданном `GUANXID_BIN` тест работает fail-closed (требует абсолютный существующий путь), а при незаданном однократно пересобирает свежий `guanxid` через `OnceLock` + `cargo build --message-format=json-render-diagnostics`.
- **Откат:** переключение между Вариантом A и Вариантом B до `15.02` (`Cut #5`) требует только обновления этого ADR и [evals-methodology-and-budget.md](../experiments/evals-methodology-and-budget.md) без каких-либо изменений контракта или кода.

## Acceptance Criteria

- [x] В `crates/guanxi-orchestrator` реализован типизированный синхронный клиент `GuanxidRpcClient` (все 21 метод `RpcMethod` + `call_raw`, `0` зависимостей от `guanxid`, `0 unwrap()/expect()` в библиотечном коде) и протокольные unit-тесты.
- [x] В `crates/guanxi-orchestrator/tests/mock_daemon_smoke.rs` реализованы сквозные black-box smoke-тесты (полный UDS 21/21 + кросс-ОС TCP) и подключены в `.github/scripts/unit.sh` через сборку `guanxid` и `GUANXID_BIN`.
- [x] В `scripts/arch_fitness.py` добавлена проверка относительных markdown-ссылок `docs/**/*.md` (`0` битых ссылок) + unit-тесты в `scripts/tests/test_arch_fitness.py`, актуализированы `docs/README.md`, `docs/architecture/contract-v1-spec.md`, `docs/process/skills-and-workflow.md`, `docs/external/serde-schemars.md` и `docs/adrs/README.md`.
- [x] `bash .github/scripts/unit.sh`, `env -u GUANXID_BIN cargo test -p guanxi-orchestrator -- --nocapture`, `cargo clippy --workspace --all-targets -- -D warnings` и `git diff --check main HEAD` проходят с кодом `0`.
- [ ] Пройдены независимые fresh-context ревью (`Gemini 4 Neon Extra High` и `GPT-6.3 Astra high effort`) с закрытием всех подтверждённых замечаний.
- [ ] **Human Decision Gate (НФТ-8):** `@MattoYuzuru` и `@essmohvalova` явно подтвердили выбор бюджета evals (Вариант A `$155–$220` vs Вариант B `$450–$650`), `ADR-0005` переведён в `Status: Accepted`, выбор зафиксирован в `docs/experiments/evals-methodology-and-budget.md`, PR переведён в `Ready` и получен актуальный аппрув партнёра на PR `#63` (Issue `#58`).

## Independent Subagent Review

- **Phase A · Round 1 (`2026-12-17`, `Gemini 4 Neon Extra High`, fresh context):** `NO-GO` — найдены `4 P1 + 4 P2` (обход дедлайна при slow-drip и недостижимый `EINTR` в `read_until`, переполнение `Instant::now() + Duration::MAX`, CommonMark §4.5 тройные бэктики и escape-and-reenter / `dir/..` / Windows-пути в `arch_fitness.py`, дедлайн-цикл `write`, `[P0]:`/экранированные бэктики, атомарное создание `0o700` в `/tmp` + ранняя RAII-обёртка в `mock_daemon_smoke.rs`, ссылка `PR #58` → `PR #63`). Все 8 замечаний закрыты с регрессионными тестами.
- **Phase A · Round 2 (`2026-12-17`, `Gemini 4 Neon Extra High`, fresh context):** `NO-GO` (`0 P0`, `0 P1`, `4 P2`) — закрыты: безусловное выставление `SO_RCVTIMEO`/`SO_SNDTIMEO` по остатку общего дедлайна в `read_bounded_frame`/`write_bounded_frame`, `#[cfg_attr(not(unix), allow(unused_mut))]` для `DirBuilder` в `mock_daemon_smoke.rs`, обработка пары `\\` перед бэктиком, `return targets` в `if ref_match:` и запрет `%00` (`\x00` / `ValueError`) в `scripts/arch_fitness.py`.
- **Phase A · Round 3 (`2026-12-17`, `Gemini 4 Neon Extra High`, fresh context):** **`GO`** (`0 P0`, `0 P1`, `0 P2`).
- **Phase B · Round 1 (`2026-12-17`, `GPT-6.3 Astra`, `high` effort via Codex CLI, fresh context):** `NO-GO` (`0 P0`, `3 P1`, `7 P2`) — закрыты: таймаут на `connect_unix`, проверка containment/regular-file исходных `.md` симлинков в `arch_fitness.py`, отклонение JSON-массивов в поле `error` (`ClientError::Protocol`), безусловная проверка дедлайна на входе и после `fill_buf()`, редактирование `err.message` в `ClientError` `Display`/`Debug`, сохранение владения `child` в `wait_for_exit()`, строгая проверка ключей сырого ответа `vault.resolve_ref`, многострочные markdown-ссылки/код-блоки/цитаты в `arch_fitness.py` и явное пояснение потолка `$220` vs арифметической суммы `$232.40` в `ADR-0005`.
- **Phase B · Round 2 (`2026-12-17`, `GPT-6.3 Astra`, `high` effort via Codex CLI, fresh context):** `NO-GO` (`0 P0`, `2 P1`, `4 P2`) — закрыты: ограничение параллельных `connect_unix`-потоков с RAII-пермитом, централизация безопасного чтения `.md` (`_read_safe_repo_markdown`) в `arch_fitness.py`, трекинг list-continuation/blockquote-depth/ATX-heading и строгая валидация опционального title в парсере ссылок, детерминированный `fill_buf()` в TCP-тесте и Windows-совместимые symlink-тесты.
- **Phase B · Round 3 (`2026-12-17`, `GPT-6.3 Astra`, `high` effort via Codex CLI, fresh context):** `NO-GO` (`0 P0`, `1 P1`, `5 P2`) — закрыты: per-path изоляция пермитов `connect_unix` (`2` на сокет / `32` всего), перевод `check_root_maps`/`check_skills` на `_read_safe_repo_markdown`, владение fenced-блоком контейнером списка и границы inline-code по заголовкам/спискам, экранированные кавычки в reference title и запрет пробелов в bare destinations, кросс-ОС проверка промежуточных директорий перед `..` и уточнение формулировки НФТ-8 (`Draft → Ready`) в `ADR-0005`.
- **Phase B · Round 4 (`2026-12-17`, `GPT-6.3 Astra`, `high` effort via Codex CLI, fresh context):** `NO-GO` (`0 P0`, `2 P1`, `6 P2`) — закрыты: изоляция пермитов `connect_unix` по inode сокета `(st_dev, st_ino)` внутри ограниченного таймаутом хелпера (защита от symlink-алиасов), удаление неавторизованного исключения из НФТ-8 в `ADR-0005`, проверка `is_object()` для всех типизированных DTO-ответов (при сохранении `call_raw` без ограничений), покомпонентная symlink-проверка containment (защита от escape-and-reentry) и запрет `/`/`/.` для обычных файлов в `scripts/arch_fitness.py`, полноценный стек CommonMark-контейнеров (`>`/`- ~~~`/ref-def в списке/запрет пустых строк в title) и `O(n)`-парсер ссылок/бэктиков с регрессионными тестами. Запущен Phase B Round 5.
