# Доступ к ресурсам и точка исполнения полномочий (`#86`)

> **Статус:** `Спецификация #32 (P0) · НЕ реализовано в продукте`.
> **База `v0.9.0` (реализовано в Gate 1):** [capability.rs](../../crates/guanxi-contract/src/capability.rs), [policy.rs](../../crates/guanxi-contract/src/policy.rs), [engine/capability.rs](../../crates/guanxid/src/engine/capability.rs), [engine/policy.rs](../../crates/guanxid/src/engine/policy.rs), 21 метод [rpc/methods.rs](../../crates/guanxi-contract/src/rpc/methods.rs). В `guanxid --mock` сейчас работают только проверки идентификаторов, `mint_subgrant`, `effective_taint()`, `BANK_CARD_DENY`, `mock.echo` и `mock.browser.input` — реальные песочницы ОС, адаптеры и UI сюда не входят.
> **Предложения для `#35`:** аддитивные `N-1` поля ниже требуют `needs:joint-review`, `guanxi-contract-sync` и `0 drift`. `crates/`, `fixtures/{golden,schema}/`, `packages/contract-ts/` и 21 `RpcMethod` не меняются.
> **Связанные решения:** [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md) (`#84`), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md) (`#78`), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md), [secret-handling.md](secret-handling.md) (`#94`), [contract-v1-spec.md](contract-v1-spec.md).

## 1. Предусловия и разделение фактов

Модель опирается на владение и ID из `#78` (`user_id`, `profile_id`, `0..1 project_id`, `0..N` корневых `task_id`, раздельные `agent_id`/`run_id`, `call_id`/`result_id`; описательное имя для ревизии прав — `permission_revision`) и идемпотентность `#84`/`#97`: клиент сохраняет долговечный `operation_key` до отправки, а JSON-RPC `id` служит только для корреляции ответа. На проводе в срезе `#97` (`crates/guanxi-contract/src/rpc/replay.rs`, до заморозки `#35`) `operation_key` имеет формат `22..=128` ASCII-байт `[A-Za-z0-9._-]` в паре с целым `params_schema_version` (`u32`, `1..=u32::MAX`, не строка `"v1"`), а флаг `rpc_replay_v1` гарантирует только `task.create`/`task.append_journal` и отдельную константу `operation.get_receipt`. Короткие значения `op-otp-1`/`op-otp-2` в [fixtures/epic32/resources.json](../../fixtures/epic32/resources.json) (`otp_race_case`) и идентификаторы `op-*` в `scripts/tests/test_resources.py` — внутренние символические ID модели, а не публичные wire-конверты повтора. В [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md) зафиксирована модель обмена (очищенный статический снимок по умолчанию и явный живой доступ в `#88`); имена `ShareObject`, `static_sanitized_snapshot`, `live_grant` и `permission_revision` используются здесь как описательная модель, а не принятые wire-имена `v0.9.0`.

В `v0.9.0` различаются `CapabilityManifest` (метаданные), `GrantToken` (лимит доверия, путей, бюджета и срока), `CapabilityInvocation` (`cap_cli_run` | `typed_invoke`) и `CapabilityDiff`. Для `#86` вводятся три несмешиваемых слоя:

| Слой | Кто задаёт | Что фиксирует |
|---|---|---|
| Запрошено (`requested`) | `CapabilityManifest` | Верхняя граница запрашиваемых ресурсов, операций и `egress_allowlist` |
| Выдано (`granted`) | Ядро `guanxid` (`GrantToken` + Cedar) | Фактическое множество операций, объектов, бюджета, срока и `permission_revision` |
| Ограничено ОС (`enforced_os`) | Доверенный адаптер / песочница ОС | Проверяемый набор механизмов ОС, реально включённых для процесса |

- **Привязка к артефакту:** `version` и `artifact_sha256` (64 hex, нижний регистр) связывают проверку и согласие пользователя с конкретным бинарником, скриптом или образом. Смена файла после установки или одобрения сбрасывает допуск.
- **Установка не даёт прав:** `InstallScope::UserPlugin`, `InstallScope::HarnessSelfEvolution` и высокий `TrustLevel` сами по себе не разрешают доступ ни к одному ресурсу.
- **Доверенные факты vs аргументы:** из `args_json`, `payload`, `AGENTS.md` или роли автора нельзя принимать личность, `required_trust`, `action_class`, `canonical_target_path`, `target_origin`, `sensitivity_class`, `artifact_sha256` или `permission_revision`. Их вычисляет `guanxid` (в т. ч. через `IpcPeerIdentity`, `realpath` строго до Cedar `like` — см. [aws-cedar.md](../external/aws-cedar.md)).

## 2. Матрица 12 ресурсов и физических стопперов

| # | Ресурс | Операции | Разрешённый пример | Отказ (тот же объект, иное действие / адресат) | Точка проверки | Физический стоппер |
|---|---|---|---|---|---|---|
| 1 | `files` | read, draft, write, exec, delete | Чтение `/repo/report.md` по `L0` | Запись в `/repo/report.md` или symlink → `/etc/passwd` | `guanxid` (`realpath`) + адаптер ФС | Песочница ФС ОС (Seatbelt / bwrap+Landlock); на macOS — пошаговый обход с `openat` + `O_NOFOLLOW` (сам по себе защищает лишь последний сегмент) под Seatbelt, на Linux — `openat2` с `RESOLVE_NO_SYMLINKS` / `RESOLVE_BENEATH` |
| 2 | `processes` | spawn, signal, wait | Запуск test-runner в worktree | Spawn `sh -c curl ...` или `SIGKILL` чужому PID | `guanxid` + launcher | `posix_spawn`/песочница, process group/cgroup v2, `RLIMIT_*` |
| 3 | `native_apps` | launch, focus, send_cmd | Открыть выбранный документ в редакторе | Отправка команды/экспорта в уже открытое приложение | `guanxid` + подписанный адаптер | Отсутствие Accessibility/AppleEvents/D-Bus без гранта, остановка запуска |
| 4 | `clipboard` | read_snapshot, write | Однократный снимок по клику владельца | Фоновое чтение или вставка чужого буфера в LLM | `guanxid` + доверенное окно | Отказ ОС (macOS pasteboard / Wayland portal) + нет API чтения в агенте |
| 5 | `browser` | navigate, read_dom, input | Открытие разрешённого origin (read-only) | Ввод PAN/CVV (`BANK_CARD_DENY`) или чужой origin | `guanxid` + CDP-прокси | Блок-прокси CDP (нет сырого порта у агента), `BANK_CARD_DENY` |
| 6 | `network` | dns, connect, http_req | `GET` к allowlisted API через Mode A | `POST` к `evil.example` или обход через `3xx`/IP | `guanxid` + Blind Egress Proxy | Изоляция сети ОС (нет direct socket) + DNS-pinning прокси |
| 7 | `local_sockets` | connect, bind | IPC к назначенному сокету `guanxid` | Подключение к `~/.ssh/agent.sock` или Docker socket | `guanxid` + песочница | Seatbelt/Landlock/netns/фильтр путей сокетов + `LOCAL_PEERTOKEN`/`SO_PEERCRED` |
| 8 | `ui_ipc` | render_panel, action, approve | Рендер `StructuredPanel` (`0 JS/HTML`) | Подмена `L4`-кнопки или вызов `system.shutdown` без прав | `guanxid` (`IpcPeerIdentity`) + `SecUI` | macOS: отдельный процесс `GuanxiSecUI` (`LAContext.localizedReason`, `LOCAL_PEERTOKEN`, см. [apple-local-authentication.md](../external/apple-local-authentication.md)); Linux: `SO_PEERCRED` + планируемый отдельный доверенный процесс аутентификации вне WebView (пока его нет, привилегированные `L4`-сценарии блокируются); Windows — `#53` |
| 9 | `memory` | put, query_prompt, confirm_t2 | Поиск `T0/T1/T2_CONFIRMED` своего профиля | Чтение `T2_PROPOSED` или записи чужого проекта | `guanxid` (фильтр до top-K) | Изолированный файл Dendrem без SQL у агента (см. [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)) |
| 10 | `sessions` | read, list, share, transfer | Чтение своей сессии `S` владельцем | Список, счётчик или пересылка `S` чужому участнику | `guanxid` (проекция по `project_id`/ревизии) | `guanxid` + SQLCipher профилей (у оркестратора 0 SQL) |
| 11 | `secrets` | resolve_ref, blind_inject, revoke | Слепая инъекция `vault://api/token` (Mode A) | Сырое чтение значения или `BankCard` в LLM/CDP | `guanxid` Vault + `DestinationTrustStore` | Keychain/Vault брокер; сырых байтов нет в LLM/CDP (см. [secret-handling.md](secret-handling.md)) |
| 12 | `remote_executors` | dispatch, stream, cancel | Stateless inference на allowlisted пире | Доступ гостя к TOFU/секретам хоста или чужой эпохе | `guanxid` + `iroh` gate | Локальная граница: `CONNECTION_CLOSE` + Cedar deny + `OwnerLocalOnly`; `SIGKILL (<500 мс)` применим только к локально подконтрольному процессу или пиру, подтвердившему отмену (после обрыва сети удалённая работа считается неподтверждённой по [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)) |

## 3. Единый путь исполнения и перепроверка до эффекта

Все 5 каналов — встроенный инструмент, CLI (`guanxi cap run <id> --json`), типизированный RPC (`capability.invoke`), MCP (`stdio`/HTTP) и команда из UI (`agui.submit_panel_action` / кнопка панели) — сходятся в одной точке `guanxid`:

```text
Вход (Built-in | CLI | RPC | MCP | UI)
  → транспорт: IpcPeerIdentity + framing (1 MiB) + уникальные ключи JSON
  → диспетчер: валидация DTO, operation_key (#84; RPC id ≠ ключ), бюджет ответа
  → исполнитель: доверенные факты (profile_id, realpath, artifact_sha256, origin, action_sha256, effective_taint())
  → policy gate: Cedar (диагностика пуста) + ревизия прав + цепь отзывов + общий резерв
  → OS adapter: проверка enforced_os; если нужного ограничения нет → отказ (0 эффектов)
  → условная запись попытки (ADR-0007) → фактический эффект / слепая инъекция
```

- **Предварительный `policy.evaluate` не освобождает от проверки:** его результат — подсказка для UI/планирования. На фактической точке исполнения (`capability.invoke`, `cap run`, кнопка панели) ядро заново сверяет субъект, `target_origin`, `artifact_sha256`, `action_sha256` (утверждённые параметры действия — обязательное поле `ActionEnvelope` и `SecUiApproval`), `effective_taint()`, эпоху, отзыв и бюджет.
- **Смена цели, параметров или версии после согласия:** в CLI, RPC и кнопке панели подмена `artifact_sha256`, `action_sha256` или адресата после одобрения приводит к отказу и новому запросу решения до любого эффекта (`0` эффектов).
- **Ошибки Cedar:** при непустой диагностике, отсутствии обязательного факта или устаревшей ревизии действие запрещено даже при эффекте `Allow` ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)).
- **Четыре исхода оценки (`ADR-0009`):** ядро различает (1) отсутствие разрешения (`missing_permission`), (2) явный запрет (`explicit_deny`), (3) сбой проверки (`evaluation_error`: ошибка Cedar или пропуск обязательного факта — сохранить очищенную причину, изолировать неисправное обновление и пересчитать после исправления) и (4) допустимое подтверждение (`require_approval`). Только четвёртый исход допускает штатное подтверждение конкретного исправно проверенного действия.
- **Независимость доверенного UI (`ADR-0009`):** если нативный Swift-компонент `GuanxiSecUI` исключён из поставки или недоступен, обычное окно Tauri не считается независимым аварийным путём — затронутые привилегированные сценарии блокируются до доступности доверенного пути.
- **Режим `UntrustedWeb` / `UntrustedExternal`:** `PolicyRequestContext::effective_taint()` всегда выбирает самый строгий уровень. При `UntrustedWeb` запрещены egress, автономные `L3/L4` и отправка `BankCard`/`GovIdDocument`; разрешена обратимая `L2`-правка в zero-egress worktree. `UntrustedExternal` не ослабляет запреты.

## 4. Сужающее делегирование, общий резерв и запрещённая композиция

Пример: родитель `grant-parent-1` (потомок `grant-root-0`, `L3`, `allowed_paths: ["/repo"]`, `allowed_ops: ["read", "draft", "test"]`, `egress_zones: ["zero_egress", "allowlisted_external"]`, `expires_at_ms: T`, `budget: 100k tokens / $0.50`, `permission_revision: 7`) выдаёт ребёнку `grant-child-a` (`L2`, `["/repo/crates"]`, `["read", "test"]`, `["zero_egress"]`, `expires_at_ms: T - 60_000`, `budget: 40k / $0.20`).

- **Запрещённые расширения (fail-closed):** выше `max_trust`, шире `allowed_paths` (`/` , `///`, `/repo-evil`, `/repo/../etc`), `allowed_ops` или `egress_zones`, позже `expires_at_ms` (включая `null` при ограниченном родителе), выше `BudgetEnvelope`, отрицательное значение, не-JS-безопасное целое (`> 2^53 - 1`), self-delegation / коллизия `requested_grant_id` с предком (`requested_grant_id == parent.grant_id`), а также нарушение `delegation_rules` (`allow_subgrant`, `max_depth`).
- **Цепь и эпохи:** перед эффектом ядро проверяет всю цепь `child → parent → root` (отсутствие циклов и пропусков), отсутствие отзыва любого узла, `revocation_epoch`/`fencing_epoch` и актуальную `permission_revision`.
- **Общий резерв (shared reserve):** два потомка с лимитами по `40k` при остатке родителя `50k` резервируют расход по всем полям `BudgetEnvelope` (`max_usd_micros`, `max_tokens`, `max_wall_time_ms`, `max_steps`) и доменному лимиту `DestinationTrustStore.max_budget` в одной транзакции SQLCipher (`Reserve → Execute → Settle`, [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)). Второй не может забрать уже зарезервированный остаток — оба не превысят `50k`. При неизвестном исходе резерв удерживается до сверки.
- **Запрещённая композиция двух шагов:** шаг 1 (разрешён отдельно: `read` `/repo/report.md`, `L0`, `ZeroEgress`) и шаг 2 (разрешён отдельно для чистого черновика: `POST` в `https://hooks.example.com`, `AllowlistedExternal`) на одном производном артефакте образуют запрещённую выгрузку. Происхождение/метка taint (`source_visibility`, `effective_taint()`) переходят на результат шага 1, поэтому шаг 2 отклоняется до отправки (`0` эффектов).

## 5. Изоляция на macOS / Linux, обходы и объём Windows (`#53`)

| Вектор обхода | macOS (`Seatbelt` / `apple/container` / `libkrun`) | Linux (`bwrap` + Landlock + Seccomp / Firecracker) | Реакция при недоступности механизма |
|---|---|---|---|
| `already_running_app` (запущенное ранее приложение) | Запрет AppleEvents/Accessibility/XPC к чужому PID; нет управления живым GUI вне адаптера | Запрет D-Bus/session bus и `ptrace`; отдельный PID/user namespace | Не запускать команду, вернуть отказ (`0` эффектов) |
| `inherited_fd` (унаследованный дескриптор) | Явный список fd при `posix_spawn`, `FD_CLOEXEC` на сокеты/БД ядра | `close_range` / `FD_CLOEXEC`, чистый `exec` через `bwrap` | Отказ до запуска дочернего процесса |
| `background_child` (фоновый потомок) | Изоляция в VM (`apple/container` / `libkrun`); один Seatbelt без VM не создаёт PID namespace/cgroup и не удерживает отрыв потомка через `setsid()` от `killpg` | PID namespace + cgroup v2 (`cgroup.kill`) + `PR_SET_PDEATHSIG` | Отказ до запуска (в т. ч. при отсутствии VM на macOS, если нужно гарантированное завершение потомков); при сбое — отчёт о неподтверждённом дереве |
| `shared_git_dir` (общий каталог Git) | В worktree `.git` — файл-указатель (`gitdir:`/`commondir`): защитить **весь** разрешённый common-dir (read-only / запрет записи), не только `.git/{hooks,config}` | `bwrap` `--ro-bind` на весь разрешённый common git-dir (`gitdir:`/`commondir`), запрет записи вне worktree | Отказ запуска/записи, если разрешённый common-dir нельзя изолировать |
| `system_broker` (системный посредник) | Запрет `open`, LaunchServices, `osascript`, `pasteboardd` вне адаптера | Запрет `xdg-open`, systemd user bus, socket-активации сервисов | Отказ при наличии неудержимого IPC-пути |
| `network_via_allowed_app` (сеть через разрешённое приложение) | Блок IPC к браузеру/мессенджеру + отсутствие raw egress в профиле | `unshare --net` + запрет D-Bus/UNIX-сокетов прокси-приложений | Отказ до запуска, если egress не ограничен физически |

- **Сценарий «тест в worktree без сети»:** обязательны два физических ограничения — (1) запрет записи за пределами worktree (включая весь разрешённый common-dir `.git` по `gitdir:`/`commondir`), (2) запрет исходящей сети у дочернего процесса и всех потомков. Если хотя бы одно нельзя доказать механизмами ОС, запуск запрещён (`0` эффектов).
- **Windows (`#53`):** объём вынесен отдельно (`Cut #1` — сейчас `cargo check`). Планируются AppContainer без `internetClient`, Job Objects (ограничение потомков), Named Pipe DACL + `ImpersonateNamedPipeClient`, `TaskDialog`.

## 6. Пара манифестов (`v0.9.0` vs `#35`), `CapabilityDiff` и отказ `N-1`

Полные эталонные JSON-примеры: [fixtures/epic32/resources.json](../../fixtures/epic32/resources.json) (`manifest_pair`, `n_minus_1_and_channels`).

- **`v0.9.0` (существующий формат):** `capability_id`, `version`, `description`, `scope`, `required_trust`, `egress_allowlist`, `entrypoint`.
- **Предложение `#35` (аддитивно, `#[serde(default)]`, `needs:joint-review`):** `artifact_sha256`, `manifest_schema_min`, `requested_resources` (`resource`, `ops`, `targets`), `required_constraints` (например, `no_egress`, `worktree_ro_git`, `clean_fd_only`), `delegation_rules` (`allow_subgrant`, `max_depth`). В существующем `CapabilityDiff` (`added_permissions`, `removed_permissions`, `changed_egress`, `requires_l4`) предлагается добавить семантические поля `added_constraints`, `removed_constraints`, `changed_delegation` (строковые переходы по `allow_subgrant`/`max_depth`, например `allow_subgrant:false->true`, `max_depth:0->1`; отсутствие `delegation_rules` в `v0.9.0` трактуется как `allow_subgrant: false, max_depth: 0`), `artifact_changed`.
- **Семантика `manifest_schema_min` (fail-closed):** строгий semver `MAJOR.MINOR.PATCH` без префиксов и завершающих переводов строк; задаёт минимальную версию схемы манифеста, которую обязан понимать рантайм/клиент. При отсутствии поля на манифесте `#35` (например, потеря на `N-1`), некорректном формате или `runtime_schema < manifest_schema_min` (включая клиент `v0.9.0` перед `"1.0.0"`) запуск запрещён до любого эффекта (`0` эффектов).
- **Отказ на `N-1`:** если старый клиент теряет неизвестное поле (`required_constraints` или `manifest_schema_min`) при повторной сериализации, проверка до запуска видит: (1) расхождение с зафиксированным в реестре `manifest_sha256`, либо (2) отсутствие обязательного ограничения/версии схемы для класса ресурса / `egress_zone`. Результат — отказ до запуска (`0` эффектов). Неизвестное обязательное ограничение, смена `artifact_sha256`, расширение `changed_delegation` (`allow_subgrant:false->true` или рост `max_depth`) и отсутствие нужной изоляции ОС запрещают тихий запуск (без расширения прав).
- **Различие легитимного `v0.9.0` и урезанного `#35`:** легитимный старый манифест (`manifest_pair.v0_9`) не содержит ни одного поля `#35` (`manifest_schema_min`, `artifact_sha256`, `requested_resources`, `required_constraints`, `delegation_rules`), зарегистрирован без требования `manifest_schema_min` (`require_manifest_schema_min=false`) и совпадает с зафиксированным `manifest_sha256`; запуск с эффектами по пути `#35` для него всё равно запрещён (нет `artifact_sha256`, `0` эффектов). Урезанный манифест `#35` определяется по любому из признаков: (1) расхождение с зафиксированным `manifest_sha256`, (2) `require_manifest_schema_min=true` для записи реестра, (3) наличие других полей `#35` при отсутствующем `manifest_schema_min` — во всех трёх случаях запуск блокируется до эффекта (`0` эффектов).
- **Предложение `#35` для `GrantToken` / `SubgrantRequest` (аддитивно, `#[serde(default)]`, `needs:joint-review`):** поля модели из §4 — `allowed_ops`, `egress_zones`, `revocation_epoch`, `permission_revision`, а также учёт `remaining_shared_budget` (остаток общего резерва по всем полям `BudgetEnvelope` в хранилище `guanxid`). При потере обязательного ограничения или несовпадении эпохи/ревизии на `N-1` — отказ до эффекта (`0` эффектов).
- **Влияние на 9 модулей (`ADR-0003`):** поля остаются внутри `capability` и `policy` (плюс `task_handoff`/`agui` для ссылок происхождения из `#78`, без новых модулей). Детали схемы для `#35` утверждаются через `guanxi-contract-sync`.

## 7. Будущие реальные проверки ОС (`#33`, `#34`, `#37`, `#39`, `#40`)

Макет ответа политики не подтверждает изоляцию. Все пункты ниже — будущие интеграционные испытания:

| Эпик | Целевая ОС | Проверяемое поведение и наблюдаемый эффект | Ответственный компонент |
|---|---|---|---|
| `#33` | macOS / Linux | `worktree` без сети: запись во внешний файл и в общий common-dir `.git` (в т. ч. `.git/hooks`), исходящий TCP, `FD_CLOEXEC`, `cgroup.kill`/`killpg` потомков; отсутствие ограничений → `0` эффектов; Governor `<50/<200 мс/≤2 с` | `guanxid` launcher + адаптер ОС |
| `#34` | macOS / Linux | Единый вызов `guanxi cap run` и `typed_invoke`: смена `artifact_sha256`/`action_sha256`/цели после `policy.evaluate` → отказ; запрет композиции двух шагов через taint | `guanxi-orchestrator` + `guanxid` |
| `#37` | macOS / Linux | Клипборд/CDP/MCP: блок `BANK_CARD_DENY`, изоляция `local_sockets`, запрет обхода через `open`/`xdg-open` и запущенный браузер | `guanxid` DLP/Vault/browser-gate |
| `#39` | macOS / Linux | Сессии и UI: `action_button` проходит тот же gate, что CLI/RPC; смена ревизии прав/аудитории блокирует старую кнопку; подмена `GuanxiSecUI` невозможна | `apps/guanxi-ui` + `GuanxiSecUI` + `guanxid` |
| `#40` | macOS / Linux | Установка/апгрейд плагина: `CapabilityDiff` с `artifact_changed`, `added_constraints` или `changed_delegation` не активируется молча; потеря `required_constraints`/`manifest_schema_min` на `N-1` → `0` эффектов | Updater / `guanxi plugin check` + `guanxid` |

## 8. Дополнительные P1 (вне P0 MVP)

- Тонкие seccomp-bpf профили на уровне отдельных сисколлов для известных MCP-адаптеров.
- Автопроба версии Landlock ABI при старте с понятной карточкой недоступных ограничений в UI.
- Полноценный Windows-адаптер изоляции (`#53`, `Cut #1`).
