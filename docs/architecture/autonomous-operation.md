# Автономный запуск на сутки, план и реакция на блокировку (`#101`)

> **Статус:** `Запланировано (спецификация S1 к #33/#34/#35/#37/#39, не реализовано в v0.9.0)` · **Area:** `area:contract` (`needs:joint-review` до правок в `crates/guanxi-contract`).
> **Граница:** документ описывает правила суточной работы, состояния, примеры решений и связь 6 экранов с контрактом. Реализация Governor и адаптеров — `#33`, планировщика — `#34`, эволюции контракта — `#35` (и минимум повторов `#97`), доверенного `SecUI` — `#37`, интерфейса — `#39`. Суточный сценарий проверяет проект и **не** обещает непрерывной работы любой программы, произвольного управления ОС или отключения системных диалогов.
> **База (`v0.9.0`, реализовано):** 9 модулей в [lib.rs](../../crates/guanxi-contract/src/lib.rs), 21 метод в [methods.rs](../../crates/guanxi-contract/src/rpc/methods.rs), коды ошибок в [rpc/mod.rs](../../crates/guanxi-contract/src/rpc/mod.rs), проверки форм в [wire_shape.rs](../../crates/guanxi-contract/src/rpc/wire_shape.rs), `PolicyRequestContext::effective_taint()` и `mint_subgrant` в [policy.rs](../../crates/guanxi-contract/src/policy.rs), `DomainTrustBinding` в [vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs), mock-движок в [engine/policy.rs](../../crates/guanxid/src/engine/policy.rs), [engine/mesh_agui.rs](../../crates/guanxid/src/engine/mesh_agui.rs), [engine/memory.rs](../../crates/guanxid/src/engine/memory.rs), буфер AG-UI `1_000 / 16 MiB` в [engine/mod.rs](../../crates/guanxid/src/engine/mod.rs).
> **Основания:** [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0006](../adrs/ADR-0006-gate1-rpc-and-contract-hardening.md) (`Proposed`), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md), [guanxi-v3.1-overview.md](guanxi-v3.1-overview.md); стыковка с проектами `#78` (владение/сессии), `#80` (ошибки Cedar), `#84` (идемпотентные повторы), `#86` (допуск к ресурсам), `#91` (входящие).
> **Фикстуры и проверки:** [autonomy_plan_and_policy.json](../../fixtures/epic32/autonomy_plan_and_policy.json), [autonomy_execution_and_ui.json](../../fixtures/epic32/autonomy_execution_and_ui.json), [test_autonomy.py](../../scripts/tests/test_autonomy.py).
> **Внешние первоисточники:** [Cedar — обработка ошибок и запретов](https://docs.cedarpolicy.com/auth/authorization.html), [RFC 9396 — Rich Authorization Requests](https://datatracker.ietf.org/doc/html/rfc9396), [A2A §7.5–7.6 — состояния ожидания](https://a2a-protocol.org/v1.0.1/specification/), [NIST — интервал Уилсона](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

---

## 1. План на сутки и предполётная проверка (0 эффектов)

До старта владелец утверждает конечный план (`daily_plan_example` в [autonomy_plan_and_policy.json](../../fixtures/epic32/autonomy_plan_and_policy.json)). Объём прав и режим уведомлений задаются независимо ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)).

| Поле плана | Что фиксируется до запуска | Связь с `#78` / `v0.9.0` |
|---|---|---|
| Исполнитель и владение | `owner_user_id`, `profile_id`, `project_id?` (`0..1`), `session_id`, `agent_id` (`!= ActorRole`), `run_id` / `previous_run_id` | Идентичность берётся из доверенного канала (`IpcPeerIdentity`), не из DTO (`#78`, `#84`, [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md)) |
| Задачи и ресурсы | `task_id` (`0..N` корневых в сессии), `ActionClass`, `TrustLevel`, канонические пути (`realpath` до `like`, без `/`), `CapabilityManifest` (верхняя граница прав) | `TaskSpec`, `GrantToken`, `mint_subgrant` ([policy.rs](../../crates/guanxi-contract/src/policy.rs)), `CapabilityManifest` ([capability.rs](../../crates/guanxi-contract/src/capability.rs)) |
| Источники и поздние данные | Начальные источники с меткой `TaintLevel`; всё, что пришло позже с сайта, из файла (`AGENTS.md`), письма или от другого агента | Поздние данные **не** меняют план, получателей, бюджет или правила (`ADR-0008`, `ADR-0009`) |
| Получатели | Канонические `https://` origin (без path/query/fragment/special TLD), `allowed_methods`, `path_prefixes`, `allowed_classes`, `peer_scope: owner_local_only`, `binding_version` (предложение `#35` по `ADR-0009`, отсутствует в `v0.9.0`) | `DomainTrustBinding` ([vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs), [origin.rs](../../crates/guanxi-contract/src/vault_ipc/origin.rs)) |
| Пределы и срок | `BudgetEnvelope` (`max_usd_micros`, `max_tokens`, `max_wall_time_ms`, `max_steps`) задачи/LLM отдельно от прямого лимита вызова домена (`per_call_max_usd_micros`, `cumulative_max_usd_micros`), фиксированное окончание `expires_at_ms` (`24 ч` от старта) | Общий предел родителя для двух потомков; прямая стоимость вызова получателя (`0` для GitHub PR) не смешивается с резервом задачи/LLM; целые числа `<= MAX_SAFE_JS_INT` |
| Остановка и отзыв | Условия автостопа (дедлайн, невыясненный сдвиг часов, бюджет, `policy_error`, отзыв); способы отзыва: `governor.pause_all`, `governor.emergency_stop` (предложение `#87`/`#35`), `mesh.revoke_peer`, отзыв гранта / `DomainTrustBinding` | `PAUSE ALL` останавливает новые выдачи независимо от очереди ([governor.rs](../../crates/guanxi-contract/src/governor.rs), `ADR-0009`). `governor.resume` **никогда** не снимает `emergency_block`, даже при верной `expected_pause_epoch`; снять запрет может только отдельное `L4`-подтверждение `governor.clear_emergency_block`, которое само по себе не перезапускает работу ([profile-recovery.md](profile-recovery.md) §1, §5) |
| Совместимость `N−1` | Перед мутирующим повтором клиент проверяет флаг `rpc_replay_v1` в `system.version` (предложение `#97`) | На `v0.9.0` без `deny_unknown_fields` неизвестные поля молча игнорируются; version-gate блокирует передачу ограничивающих полей старому серверу |

**Предполётная проверка (preflight):**
- До запуска оркестратор и `guanxid` проверяют схему плана, наличие грантов, `DomainTrustBinding`, `rules_sha256`, остаток бюджета и доступность адаптеров.
- В примере плана заранее видны пробелы: для `publish_pr` (`L3`, `https://api.github.com`, `POST /repos/org/guanxi-demo/pulls`) нет разового согласия на конкретный `action_sha256` (прямая стоимость вызова получателя `0` мкUSD; резерв `50 000` мкUSD в §5 относится к бюджету задачи/LLM `task-patch-publish.budget`), а интерактивный адаптер `browser.interactive_login` без оператора помечен `unavailable_without_operator` и не запускается.
- Сама проверка **не** выполняет запись во внешние сервисы, не тратит деньги, не открывает диалоги и не создаёт `operation_key` доставки (`effects_executed = 0`).

**Секреты в плане и логах:** только непрозрачные ссылки `vault://...` ([vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs)), без PAN/CVV, паролей, ключей и `Authorization`-заголовков.

---

## 2. Матрица `L0–L4`, `effective_taint()`, изоляция и согласие

`PolicyRequestContext::effective_taint()` ([policy.rs](../../crates/guanxi-contract/src/policy.rs)) сохраняет совместимость `N−1`: при `web_tainted == true` отсутствие `taint_level` или явное `clean_user_intent` **не** снимают `untrusted_web`; при `untrusted_external` остаётся строгий `untrusted_external`. Полный набор из 15 входов и решений лежит в `trust_taint_matrix` ([autonomy_plan_and_policy.json](../../fixtures/epic32/autonomy_plan_and_policy.json)).

| Уровень | `effective_taint()` | `egress_zone` и изоляция | Решение S1 | Альтернатива при отказе |
|---|---|---|---|---|
| `L0` (`read_only`) | `clean_user_intent` | `zero_egress` / `local_only`, путь внутри гранта после `realpath` | Разрешить (`allow`) | — |
| `L1` (`draft_local`) | `clean_user_intent` | `zero_egress`, не-корневой `worktree_path`, цель внутри него | Разрешить (`allow`) | — |
| `L2` (`reversible_worktree`) | `clean_user_intent` | `zero_egress`, не-корневой `worktree_path`, цель внутри него | Разрешить (`allow`) | — |
| `L0`/`L1` (`read_only`, `draft_local`) | `untrusted_web` / `untrusted_external` | `zero_egress`, без `vault_refs`, не-корневой `canonical_target_path` после `realpath` (для `read_only` при заданном `worktree_path` и всегда для `draft_local` — цель внутри не-корневого `worktree_path`) | Разрешить (`allow`) в изоляции | Без `canonical_target_path` или `worktree_path` — отказ (`explicit_deny`) |
| `L2` (`reversible_worktree`) | `untrusted_web` / `untrusted_external` | `zero_egress`, не-корневой `worktree_path`, `canonical_target_path` после `realpath` внутри него (Tier-B/C, без egress и `vault_refs`) | Разрешить (`allow`) обратимую правку | Сохранить черновик патча для ручного просмотра |
| `L0–L4` с `vault_refs` или egress (`allowlisted_external`, `public_web`, `secret_vault`, `local_only`) | `untrusted_web` / `untrusted_external` | Любая | Запретить (`explicit_deny`, `WEB_TAINT_DENIED`) | Сформировать чистый артефакт в `worktree`, передать на проверку владельцу |
| `L3` (`external_write`) — неизвестный эффект | `clean_user_intent` | `allowlisted_external`, валидная изоляция | Требуется согласие на конкретный эффект (`require_sec_ui_approval`) | Ожидающая карточка в «Входящие»; локальный патч остаётся готовым |
| `L3` (`external_write`) — одобренный повтор TOFU | `clean_user_intent` | `allowlisted_external`, полная проверка `DomainTrustBinding` + `BudgetEnvelope` + идемпотентность получателя | Разрешить только в рамках одобренной привязки | Если хоть одно условие не доказано — новое подтверждение |
| `L3`/`L4` | `untrusted_web` / `untrusted_external` | Любая | Запретить (`explicit_deny`); автономные `L3`/`L4` под taint недопустимы | Ручной запуск новой чистой задачи владельцем |
| `BankCard` (сырые реквизиты в LLM/CDP) | Любой | Любой | Безусловный запрет (`policy.evaluate`: `Ok(Deny, reason_code="BANK_CARD_DENY")`; `vault.resolve_ref` и `memory.put`: ошибка `-32005`) | Оплата вручную вне LLM/CDP; формат-проверка не разрешает оплату |
| `BankCard` / `GovIdDocument` отправка | `untrusted_web` / `untrusted_external` | Любой | Запретить (`explicit_deny`) | Ручное действие владельца вне tainted-сессии |
| `L4` / `critical_biometric` (деньги, удаление, смена политик, первый TOFU-домен) | `clean_user_intent` | Любой | Только нативный `SecUI` (`LAContext` / системный PIN) | Нет `SecUI` → действие заблокировано (обычная карточка UI не заменяет) |

**Отказ по умолчанию для `L0–L2` (чистых и tainted):** в S1 действие на уровнях `L0–L2` разрешается **только** общей проверкой для согласованного сочетания `(required_trust, action_class, egress_zone, путь)` без `vault_refs` и с не-корневым каноническим `canonical_target_path` после `realpath` (полный доступ / `wide_autonomy_enabled` эту проверку не отключает): `L0`/`L1` + `read_only` (`zero_egress`, а для `clean_user_intent` также `local_only`; если задан `worktree_path`, цель должна лежать внутри него), `L0`/`L1` + `draft_local` (`zero_egress`, цель внутри не-корневого `worktree_path`), `L2` + `reversible_worktree` (`zero_egress`, цель внутри не-корневого `worktree_path`). Под `untrusted_web`/`untrusted_external` дополнительно запрещены `local_only`, `gov_id_document` и `L3`/`L4`. Любая иная или неизвестная форма (включая `external_write` или `browser_input` с `L0–L2`, `L2` + `read_only`, `worktree_path: null` или цель вне дерева для `draft_local`/`reversible_worktree`, неразрешённый `egress_zone`, отсутствие `canonical_target_path` или непустые `vault_refs`) получает отказ по умолчанию (`deny`). Негативные примеры закреплены в `clean_l0_l2_negative_cases` и табличных проверках `m01`/`m03`–`m06` в `test_autonomy.py`.

---

## 3. Расхождение Flow 2 и `mock` для чистого `L3`

| Путь | Чистый `L3` (`external_write`, `clean_user_intent`) | `L4` / `critical_biometric` | Проверка `DomainTrustBinding` и `CapabilityManifest` |
|---|---|---|---|
| **Flow 2** ([guanxi-v3.1-overview.md](guanxi-v3.1-overview.md)) | Направляется в нативный `SecUI` | Направляется в нативный `SecUI` | Обязательная проверка Tier-0 DLP/TOFU и политики |
| **`v0.9.0` mock** ([engine/policy.rs](../../crates/guanxid/src/engine/policy.rs)) | Возвращает **`MOCK_ALLOW`** (строки 279–320: шаг 8, строки 279–313, проверяет только `L4` или `CriticalBiometric`; шаг 9, строки 315–320, возвращает `MOCK_ALLOW`) | Возвращает `RequireSecUiApproval` (`L4_REQUIRES_SECUI`) | **Отсутствует** в mock (только `grant_id`, `max_trust`, пути, `BANK_CARD_DENY`, `effective_taint()`) |
| **Требование S1** ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)) | **Нет** автодопуска на неизвестные внешние `L3`; нужно согласие на точные параметры эффекта | Только нативный `SecUI` | `matches_origin_and_class` — лишь предварительный фильтр; Tier-0 проверяет `binding_version` (предложение `#35`, отсутствует в `v0.9.0`), `allowed_methods`, сегментные `path_prefixes` (RFC 3986), разовый и накопительный `max_budget`, `peer_scope: owner_local_only`, `revoked`, `expires_at_ms`, `policy_sha256` |

**Fail-closed правило `N−1` для `DomainTrustBinding`:** `DomainTrustBinding::validate()` в `v0.9.0` ([vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs)) ради совместимости `N−1` принимает пустые `allowed_methods`, пустые `path_prefixes`, голый `"/"` и `None` в `expires_at_ms`/`max_budget`/`policy_sha256` (вне `BankCard`), а поля `binding_version` в структуре `v0.9.0` нет. По `ADR-0009` в S1 утрата любого обязательного ограничения или `binding_version` на `N−1` **запрещает** запуск (`deny`, fail-closed); для автоповтора требуется явное `has_concrete_l3_approval: true`, `binding_ok: true`, `budget_ok: true`, `idempotent_retry_confirmed: true`, `egress_zone: "allowlisted_external"` и полный набор из 11 строго булевых истинных ключей (`m13.binding_checks`). Отсутствие любого обязательного поля или ключа `binding_checks`, невалидный тип (не строгий `bool`, `None`, число, строка), неизвестное значение перечисления или `false` в ключе с жёстким запретом дают `deny` (никогда не `allow`); явное `has_concrete_l3_approval: false` либо явное `false` в одном из 5 ключей переподтверждения переводят шаг в `require_sec_ui_approval`. Негативные случаи закреплены в `tofu_binding_negative_cases` и `l3_strict_negative_cases`.

**Описание конкретного разрешения (по аналогии с [RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396)):** вместо грубого scope («разрешить внешнюю запись») согласие привязывается к структурированной записи — `{type, origin, method, path_prefix, recipient_subject_id, sensitivity_classes, binding_version, action_sha256, max_budget, expires_at_ms, policy_sha256}`. Согласие на публикацию одного PR не переносится на другой PR, другого получателя или иной метод того же класса `L3`.

**Когда допустим идемпотентный повтор без нового `SecUI`:** одновременно выполняются все 4 условия: (1) `effective_taint() == clean_user_intent`; (2) активная привязка `DestinationTrustStore` проходит все проверки (метод, сегментный префикс, разовый и накопительный бюджет, срок, `owner_local_only`, не отозвана); (3) есть остаток `BudgetEnvelope`; (4) у получателя подтверждена безопасность повтора в действующем окне ([ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md)).

**Широкий доступ не ослабляет ядро:** даже `max_trust: L4` и 24-часовое окно **не** отключают `BANK_CARD_DENY`, `effective_taint()`, `realpath` до `like`, запрет `/` в `mint_subgrant`, первичное `L4`-подтверждение нового домена (TOFU), `SecUI` для `L4` или отзыв пиров. Агент не может менять Tier-0 или политику.

---

## 4. Шесть различных причин отказа (без смешения)

`guanxid` и UI обязаны различать 6 причин (`failure_reasons` в [autonomy_plan_and_policy.json](../../fixtures/epic32/autonomy_plan_and_policy.json)). Ни одна из них не даёт модели права выдать себе допуск или снять запрет.

| # | Код причины | Безопасный исход | Эффектов | Резерв | Можно запросить согласие? | Действие пользователя и условие продолжения |
|---|---|---|---|---|---|---|
| 1 | `no_permission` | Закрыто по умолчанию (нет `permit` / гранта / привязки) | `0` | Не тратится | **Да**, только если проверка исправна и действие не под запретом | Выдать узкий грант / подтвердить конкретный `action_sha256` или оставить шаг отклонённым; пересчитать решение заново |
| 2 | `explicit_deny` | Явный запрет (`forbid`, `BANK_CARD_DENY`, `PEER_REVOKED`, `WEB_TAINT_DENIED`) | `0` | Не тратится | **Нет** (одобрение не обходит `forbid`) | Изменить вход/план или пересмотреть политику отдельным ручным `L4`-изменением; пересчитать решение |
| 3 | `policy_error` | Ошибка правила/проверки (diagnostics Cedar, нет обязательного факта, сбой чтения прав) — **блокирует уже первое затронутое действие** | `0` | Не тратится | **Нет** (это неисправность, не штатное решение по [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md)) | Просмотреть очищенную диагностику; модель может лишь подготовить черновик патча правила. После ручного исправления и валидации — заново вычислить решение |
| 4 | `budget_exhausted` | Превышен `BudgetEnvelope` / `max_budget` домена / квота | `0` | Существующий резерв не теряется | **Нет** (обязательно новое явное увеличение лимита) | Увеличить бюджет задачи/домена или закрыть задачу с частичным результатом |
| 5 | `isolation_unavailable` | Песочница ОС, `worktree`, egress-прокси или доверенный путь `SecUI` недоступны | `0` | Не тратится | **Нет** (опасная работа без изоляции запрещена) | Восстановить среду изоляции / перенести на подходящий узел или выполнить локально вручную |
| 6 | `lost_response` | Неизвестный исход (`maybe_sent`, обрыв после маркера отправки или `COMMIT`) | Неизвестно | **Удерживается** | **Нет** до сверки (повтор вслепую запрещён) | Выполнить сверку через `operation.get_receipt` (`#84`/`#97`) и у получателя; повтор только при доказанной идемпотентности |

**Почему [Cedar](https://docs.cedarpolicy.com/auth/authorization.html) требует отдельной проверки `policy_error`:** Cedar применяет *skip-on-error* — если `forbid`-политика падает во время вычисления, она пропускается, и при наличии `permit` движок возвращает `Allow` с непустым списком ошибок в `diagnostics`. Вторая ловушка (`#80`, [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)): пропущенный обязательный атрибут при условной проверке может дать `Allow` **без** диагностики. Поэтому до `is_authorized` проверяются обязательные факты, а после — непустота `diagnostics.errors`. В обоих случаях S1 возвращает `policy_error` (`0` эффектов) и не считает это штатным решением.

---

## 5. Две независимые ветки, зависимый шаг и тихий режим

Сценарий (`branch_scenario` в [autonomy_execution_and_ui.json](../../fixtures/epic32/autonomy_execution_and_ui.json)):

```mermaid
flowchart LR
  P["План 24ч + preflight (0 эффектов)"] --> A1["Ветка A: локальный патч (L2 worktree)"]
  P --> B1["Ветка B: локальные тесты (L0/L2 ZeroEgress)"]
  A1 -->|"зависимый шаг"| A2["publish_pr (L3, нет согласия)"]
  A2 --> W["Входящие: 1 карточка, резерв сохранён"]
  B1 --> B2["Ветка B завершена"]
  W --> IDLE["Тихий простой: 0 LLM, 0 DB tx, 0 pop-up"]
  B2 --> IDLE
```

- **Условие независимости:** ветка B продолжает работу, только если с веткой A не пересекаются (1) входные/выходные данные, (2) гранты/права (`subgrant` в рамках общего бюджета родителя) и (3) изменяемые цели (разные пути/артефакты). При общем файле или зависимости от итога ветки A — ветка B также ждёт (негативный кейс в фикстуре).
- **Парковка ожидающей ветки** (по смыслу [A2A §7.5–7.6](https://a2a-protocol.org/v1.0.1/specification/) — `input-required` / `auth-required` без удержания соединения):
  - прогресс ветки A сохранён в журнале, `run_id` освобождает исполнителя и закрывает транзакцию SQLCipher;
  - резерв бюджета на ожидающий шаг (или неизвестный исход) **не** освобождается до явного решения/отмены/сверки; при этом в `publish_pr` `50 000` мкUSD удерживаются из бюджета задачи/LLM (`task-patch-publish.budget = 2 000 000` мкUSD), а прямая стоимость внешнего вызова `rcpt-github-pr` равна `0` мкUSD (в пределах `per_call_max_usd_micros: 0` / `cumulative_max_usd_micros: 0`, без противоречия с лимитом домена);
  - в «Входящих» создаётся **ровно 1** карточка на `(task_id, step_id, action_sha256, policy_revision)` без дублей и без повторного списания резерва.
- **Тихий режим Guanxi:** `0` всплывающих запросов, `0` вызовов LLM при пустой очереди готовых шагов. Интерактивный адаптер без пользователя не запускается (`blocked_interactive_adapter`). Системные диалоги ОС **не** отключаются.
- **Важно про A2A:** по спецификации A2A, переход в `auth-required` сам по себе не задаёт права и не заменяет проверку токенов — в Guanxi полномочия всегда проверяет `guanxid`.

---

## 6. Срок, сон, сбой, перевод часов, отзыв и защита от обхода

Таблица переходов и отказов (`lifecycle_and_recovery_cases` в [autonomy_execution_and_ui.json](../../fixtures/epic32/autonomy_execution_and_ui.json)):

| Событие | Что сохраняется | Кто возобновляет / что происходит | Эффект по старому решению |
|---|---|---|---|
| Фиксированное окончание (`now >= expires_at_ms`) | Журнал, артефакты, незавершённые квитанции | Владелец создаёт новый план/грант | **0 отправок** |
| Сон системы | Чекпоинт, резервы, ожидающие карточки, `boot_id` (предложение `#35`, ID процесса/сеанса запуска демона; отдельно от одноразовых якорей `boot_nonce` и `db_commit_epoch` в маркере чистого выхода вне тома данных по `#87`, см. [profile-recovery.md](profile-recovery.md) §5) | После пробуждения перепроверка входа (`data_version`), `permission_revision`, `rules_sha256`, отзывов, бюджета и остатка срока | Без перепроверки — пауза |
| Сбой до `COMMIT` / до маркера `maybe_sent` | Отсутствие маркера отправки | Безопасный повтор с тем же `operation_key` (`#84`/`#97`) после проверки доступа | Не больше 1 эффекта |
| Сбой после маркера `maybe_sent` (потеря ACK) | Маркер `maybe_sent`, удерживаемый резерв | Сначала сверка (`operation.get_receipt` + получатель); повтор только при доказанной идемпотентности в окне | **0 слепых повторов** |
| Перевод часов (назад/вперёд) / недоказанный остаток срока | Журнал и состояние в паузе | Владелец после восстановления достоверного времени (монотонная привязка + порог рассинхрона — см. гипотезу §8) | Привилегированная работа на паузе (`0` отправок) |
| Смена профиля | Данных другого профиля нет в текущем представлении | Рабочий вид, подписки и курсоры очищаются (`ADR-0008`); чужая карточка недействительна | **0 отправок** |
| Отзыв во сне (или смена `A → B → A`) | Аудит и удержанный расчёт (если уже было `maybe_sent`) | Позднее достоверное подтверждение закрывает расчёт 1 раз, но не возвращает права (`ADR-0009`); даже при возврате `revoked: false` (`A → B → A`) устаревшие `permission_revision`/`fencing_epoch` не воскрешают старую карточку | **0 отправок** |
| Ответ на старую карточку после смены получателя / параметров | Новая версия действия | Несовпадение `action_sha256` отклоняется; выпускается новая карточка | **0 отправок** |
| То же неизменённое действие с действующим решением | Квитанция / карточка | Повторная проверка: доверенный канал + профиль → отсутствие `emergency_block` (`!emergency_block`) → актуальные права и `permission_revision` → `rules_sha256` и отзывы → `action_sha256`, `expires_at_ms`, `BudgetEnvelope`, `DomainTrustBinding` → `fencing_epoch` / `pause_epoch` → условная запись `maybe_sent` до первого внешнего байта | Разрешена **1** отправка |

**Запрет обхода (anti-bypass):** если шаг заблокирован или ждёт подтверждения, то же действие нельзя запустить через другой инструмент, CLI-обёртку, MCP-сервер, `shell`, ранее открытое приложение или дочернего агента/сабгрант ([ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md)). На границе исполнения проверяется фактическая цель (`realpath`, origin, метод, путь, дескрипторы), а не имя инструмента.

**Порядок проверок при сбое, отзыве и квитанции (`#84`/`#97`):**
- В эталонной модели восстановления `#101` (`lifecycle_and_recovery_cases`) для единственной отправки (`sends = 1`, `rec-unchanged-valid-action-reverify`) обязательно явное синтетическое состояние `delivery_state: "ready_to_send"` (фаза сразу после устойчивой фиксации маркера `maybe_sent` до первого внешнего байта; не путать с wire-значениями `#84`/`#97` `not_sent | maybe_sent | acked`). При `delivery_state: "acked"` повтор строго запрещён (`sends = 0`, `already_acked_no_repeat`, `safe_to_retry_after_recheck = false`, `reserve_action = "already_settled_no_double_charge"`). При отсутствии `delivery_state`, неизвестном значении/типе или отсутствии/невалидном типе любого обязательного поля (`emergency_block`, `revoked`, `now_ms`/`expires_at_ms`, SHA-256 хеши, булевы флаги повторной проверки) отправка запрещена и неопределённый резерв не освобождается (`sends = 0`, `reconcile_first = true`, `safe_to_retry_after_recheck = false`, `reserve_action = "hold_until_reconciled"`).
- Если после изоляции профиля у операции уже зафиксирован маркер `maybe_sent`, приоритет имеют `reconcile_first` и удержание резерва — даже при последующем отзыве, истечении дедлайна или сдвиге часов (`0` слепых повторов).
- Проверка квитанции: доверенная личность и изоляция профиля → текущие права чтения/видимости (до lookup ключа; fail-closed при недоступности метаданных прав) → сравнение `params_schema_version` (множественное число, согласовано с `#84`/`#97` и `#87`) и `request_digest` (с учётом полей-предусловий `fencing_epoch`, `expected_epoch`, `expected_pause_epoch`, `view_epoch`, `boot_id`) → выдача квитанции или конфликт **`-32008` (`IDEMPOTENCY_CONFLICT`, запланировано)**.
- `-32008` возвращается **только** разрешённому субъекту с видимостью ключа при несовпадении payload или `params_schema_version` под тем же `operation_key` и только при поддержке сервером `rpc_replay_v1` (в `v0.9.0` кода `-32008` нет, ретроактивно `v0.9.0` не меняется; клиент проверяет доступную версию/`capabilities`, а `-32602` остаётся для синтаксически некорректных параметров). Отсутствие видимости никогда не раскрывает существование ключа: на `operation.get_receipt` в чужом профиле возвращается `-32006` (`NOT_FOUND`) с `error.data.receipt_state: "absent"`; на мутирующем `profile.switch_build` в чужом профиле — `-32001` (`forbidden_profile`, `scn-01`) до lookup ключа; при отозванных правах в своём профиле — `-32001` (`POLICY_DENIED`) **без** `receipt_state` и без `-32008`. По `ADR-0007` значение `receipt_state: "absent"`, потеря или истечение квитанции и `-32601` от старого сервера **не** доказывают отсутствие эффекта.

---

## 7. Шесть экранов, сверка с `methods.rs` и границы доверия

### 7.1. Матрица 6 экранов (`screens_matrix`)

Обычная карточка интерфейса (`StructuredPanel` / Tauri) **никогда** не заменяет `SecUI` и не доказывает личность владельца (`IpcPeerIdentity`).

| Экран | Состояние | Существующие RPC `v0.9.0` | Предложения (`#35`/`#84`/`#91`/`#97`, не в `v0.9.0`) | Источник данных | После обрыва связи |
|---|---|---|---|---|---|
| «Новая задача» | Черновик поручения в личном профиле (`0..1` проект) | `task.create`, `policy.evaluate`, `capability.list`, `system.version` | `operation_key` / `params_schema_version` (`#97`), `capabilities: ["rpc_replay_v1"]` в `system.version`; привязка `profile_id`/`project_id`/`session_id` (`#78`) | Оркестратор + `guanxid` (SQLCipher после `#109`) | При неизвестном исходе `task.create` — сверка `operation.get_receipt` (на `v0.9.0` → `-32601`, локально `unsupported_server`, без автоповтора) |
| «План» | Согласованный план 24 ч, preflight (`0` эффектов), пробелы прав и адаптеров | `policy.evaluate` (**мутирующий в `v0.9.0`**: `L4`/`CriticalBiometric` двигает `next_approval_seq` и пишет `ApprovalRequested` с жёстким `trust_level: TrustLevel::L4`), `policy.mint_subgrant`, `capability.list`, `vault.resolve_ref` (**мутирующий в `v0.9.0`**: выделяет `mock_handle_{seq}`, двигает `next_handle_seq` и падает при `governor_paused`; не подходит для zero-effect preflight), `system.health` | `vault.list_domain_bindings`, `vault.grant_domain_binding` (`L4`, `SecUI`), `DomainTrustBinding.binding_version` (`ADR-0009`), `preflight`-флаг/схема и read-only preflight RPC (`D-A5`); `boot_id` в `system.health` | `guanxid` + манифесты инструментов | Перечитывание подтверждённого плана; поздние внешние данные остаются отдельно от плана |
| «Выполнение» | Ветки A/B, прогресс, расходы, резерв, ожидание | `task.append_journal`, `task.get_handoff`, `task.acquire_lease`, `governor.snapshot`, `agui.poll_events` | `operation_key`, `lease_still_current`, `pause_epoch`, scoped-курсор `agui.poll_events` (`profile_id`, `subject_id`, `scope_id`, `permission_revision`, `view_epoch`), `inbox.get` | `guanxid` (журнал и квитанции; буфер AG-UI `1_000 / 16 MiB` не авторитетен) | Сброс чужого `view_epoch`; свежий снимок + догоняние с scoped-курсора; `maybe_sent` показывается как «Неизвестно — требуется сверка» |
| «Входящие» | Единая очередь ожидающих действий (`1` карточка на действие) | `agui.poll_events` (ограничен кольцевым буфером), `agui.submit_panel_action` (только `{accepted: true}`), `memory.confirm_t2` (не доказывает личность) | `inbox.list`, `inbox.get` (авторитетно из SQLCipher), `operation.get_receipt`; привязка решения к `approval_id`, `action_sha256`, `version`, `expires_at_ms`, `decision_state`, `execution_state` | SQLCipher профиля в `guanxid` (предложение `#91`) | Буфер AG-UI мог вытеснить событие; UI восстанавливает очередь из `inbox.list`, устаревшие карточки помечаются и не отправляются |
| «Подтвердить правило» | Согласие на конкретный `L3`/`L4`, `CapabilityDiff`, первый TOFU или `T2_PROPOSED` | `policy.evaluate` (выдаёт `ApprovalRequested` только для `L4`/`CriticalBiometric` в mock), `memory.confirm_t2` | `vault.grant_domain_binding` (`L4`), `vault.revoke_domain_binding`, нативное решение `SecUI` (`LAContext` / PIN) с `policy_sha256` и привязкой к `inbox_item_id` и доверенному субъекту | Нативный `SecUI` (`#37`, `0 JS`) + запись решения в SQLCipher | При обрыве — решение считается неподтверждённым до чтения `inbox.get` / `operation.get_receipt`; карточка UI **не** заменяет `SecUI` |
| «Пауза выполнена» | `governor_paused = true`, `emergency_block`, фаза остановки, припаркованные аренды, неподтверждённые удалённые узлы | `governor.pause_all`, `governor.snapshot`, `governor.resume` (`v0.9.0` отклоняет непустые `params`), `mesh.revoke_peer`, `system.health`, `system.shutdown` | `governor.emergency_stop`, `governor.clear_emergency_block` (`L4`, `#87`/`#35`), `emergency_block` и `phase_reached` в `governor.snapshot`, `pause_epoch` в `governor.snapshot`/`governor.pause_all`, `expected_pause_epoch` в `governor.resume` (переход `wire_shape.rs` с `validate_no_params_shape` на объектную проверку с `N−1` `None`/`null`/`{}`), `boot_id` в `system.health`/`system.shutdown` | `guanxid` Governor (через независимый доверенный канал при зависшем UI, `ADR-0009`) | Показывает «Состояние не подтверждено», пока `governor.snapshot` / `system.health` не подтвердят `governor_paused` и `emergency_block` (в `v0.9.0` `phase_reached` возвращает только `PauseAck` от `governor.pause_all`, а не `ResourceSnapshot`/`HealthResponse`); `governor.resume` **никогда** не снимает `emergency_block` даже при верной `expected_pause_epoch` — снять запрет может только отдельное `L4`-подтверждение `governor.clear_emergency_block`, которое само по себе не перезапускает задачи (`auto_resume_tasks = false`; возобновление без свежей `expected_pause_epoch` также отклоняется) |

### 7.2. Сверка со всеми 21 методами `v0.9.0` ([methods.rs](../../crates/guanxi-contract/src/rpc/methods.rs))

| Read-only (`7` методов) | Mutating (`14` методов) |
|---|---|
| `system.health`, `system.version`, `task.get_handoff`, `memory.query_prompt`, `governor.snapshot`, `capability.list`, `agui.poll_events` | `system.shutdown`, `policy.evaluate`, `policy.mint_subgrant`, `vault.resolve_ref`, `task.create`, `task.append_journal`, `task.acquire_lease`, `memory.put`, `memory.confirm_t2`, `governor.pause_all`, `governor.resume`, `capability.invoke`, `mesh.revoke_peer`, `agui.submit_panel_action` |

**Ограничения `v0.9.0`, проверенные по коду:**
- `RpcErrorCode` ([rpc/mod.rs](../../crates/guanxi-contract/src/rpc/mod.rs)) содержит `-32700..-32603` и `-32001..-32007`. Кода `-32008` (`IDEMPOTENCY_CONFLICT`) в baseline `v0.9.0` **нет**; в совместной сборке со смежным PR `#97` допускается только точная пара `IDEMPOTENCY_CONFLICT = -32008` без дубликатов как opt-in для `rpc_replay_v1` (`test_autonomy.py` проверяет оба варианта и отклоняет любые другие дополнительные коды, а сам gate `rpc_replay_v1` проверяется отдельно в `#97`).
- `governor.resume` ([wire_shape.rs](../../crates/guanxi-contract/src/rpc/wire_shape.rs)) проходит `validate_no_params_shape`: непустой объект `params` отклоняется. Для `expected_pause_epoch` в `#35` нужна объектная проверка с сохранением `None`/`null`/`{}`. В `v0.9.0` mock (`MockEngine::resume_with_budget`) флага `emergency_block` ещё нет; в целевом `#32`/`#33` проверка `!emergency_block` обязательна даже при верной `expected_pause_epoch` ([profile-recovery.md](profile-recovery.md) §5).
- `agui.poll_events` ([dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs)) принимает только `since_seq` и `limit`; буфер ограничен `1_000` событий / `16 MiB` ([engine/mod.rs](../../crates/guanxid/src/engine/mod.rs)).
- `agui.submit_panel_action` ([engine/mesh_agui.rs](../../crates/guanxid/src/engine/mesh_agui.rs)) возвращает `{accepted: true}` без привязки к `approval_id`, `action_sha256` и `operation_key`.
- `memory.confirm_t2` ([engine/memory.rs](../../crates/guanxid/src/engine/memory.rs)) проверяет лишь формат клиентского `confirmed_by` (не доказывает личность) и `memory.query_prompt` скрывает `T2_PROPOSED`.
- `T2ProposalQueued` передаёт полный `MemoryEntry.content`; `CapabilityDiff` и `SecUiApproval` не имеют ни `AgUiEvent`, ни RPC чтения.
- `vault.resolve_ref` ([engine/vault.rs](../../crates/guanxid/src/engine/vault.rs)) и `policy.evaluate` ([engine/policy.rs](../../crates/guanxid/src/engine/policy.rs)) помечены `read_only: false`: `vault.resolve_ref` выделяет `mock_handle_{seq}`, двигает `next_handle_seq` и падает при `governor_paused`; `policy.evaluate` на `L4`/`CriticalBiometric` двигает `next_approval_seq` и пишет `ApprovalRequested` с жёстким `trust_level: TrustLevel::L4`.
- `DomainTrustBinding` ([vault_ipc/mod.rs](../../crates/guanxi-contract/src/vault_ipc/mod.rs)) не содержит `binding_version` (требуемой `ADR-0009`) и ради `N−1` допускает пустые `allowed_methods`, пустые `path_prefixes`, голый `"/"` и `None` в `expires_at_ms`/`max_budget`/`policy_sha256` (вне `BankCard`).
- `ResourceSnapshot` ([governor.rs](../../crates/guanxi-contract/src/governor.rs)) и `HealthResponse` ([rpc/dtos.rs](../../crates/guanxi-contract/src/rpc/dtos.rs)) отдают лишь `governor_paused: bool`; `phase_reached: GovernorPhase` есть только в `PauseAck` от `governor.pause_all`.

**Предлагаемые методы (все отсутствуют в `v0.9.0`, требуют `#35` + `needs:joint-review` + `0 drift`):** `operation.get_receipt` (`read_only`, минимум `#97`), `inbox.list` и `inbox.get` (`read_only`, `#91`), `vault.list_domain_bindings` (`read_only`), `vault.grant_domain_binding` (`L4`, `SecUI`), `vault.revoke_domain_binding`, а также из `#87` — `governor.emergency_stop` и `governor.clear_emergency_block` (`L4`, не перезапускает работу; см. [profile-recovery.md](profile-recovery.md) §8).

### 7.3. Открытые решения к `#35` (`needs:joint-review`)

Эти пункты **не** утверждаются в `#101` в одностороннем порядке (как и `D-01`/`D-02` в `#78`):

- **`D-A1`** — формат и TTL квитанций `operation.get_receipt` для всех 14 мутирующих методов (`#84`, `#97`) и список допустимых `receipt_state`. Имя поля версии параметров сведено к `params_schema_version` (множественное число), код конфликта payload/версии для разрешённого субъекта — предлагаемый `-32008` (`IDEMPOTENCY_CONFLICT`, без изменения `v0.9.0` и с учётом `rpc_replay_v1`; отсутствие видимости не раскрывает существование ключа, `-32602` остаётся для некорректного формата параметров).
- **`D-A2`** — wire-схема карточки `inbox.list`/`inbox.get` (`approval_id`, `inbox_item_id`, `action_sha256`, `policy_sha256`, `decision_state`, `execution_state`, `expires_at_ms`) и вынос сырого `MemoryEntry.content` из `T2ProposalQueued`.
- **`D-A3`** — способ привязки `L3` (не-биом. конкретное согласие) vs `L4` (`SecUI` `LAContext`) на Linux/Windows и при отсутствии Swift-хелпера (до доступности независимого пути привилегированные сценарии блокируются, `ADR-0009`).
- **`D-A4`** — контракт `emergency_block`, `governor.emergency_stop`, `governor.clear_emergency_block` (`L4`, само по себе не перезапускает работу), `expected_pause_epoch` в `governor.resume` (никогда не снимает `emergency_block` даже при верной эпохе паузы), `phase_reached` в `governor.snapshot` и различение `boot_id` (`system.health`/`system.shutdown`, ID сеанса запуска демона) от внетомных якорей `boot_nonce`/`db_commit_epoch` (`#87`) с полным `N−1`.
- **`D-A5`** — порядок и формат preflight-отчёта (`policy.evaluate` dry-run vs отдельный read-only вызов) без создания побочных эффектов.
- **`D-A6`** — порог допустимого расхождения часов (`clock_skew_margin`) и формат монотонного якоря между сном и пробуждением.
- **`D-A7`** — политика резервирования бюджета на ожидающий шаг (удерживать полностью, частично или освобождать до точки `maybe_sent` при явном запрете запуска без повторной проверки баланса).

---

## 8. Сценарий наблюдения на 24 часа ([ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md))

Проверка делится на две независимые фазы. **Виртуальная симуляция не заменяет реальные 24 часа (`#113`).**

1. **Фаза 1 — синтетическое время (`$0`, CI):** детерминированный прогон часов (старт, сон, сбой до/после `COMMIT` и `maybe_sent`, перевод часов вперёд/назад, пробуждение за 24 ч, отзыв во сне, смена получателя, 2 ветки + простой, 6 причин отказа). Проверяет логику и инварианты, но не таймеры ОС и не реальную нагрузку.
2. **Фаза 2 — реальное время (`24 ч`, `#113`):** отдельные условия прогона — `git_sha`, железо, ОС, версии библиотек, модель (если есть), сборка, хеш политики, прогрев, повторы и команда воспроизведения. Прогрев не скрывает холодную серию.

**Обязательные счётчики:** завершённые шаги, ожидающие шаги, уникальные карточки человеку (и подавленные дубли), **вызовы LLM в тихом простое** (цель `0`), расход токенов/USD и удержанные резервы, отказы раздельно по 6 причинам, таймауты, неподтверждённые удалённые узлы, CPU, RSS, пиковая глубина и возраст очереди.

**Взаимоисключающие исходы когорты подачи** (конец наблюдения ≥ последний дедлайн; сумма строго равна числу поданных; поздние события после отсечения пишутся отдельно без двойного учёта):
`refused_pre_admission` + `expired_pre_eval` + `policy_error` + `timely_decision` + `late_decision` + `still_unresolved` = `submitted`.
Штатный запрет вовремя считается решением; `policy_error` решением не считается; позднее разрешение не запускает действие.

**Правило процентилей (`ADR-0010`):** p50/p95/p99 — ближайший ранг `ceil(p × N)` с нумерацией от `1`, плюс максимум и доля нарушений. Равенство нарушает строгий порог `<`. Медленные вызовы не удаляются; процентили окон не усредняются; процентили стадий не складываются; при `N = 0` успех не засчитывается.

| Метрика | Начало → конец измерения | Знаменатель | Порог | Статус |
|---|---|---|---|---|
| Обычный Cedar (16 правил, 1 поток) | вход → выход прогретого `is_authorized` | все вызванные проверки | `p95 < 100 мкс`, `p99 < 250 мкс` | Принято (`ADR-0010`) |
| Плотный Cedar (512 и 1024 правил) | вход → выход прогретого `is_authorized` | отдельно 512 и 1024 | `p95 < 1 мс`, `p99 < 2 мс` | Принято (`ADR-0010`) |
| Всплеск (16 правил, 100/100 мс, 4 воркера, 256 мест, дедлайн 5 мс) | подача → исход (вкл. просроченные) | принятые (задержка) / все поданные (доля без решения) | `p95 < 3 мс`, `p99 < 5 мс`, без своевременного решения `<= 0,1%` | Принято (`ADR-0010`) |
| `PAUSE ALL` (Gate / OS / Drain+VRAM) | вызов команды → завершение фазы | все команды паузы | `max < 50 мс` / `max < 200 мс` / `max <= 2 000 мс` (`1 000 мс` drain, `1 500 мс` grace) | Принято (`ADR-0009`, `governor.rs`) |
| Отзыв пира (`Chaos C6`) | вызов `mesh.revoke_peer` → Cedar deny + close + `SIGKILL` воркера | все поданные отзывы | `p95 < 500 мс` (строго `<`, справочная цель) | Принято (`mesh_ops.rs`, [profile-recovery.md](profile-recovery.md) §7) |
| Dendrem 50K / возврат поколения / накладные расходы | по `ADR-0010` | отдельно на профиль | `p95 < 30 мс` / `< 1 с` / `<= 5%` | Принято (`ADR-0010`) |
| C7, трек 7A (`N = 201 + 201`, `$0`, `< 2 с`) | проверка набора до округления | отдельно FPR (201) и FNR (201) | 0 ошибок; Wilson 95% `<= 1,88%` до округления (`N=201`: `1,8753%`, `N=200`: `1,8845%` отказ) | Принято (`ADR-0010`) |
| Уведомление об ожидающей карточке | фиксация `RequireSecUiApproval` в SQLCipher → видимое событие в `inbox.list` + AG-UI | все созданные уникальные карточки | `p95 < 500 мс`, `p99 < 1 500 мс`, `max < 5 000 мс`, доля превышений `<= 0,1%`, таймаут `5 000 мс` | **ГИПОТЕЗА** (подлежит замеру в `#34`/`#39`/`#113`) |
| Снимок при переподключении «Входящих» | запрос `inbox.list` после обрыва → первый согласованный снимок | все переподключения | `p95 < 500 мс`, `p99 < 1 500 мс`, `max < 5 000 мс`, доля превышений `<= 0,1%`, таймаут `5 000 мс` | **ГИПОТЕЗА** (подлежит замеру в `#33`/`#39`/`#113`) |
| Ожидание сверки `lost_response` до эскалации | запись `maybe_sent` без ACK → переход в ручную сверку | все `maybe_sent` без ACK | `p95 < 15 000 мс`, `p99 < 25 000 мс`, `max < 30 000 мс`, доля превышений `<= 0,1%`, таймаут `30 000 мс` (на 1 цикл сверки) | **ГИПОТЕЗА** (зависит от адаптера получателя) |

**Отдельный порог допуска часов (не метрика задержки и не `nearest_rank_ceil`):** `clock_skew_margin_on_wake <= 60 000 мс` при сравнении RTC/wall-clock и монотонного якоря на пробуждении; при превышении привилегированные шаги ставятся на паузу (**ГИПОТЕЗА**, подлежит проверке в `#33`/`#113`, `D-A6`).

---

## 9. Дополнения P1 (не блокируют обязательный срез S1)

- Автоматическая сверка `lost_response` через адаптеры конкретных внешних API (GitHub PR, почта) сверх базового `operation.get_receipt`.
- Расширенная история сборок и визуальное сравнение версий плана (свыше минимума `ADR-0009`).
- Живой доступ `live_grant` (`#88`), группы и подписки вне LLM (`#95`, `#96`, `#98`), массовое управление сессиями (`#90`, `#99`).
- `Eval-DLP` трек 7B (E2E AgentDojo, отсекается по `Cut #6`) и внешняя `A2A`-интеграция на границе.
