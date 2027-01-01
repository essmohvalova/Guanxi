# Финальный барьер допуска (`#106`, `area:runtime`)

- **Статус:** локальная реализация `crates/guanxid/src/storage/finalgate.rs` и `crates/guanxid/src/storage/finalgate/facts.rs` (без правок `crates/guanxi-contract` и без расширения публичного API `guanxid`).
- **Связанные решения:** [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0007](../adrs/ADR-0007-core-persistence-and-delivery.md).
- **Проверки:** в рамках этой правки сборка, тесты и git не запускались; прогон `cargo test -p guanxid` и независимое ревью выполняет диспетчер.

## 1. Архитектура барьера

`FinalAdmissionService` оборачивает существующие модули внутри одного `ProfileWriter` и одной `StorageTx` (`TransactionBehavior::Immediate`, `locking_mode = EXCLUSIVE`):

1. **Вне транзакции:** проверка `AdmissionGate`, `deadline_ms`, `validate_request_facts` (обязательные факты, канонический HTTPS `origin`, uppercase HTTP `method`, строгий RFC 3986 §3.3 `path`, совпадение `operation_intent` и `body_sha256` для разделения чувствительных операций на `/graphql`, `OwnerLocalOnly`, `PolicyRequestContext::effective_taint()`, безусловный `BankCardDenied` для LLM/CDP и сырых полей, условия повтора Outbox), сверка `PreflightSnapshot`, блокирующая проверка `PolicyStore::with_active_snapshot_locked` и разрешение отдельного HMAC-ключа через `DestinationTrustHmacKeyResolver`.
2. **Одна транзакция `admit_in_tx`:**
   - `atomic::verify_command_access` (привязка файла профиля и `atomic_authority`);
   - `budgets::binding_usage_excluding_self` (учёт `spent + reserved/possible_send` без двойного счёта собственной активной брони);
   - `trust::verify_domain_binding_record` (HMAC, `TrustFreshness`, версия, `policy_sha256`, `allowed_methods`, `path_prefixes`, `max_budget`, `OwnerLocalOnly`, `CleanUserIntent`);
   - `grants::admit_grant_action_with_domain` (полная цепь грантов, root-пины и реальный Cedar `#85`);
   - `build_trusted_budget_context` с пустым списком `grants` и канонической меткой политики `"{generation}:{bundle_sha256}"` вызывает `budgets::bind_admitted_grant(context, &admitted)` (`#105`), передавая фактические поля запроса (`owner`, `profile`, `actor`, `grant_id`, `grant_version`, `action_id`, `policy`, `source`, `tariff.max_price`) и локально проверяемые `#106` `binding_id`/`binding_version`; ручное копирование `admitted.chain_limits()` удалено;
   - `budgets::reserve_budget` → `budgets::check_coverage` (сверка `binding_usage_excluding_self` и расчёт общих `AdmissionDeadlines` по `request.deadline_ms`, `binding_deadline_ms`, `source` и всем грантам `admitted.chain_limits()` с учётом их сохранённых сроков в БД через `budgets::account_balance`, `retry.budget_expires_at_ms` и остатку `request_budget.max_wall_time_ms`) → повторная проверка сроков, `AdmissionGate`, `PolicyStore::with_active_snapshot_locked` → `budgets::mark_possible_send` → финальная внутритранзакционная сверка перед `COMMIT`.
3. **После `COMMIT`:** `SingleUsePermit` (без `Clone`/`Copy`) создаётся строго после `SubmitOutcome::Committed` и повторно сверяется с `AdmissionDeadlines` (включая защиту от отката часов), `AdmissionGate`, общим in-memory барьером `ControlRevocationBarrier` (обновляется в `FinalGateTxHandler` для `submit_control_revoke_grant` и `submit_control_revoke_binding` до возврата `Ok`) и `PolicyStore::with_active_snapshot_locked` перед единственным вызовом `ControlledExecutor`. При `UncertainOutcome` или `AlreadyMarked` (`PossibleSend`) выпуск запрещён, автоматический retry не выполняется, резерв остаётся удержанным до сверки.

## 2. Недостающие поля для `#35` (N−1, вне правок контракта)

`crates/guanxi-contract` не менялся. Для согласования в `#35` (совместное ревью) в `VaultResolveRequest` и `ActionEnvelope` отсутствуют:

- точный подготовленный исполнителем HTTP `method`, канонический RFC 3986 `path`, `operation_intent` и `body_sha256` (для разделения операций на одном `/graphql`);
- установленный каналом `node_id` и привязка `binding_id` / `expected_binding_version` / `grant_version` / `authority_revision`;
- явный признак наличия taint-факта (`taint_fact_present`) для закрытия N−1-пробела;
- явный признак подтверждённой идемпотентности и срока `BudgetEnvelope` для повтора Outbox (`#107`).

## 3. Отложенные интеграции и остаточные риски

- Интеграция с доставкой и сверкой Outbox (`#107`), подстановкой секрета/DNS/редиректами (`#33`), SecUI (`#37`) и демоном (`#109`).
- Кросс-проверка `Control`-отзыва при реальной нагрузке, тестирование Windows/Linux и `cargo clippy` / `cargo fmt` остаются на прогоне диспетчера.
