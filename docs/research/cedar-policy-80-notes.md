# Исследовательская записка: `cedar-policy 4.16.0`, ошибки диагностики и дельты контракта (`#80`)

- **Задача:** `#80 [S1 · P0]` (родитель `#32`)
- **Связанные документы:** [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [aws-cedar.md](../external/aws-cedar.md), [rustcrypto-security.md](../external/rustcrypto-security.md)
- **Зависимости в `Cargo.lock`:** `cedar-policy 4.16.0`, `hmac 0.12.1`, `sha2 0.10.9`, `subtle 2.6.1`, `zeroize 1.9.2`.
- **Область реализации:** изолированный модуль `crates/guanxid/src/authorization/` и тесты `crates/guanxid/tests/policy_authorization.rs`. Связь с PolicyPort проверяется в #85, с локальным демоном в #109 и с внешними исполнителями в #33.

## 1. Подтверждённая семантика `cedar-policy 4.16.0`

| Сценарий | Ответ сырого Cedar | Решение обёртки `guanxid::authorization` | `allow_execution` |
| --- | --- | --- | --- |
| `permit` + `forbid when { context.taint }`, пустой контекст | `Allow`, 1 ошибка, 1 причина | `EvaluationFault` (`MissingAttribute`) | `false` |
| `permit` + `forbid when { context has taint && context.taint }`, пустой контекст | `Allow`, 0 ошибок | До Cedar: `EvaluationFault` (`MissingRequiredFact`) при `taint_fact_present == false` | `false` |
| Пустой `PolicySet` | `Deny`, пустой `reason()`, 0 ошибок | `ImplicitDeny` | `false` |
| `permit` + безусловный `forbid` | `Deny`, `reason()` не пуст, 0 ошибок | `ExplicitForbid` | `false` |
| `permit` + безусловный `forbid` + ошибочный `forbid` | `Deny`, `reason()` не пуст, 1 ошибка | `EvaluationFault` + `secondary_reason = "explicit_forbid"` | `false` |
| Ошибочный `forbid` без `permit` | `Deny`, пустой `reason()`, 1 ошибка | `EvaluationFault` + `secondary_reason = "implicit_deny"` | `false` |
| Валидный `forbid` с `context.amount + context.bonus > 100` при `i64::MAX + 1` | `Allow`, 1 ошибка (integer overflow) | `EvaluationFault` (`IntegerOverflow`) | `false` |
| Валидный `forbid` со ссылкой на отсутствующую сущность `Guanxi::Resource::"marker"` | `Allow`, 1 ошибка (entity does not exist) | `EvaluationFault` (`MissingEntity`) | `false` |

## 2. Изоляция областей и поведение при сбоях

- **Дефектный кандидат:** `stage_and_validate` отвергает бандл целиком при любой ошибке целостности, подписи (`hmac::Mac::verify_slice`), схемы, парсинга, `ValidationMode::Strict`, отсутствии обязательных `forbid`, превышении `MAX_EXAMPLES_PER_BUNDLE` (`TooManyExamples`) или провале примеров (включая отсутствие обязательных полей из `required_context_fields` в `PolicyExample.context_json`). Автоматическое удаление ошибочного `forbid` запрещено. `global_forbid_policy_ids` проверяется на `Effect::Forbid` (проверка неограниченности `action` не реализована). Срок действия `TrustedKey` проверяется в `stage_and_validate`.
- **Ограничения на сущности:** массивы базовых и дополнительных сущностей (`base_entities_json`, `PolicyEvalRequest::entities_json`) ограничены `1024` элементами в `bundle.rs`; дубликаты UID отклоняются.
- **Классификация ошибок Cedar и контекста:** `classify_cedar_error_display` отрезает префикс `error occurred while evaluating policy \`...\`: ` и удаляет закавыченные/backtick-фрагменты до сопоставления фиксированных фраз `EvaluationError`. При нераспознанном ID `matched_policy_id` остаётся `None`. Ошибки `Context::from_json_value` разделяются на `MissingRequiredFact`, `TypeError` и `InvalidRequest` по данным скомпилированной схемы (`SchemaFragment::to_json_value` для `CedarSchema` и JSON-схемы), без парсинга текста диагностик.
- **Граница аудита и согласованность запроса:** `req.scope` и `req.action_id` попадают в аудит только при наличии в `gen.scopes` / `gen.known_action_ids`; `policy_id` и `PolicyDecision.matched_rule` проходят через `sanitize_audit_label`. Расхождение `req.envelope.action_id != req.action_id` завершается отказом `InvalidRequest`. `warning_queued_us` фиксируется после записи/обновления события в `InMemoryAuditSink` и совпадает с `AuthorizationOutcome.warning_queued_us`.
- **Область действия (`scope`):** сбой правила для `action == Guanxi::Action::"dest.check"` не мешает независимой проверке `file.read`. Сбой общего `forbid` останавливает все затронутые действия до исправления данных/политики и новой проверки.
- **Замена поколения и отзыв во время вычисления:** `CedarAuthorizer::evaluate_with_hook` перепроверяет `generation`, `revocation_epoch`, срок годности и `deadline_ms` после вызова `is_authorized`. Поздний или устаревший ответ отбрасывается.
- **Откат, монотонность и перезапуск:** `publish` поднимает `min_bundle_sequence` и фиксирует `min_sequence_bundle_sha256`, блокируя откат и подмену на другой бандл при равном `bundle_sequence` (`SequenceRollback`), допуская повторную загрузку того же бандла после рестарта без перезаписи `previous` при совпадении `(bundle_sequence, bundle_sha256)`. `rollback_to_previous` создаёт новое монотонное поколение `generation`, сохраняя `RevocationState`, `min_bundle_sequence` и `min_sequence_bundle_sha256`. `max_clock_skew_ms` сохраняется в `PolicyGeneration` и согласованно учитывается при проверке `issued_at_ms` в `stage_and_validate`, `publish` и `is_fresh` (не продлевая `expires_at_ms`). `FileRevocationPersistence::load` проверяет наличие через `fs::symlink_metadata`, отклоняет симлинки и не-файлы (на Unix также `O_NOFOLLOW | O_NONBLOCK`), возвращает `Ok(None)` только при `ErrorKind::NotFound` и `!require_existing`. `save` проверяет монотонность перед атомарной заменой (`temp -> sync_all -> rename`, `0600` на Unix) и на Unix синхронизирует родительский каталог (`.` для относительного пути без родителя), проверяя ошибки `dir.sync_all()` кроме `EINVAL`/`ENOTSUP`. Поле `integrity_sha256` в `RevocationState` — неключевой SHA-256 (ловит случайное повреждение/усечение, не локальный откат с пересчётом `reseal()` до `load()`).
- **Нормализация ID и отзыв:** `is_id_revoked` проверяет `trimmed` и исходный ID (для всех 5 целей отзыва и `active_snapshot_for_scope`); после проверки отзыва `CedarAuthorizer` отклоняет ненормализованные/управляющие/пустые/`>256`-байтные `grant_id` и `peer_id` с `InvalidRequest`. `emit_fault` принимает `Option<&str>` (литерал `"none"` не превращается в `None`) и санитизирует `bundle_version` до передачи стороннему `AuditSink`; `MAX_AUDIT_ACTION_LEN = 128` согласован с `MAX_META_ID_LEN`. `extract_cedar_error_parts` выбирает самый длинный совпадающий `known_id`.

## 3. Перечень локальных типов и дельт для `#35` (`guanxi-contract`)

Контракт `crates/guanxi-contract/` в `#80` не изменялся. Локальные структуры в `crates/guanxid/src/authorization/` для рассмотрения в `#35` (N−1, `needs:joint-review`) и `#37` (аудит/SecUI):

1. `PolicyOutcomeCode` (`Allow | ImplicitDeny | ExplicitForbid | EvaluationFault`).
2. `PolicyErrorClass` — закрытый классификатор без утечки сырых строк Cedar.
3. `PolicyAuditEvent` и контракт `AuditSink` для `#37`.
4. `PolicyEvalRequest` — обёртка над `ActionEnvelope` с явным флагом `taint_fact_present`, `expected_generation`, `deadline_ms`, `AuthorizationMode` (`Standard | FullAccess`), `EffectState` (`NotStarted | PossiblySent`) и схемной проекцией `context`.
5. `TrustedPolicyConfig`, `PolicyBundleCandidate`, `RevocationState` — локальная схема аутентификации и хранения отзывов (миграция на Ed25519/Keychain в `#33`).

## 4. Оставшиеся интеграционные проверки

- Проверка конверта действия и цели в #85, RPC в #109. Выбор подписи и интеграция с системным хранилищем ключей остаются за #33.
- Надёжная доставка аудита, предупреждений и SecUI (`#37`); изменение общего контракта и закрытие N−1-пробела `taint_fact_present` (`#35`).
- Кросс-платформенные проверки Linux/Windows (на non-Unix `open_regular_nofollow` работает без `O_NOFOLLOW`).
- Замеры задержек и очередей по [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md) (`#93`/`#110`).
