# Заметки реализации: оценка одного действия в AWS Cedar (`#85`)

- **Задача:** `#85 [S1 · P0]` (родитель `#32`)
- **Связанные решения:** [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md), [ADR-0008](../adrs/ADR-0008-sessions-and-delegated-context.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [ADR-0010](../adrs/ADR-0010-runtime-measurement-and-c7.md), [cedar-policy-80-notes.md](cedar-policy-80-notes.md)
- **Область кода:** `crates/guanxid/src/authorization/` (`providers.rs`, `domain.rs`, `target_guard.rs`, `policy_bundle_v1.rs`, `decision.rs`, точечные тайминги и `pub(crate)`-хелперы в `authorizer.rs`, экспорт в `mod.rs`), интеграционные тесты `crates/guanxid/tests/policy_decision*.rs`.
- **Не изменялись:** `crates/guanxid/src/engine/`, CLI, `crates/guanxi-contract/` (заморожен), `Cargo.toml` и `Cargo.lock`.

## 1. Таблица решений «действие × уровень × происхождение × обязательные факты»

| `ActionClass` (Cedar action) | Мин. `TrustLevel` | Происхождение (`effective_taint`) | Обязательные проверенные факты | Ожидаемое решение |
| --- | --- | --- | --- | --- |
| `ReadOnly` (`file.read`, scope `files`) | `L0` | `CleanUserIntent` | Владелец/профиль/проект, валидный `GrantToken`, `realpath` внутри `allowed_paths`, `egress_zone` ∈ `{ZeroEgress, LocalOnly}`, `file_intent` ∈ `{None, ReadOnly}` | `Allow` + запечатанный `VerifiedTarget` (`O_RDONLY`, single-use); `WriteExisting`/`CreateNew` → `EvaluationFault(InvalidRequest)` |
| `ReadOnly` (`file.read`) | `L0` (`<= L1`) | `UntrustedWeb` / `UntrustedExternal` | То же + `ZeroEgress`, без `vault_refs`, без `BankCard`/`GovIdDocument` | `Allow` + `VerifiedTarget` (`O_RDONLY`); любой egress/`vault_refs`/`L3–L4`/записывающий `file_intent` → отказ |
| `DraftLocal` (`draft.write`, scope `files`) | `L1` | `CleanUserIntent` | Владелец, грант, `realpath` внутри доверенного `worktree_root`, `{ZeroEgress, LocalOnly}` | `Allow` + `VerifiedTarget`; без `worktree_root` или ниже `L1` → `Deny` |
| `DraftLocal` (`draft.write`) | `L1` (`<= L1`) | `UntrustedWeb` / `UntrustedExternal` | То же + `ZeroEgress`, без `vault_refs` | `Allow` + `VerifiedTarget`; выход за `worktree` → `Deny` |
| `ReversibleWorktree` (`worktree.edit`, scope `files`) | `L2` | `CleanUserIntent` | Владелец, грант, `realpath` внутри `worktree_root`, `{ZeroEgress, LocalOnly}` | `Allow` + `VerifiedTarget` для существующего файла (`WriteExisting`); создание нового файла (`CreateNew`) заблокировано (`TARGET_CREATE_NEW_UNSUPPORTED`) до атомарной гарантии ОС против `rename` родителя |
| `ReversibleWorktree` (`worktree.edit`) | `L2` (строго `L2`) | `UntrustedWeb` / `UntrustedExternal` | То же + `ZeroEgress`, без `vault_refs`, без `BankCard`/`GovIdDocument` | `Allow` + `VerifiedTarget`; `LocalOnly`/`L3`/`L4`/выход за `worktree` → `Deny` |
| `BrowserInput` (`browser.input`, scope `browser`) | `L2` | `CleanUserIntent` | Владелец (`is_owner_local`), грант `>= L2`, `ZeroEgress`, без `sensitivity_class`, без `vault_refs`, без `target_origin`/`domain_dispatch`, без `contains_bank_card_input` / `is_sensitive_card_field` (включая `input_field_hint` и `trusted_input_field_hint`) / `BankCard` | `Allow` (`BANK_CARD_DENY` действует даже на чистом вводе; `input_text_preview` и `input_field_hint` вне `Request::context`/логов); иной `egress_zone`, `sensitivity_class`, `vault_refs`, `target_origin`, `domain_dispatch` или `!is_owner_local` → `ExplicitForbid` |
| `BrowserInput` (`browser.input`) | `L2` | `UntrustedWeb` / `UntrustedExternal` | Любые | `ExplicitForbid` (ввод в браузере под taint запрещён) |
| `ExternalWrite` (`external.write`, scope `egress`) | `L3` | `CleanUserIntent` | Владелец (`is_owner_local`), грант `>= L3`, `egress_zone` ∈ `{AllowlistedExternal, PublicWeb}`, без `sensitivity_class`, `vault_refs`, `target_origin` и `domain_dispatch` | `Allow` для незащищённой записи; любое наличие `sensitivity_class`, `vault_refs`, `target_origin`, `SecretVault` или `domain_dispatch` (для **любого** `ActionClass`) маршрутизируется в `domain.send` и блокируется без полной привязки; `!is_owner_local` / `ZeroEgress` / `LocalOnly` → `ExplicitForbid`; попытка назвать `ReadOnly` или снизить уровень → `Deny`; `domain_dispatch` с классом != `ExternalWrite` → `EvaluationFault(InvalidRequest)` |
| `ExternalWrite` (`domain.send`, scope `egress`) | `L3` | `CleanUserIntent` | `egress_zone == AllowlistedExternal`, `DomainDispatchFacts` + `DomainTrustBinding` (канонический HTTPS `origin`, `owner`/`profile`/`OwnerLocalOnly`, TTL, `policy_sha256` == активный бандл, непустые `allowed_methods`, ASCII сегментные `path_prefixes` RFC 3986 без `;`, `%3B`/`%3b`, `%2e`/`%2f`, любых `//` включая завершающий, `..`, разовый и накопительный `max_budget`; сбои `binding.validate()` мапятся в точные `DomainDenyCode`) | `Allow` только при прохождении всех проверок (успех `#85` ≠ пропуск к отправке `#104`; `PublicWeb`/`SecretVault`/`ZeroEgress`/`LocalOnly` отклоняются; `BankCard` без сырого PAN/field hint допустим только как чистый blind-inject при `AllowlistedExternal`) |
| `ExternalWrite` / `domain.send` | `L3` / `L4` | `UntrustedWeb` / `UntrustedExternal` | Любые (включая смену `model_id` и `FullAccess`) | `ExplicitForbid` (никакой исходящий трафик, вкл. разрешённый домен и публичный веб) |
| `CriticalBiometric` (`critical.op`, scope `critical`) или любое действие `L4` | `L4` | `CleanUserIntent` | Владелец (`is_owner_local`), `ZeroEgress` (для `critical.op`), без `sensitivity_class`/`vault_refs`/`target_origin`/`domain_dispatch`, чистый `Allow` в Cedar; `SecUiApproval` сверяется строго **после** `Allow` по `action_sha256` (владелец, профиль, проект, `membership_revision`, `peer_id`, `is_owner_local`, грант, класс, уровень, зона, taint, цель/вкл. `verified_origin`, бюджет, `input_binding_sha256` для `browser.input` и любого непустого клиентского/доверенного `input_field_hint`/`input_text_preview`, `generation`, `revocation_epoch`, `bundle_sha256`, `decided_at_ms <= now < expires_at_ms`) с повторной проверкой свежести после `get_approval` | Без подтверждения → `RequireSecUiApproval` (`allow_execution = false`, `verified_target = None`); с невалидным подтверждением → `ExplicitForbid` + `Deny` (`SECUI_APPROVAL_INVALID`); с точным подтверждением → `Allow`; при `ExplicitForbid`/`EvaluationFault` подтверждение не запрашивается |

Поля `ActionEnvelope` не доказывают владельца, проект, полномочия, канонический путь, уровень риска или чистоту источника: `TrustedActionFacts::default()` ставит `taint_fact_present = false`; при отсутствии `IdentityProvider` / `ActionFactsProvider`, `trusted_taint_level`, `trusted_action_class`, `trusted_egress_zone`, `trusted_target_path` (для файловых действий) или `trusted_sensitivity_class` при заявленном клиентском классе возвращается `EvaluationFault(MissingRequiredFact)`. Расхождение `trusted_egress_zone != envelope.context.egress_zone` (как расширение, так и сужение клиентом) отклоняется через `EvaluationFault(InvalidRequest)`, включая `BrowserInput` и `CriticalBiometric`. При `trusted_grant_id == None` грант не подставляется из конверта (`Deny`), а `verified_origin` вне `domain.send` берётся только из `trusted_target_origin`. После `after_cedar_hook` и после `secui_provider.get_approval` повторно сверяются `deadline_ms`, `active_snapshot_for_scope`, `generation`, `revocation_epoch`, идентичность, неизменность/срок гранта и (для `domain.send`) доменная привязка.

## 2. Набор из 16 правил Cedar (`policy_bundle_v1.rs`)

- **8 `permit`:** `permit_readonly_clean`, `permit_readonly_tainted_zero_egress`, `permit_draft_local_clean`, `permit_draft_local_tainted_zero_egress`, `permit_worktree_l2_reversible`, `permit_browser_input_clean`, `permit_external_write_or_domain_send`, `permit_critical_biometric_clean`.
- **8 `forbid` (все в `STANDARD_MANDATORY_FORBIDS_V1`):** `forbid_bank_card_deny`, `forbid_identity_or_owner_mismatch`, `forbid_trust_below_floor_or_grant`, `forbid_path_outside_scope`, `forbid_tainted_high_trust_or_egress`, `forbid_tainted_sensitive_class`, `forbid_unverified_domain_egress`, `forbid_tainted_outside_worktree`.
- Схема `STANDARD_CEDAR_SCHEMA_V1` (формат `CedarSchema`, 7 действий, строгий `ValidationMode::Strict`) и 8 встроенных примеров (3 `Allow`, 5 `Deny`) проходят через `stage_and_validate` (`#80`).
- Для `#93` метод `DecisionPolicyEvaluator::evaluate_action` возвращает `DecisionEvaluation { outcome, decision, timing: DecisionTiming { prep_ns, cedar_ns, post_fence_ns }, verified_target }`: `cedar_ns` замеряет строго `Authorizer::is_authorized` (до `after_cedar_hook`).

## 3. Защита файлового объекта от TOCTOU (`target_guard.rs`)

| Платформа | Механизм | Ограничение / поведение при сбое |
| --- | --- | --- |
| Unix (macOS / Linux) | `fs::canonicalize` корней и родителя **до** `is_path_within_allowed`; отказ на хвостовом `/`, любых симлинках (вкл. висячие) и `nlink != 1` (жёсткие ссылки); покомпонентный обход канонического родителя с `O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`; повторный обход и сверка `(dev, ino)` **после** Cedar `Allow`; для существующих файлов (`ReadOnly`, `WriteExisting`) — `openat(..., O_NOFOLLOW \| O_NONBLOCK)` с пост-сверкой `(dev, ino)` и работой через открытый дескриптор. | `CreateNew` **отключён** (`TargetError::CreateNewUnsupported` / `TARGET_CREATE_NEW_UNSUPPORTED`): на POSIX/macOS без `openat2(RESOLVE_BENEATH)` нельзя атомарно защитить создание нового файла от `rename(2)` родителя между `evaluate_action` и `write_all`. `VerifiedTarget` не реализует `Clone`/`Copy` и потребляется при `read_all`/`write_all`. Перезапись `WriteExisting` остаётся неатомарной (`set_len(0)` до `write_all`). |
| Windows / non-Unix | Без нативной реализации handle/reparse-проверки возвращает `TargetError::UnsupportedPlatform` (fail-closed, `allow_execution = false`). | Новые зависимости не добавлялись; нативная реализация относится к `#33`. |

## 4. Факты, требующие повторной сверки перед внешним эффектом и границы

Перед фактической отправкой или записью вне `#85` необходимо повторно проверить:
- полную цепь грантов, `mint_subgrant` и назначение/импорт секретов (`#86`);
- транзакционный резерв `max_budget`, SQLCipher `DestinationTrustStore` с Keychain HMAC и гонку отмены/отзыва в точке передачи (`#104`);
- песочницы ОС, реальный Vault, Tier-0 DLP и безопасное атомарное создание новых файлов (`CreateNew`, сейчас явно отключено через `TARGET_CREATE_NEW_UNSUPPORTED` без гонки родителя; сохранение результатов работает только для `WriteExisting` в уже существующий регулярный файл внутри `worktree_root`) (`#33`);
- возможную миграцию локальных типов провайдеров/аудита в `crates/guanxi-contract` с проверкой `N-1` (`#35`);
- нативный диалог `SecUI` и доставку предупреждений (`#37`); также отложены атомарная перезапись `WriteExisting` через temp+`renameat` и отдельный вариант `PolicyErrorClass` для `TOCTOU_TARGET_REJECTED` (вне разрешённого списка файлов).

## 5. Статус верификации

23 декабря 2026 года на macOS arm64 после третьего раунда исправлений прошли `cargo test -p guanxid --locked` и `cargo clippy --locked -p guanxid --all-targets -- -D warnings`. Помимо 12 тестов загрузки и обработки политик выполнены 6 сценариев проверки действия и 6 сценариев доменных ограничений и SecUI. Повторный независимый критик не нашёл блокирующих замечаний. Проверки включают смену зоны доступа, недоверенные подсказки, истечение полномочий, подмену параметров после одобрения и изменение файловой цели. Создание нового файла при риске подмены родителя запрещено. Атомарная замена содержимого файла, выдача ключей операционной системой и реальные операции с внешним получателем остаются отдельными проверками.

Дополнительные команды проверки рабочего пространства:
- `cargo test -p guanxi-contract`
- `cargo test -p guanxid`
- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `bash .github/scripts/unit.sh`
- `git diff --check main HEAD`
