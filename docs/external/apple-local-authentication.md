# Apple LocalAuthentication (`LAContext`), `NSPanel` и macOS Data Protection Keychain

- **Статус в Guanxi:** `MVP (P1)` для `native/macos-secui/` · изолированный read-only адаптер ключа `DestinationTrustHmacKeyResolver` реализован для `#103` (подключение в рабочий процесс отложено до `#37`)
- **Платформа:** macOS (`macos 10.15+` SDK для Data Protection Keychain; `native/macos-secui/` для UI)
- **Официальная документация:**
  - https://developer.apple.com/documentation/localauthentication
  - https://developer.apple.com/documentation/security/code_signing_services
  - https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains
  - https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)
  - https://developer.apple.com/documentation/localauthentication/lacontext/interactionnotallowed
  - https://developer.apple.com/documentation/security/ksecuseauthenticationcontext
- **Где используется:** `native/macos-secui/` (запланировано `#37`), IPC-аутентификация `crates/guanxid/` и read-only модуль `crates/guanxid/src/storage/trust/macos.rs` (+ `crates/guanxid/src/storage/trust/macos_keychain_shim.m`, `crates/guanxid/build.rs`).

## Ключевые факты и грабли

1. **Не использовать Linux `SO_PEERCRED` на macOS:** проверять личность IPC-клиента через `LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` + `SecCodeCheckValidity`.
2. **Анти-кликджекинг Touch ID:** резюме действия и SHA-256 `ActionEnvelope` передаются прямо в системное поле **`LAContext.localizedReason`** — его невозможно перекрыть HTML/JS.
3. **Безопасное обновление `.app`:** не вызывать `SMAppService.unregister → register` в цикле и не делать `renamex_np` поверх работающего бандла (`-67062 errSecCSInvalidSignature`); использовать внешний staged updater с полной остановкой процессов до свопа.

## macOS Data Protection Keychain для HMAC-ключа `domain_trust_bindings` (`#103`)

- **Назначение:** read-only получение заранее provisioned 32-байтового HMAC-ключа в `crates/guanxid/src/storage/trust/macos.rs` через C-ABI Objective-C ARC shim `crates/guanxid/src/storage/trust/macos_keychain_shim.m` (собирается `crates/guanxid/build.rs` через `cc` только при `CARGO_CFG_TARGET_OS == "macos"`). В рабочий процесс `guanxid` резолвер **не подключён** до `#37`.
- **Контекст и SDK:** Data Protection Keychain работает только в пользовательском сеансе macOS (TN3137) и требует macOS `10.15+` SDK (`@available(macOS 10.15, *)`). При отсутствии прав/подписи (`keychain-access-groups`) возвращается `errSecMissingEntitlement` (`-34018`). Тихого fallback в legacy file-based keychain нет.
- **Инварианты запроса (двухстадийный `SecItemCopyMatching`, только чтение):**
  - для password items API Apple явно запрещает сочетать `kSecReturnData` и `kSecMatchLimitAll`, поэтому выполняются две последовательные проверки в одном новом `LAContext`;
  - без `SecItemAdd`, `SecItemUpdate`, `SecItemDelete`;
  - новый `LAContext` на каждый вызов: `interactionNotAllowed = YES`, обязательная обратная проверка флага (до стадии 1 и перед стадией 2) и безусловный `[ctx invalidate]` на всех ветках возврата;
  - **стадия 1 (только persistent refs):** `kSecClass = kSecClassGenericPassword`, фиксированный `kSecAttrService = "guanxi.domain_trust_bindings.hmac.v1"`, точный `kSecAttrAccount = <profile_id>` (пустые значения и `\0` отклоняются до FFI), `kSecUseDataProtectionKeychain = kCFBooleanTrue`, `kSecUseAuthenticationContext = ctx`, `kSecAttrSynchronizable = kCFBooleanFalse` (исключаются элементы iCloud Keychain), `kSecReturnPersistentRef = kCFBooleanTrue`, `kSecMatchLimit = kSecMatchLimitAll` (без `kSecReturnData` и `kSecReturnAttributes`). Требуется `NSArray` ровно с 1 непустым `NSData` persistent ref (0 → `NotFound`, >1 → `Ambiguous`, иной тип или пустая ссылка → отказ);
  - **стадия 2 (точный объект по persistent ref):** `kSecValuePersistentRef = <persistent_ref>` (без повторного поиска по `service`/`account`), `kSecUseDataProtectionKeychain = kCFBooleanTrue`, `kSecUseAuthenticationContext = ctx`, `kSecAttrSynchronizable = kCFBooleanFalse`, `kSecReturnAttributes = kCFBooleanTrue`, `kSecReturnData = kCFBooleanTrue`, `kSecMatchLimit = kSecMatchLimitOne`. Возвращённый `NSDictionary` обязан содержать `kSecAttrService` и `kSecAttrAccount`, побайтно совпадающие в UTF-8 с запрошенными (защита от подмены), `kSecClass = kSecClassGenericPassword` (если присутствует), `kSecAttrSynchronizable = @NO` (если присутствует) и `kSecValueData` как `NSData`.
- **Обработка результата и очистка:** принимается только `kSecValueData` длиной ровно 32 байта (не все нули — проверяется в Rust). Любой `OSStatus`, `-34018`, `errSecInteractionNotAllowed`, отсутствие между стадиями, дубликат, расхождение атрибутов или неверная длина трактуются как отказ без fallback. В shim используется `ARC`, `@autoreleasepool`, `CFBridgingRelease` (без `objc_msgSend`, ручного `CFRelease` и `goto`); `out_key` очищается через `memset_s` на входе и при любом отказе, локальный буфер в Rust очищается через `zeroize`. Ключ не попадает в логи, `Debug` и ошибки.
- **Автотесты:** модульные тесты в `crates/guanxid/src/storage/trust/macos.rs` используют внутреннюю подменную функцию `LookupFn`, спецификацию двухстадийного запроса с подставной `SecItemCopyMatching` (полная матрица отказов, подмена атрибутов, проверка `invalidate` и зануления) и статическую проверку контракта `macos_keychain_shim.m`; к реальному Keychain, UI или секретам тесты не обращаются. Резолвер вызывается вне `StorageTx` и не блокирует writer.

## Инструкция для изолированного подписанного тестового приложения (без реальных секретов)

Неподписанный бинарь или бинарь без `keychain-access-groups` получает отказ `-34018` (`errSecMissingEntitlement`). Для ручной проверки на macOS user session используйте отдельное тестовое приложение (не рабочие ключи и не репозиторий):

1. Создайте отдельный тестовый entitlement plist с собственной тестовой группой доступа в `keychain-access-groups` (например, `<TEAM_ID>.dev.guanxi.trust-hmac-smoke`) и подпишите изолированный тестовый бинарь, линкующий `guanxid`.
2. Выберите синтетический идентификатор профиля (например, `prof-smoke-test-001`) и сгенерируйте одноразовый фиктивный 32-байтовый ненулевой ключ в памяти тестового приложения (не сохранять в репозиторий, не использовать реальные секреты, не печатать значение ключа в stdout/stderr/логи).
3. Проверьте сценарии в изолированном тестовом приложении (сравнивайте только статус ошибки или SHA-256 контрольный факт без вывода байтов ключа):
   - **Пропуск:** до добавления записи вызов `MacosKeychainTrustHmacKeyResolver::new().resolve_hmac_key(&pid)` возвращает `KeyUnavailable` (`not found`).
   - **Ровно 1 запись:** добавьте во внешнем тестовом helper один non-synchronizable (`kSecAttrSynchronizable = false`) generic password с `kSecUseDataProtectionKeychain = true`, `service = "guanxi.domain_trust_bindings.hmac.v1"`, `account = "prof-smoke-test-001"` и фиктивными 32 байтами → вызов возвращает `Ok` и `Debug` выводит `[REDACTED]`.
   - **Неверная длина:** замените тестовую запись на фиктивные 31 и 33 байта → отказ `KeyUnavailable` (`not 32 bytes`).
   - **Дубль:** добавьте вторую matching-запись (например, во вторую доступную тестовую access group с теми же `service`/`account`) → стадия 1 отклоняет запрос как `KeyUnavailable` (`multiple matching`) до чтения секрета на стадии 2.
   - **Отказ без UI:** на записи, требующей аутентификации или заблокированном контексте, вызов завершается отказом `KeyUnavailable` (`requires interaction`) без показа системного диалога.
   - **Отсутствие entitlement:** запуск неподписанной копии тестового бинаря → отказ `KeyUnavailable` (`-34018`).
4. **Очистка:** сразу после прогона удалите все созданные тестовые записи (`service = "guanxi.domain_trust_bindings.hmac.v1"`, `account = "prof-smoke-test-001"`) из Data Protection Keychain средствами тестового helper; `guanxid` операций записи/удаления не содержит.
