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
- **Где используется:** `native/macos-secui/` (запланировано `#37`), IPC-аутентификация `crates/guanxid/`, read-only модуль `crates/guanxid/src/storage/trust/macos.rs` (+ `crates/guanxid/src/storage/trust/macos_keychain_shim.m`, `crates/guanxid/build.rs`) и отдельный ручной test helper `bench/keychain_smoke.m` (не подключается к сборке/CI).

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
- **Автотесты:** модульные тесты в `crates/guanxid/src/storage/trust/macos.rs` используют внутреннюю подменную функцию `LookupFn`, спецификацию двухстадийного запроса с подставной `SecItemCopyMatching` (полная матрица отказов, подмена атрибутов, проверка `invalidate` и зануления), прямой вызов **настоящей** C-функции `guanxid_macos_copy_trust_hmac_key` на невалидных входах до доступа к Keychain (`null`, пустые строки, некорректный UTF-8, встроенный `\0`, длина `> 1024`, проверка зануления `out_key`) и статическую проверку контракта `macos_keychain_shim.m`; к реальному Keychain, UI или секретам автотесты не обращаются. Резолвер вызывается вне `StorageTx` и не блокирует writer.

## Ручной самодостаточный test helper (`bench/keychain_smoke.m`) и подписанный тестовый `.app` bundle

Неподписанный бинарь или бинарь без `keychain-access-groups` получает отказ `-34018` (`errSecMissingEntitlement`). Для ручной проверки реального `crates/guanxid/src/storage/trust/macos_keychain_shim.m` на Data Protection Keychain в пользовательском сеансе macOS добавлен отдельный опциональный helper `bench/keychain_smoke.m` (вне Cargo и CI, запуск только для явно разрешённой проверки тестового приложения).

### Что именно проверяет `bench/keychain_smoke.m`

Helper не принимает CLI-аргументы, переменные окружения или пути, не использует рабочий namespace (`guanxi.domain_trust_bindings.hmac.v1`) и не имеет fallback в legacy file-based keychain. При каждом запуске он генерирует в памяти случайные `service`/`account_a`/`account_b` (префикс `dev.guanxi.dpkc.smoke.*` + 128 бит из `SecRandomCopyBytes`) и 32 случайных ненулевых байта (`SecRandomCopyBytes`), всегда ставит `kSecAttrSynchronizable = false` и свежий `LAContext` с `interactionNotAllowed = YES` (с обратной проверкой и `invalidate`), и выполняет шаги:

1. `absent` — вызов реального `guanxid_macos_copy_trust_hmac_key` возвращает `NOT_FOUND` (`2`), буфер занулён.
2. `add` — `SecItemAdd` одного non-synchronizable элемента в Data Protection Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `kSecUseDataProtectionKeychain = true`, `kSecReturnPersistentRef = true`); буфер `NSMutableData` зануляется сразу после вызова.
3. `read` — чтение обратно через реальный `guanxid_macos_copy_trust_hmac_key` возвращает `OK` (`0`).
4. `match` — побайтовое сравнение (constant-time) с исходными 32 байтами в памяти совпадает, буфер чтения немедленно зануляется.
5. `other_account` — вызов реального shim с другим случайным `account_b` возвращает `NOT_FOUND` (`2`), буфер занулён.
6. `cleanup` — выполняется на всех ветках после успешного `SecItemAdd` с валидным `persistent_ref`: `SecItemDelete` вызывается **исключительно** по возвращённому `kSecValuePersistentRef` (`kSecClass`, `kSecAttrService`, `kSecAttrAccount` и `kSecMatchLimit` намеренно опущены — массовое удаление исключено).
7. `post_delete_absent` — повторный вызов реального shim возвращает `NOT_FOUND` (`2`), буфер занулён.

**Контракт вывода и кодов возврата:** в `stdout` выводятся только фиксированные статусы и числовые коды (без секретов, атрибутов, имён `service`/`account`, `NSLog` и путей):

- `0` — `result=PASS` (все 7 шагов и cleanup успешны);
- `1` — `result=FAIL` (неожиданный статус, несовпадение, незанулённый буфер или ошибка cleanup);
- `2` — `result=FAIL` (отсутствует entitlement `-34018` / `GUANXID_KEYCHAIN_MISSING_ENTITLEMENT`, никогда не трактуется как успех);
- `3` — `result=FAIL` (`macOS < 10.15`);
- `4` — `result=FAIL` (сбой `SecRandomCopyBytes`, UTF-8 или создания non-interactive `LAContext`).

### Воспроизведение в подписанном тестовом `.app`

1. Создайте временный каталог вне репозитория и минимальный `.app` bundle (`GuanxiKeychainSmoke.app/Contents/MacOS/` и `Contents/Info.plist` с уникальным тестовым `CFBundleIdentifier`).
2. Скомпилируйте helper вместе с **реальным** `macos_keychain_shim.m` (требуется macOS `10.15+` SDK):
   ```sh
   clang -fobjc-arc -Wall -Wextra -Werror \
     -mmacosx-version-min=10.15 \
     -framework Security -framework LocalAuthentication \
     -framework Foundation -framework CoreFoundation \
     crates/guanxid/src/storage/trust/macos_keychain_shim.m \
     bench/keychain_smoke.m \
     -o /path/to/GuanxiKeychainSmoke.app/Contents/MacOS/guanxi-keychain-smoke
   ```
3. Создайте отдельный тестовый entitlements plist с собственной тестовой группой `keychain-access-groups` (например, `<TEAM_ID>.dev.guanxi.trust-hmac-smoke`), при необходимости вложите соответствующий provisioning profile (`Contents/embedded.provisionprofile`, см. TN3137) и подпишите `.app` bundle вашей подписью разработчика:
   ```sh
   codesign --force --sign "<SIGNING_IDENTITY>" \
     --entitlements /path/to/smoke.entitlements \
     /path/to/GuanxiKeychainSmoke.app
   ```
4. Запустите бинарь из подписанного `.app` bundle в пользовательском сеансе macOS — ожидается `result=PASS` и код возврата `0`.
5. Для проверки отказа при отсутствии прав запустите копию **без** `keychain-access-groups` / подписи — ожидается `reason=missing_entitlement`, `result=FAIL` и код возврата `2`.

### Ограничения (TN3137 и область проверки)

- **Среда и подпись:** согласно Apple TN3137, Data Protection Keychain работает только в пользовательском сеансе macOS `10.15+` с валидной подписью и `keychain-access-groups` (для не-development подписи может требоваться provisioning profile). Ad-hoc/неподписанный бинарь получает `-34018` (`errSecMissingEntitlement`).
- **Охват helper:** `bench/keychain_smoke.m` проверяет полный happy-path цикл и отсутствие доступа чужого `account` к случайному тестовому элементу, но **не** создаёт дубли (`AMBIGUOUS`), записи длины `31`/`33` байт или элементы с интерактивной аутентификацией (`errSecInteractionNotAllowed`) — эти сценарии при ручной проверке на реальном Keychain настраиваются отдельно в изолированном тестовом приложении (удаляйте созданные тестовые записи только по их `persistent_ref`).
- **Защита от массового удаления:** если `SecItemAdd` вернёт `errSecSuccess`, но не вернёт непустой `NSData` `persistent_ref`, helper завершится явной ошибкой без попытки удаления по `service`/`account`.
- **Очистка памяти:** буферы helper и `NSMutableData` зануляются через `memset_s`, однако внутренние буферы Objective-C runtime, `Security.framework` и XPC находятся вне контроля приложения.
- **Результат 26 декабря 2026 года.** Подписанная Apple Development сборка на macOS arm64 прошла создание, чтение реальной C-функцией, сравнение, отказ для чужого аккаунта и удаление. Отдельная подписанная проверка с Rust прошла цикл выдачи, отзыва и повторного открытия SQLCipher с новым чтением ключа. В обоих случаях подтверждено отсутствие временной записи после удаления. [Протокол и границы](../research/evidence-32/README.md).
