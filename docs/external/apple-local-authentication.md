# Apple LocalAuthentication (`LAContext`), `NSPanel` и `LOCAL_PEERTOKEN`

- **Статус в Guanxi:** `MVP (P1)` · **Платформа:** macOS (`native/macos-secui/`, ~150 LOC Swift)
- **Официальная документация:** https://developer.apple.com/documentation/localauthentication · https://developer.apple.com/documentation/security/code_signing_services
- **Где используется:** `native/macos-secui/` и IPC-аутентификация `crates/guanxid/`.

## Ключевые факты и грабли
1. **Не использовать Linux `SO_PEERCRED` на macOS:** проверять личность IPC-клиента через `LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` + `SecCodeCheckValidity`.
2. **Анти-кликджекинг Touch ID:** резюме действия и SHA-256 `ActionEnvelope` передаются прямо в системное поле **`LAContext.localizedReason`** — его невозможно перекрыть HTML/JS.
3. **Безопасное обновление `.app`:** не вызывать `SMAppService.unregister → register` в цикле и не делать `renamex_np` поверх работающего бандла (`-67062 errSecCSInvalidSignature`); использовать внешний staged updater с полной остановкой процессов до свопа.
