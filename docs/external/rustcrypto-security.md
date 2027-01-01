# RustCrypto и криптографические примитивы (`sha2`, `hmac`, `subtle`, `zeroize`)

- **Статус в Guanxi:** `MVP (P0)` · **Версии в `Cargo.lock`:** `sha2 0.10.9`, `hmac 0.12.1`, `subtle 2.6.1`, `zeroize 1.9.2` (требования в `crates/guanxid/Cargo.toml`: `sha2 = "0.10"`, `hmac = "0.12"`, `subtle = "2"`, `zeroize = "1.8"`) · **Лицензии:** MIT OR Apache-2.0 (`sha2`, `hmac`, `zeroize`), BSD-3-Clause (`subtle`)
- **Официальная документация:**
  - https://docs.rs/sha2
  - https://docs.rs/hmac
  - https://docs.rs/subtle
  - https://docs.rs/zeroize
  - https://github.com/RustCrypto/hashes
  - https://github.com/RustCrypto/MACs
  - https://github.com/RustCrypto/utils
  - https://github.com/dalek-cryptography/subtle
- **Где используется:**
  - `crates/guanxid/src/authorization/crypto.rs` — обёртки над `sha2`, `hmac`, `subtle`, `zeroize`.
  - `crates/guanxid/src/authorization/bundle.rs` — `sha2` (канонический дайджест бандла) и `hmac::Mac::verify_slice` (проверка симметричного происхождения бандла).
  - `crates/guanxid/src/authorization/store.rs` — только неключевой `sha2` (`integrity_sha256` в `RevocationState`); **`hmac` в `store.rs` не используется**.
- **Связанные решения:** [ADR-0002](../adrs/ADR-0002-tier0-tcb-cedar-and-drop-ebpf-ml.md), [ADR-0009](../adrs/ADR-0009-authority-and-profile-recovery.md), [aws-cedar.md](aws-cedar.md), [заметки исследования #80](../research/cedar-policy-80-notes.md).

## Ключевые факты и грабли
1. **Запрет самописной криптографии:** SHA-256, HMAC-SHA256, константно-временное сравнение и затирание ключей в памяти реализованы через стандартные крейты RustCrypto/`subtle`/`zeroize`; в `crypto.rs` нет `unsafe` и `write_volatile`.
2. **Проверка тегов через `verify_slice`:** проверка `origin_signature_hex` в `bundle.rs` выполняется через `verify_hmac_sha256` → `hmac::Mac::verify_slice` (константно-временное сравнение внутри `hmac`).
3. **Затирание секретного ключа:** `SecretKey` оборачивает `zeroize::Zeroizing<Vec<u8>>` и скрывает значение в `Debug` (`<redacted>`).
4. **Граница целостности `RevocationState`:** `integrity_sha256` в `store.rs` использует неключевой SHA-256. Он обнаруживает случайное повреждение и усечение, но не предотвращает локальный откат файла с пересчётом `reseal()` перед `load()` (`FileRevocationPersistence::save` проверяет монотонность только относительно текущего файла на диске).
5. **Оставшиеся интеграционные проверки:** переход с локального `HMAC-SHA256` на асимметричную подпись Ed25519 и привязка состояния отзывов/корней доверия к системному Keychain (`#33`), кросс-ОС проверки Linux/Windows и проверка совместимости MSRV в CI.
