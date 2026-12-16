# Отложенные технологии (`v1.1` май 2027 и `v2+`) — Wasmtime WIT, Loro, Kopia

- **Статус в Guanxi:** `Жёсткий карантин (0 строк кода до защиты 30.04.2027)` — см. [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md).
- **Официальная документация:**
  - `Loro` CRDT (`v1.21.0+`, `v1.1`): https://loro.dev/docs
  - `Kopia` (`v1.1`): https://kopia.io/docs/
  - `Wasmtime` & WIT (`v2+`): https://wasmtime.dev · https://component-model.bytecodealliance.org

## Зафиксированные грабли (на будущее, когда откроется `v1.1/v2+`)
1. **`Loro` (`v1.1`):** брать строго `>= v1.21.0` (закрыт `O(N²)`) + атомарно коммитить `applied_frontiers` в SQLCipher и держать `ColdArchiveIndex < 50 КБ`.
2. **`Kopia` (`v1.1`):** обязателен `.kopiaignore` на живые `*.db`/`*-wal`, бэкап через PRAGMA-совпадающий `sqlite3_backup` + `BackupPreHook` и лимит `GOMEMLIMIT=512MiB` (альтернатива: `rustic_core`).
3. **`Wasmtime N-2 WIT` (`v2+`):** использовать opaque-ID WIT ABI (без номинальных `own<T>`) + встроенный zero-toolchain скрипт-раннер (QuickJS/Starlark-in-WASM).
