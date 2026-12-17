# Отложенные технологии (`v1.1` май 2027 и `v2+`) — Wasmtime WIT, Loro, Kopia

- **Статус в Guanxi:** `Жёсткий карантин (0 строк кода до защиты 30.04.2027)` — см. [ADR-0003](../adrs/ADR-0003-guanxi-v3.1-frozen-contract-and-scope.md) и [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md).
- **Официальная документация:**
  - `Loro` CRDT (`v1.21.0+`, `v1.1`): https://loro.dev/docs
  - `Kopia` (`v1.1`): https://kopia.io/docs/
  - `Wasmtime` & WIT (`v2+`): https://wasmtime.dev · https://component-model.bytecodealliance.org
  - `ADR-0004` (`v1.1` агентные платежи и репутация): https://ap2-protocol.org · https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens · https://www.w3.org/TR/secure-payment-confirmation/ · https://developers.google.com/safe-browsing/
  - `ADR-0004` (`v2+` нативный GPU-клиент **Zed GPUI**): https://gpui.rs · https://github.com/longbridge/gpui-kit

## Зафиксированные грабли (на будущее, когда откроется `v1.1/v2+`)
1. **`Loro` (`v1.1`):** брать строго `>= v1.21.0` (закрыт `O(N²)`) + атомарно коммитить `applied_frontiers` в SQLCipher и держать `ColdArchiveIndex < 50 КБ`.
2. **`Kopia` (`v1.1`):** обязателен `.kopiaignore` на живые `*.db`/`*-wal`, бэкап через PRAGMA-совпадающий `sqlite3_backup` + `BackupPreHook` и лимит `GOMEMLIMIT=512MiB` (альтернатива: `rustic_core`).
3. **`Wasmtime N-2 WIT` (`v2+`):** использовать opaque-ID WIT ABI (без номинальных `own<T>`) + встроенный zero-toolchain скрипт-раннер (QuickJS/Starlark-in-WASM).
4. **Дополнения карантина по `ADR-0004`:** `v1.1` — Vault Mode D (`(top_origin, frame_origin)`), Google AP2 / Stripe SPT / W3C SPC, 2-шаговый Google Safe Browsing v5, Advisory Web-Search Dossier, Advisory RU NER (`WARN`), Gmail/SMS OTP; `v2+` — нативный GPU-клиент **Zed GPUI** (`gpui` + `gpui-component`).
