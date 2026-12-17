# Guanxi Control & Monitoring UI (`apps/guanxi-ui`)

> **Статус:** `Запланировано (S2 · 22.01–15.02.2027)` · Владелец: **Екатерина (`area:orchestration`)**.

- **Стек:** Tauri 2 + React 19 + TypeScript + `@guanxi/contract-ts` (чеклист плавного 120/144 Гц рендера и поддерживаемый `v2+` путь миграции на нативный GPU-клиент **Zed GPUI** описаны в [ADR-0004](../../docs/adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md) и [docs/external/tauri-ag-ui.md](../../docs/external/tauri-ag-ui.md)).
- **`[P0]` Экран мониторинга и управления:** состояние задач, живые действия агента, вердикты Verifier, расход токенов/USD/VRAM, `PAUSE ALL`, управление квотами и отзывом пиров.
- **`[P1]` AG-UI `StructuredPanel`:** 6 безопасных декларативных узлов (`Card`, `Markdown`, `Table`, `KeyValue`, `Form`, `ActionButton`), бюджет `depth <= 32`, `nodes <= 512`, `dom_units <= 4_096`, rehype HAST-лимитер (`<= 2 048` узлов, глубина `<= 32`), строго `0 JS/HTML` + TOFU-фолбэк.
