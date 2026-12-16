# Guanxi Control & Monitoring UI (`apps/guanxi-ui`)

> **Статус:** `Запланировано (S2 · 22.01–15.02.2027)` · Владелец: **Екатерина (`area:orchestration`)**.

- **Стек:** Tauri 2 + React 19 + TypeScript + `@guanxi/contract-ts`.
- **`[P0]` Экран мониторинга и управления:** состояние задач, живые действия агента, вердикты Verifier, расход токенов/USD/VRAM, `PAUSE ALL`, управление квотами и отзывом пиров.
- **`[P1]` AG-UI `StructuredPanel`:** 6 безопасных декларативных узлов (`Card`, `Markdown`, `Table`, `KeyValue`, `Form`, `ActionButton`), строго `0 JS/HTML`.
