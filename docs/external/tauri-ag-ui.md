# Tauri 2 + React 19 + AG-UI (`StructuredPanel`)

- **Статус в Guanxi:** `MVP (P0 Monitoring UI / P1 StructuredPanel)` · **Лицензия:** Apache-2.0 / MIT
- **Официальная документация:** https://v2.tauri.app · https://docs.ag-ui.com
- **Где используется:** `apps/guanxi-ui/` + автогенерируемые типы `packages/contract-ts/`.

## Ключевые факты и грабли
1. **Тонкий Rust-мост Tauri:** держать Tauri command-слой минимальным (`< 100 LOC`), всю UI-логику держать в React 19 + TypeScript поверх `packages/contract-ts`.
2. **Безопасность `StructuredPanel` (`0 JS/HTML`):** строго 6 декларативных узлов (`Card`, `Markdown`, `Table`, `KeyValue`, `Form`, `ActionButton`), запрещены `dangerouslySetInnerHTML` и исполнение произвольного JS от агента.
3. **Запрет `L4` внутри WebView:** критичные подтверждения `L4` выносятся в нативный macOS `GuanxiSecUI` (`NSPanel` + `LAContext.localizedReason`), чтобы исключить кликджекинг.
