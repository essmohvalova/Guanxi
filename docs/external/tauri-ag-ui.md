# Tauri 2 + React 19 + AG-UI (`StructuredPanel`) · путь миграции `Zed GPUI`

- **Статус в Guanxi:** `MVP (P0 Monitoring UI / P1 StructuredPanel)` · **Лицензия:** Apache-2.0 / MIT · **Связанные решения:** [ADR-0001](../adrs/ADR-0001-monorepo-stack-and-agent-harness.md), [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md)
- **Официальная документация:** https://v2.tauri.app · https://docs.ag-ui.com · https://gpui.rs · https://github.com/longbridge/gpui-kit
- **Где используется:** `apps/guanxi-ui/` + автогенерируемые типы `packages/contract-ts/`.

## Ключевые факты и грабли
1. **Тонкий Rust-мост Tauri:** держать Tauri command-слой минимальным (`< 100 LOC`), всю UI-логику вести на React 19 + TypeScript поверх `packages/contract-ts` (RAM `80–120 MiB` против `300–500+ MiB` у Electron на 16 GiB Mac с `10.67 GiB` VRAM).
2. **120 / 144 Гц по платформам и анти-ловушка `transparent`:**
   - **Windows (`WebView2`):** нативно `120/144/240 Гц` из коробки.
   - **macOS (`WKWebView`):** нативный скролл `120 Гц` ProMotion; `rAF` на macOS 13–15 троттлится к ~60 FPS (`UnifiedWebPreferences.yaml`: `PreferPageRenderingUpdatesNear60FPSEnabled = true`, `tauri#13978` — галочка в Safari на сторонние `WKWebView` **не влияет**). На `macOS 26.3.1` эмпирически фиксируется нативная частота (проверять замером в `S2`); для macOS 13–15 вне App Store допустим opt-in runtime-guarded (`respondsToSelector:`) фикс по паттерну `userFRM/tauri-plugin-macos-fps`.
   - **Обязательно `"transparent": false` в `tauri.conf.json`:** `tauri#15471` — `"transparent": true` вызывает ~8× расход GPU на macOS даже на статичной странице.
   - **Linux (`WebKitGTK`):** 60 Гц на Wayland (`GNOME/gtk#8461`), приемлемо т.к. Linux в MVP — headless VPS Anchor.
   - **Рендер-гигиена:** батчинг AG-UI (`16–32 мс` + `React.startTransition`), `@tanstack/react-virtual`, анимации только `transform`/`opacity`.
3. **Безопасность `StructuredPanel` (`0 JS/HTML` + DoS-бюджет):** 6 декларативных узлов (`Card`, `Markdown`, `Table`, `KeyValue`, `Form`, `ActionButton`), `MAX_PANEL_DEPTH = 32`, `MAX_PANEL_NODES = 512`, `MAX_DOM_UNITS = 4_096`, `react-markdown` без `rehype-raw` + rehype HAST-лимитер (`<= 2 048` узлов, глубина `<= 32`), строгий `new URL()` без `base`, `WebviewWindowBuilder::on_navigation`, запрет внешних `<img>`, ESLint `react/no-danger` и CSP: `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self'; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost`.
4. **Запрет `L4` внутри WebView:** критичные подтверждения `L4` (вкл. TOFU `vault.grant_domain_binding`) выносятся в нативный macOS `GuanxiSecUI` (`NSPanel` + `LAContext.localizedReason`, `0 JS`), а Tauri-модалка служит фолбэком для Linux/Win/`Cut #6`.
5. **Путь миграции (`v2+`):** благодаря UI-агностичному `guanxi-contract` заложена миграция на нативный Rust GPU-клиент **Zed GPUI** (`gpui v0.3.0` + `gpui-component v1.0.0`, Metal/`wgpu`, 120/144 Гц) без изменений ядра (`Electron` остаётся Планом Б для React-слоя).
