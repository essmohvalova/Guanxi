# `Swatinem/rust-cache` (GitHub Actions Cargo cache)

- **Статус в Guanxi:** `MVP (P0, CI)` · **Версия:** `v2.9.3` (commit SHA `d1527c8f67ef9af357290475d4af4b0fab8f12e0`, дата релиза `2026-10-20`) · **Лицензия:** `LGPL-3.0` (проверено по `package.json` на теге `v2.9.3`; только CI-инструмент, не линкуется в бинарники Guanxi) · **Связанные решения:** [ADR-0001](../adrs/ADR-0001-monorepo-stack-and-agent-harness.md)
- **Официальная документация:** https://github.com/Swatinem/rust-cache · https://github.com/Swatinem/rust-cache/releases/tag/v2.9.3
- **Где используется:** `.github/workflows/ci.yml` (`unit` и `cross-os` джобы для ускорения `cargo fmt`, `cargo clippy`, `cargo check`, `cargo build` и `cargo test --workspace`).

## Ключевые факты и грабли
1. **Фиксация по полному SHA:** как и остальные GitHub Actions в Guanxi, action подключается строго по commit SHA (`Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3`), а не по изменяемому тегу `@v2`.
2. **Лицензия `LGPL-3.0`:** применяется исключительно как внешний шаг CI для кэширования `~/.cargo` и `target/` на раннерах GitHub Actions; код `rust-cache` не входит в исходный код или поставляемые артефакты Guanxi.
3. **Раздельные ключи кэша для `cross-os` и `cache-on-failure`:** матрица `[macos-latest, windows-latest]` автоматически получает раздельные кэши по ОС и архитектуре; по умолчанию `cache-on-failure: false`, поэтому сломанная сборка не отравляет кэш.
4. **Безопасность PR-кэшей:** в `ci.yml` задан минимальный `permissions: contents: read` и `persist-credentials: false` на `actions/checkout`; секреты не сохраняются в кэш Cargo и не передаются в `rust-cache`.
