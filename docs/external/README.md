# Реестр внешней документации (`docs/external/`)

Живой каталог всех внешних библиотек, сервисов, SDK и протоколов, на которые опирается код Guanxi. При подключении нового инструмента обязательно добавляйте его карточку по скиллу [guanxi-external-docs-ci](../../.agents/skills/guanxi-external-docs-ci/SKILL.md).

`scripts/arch_fitness.py` автоматически проверяет, что каждый `.md` файл в этой папке зарегистрирован в таблице ниже.

| Инструмент | Статус | Версия / Ориентир | Карточка | Официальная документация |
|---|---|---|---|---|
| AWS Cedar | MVP (`P0`) | `cedar-policy =4.16.0` (Rust) | [aws-cedar.md](aws-cedar.md) | https://www.cedarpolicy.com |
| `sha2` + `hmac` + `subtle` + `zeroize` | MVP (`P0`) | `sha2 0.10.9` · `hmac 0.12.1` · `subtle 2.6.1` · `zeroize 1.9.2` | [rustcrypto-security.md](rustcrypto-security.md) | https://docs.rs/sha2 · https://docs.rs/hmac · https://docs.rs/subtle · https://docs.rs/zeroize |
| `serde` + `serde_json` + `schemars` | MVP (`P0`) | `serde 1.0.x` + `schemars 1.2.x` (Draft 2020-12) | [serde-schemars.md](serde-schemars.md) | https://serde.rs · https://graham.cool/schemars |
| `tokio` + `libc` (IPC runtime) | MVP (`P0`) | `tokio 1.x` (без `io-std`) + `libc 0.2.x` (Unix) | [tokio-libc.md](tokio-libc.md) | https://docs.rs/tokio · https://docs.rs/libc |
| `iroh` P2P Mesh | MVP (`P0`) | `v1.7.x` (Rust) | [iroh.md](iroh.md) | https://www.iroh.computer |
| SQLCipher + `sqlite-vec` | MVP (`P0`) | `SQLCipher 4.21.0` (`SQLite 3.54.1`, `rusqlite 0.44.0`, `openssl-src 400.1.0+4.1.0`, `zeroize 1.9.2`) · `sqlite-vec v0.1.9` (`#36`) | [sqlcipher-sqlite-vec.md](sqlcipher-sqlite-vec.md) | https://www.zetetic.net/sqlcipher/sqlcipher-api/ · https://github.com/asg017/sqlite-vec |
| DuckDB + Parquet | MVP (`P0`) | `DuckDB 2.0 LTS` | [duckdb-parquet.md](duckdb-parquet.md) | https://duckdb.org |
| Tauri 2 + AG-UI (+ GPUI `v2+`) | MVP (`P0/P1`) | `Tauri v2` + React 19 (`gpui v0.3` `v2+`) | [tauri-ag-ui.md](tauri-ag-ui.md) | https://v2.tauri.app · https://docs.ag-ui.com · https://gpui.rs |
| Native Harbor + uv | Кандидат M0 | Harbor 0.32.0, uv 0.14.0 | [native-harbor.md](native-harbor.md) | https://docs.harborframework.com/ · https://docs.astral.sh/uv/ |
| Inspect AI + inspect-harbor | Архив #75 | `inspect-ai 0.3.298`, `inspect-harbor 1.0.1`, Python 3.12 · план — Terminal-Bench 4.1 и SWE-bench Live | [inspect-ai-terminal-bench.md](inspect-ai-terminal-bench.md) | https://inspect.aisi.org.uk · https://www.tbench.ai |
| DeepSeek + Anthropic Caching | MVP (`P0`) | `/anthropic/messages` | [deepseek-anthropic-caching.md](deepseek-anthropic-caching.md) | https://api-docs.deepseek.com |
| Apple LocalAuthentication | MVP (`P1`) | macOS `LAContext` + `NSPanel` + Data Protection Keychain (`#103`, не подключён до `#37`) | [apple-local-authentication.md](apple-local-authentication.md) | https://developer.apple.com/documentation/localauthentication · https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains |
| Wasmtime / Loro / Kopia | Отложено (`v1.1/v2+`) | `Loro 1.21` / `Kopia` / `WIT` | [wasmtime-loro-kopia-deferred.md](wasmtime-loro-kopia-deferred.md) | https://loro.dev · https://kopia.io · https://wasmtime.dev |
| `Swatinem/rust-cache` | MVP (`P0`, CI) | `v2.9.3` (SHA pinned) | [swatinem-rust-cache.md](swatinem-rust-cache.md) | https://github.com/Swatinem/rust-cache |
| IDNA / Unicode / PSL | `MVP` (подмножество) + кандидаты `S1` | Unicode `16.0.0` (pure-`std`); `idna`/`psl` отсутствуют в `Cargo.lock`; `unicode-security 0.1.3` транзитивно через Cedar (не подключён к origin) | [idna.md](idna.md) | https://www.unicode.org/reports/tr46/ · https://publicsuffix.org/learn/ |
