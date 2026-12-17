# Сеть `iroh`, Placement, Групповые квоты, Sleep Handoff и Безопасный Апгрейд

> **Статус:** `Запланировано (v3.1 Freeze-Ready + ADR-0004)` · Владелец: **Матвей (`area:runtime`)** · См. [docs/external/iroh.md](../external/iroh.md).

## 1. P2P-сеть `iroh v1.7`, ТСПУ и Режимы Fencing
- **Транспорт:** `iroh v1.7.0` поверх QUIC + собственный `iroh-relay` на чистом ASN через **`WSS` (TCP `443`)**.
- **Защита от ТСПУ РФ:** постквантовый `X25519MLKEM768` дробит `ClientHello` (`>1460 Б`) и вызывает `ERR_CONNECTION_RESET` на ТСПУ → включён компактный **`X25519` fallback**, закрыт дефолтный `access = "everyone"` (`[access]` allowlist), выключен порт `:80`, периодические `>=32 КБ` пробы заменены пассивным детектором срывов.
- **Разделение FencingAuthority (0-VPS Offline):**
  - `LeaseScope::LocalSingleNode` — локальные `L2`/worktree задачи спокойно работают оффлайн и без VPS;
  - `LeaseScope::FleetLinearizable` — линеаризуемый CAS (`If-Match` / HTTP `Date` / обработка `409 Conflict`) на VPS Anchor для кросс-узловой миграции и `EpochFence`.

## 2. Placement Scheduler и Экспериментальный групповой доступ (`PROJECT_CONTEXT.md`)
- **Placement Scheduler:** выбирает узел исполнения по `CapabilitySelector` (`labels`, `resources`, `egress_zone`) и актуальному `ResourceSnapshot` (нагрузка, VRAM, доступность моделей, политики владельца).
- **Экспериментальный групповой доступ с квотами и отзывом (`P0`, проверен в `Chaos C6`):**
  - Каждый участник доверенной группы имеет отдельный `EndpointId`; учётные записи, секреты, личные данные и `DestinationTrustStore` владельца строго изолированы (`PeerTrustScope::OwnerLocalOnly` по [ADR-0004](../adrs/ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md) — гостевые пиры никогда не наследуют TOFU-привязки хоста; только stateless inference или zero-egress worktree).
  - Учёт ресурсов ведётся через SQLite **Quota Ledger** (`Reserve → Execute → Settle` в рамках `BudgetEnvelope`).
  - Отзыв прав командой `guanxi peer revoke <id>` (или кнопкой в Tauri UI) немедленно применяет `AWS Cedar deny` + `iroh CONNECTION_CLOSE` + `SIGKILL` активного воркера с SLA **`p95 < 500 мс`**.

## 3. Sleep Handoff (`<= 5 МБ` и `1.15× wire`)
- **Первичная гарантия:** непрерывные пост-шаговые микро-чекпоинты (на Linux `NetworkManager` рвёт сеть сразу на `PrepareForSleep(true)` даже при `InhibitDelayMaxSec=20`, поэтому микро-чекпоинты важнее гонки с хуком; дополнительно ставится NM dispatcher hook).
- **Бюджеты времени:** `macOS 30 с` (`<=15 с` B3 flush + `<=5 с` B1/B2 + `10 с` запас); `Linux 5 с` (`<=2 с` B3 flush + `<=1.5 с` B1/B2 + `1.5 с` запас).
- **Locality Gate:** учитывает **`1.15×` wire overhead** (`5 МБ zstd` за `2 с` требуют `23–34 Мбит/с` аплинка). Если дельта `<=5 МБ` и задача не привязана к локальным файлам → **`Migratable`** (улетает на VPS Anchor с получением `ACK`); иначе → **`LocalBound`** (`PAUSED_ON_SLEEP`).

## 4. Безопасный Апгрейд, Скиллы и Откат (`Rollback` vs `DORMANT`)
- **Preflight + Journal:** проверка совместимости плагинов и `CapabilityDiff` до подмены бинарника; все шаги пишутся в журнал на диск.
- **Pre-Break Backup (`BackupPreHook`):** хук безопасного сброса БД перед ломающим обновлением.
- **Staged Swap внешним апдейтером:** убраны цикл `SMAppService.unregister → register` и `renamex_np` поверх работающего `.app` (`-67062 errSecCSInvalidSignature`). Внешний апдейтер останавливает все процессы бандла, атомарно меняет слоты A↔B и запускает новую версию.
- **4 Пробы ОК → `BLESSED + Digest`:** при прохождении 4 проб (ядро, БД, UI `<=5 с`, security canaries) версия становится `BLESSED` (слот A хранится 72 ч).
- **Откат:** **`Rollback` (`<1 с`)** возвращает всё приложение на слот A при падении ядра; **`DORMANT` (`0 RAM`)** тихо усыпляет один несовместимый плагин, не роняя систему.

## 5. Карантин `v1.1` (май 2027)
- `Loro v1.21.0` CRDT (атомарный коммит `applied_frontiers` в SQLCipher + `ColdArchiveIndex`), `Kopia` (`.kopiaignore` на живые `*.db`/`*-wal` + `sqlite3_backup` + `GOMEMLIMIT=512MiB`), `DuckLake 1.1` (убран архивированный 25.04.2026 MinIO OSS).
