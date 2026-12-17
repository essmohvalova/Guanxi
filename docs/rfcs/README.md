# RFC (Request for Comments) — Guanxi

В этой папке хранятся предпроектные исследования и архитектурные предложения перед их фиксацией в [ADR](../adrs/README.md).

Создать новый RFC:
```bash
python3 scripts/new_rfc.py <slug> "<Название RFC>" --author "<Имя>"
```

## Индекс RFC

| ID | Дата | Статус | Название | Автор |
|---|---|---|---|---|
| [RFC-0001](RFC-0001-guanxi-v3.1-architecture.md) | 2026-12-16 | Accepted | Архитектура Guanxi v3.1 (Freeze-Ready) и 7 швов саморасширяемости | Матвей, Екатерина |
| [RFC-0002](RFC-0002-tier0-dlp-tofu-panel-bounds-and-ui-path.md) | 2026-12-17 | Accepted | Обобщённый Tier-0 DLP + TOFU Allowlist, усиленный `StructuredPanel` и путь миграции UI (`Tauri 2 → Zed GPUI`) | Матвей, Екатерина |
