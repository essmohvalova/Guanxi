---
name: guanxi-external-docs-ci
description: Register any newly introduced external library, SDK, API, database, or CLI tool in docs/external/<tool>.md and docs/external/README.md with pinned versions, official doc URLs, and gotchas, and wire mandatory CI checks when required.
---

# Guanxi External Docs & CI Registration Skill

Используй этот скилл **каждый раз**, когда в проект добавляется новая внешняя зависимость, сервис, модель, CLI-утилита или SDK (или обновляется мажорная версия существующего инструмента).

## Зачем это нужно
ИИ-агенты часто опираются на устаревшие знания из обучения. Реестр `docs/external/` гарантирует, что каждый следующий агент мгновенно видит **точную версию, официальную документацию и известные грабли** актуального кода.

## Шаг 1. Карточка инструмента в `docs/external/<tool>.md`
Создай или обнови `docs/external/<tool>.md` с обязательными секциями:
1. **Инструмент и версия:** точное имя пакета/сервиса, зафиксированная версия (или диапазон), лицензия, статус (`MVP` / `v1.1` / `v2+`).
2. **Официальная документация (первоисточники):** кликабельные URL на docs/API reference/GitHub releases, на которые опирался код.
3. **Где используется в Guanxi:** конкретные пути (`crates/...`, `apps/...`, `bench/...`).
4. **Инженерные ограничения и грабли:** реальные проблемы, которые мы уже проверили (например: отсутствие `/unload` у `mlx_lm.server`, `locking_mode=EXCLUSIVE` до WAL в SQLCipher, `X25519` fallback против ТСПУ в `iroh`).

## Шаг 2. Обновление индекса `docs/external/README.md`
Добавь ссылку на новую карточку в таблицу [docs/external/README.md](../../../docs/external/README.md). Скрипт `scripts/arch_fitness.py` проверяет 1-в-1 соответствие индекса и файлов в `docs/external/`.

## Шаг 3. Подключение в CI/CD (если инструмент критичен)
- Если инструмент участвует в сборке, проверке контракта или тестах — добавь его проверку в `.github/scripts/unit.sh` (или `.github/scripts/e2e.sh` / `evals.sh`).
- Убедись, что CI-проверка не требует платных API-ключей (`$0` на PR) и возвращает ненулевой код при сбое.
- Проверь `bash .github/scripts/unit.sh`.
