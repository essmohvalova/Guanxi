---
name: guanxi-contract-sync
description: Safely evolve crates/guanxi-contract, regenerate JSON Schema and packages/contract-ts types, update golden fixtures, verify N-1 backward compatibility and 0-drift CI checks, and enforce needs:joint-review.
---

# Guanxi Contract Sync Skill (`area:contract`)

Используй этот скилл при **любом** изменении `crates/guanxi-contract/` или форматов обмена между `guanxid` (Матвей), `guanxi-dendrem` (Матвей), `guanxi-orchestrator` (Катя) и `apps/guanxi-ui` (Катя).

## Правила межмодульного контракта
1. **Единый источник истины:** Rust-типы в `crates/guanxi-contract/`. JSON Schema и TypeScript-типы в `packages/contract-ts/` только генерируются из них — никогда не правятся вручную вразнобой.
2. **Обратная совместимость `N-1`:** добавляй новые опциональные поля с дефолтами; не удаляй и не переименовывай существующие поля без отдельного ADR и миграции обеих сторон.
3. **Golden fixtures:** каждое значимое изменение схемы обязано сопровождаться эталонным JSON-примером в `fixtures/golden/` и тестом парсинга с обеих сторон (Rust + TS/Python).
4. **Обязательное совместное ревью:** PR с правками `crates/guanxi-contract/` обязан иметь лейблы `area:contract` и `needs:joint-review`, а в описании PR — блок «Влияние на обе подсистемы и способ проверки».

## Последовательность действий
1. Обнови типы в `crates/guanxi-contract/` (предварительно оформив ADR, если меняется публичный порт).
2. Обнови схемы/типы в `packages/contract-ts/` и эталоны в `fixtures/golden/` (в `S0` `packages/contract-ts/src/index.ts` — временная ручная заготовка; автогенерация и проверка `0 drift` подключаются в Gate 1, `#30`).
3. Прогони проверки обеих сторон:
   ```bash
   bash .github/scripts/unit.sh
   ```
4. Убедись, что `scripts/arch_fitness.py` подтверждает чистоту границ крейтов (`cargo metadata`) и валидный JSON-синтаксис в `fixtures/golden/` (сравнение сгенерированных типов с репозиторием и отрицательный тест на дрейф подключаются в `#30`).
