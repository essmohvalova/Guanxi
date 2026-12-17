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
2. Перегенерируй канонические артефакты (`fixtures/schema/guanxi-contract-v0.9.schema.json` и `packages/contract-ts/src/index.ts`) детерминированным генератором (никогда не правь их вручную):
   ```bash
   cargo run -p guanxi-contract --bin generate_contract -- --write
   ```
3. Обнови или добавь эталоны в `fixtures/golden/v0_9_*.json` (строго без секретов/PII/PAN/CVV; исторический `fixtures/golden/contract_v0_1_smoke.json` не редактируется) и убедись, что трёхсторонняя проверка (Rust `golden_fixtures.rs` + Node `packages/contract-ts/test/*.mjs` + Python `bench/tests/test_golden_contract.py`) зелёная.
4. Прогони полный контур проверок и честный гейт `0 drift` (включая негативный тест на дрейф `crates/guanxi-contract/tests/drift_check.rs`):
   ```bash
   cargo run -p guanxi-contract --bin generate_contract -- --check
   cargo test -p guanxi-contract --test drift_check
   bash .github/scripts/unit.sh
   ```
5. Убедись, что `scripts/arch_fitness.py` подтверждает чистоту границ крейтов (`cargo metadata`) и валидный JSON в `fixtures/golden/` и `fixtures/schema/`, а `generate_contract --check` в `.github/scripts/unit.sh` возвращает `0` при чистом рабочем дереве (`git status --porcelain` пуст после прогона).
