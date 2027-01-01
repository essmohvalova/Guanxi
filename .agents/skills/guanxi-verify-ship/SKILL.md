---
name: guanxi-verify-ship
description: Run the full Guanxi verification pyramid (arch_fitness, unit, integration, black-box, golden fixtures, relevant evals), verify every ADR acceptance checkbox, and ship a clean Draft -> Ready-for-review PR following AGENTS.md and pr-policy.yml.
---

# Guanxi Verify & Ship Skill

Используй этот скилл перед открытием PR и перед переводом PR из `Draft` в `Ready for review`.

## Шаг 1. Пирамида проверок
Прогони все доступные уровни и честно зафиксируй в PR, что именно запущено, а что пропущено (и почему):
1. **Гигиена git и форматирование:** `git diff --check main HEAD` (0 trailing whitespace, 0 случайных временных файлов).
2. **Архитектурный фитнес-тест:** `python3 scripts/arch_fitness.py` (границы крейтов, лимиты карт, валидность скиллов, RFC/ADR и `docs/external/`).
3. **Unit + Golden Fixtures + Интеграция:** `bash .github/scripts/unit.sh` (версии Python `>= 3.11`/Node `>= 22.18.0`, `arch_fitness.py`, `scripts/tests/`, dry-run `new_adr.py`/`new_rfc.py`, `bench/tests/`, `packages/contract-ts/test/*.mjs`, сборка `guanxid` + `cargo test --workspace`, гейт `0 drift` через `generate_contract --check`). В CI дополнительно выполняются `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` и кросс-ОС матрица (`macos-latest`, `windows-latest`).
4. **Black-box E2E (когда подключён):** `bash .github/scripts/e2e.sh` (`$0` Mock-LLM).
5. **AI Evals (если затрагиваются промпты/оркестрация/память):** указать релевантный прогон из `docs/experiments/evals-methodology-and-budget.md` (запускаются отдельно от PR).

## Шаг 2. Сверка приёмки и независимого критика
- Проверь каждый чекбокс `- [ ]` в связанном Issue и ADR.
- Убедись, что пройдено независимое ревью субагентом-критиком (`guanxi-implement-ralph`) и все его реальные замечания закрыты.

## Шаг 3. Выпуск PR (Draft → Зелёный CI → Ready)
1. Открой PR строго в статусе **Draft** (`gh pr create --draft`):
   - `assignee` = автор PR;
   - минимум один `type:*` и один `area:*` из утверждённого списка (плюс опциональный процессный лейбл `agent:authored`, если помогал ИИ-агент);
   - привязка к Issue (`Closes #N` или `Refs #N`) и актуальному `Milestone`.
2. Дождись **100% зелёных проверок CI** (`Repository checks`, `PR policy`, `Unit tests`, `Cross-OS check` и подключённых наборов).
3. Учитывай правило **большого/критичного PR**: при `> 400` чистых строк кода (без `Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`, `package-lock.json`, `packages/contract-ts/`, `fixtures/golden/`, `fixtures/schema/`) или правках `crates/guanxi-contract/`, `policy/` (и вложенных `/policy/`), `vault/` (и вложенных `/vault/`), `.github/`, `docs/adrs/`, `scripts/arch_fitness.py`, `scripts/fitness_lib/`, `Cargo.toml`, `.cargo/` (и вложенных `/.cargo/`) `pr-policy.yml` автоматически вешает `needs:joint-review` и запрашивает ревью партнёра (`@MattoYuzuru` ↔ `@essmohvalova`).
4. Переведи в `Ready for review` (`gh pr ready`) только после зелёного CI. **Никогда не мержи PR без явного подтверждения.**
