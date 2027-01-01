# Инструкции для агентов Guanxi

Перед изменениями прочитайте [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) (цели курсовой, зоны ответственности Екатерины и Матвея) и карту документации [docs/README.md](docs/README.md).

## Навигация и структура монорепозитория

- **Ядро и оркестрация (Rust):** `crates/guanxi-contract` (общие порты и схемы), `crates/guanxid` (Tier-0 TCB, Cedar, Vault, Governor, Mesh — Матвей), `crates/guanxi-dendrem` (память `<=50K` SQLCipher + `sqlite-vec` — Матвей), `crates/guanxi-orchestrator` (Gen-1 цикл, KV-Cache, A-MAC-Lite, Workshop — Катя).
- **Фронтенд (TypeScript + React 19):** `apps/guanxi-ui` (Tauri 2 + AG-UI `StructuredPanel` — Катя), `packages/contract-ts` (автогенерируемые типы контракта).
- **Бенчмарки (Python):** `bench/` (`inspect_harbor`, `stats.py`, `chaos/`).
- **Общие скиллы команды (`.agents/skills/`):** единые для обоих участников (см. [docs/process/skills-and-workflow.md](docs/process/skills-and-workflow.md)):
  - `guanxi-research-rfc` — брейншторм, мульти-источниковый ресерч и `docs/rfcs/RFC-NNNN-*.md`;
  - `guanxi-adr` — формализация решений (включая отклонённые/устаревшие) в `docs/adrs/ADR-NNNN-*.md`;
  - `guanxi-implement-ralph` — реализация циклом Ralph Loop + строгая матрица делегирования субагентам + обязательный критик;
  - `guanxi-external-docs-ci` — регистрация внешних инструментов в `docs/external/` и подключение в CI;
  - `guanxi-contract-sync` — синхронизация `guanxi-contract` → JSON Schema/TS, golden fixtures, `0 drift`, `N-1`;
  - `guanxi-verify-ship` — пирамида проверок (`unit.sh`, `arch_fitness.py`, `e2e.sh`) и выпуск Draft → Ready PR.
- **Реестр внешней документации:** [docs/external/README.md](docs/external/README.md). При подключении нового инструмента/SDK обязательно добавляйте его карточку и проверяйте ссылку.

## Жёсткие инженерные инварианты

1. **Граница подсистем:** `guanxid`, `guanxi-dendrem` и `guanxi-orchestrator` взаимодействуют **только** через `crates/guanxi-contract` (проверяется механически в `scripts/arch_fitness.py`). Изменения `area:contract` требуют `needs:joint-review` и проверки обеих сторон.
2. **Совместимость и отказоустойчивость:** сохраняйте обратную совместимость контракта (`N-1`) и артефактов; учитывайте повторный запуск и частичные сбои.
3. **Безопасность и секреты:** интеграции конкретных моделей/сервисов держите в адаптерах; ключи, токены и пользовательские данные храните строго вне репозитория. Никаких секретов в промптах LLM или CDP.
4. **Честная документация:** чётко различайте *реализованное*, *запланированное (`v3.1` MVP)*, *отложенное (`v1.1/v2+`)* и *результаты экспериментов*. Фиксируйте `git_sha`, модели, железо, конфиг и метрики для воспроизводимых прогонов.
5. **Проверки до PR:** всегда запускайте `bash .github/scripts/unit.sh` и `git diff --check main HEAD`. Указывайте в отчёте, что проверено, а что осталось непроверенным.

## GitHub Actions и правила PR / Issues / Project

- **CI ([ci.yml](.github/workflows/ci.yml)):** `Repository checks` (whitespace), обязательный `Unit tests` (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `.github/scripts/unit.sh`: проверки версий Python `>= 3.11`/Node `>= 22.18.0`, `scripts/arch_fitness.py`, `scripts/tests/`, scaffold dry-run, `bench/tests/`, `node --test packages/contract-ts/test/*.mjs`, сборка `guanxid` + `cargo test --workspace` и гейт `0 drift` через `generate_contract --check`) и `Cross-OS check` (`macos-latest`, `windows-latest`: `cargo check --workspace --all-targets` + `scripts/tests/`). `E2E tests` подключается через `.github/scripts/e2e.sh` (после добавления уберите условие пропуска).
- **AI evals ([evals.yml](.github/workflows/evals.yml)):** ежедневно в 21:17 МСК и вручную через `.github/scripts/evals.sh`, отдельно от PR.
- **PR Policy ([pr-policy.yml](.github/workflows/pr-policy.yml)):**
  - Новый PR всегда открывается в **Draft** (`--draft`) и переводится в *Ready for review* только после зелёных проверок CI.
  - Обязательны `assignee`, минимум один `type:*` (`type:feature|bug|docs|planning|research|chore`) и один `area:*` (`area:orchestration|runtime|contract|repo`). Опциональные процессные лейблы (`agent:authored`, `agent:ready`) не блокируют `pr_policy.py`. Не создавайте произвольные лейблы без согласования.
  - **Защита больших и критичных PR:** при `> 400` чистых изменённых строк кода (без `Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`, `package-lock.json`, `packages/contract-ts/`, `fixtures/golden/` и `fixtures/schema/`) ИЛИ при изменении критичных путей (`crates/guanxi-contract/`, `policy/` и вложенных `/policy/`, `vault/` и вложенных `/vault/`, `.github/`, `docs/adrs/`, `scripts/arch_fitness.py`, `scripts/fitness_lib/`, `Cargo.toml`, `.cargo/` и вложенных `/.cargo/`) автоматически добавляется `needs:joint-review` и запрашивается ревью партнёра (`@MattoYuzuru` ↔ `@essmohvalova`).
- **Issues и Project:** формат «Человек + Агент» ([agent-task.yml](.github/ISSUE_TEMPLATE/agent-task.yml)) с чекбоксами приёмки; привязывайте PR через `Closes #N` / `Refs #N`; ведите статусы, `Area` и `Priority` на доске `Guanxi — Course Project`.
