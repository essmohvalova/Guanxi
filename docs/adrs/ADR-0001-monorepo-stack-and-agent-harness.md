# ADR-0001: Единый стек монорепозитория (Rust + TS + Python), 6 общих скиллов и CI/PR guardrails

- **ID:** `ADR-0001`
- **Date:** `2026-12-16`
- **Status:** `Accepted`
- **Author:** `@MattoYuzuru`
- **Area:** `area:repo`
- **Related RFC / Issue:** [RFC-0001](../rfcs/RFC-0001-guanxi-v3.1-architecture.md), Issue `#29`

## Context

Команда из двух студентов (Матвей `area:runtime`, Екатерина `area:orchestration`) разрабатывает Guanxi с активным использованием ИИ-агентов (Claude Code, Gemini/Antigravity, Codex). Без жёсткой структуры монорепозитория, общих скиллов, реестра внешней документации и механических проверок CI агенты начинают дублировать типы между языками, опираться на устаревшие API из обучающей выборки, спавнить избыточных субагентов и ломать границы подсистем.

## Decision

1. **Единый стек без лишнего зоопарка:**
   - **Rust** — всё ядро и оркестрация (`crates/guanxi-contract`, `crates/guanxid`, `crates/guanxi-dendrem`, `crates/guanxi-orchestrator`).
   - **TypeScript + React 19 + Tauri 2** — только фронтенд (`apps/guanxi-ui`, автогенерируемые типы `packages/contract-ts`); поддерживаемый путь миграции на нативный GPU-клиент **Zed GPUI (`v2+`)** и чеклист 120/144 Гц рендера зафиксированы в [ADR-0004](ADR-0004-tier0-dlp-tofu-panel-bounds-and-ui-migration.md).
   - **Python** — только бенчмарки и статистика (`bench/` под `inspect_harbor` и `stats.py`).
2. **Короткие карты в корне:** `AGENTS.md` (`<= 110` строк) + тонкие `CLAUDE.md` и `GEMINI.md` (`<= 40` строк), ведущие в `docs/README.md` и `docs/external/README.md`.
3. **6 общих командных скиллов в `.agents/skills/`** (единых для обоих участников): `guanxi-research-rfc`, `guanxi-adr`, `guanxi-implement-ralph` (Ralph Loop + жёсткая матрица делегирования субагентам + обязательный критик со свежим контекстом), `guanxi-external-docs-ci`, `guanxi-contract-sync`, `guanxi-verify-ship`.
4. **Реестр внешней документации `docs/external/`:** при подключении нового инструмента/SDK агент обязан задокументировать версию, официальные ссылки и грабли.
5. **Механические проверки и политика PR:**
   - `scripts/arch_fitness.py` в обязательном `.github/scripts/unit.sh` (убрано условие пропуска в `ci.yml`);
   - правило большого/критичного PR в `.github/workflows/pr-policy.yml`: `> 400` чистых строк (без lockfiles, включая `package-lock.json`, а также `packages/contract-ts/`, `fixtures/golden/` и `fixtures/schema/`) ИЛИ правки `crates/guanxi-contract/`, `policy/` (и вложенных `/policy/`), `vault/` (и вложенных `/vault/`), `.github/`, `docs/adrs/`, `scripts/arch_fitness.py`, `scripts/fitness_lib/`, `Cargo.toml`, `.cargo/` (и вложенных `/.cargo/`) → автоматический `needs:joint-review` и запрос ревью партнёра.

## Rejected Alternatives

- **Оркестрация на TypeScript / Python поверх JSON-RPC с Rust `guanxid`:** отклонено после согласования с Екатериной (ей комфортно писать ядро оркестрации на Rust) — единый компилятор и общие Rust-типы убирают целый класс рассинхронов.
- **Раздельные скиллы «для Матвея» и «для Кати»:** отклонено — процессы RFC/ADR/Ralph/Contract/Verify едины для всей команды.
- **Проверка границ только словами в `AGENTS.md`:** отклонено — текстовые правила деградируют без механического фитнес-теста (`scripts/arch_fitness.py`) в CI.

## Risks and Rollback

- **Риск:** порог `400` чистых строк может показаться шумным на крупных рефакторингах документации. **Смягчение/откат:** порог задан одной константой `PR_SIZE_THRESHOLD = 400` в `.github/scripts/pr_policy.py` и легко корректируется за 1 коммит; сама проверка не блокирует Draft PR, а лишь добавляет `needs:joint-review` и запрашивает ревью партнёра.
- **Риск:** отсутствие `cargo` в `PATH` на части локальных машин. **Смягчение:** `scripts/arch_fitness.py` (проверка границ крейтов через `cargo metadata --format-version 1 --no-deps`) и `unit.sh` автоматически проверяют `$HOME/.cargo/bin/cargo`, а при отсутствии `cargo` завершаются fail-closed с явной ошибкой.

## Acceptance Criteria

- [x] Созданы `Cargo.toml` (4 крейта с чистой границей через `guanxi-contract`), `package.json`/`pnpm-workspace.yaml`, `bench/` и `fixtures/golden/contract_v0_1_smoke.json`.
- [x] Созданы короткие карты `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` и все 6 скиллов в `.agents/skills/`.
- [x] Созданы `scripts/arch_fitness.py`, `scripts/new_adr.py`, `scripts/new_rfc.py`, `.github/scripts/unit.sh`.
- [x] В `.github/workflows/ci.yml` подключён обязательный `Unit tests` (без условия пропуска), а в `pr-policy.yml` добавлено правило `> 400` LOC и критичных путей.
- [x] Пройдено независимое ревью субагентом-критиком и закрыты все найденные замечания (P0/P1/P2).

## Independent Subagent Review

- **Date:** `2026-12-16` · **Reviewer Role:** `Independent Architecture & PR Critic (fresh context)` · **Verdict:** `PASS (after closing 1 P0 + 3 P1 + 3 P2 findings)`
- **Findings Addressed:** Replaced brittle pagination string-split in `.github/workflows/pr-policy.yml` with `json.JSONDecoder().raw_decode()`; added `export PYTHONDONTWRITEBYTECODE=1` to `.github/scripts/unit.sh`; staged `.gitignore`; repaired 5 broken relative links in `docs/research/*.md`; removed literal `$` inside code backticks; added `guanxi-dendrem` to `isolated["guanxid"]` in `scripts/arch_fitness.py`. Confirmed clean Rust 2021 workspace, valid `include_str!` golden fixture path, 0 stale v1/v2 drift, and 100% coverage of `PROJECT_CONTEXT.md`.
- **Follow-up Critic Pass (`PR #54` review fixes):** `PASS (0 P0, 0 P1; closed P2 polish)` — extracted fail-closed `.github/scripts/pr_policy.py` with `previous_filename` critical-path detection and Ready-PR write re-checks, upgraded `scripts/arch_fitness.py` to `cargo metadata --format-version 1 --no-deps` (including renamed/transitive/local-path shim deps), added 29 unit tests in `scripts/tests/`, and aligned `packages/contract-ts` + `guanxi-contract-sync` wording with S0 reality.
