# Командные скиллы, RFC/ADR и правила GitHub

Единый инженерный процесс для обоих участников (Матвей и Екатерина) и ИИ-агентов в репозитории `essmohvalova/Guanxi`.

## 1. Общие командные скиллы (`.agents/skills/`)

Все скиллы общие — без разделения на «личные скиллы Матвея/Кати». Каждый скилл лежит в `.agents/skills/<name>/SKILL.md` с YAML frontmatter (`name`, `description`):

| Скилл | Когда вызывать | Артефакт / Гейт |
|---|---|---|
| `guanxi-research-rfc` | Новая идея, фича или ресерч | `docs/rfcs/RFC-NNNN-*.md` + ревью критика |
| `guanxi-adr` | Фиксация решения или отката | `docs/adrs/ADR-NNNN-*.md` (`scripts/new_adr.py`) |
| `guanxi-implement-ralph` | Кодинг по ADR / Epic | Ralph Loop + матрица делегирования (0–3 субагента) + свежий критик |
| `guanxi-external-docs-ci` | Новая библиотека/CLI/API | `docs/external/<tool>.md` + индекс + CI |
| `guanxi-contract-sync` | Правки `crates/guanxi-contract/` | TS/JSON Schema + golden fixtures + `0 drift` + `needs:joint-review` |
| `guanxi-verify-ship` | Приёмка и выпуск PR | `unit.sh` + `arch_fitness.py` + Draft → зелёный CI → Ready |

### Как добавить новый скилл
1. Создайте `.agents/skills/<skill-name>/SKILL.md` с YAML frontmatter (`name`, `description` на 1–2 предложения с триггером).
2. Держите скилл коротким, конкретным и привязанным к командам проверки (без воды).
3. Упомяните его в таблице выше и в `AGENTS.md`, затем прогоните `python3 scripts/arch_fitness.py`.

## 2. Жизненный цикл изменения (RFC → ADR → Ralph → Критик → PR)

1. **Идея / Брейншторм:** запускается `guanxi-research-rfc` → проверяет `docs/`, ищет первоисточники (`arXiv`, доки OpenAI/Anthropic/DeepSeek, YouTube, GitHub-аналоги), интервьюирует автора и пишет `RFC-NNNN`.
2. **Решение:** запускается `guanxi-adr` (`python3 scripts/new_adr.py <slug> "<Title>"`) → фиксирует *Context*, *Decision*, *Rejected Alternatives*, *Risks & Rollback*, проверяемые чекбоксы *Acceptance Criteria* и секцию *Independent Subagent Review*. Неудачные и откаченные ходы тоже сохраняются со статусом `Rejected` / `Superseded`.
3. **Реализация:** запускается `guanxi-implement-ralph`:
   - малые итерации с немедленным запуском тестов (**Ralph Loop**);
   - строгая защита от антипаттерна «раздели всё на 20 субагентов» (0 субагентов на связный модуль; 1–3 только на независимые крейты/потоки);
   - **обязательный независимый субагент-критик со свежим контекстом** перед открытием PR.
4. **Внешние зависимости:** любая новая библиотека/CLI фиксируется через `guanxi-external-docs-ci` в `docs/external/` до мёржа.
5. **PR и слияние:** `guanxi-verify-ship` → Draft PR → зелёный CI (`Repository checks`, `PR policy`, `Unit tests`, `Cross-OS check`) → Ready for review.

## 3. Защита ветки `main` и правило больших PR

### Автоматическая политика в `.github/workflows/pr-policy.yml`
- Новый PR всегда открывается в **Draft** (`--draft`) и требует `assignee`, `type:*`, `area:*`.
- **Порог большого PR (`> 400` чистых строк):** если сумма `additions + deletions` (без учёта `Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`, `package-lock.json`, автогенерируемых `packages/contract-ts/`, `fixtures/golden/` и `fixtures/schema/`) превышает **`400` строк**, ЛИБО PR затрагивает критичные пути (`crates/guanxi-contract/`, `policy/` и вложенные `/policy/`, `vault/` и вложенные `/vault/`, `.github/`, `docs/adrs/`, `scripts/arch_fitness.py`, `scripts/fitness_lib/`, `Cargo.toml`, `.cargo/` и вложенные `/.cargo/`), бот автоматически:
  1. добавляет лейбл `needs:joint-review`;
  2. запрашивает ревью второго участника (`@MattoYuzuru` ↔ `@essmohvalova`).

### Статус GitHub Repository Rulesets (Public репо `essmohvalova/Guanxi`)
Репозиторий `essmohvalova/Guanxi` переведён в **Public**, в *Settings → Rules → Rulesets* активен Ruleset **`main-protection`** (`id: 29724594`, `enforcement: active`) для ветки `main`:
- [x] **Restrict deletions** и **Block force pushes** (активно).
- [x] **Require a pull request before merging:** `required_approving_review_count = 1`, `dismiss_stale_reviews_on_push = true`, `required_review_thread_resolution = true` (активно).
- [x] **Require status checks to pass:** обязательные чеки `Repository checks`, `PR policy`, `Unit tests` (активны).
- [ ] **E2E tests:** запланировано на `S3` после подключения `.github/scripts/e2e.sh`.
