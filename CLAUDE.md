# CLAUDE.md — Guanxi

Единый источник правил и инвариантов репозитория: [AGENTS.md](AGENTS.md).

## Быстрый старт для сессии

1. Прочитай [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) и [AGENTS.md](AGENTS.md).
2. Для навигации по архитектуре `Guanxi v3.1`, RFC, ADR и внешним докам открой [docs/README.md](docs/README.md) и [docs/external/README.md](docs/external/README.md).
3. Используй общие командные скиллы из `.agents/skills/`:
   - новая идея / ресерч → `guanxi-research-rfc`;
   - фиксация архитектурного решения → `guanxi-adr`;
   - реализация по ADR → `guanxi-implement-ralph` (включая лимиты субагентов и обязательного независимого критика);
   - новый внешний инструмент → `guanxi-external-docs-ci`;
   - правка `crates/guanxi-contract` → `guanxi-contract-sync`;
   - приёмка и PR → `guanxi-verify-ship`.
4. Перед коммитом прогони `bash .github/scripts/unit.sh` и `git diff --check main HEAD`.
