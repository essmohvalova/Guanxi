# Guanxi

**Distributed AI Agent Orchestration on User-Controlled Devices**

Открытая модульная платформа распределённого выполнения длительных задач ИИ-агентами на пользовательских устройствах (курсовой проект ОП ДРИП ФКН ВШЭ, 2026/2027).

- **Контекст и цели курсовой:** [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md)
- **Инструкции для агентов и правила репо:** [AGENTS.md](AGENTS.md)
- **Навигация по документации (`Guanxi v3.1`):** [docs/README.md](docs/README.md)
- **Архитектурная доска и Спринт-Гант (UniDraw):** https://unidraw.io/app/board/c2b8930bc817e236b52a
- **Канбан и дорожная карта (GitHub Project):** https://github.com/users/essmohvalova/projects/3

## Стек и структура монорепозитория

| Слой | Стек | Путь | Владелец |
|---|---|---|---|
| Межмодульный контракт | Rust → JSON Schema / TS | `crates/guanxi-contract/`, `packages/contract-ts/` | Совместно (`area:contract`) |
| Tier-0 микроядро, TCB, Mesh | Rust | `crates/guanxid/` | Матвей (`area:runtime`) |
| Локальная память (`<=50K`) | Rust (`SQLCipher` + `sqlite-vec`) | `crates/guanxi-dendrem/` | Матвей (`area:runtime`) |
| Агентная оркестрация | Rust | `crates/guanxi-orchestrator/` | Екатерина (`area:orchestration`) |
| Интерфейс управления и AG-UI | TypeScript + React 19 + Tauri 2 | `apps/guanxi-ui/` | Екатерина (`area:orchestration`) |
| Бенчмарки, стат-ядро, Chaos | Python (`inspect_harbor`, `DuckDB`) | `bench/` | Совместно |
| Командные скиллы и проверки | Markdown + Python + Bash | `.agents/skills/`, `scripts/`, `.github/` | Совместно (`area:repo`) |

## Быстрая проверка локально

```bash
bash .github/scripts/unit.sh
```

Скрипт проверяет минимальные версии Python `>= 3.11` и Node `>= 22.18.0`, запускает архитектурный фитнес-тест (`scripts/arch_fitness.py` поверх `scripts/fitness_lib/`), unit-тесты политик и генераторов (`scripts/tests/`), dry-run `new_adr.py`/`new_rfc.py`, тесты `bench/tests/` и `packages/contract-ts/test/*.mjs`, собирает `guanxid`, прогоняет `cargo test --workspace` (включая UDS/TCP smoke-тесты) и гейт `0 drift` (`generate_contract --check`).
