# Документация Guanxi

Цели курсового проекта, ожидаемые результаты и распределение ответственности зафиксированы в [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md). Визуальная карта разделов синхронизирована с [доской в UniDraw](https://unidraw.io/app/board/c2b8930bc817e236b52a).

## Структура

```mermaid
flowchart LR
    P["1. Боли и принципы\nprinciples.md"] --> R["2. Анализ харнессов\nresearch/coding-agent-harnesses/"]
    P --> A["3. Архитектура и Reuse vs Build\narchitecture/overview-and-reuse.md"]
    R --> A
    A --> D["4. Декомпозиция задач\nprocess/task-decomposition.md"]
```

### База проекта
- [Боли, принципы и научные выводы](principles.md) — какие проблемы решаем, два базовых принципа (*научный подход* и *Reuse > Build*), веса критериев отбора и инженерные выводы из исследований.
- [Архитектура подсистем и матрица Reuse vs Build](architecture/overview-and-reuse.md) — планируемый стык между агентной оркестрацией и распределённым выполнением, перечень переиспользуемых модулей и ядро собственной разработки.
- [Декомпозиция задач (Anti-Framing)](process/task-decomposition.md) — как дробить работу на независимые проверяемые подзадачи без переноса глобального фрейма в контекст модели.

### Исследования и аналоги
- [Топ‑10 открытых харнессов для AI-агентов](research/coding-agent-harnesses/README.md) — критерии отбора, сводная таблица (срез на 5 декабря 2026 года) и протокол проверки функций.
- [Обзор рынка (топ‑20 и Herdr)](research/coding-agent-harnesses/market-landscape.md) — коммерческие и открытые baseline-агенты, мультиплексоры и рантаймы поверх CLI.
- [Разбор Harnessly](research/coding-agent-harnesses/harnessly.md) — архитектура, подтверждённые механизмы, измеренные результаты и план контрольного эксперимента.
- [Источники и методика сравнения](research/coding-agent-harnesses/sources.md) — пересчёт Harness Leaderboard v0.1.14, 95%-е интервалы, лицензии и ссылки на научные работы.
