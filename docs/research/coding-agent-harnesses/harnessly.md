# Harnessly от Ly Solutions

**Harnessly — открытая self-hosted среда для работы команды с несколькими CLI-агентами.** Она управляет машинами, сессиями и доступом, добавляет агентам собственные инструкции, skills и инструменты. Основной цикл рассуждений и вызовов модели исполняет выбранный CLI. Это позволяет проверять вклад Harnessly, оставляя модель и CLI прежними. [Код](https://github.com/ly-solutions/harnessly) · [Архитектура](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/architecture.md)

Проверен [коммит `e5ae5c3`](https://github.com/ly-solutions/harnessly/commit/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29) от 4 декабря 2026 года. На момент проверки последним опубликованным релизом был [`v0.16.521`](https://github.com/ly-solutions/harnessly/releases/tag/v0.16.521) от 2 декабря. Текущие исходники и лицензия релиза — AGPL‑3.0‑only. `@harnessly/app-sdk` указан под Apache 2.0. [Раздел лицензий](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/README.md#license)

## Где находится Harnessly

```mermaid
flowchart LR
    User["Браузер или desktop"] --> Hub["Командный Hub"]
    Hub --> Machine["Агент на машине"]
    Machine --> Runtime["Harnessly Runtime"]
    User -. "Одиночный режим" .-> Runtime
    Runtime --> CLI["Claude Code · Codex · Antigravity"]
    CLI --> Model["Модель и инструменты"]
```

В командном режиме агент машины подключается к Hub исходящим соединением. В одиночном режиме Runtime работает самостоятельно. Claude Code и Codex запускаются рядом с репозиторием, а Antigravity подключён через ACP к официальному `agy`. Пользователь видит транскрипт, состояние агента и дифф, может продолжить работу после отключения клиента. Hub добавляет роли, передачу задач, расписания и учёт расходов. [Архитектура](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/architecture.md) · [Поддерживаемые агенты](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/README.md#supported-agents-and-models)

## Что может улучшить работу модели

| Критерий | Что подтверждается по коду и документации |
|---|---|
| **Контекст и сжатие** | Для отдельных запусков Codex Harnessly подставляет параметры окна и порог сжатия, сохраняя явные настройки пользователя. Для делегированных сессий Claude есть облегчённый профиль с коротким индексом памяти и урезанным набором плагинов. Само сжатие остаётся в базовом CLI. [Настройки Codex](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/internal/agents/codex/tuning.go) · [Профиль Claude](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/internal/agents/claude/lean.go) |
| **Память между сессиями** | Синхронизирует проектные Markdown-заметки Claude между машинами. При конкурирующих правках сохраняет обе версии. Для подходящих профилей Codex включает его собственную память по умолчанию. HTTP-адаптеры для командных заметок дополняют хранилище, которое читает интерфейс. [Синхронизация](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/hub/memory-sync.md) · [Память Codex](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/internal/agents/codex/memory.go) · [Адаптеры](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/memory-adapters.md#what-reads-it) |
| **Делегирование и взаимодействие агентов** | Поддерживает отдельные сессии, передачу задачи и сообщения через Hub между машинами, с правилами получателя и журналом действий. У проверенного канала собственный протокол peers. ACP в Antigravity связывает клиент и агент. [Peers](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/hub/peers.md) · [Спецификация A2A](https://a2a-protocol.org/latest/specification/) |
| **Skills, цикл и проверка результата** | Инструкции, MCP-инструменты, skills и приложения расширяют то, что агент видит и может делать. Routines запускают задачи, сохраняют состояние между прогонами и могут применять детерминированные проверки. Модельный цикл остаётся у выбранного агента. [Модули skills](https://pkg.go.dev/github.com/ly-solutions/harnessly/skills) · [Routines](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/hub/routines.md) |
| **Настройка, стоимость и надёжность** | Есть собственные модельные профили, SDK приложений, измерение расходов и центральный контроль рабочих сессий. Hub относится к доверенной инфраструктуре с доступом к подключённым машинам от имени рабочего аккаунта. Измерения экономии времени и стоимости для командного сценария ещё нужны. [Профили](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/model-profiles.md) · [Граница доверия Hub](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/SECURITY.md#what-the-hub-can-do-to-a-machine) |

Контур улучшения среды виден в evals и редактуре skills. Для подтверждения самоулучшения нужны серии задач со свежими сессиями, одинаковым бюджетом и замером регрессий после каждого предложенного изменения. [Что проверяют evals](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/agent-evals.md) · [PAST-Bench](https://arxiv.org/abs/2608.04003)

## Что реально измерено

- **Два уровня тестирования.** `harnessly eval` прогоняет сценарии инструментов и интерфейса в изолированных Linux-стендах, проверяет фактические вызовы и файлы. Hub может запускать эталонные задачи репозитория по расписанию с проверками, учётом времени, токенов и диффа. В коде `eval report --against` сравнивает агрегаты через неперекрытие интервалов Уилсона и минимальный эффект. Описание отдельно упоминает парный bootstrap и McNemar, но в этой ветке отчёта они не используются. [Сценарные evals](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/agent-evals.md) · [Hub eval](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/hub/eval.md) · [Расчёт отчёта](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/internal/agenteval/report.go#L154-L164) · [Статистика](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/internal/agenteval/stats.go#L19-L45)
- **Есть авторский замер конкретной интеграции.** Доставка сохранённой Blender-сцены в Sinopia на скрытом наборе улучшилась с **0/9** до **8/9** после изменения skill и до **9/9** при добавлении обёртки. В тесте использован имитатор Blender и маленький набор. Результат говорит о надёжности одного действия в интерфейсе. [Описание и числа](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/docs/agent-evals.md#blender-scenes)
- **Локальная проверка реализации.** На проверенном коммите прошли семь целевых Go-тестов в пяти пакетах. Они проверили настройки Codex, облегчённый запуск Claude, доставку сообщения peers, синхронизацию заметок с конфликтом и чтение каталога evals. Проверки выполнены на фикстурах, без живых вызовов моделей и развёртывания Hub.
- **Общий эффект на кодинге пока неизвестен.** В выгрузке Harness Leaderboard v0.1.14 нет строки Harnessly. В публичной документации и поиске не нашлось результатов парного сравнения «одна модель и один CLI, с Harnessly и без» одновременно на двух наборах задач и двух семействах моделей. [Проверенная выгрузка](https://huggingface.co/buckets/harness-hub/harness-leaderboard/tree/results)

## Какой тест решит вопрос

Два семейства моделей, каждое со своим фиксированным CLI. Для каждой пары сравнить три настройки на одинаковых задачах и при одинаковом суммарном бюджете: **CLI сам по себе → CLI с Harnessly, но без дополнительных вмешательств → CLI с контекстом, skills, memory и делегированием Harnessly**. Первый набор — обычный ремонт репозиториев с закрытыми тестами. Второй — задачи на несколько репозиториев со сменой сессии, передачей контекста и проверкой результата. Считать долю полностью решённых задач, токены и стоимость решения, время человека, потери контекста и ошибки передачи. Выключать память, skills и делегирование по одному, чтобы увидеть причину эффекта.

В [топ‑10](README.md) Harnessly занимает десятую строку по запросу. Сильная сторона по доступным данным — координация уже выбранных агентов и проверяемые командные процессы. Чтобы оценить усиление модели на уровне OpenCode или Pi, нужен описанный выше контрольный эксперимент.
