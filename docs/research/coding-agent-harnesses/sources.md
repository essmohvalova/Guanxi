# Источники и методика

Срез на 5 декабря 2026 года. [Критерии и топ‑10](README.md) · [Разбор и первоисточники Harnessly](harnessly.md) · [Широкий обзор (топ‑20 + Herdr)](market-landscape.md).

## Пересчёт v0.1.14

Использованы опубликованные результаты Harness Leaderboard v0.1.14 от 4 декабря. В расчёт вошли 87 общих задач Terminal-Bench 2.1 и 111 общих задач DeepSWE 1.1. Пять моделей — Flint, DeepSeek‑V4.1‑Flash, Ripple‑65B‑Preview, Inkling 2 Mini и GLM‑5.3‑Flash. Сравнение зафиксировано на модели, уровне усилия и задаче. Исходный протокол допускает переменную стоимость и число шагов внутри тайм‑лимита. [Методика бенчмарка](https://huggingface.co/spaces/harness-hub/harness-leaderboard/blob/cacd43eed86ee03cf6607db33362a3937e3b1719/README.md) · [Открытый набор результатов](https://huggingface.co/buckets/harness-hub/harness-leaderboard/tree/results)

Для пары «модель и харнесс» рассчитана доля решений по каждому бенчмарку. Для DeepSeek и GLM сначала усреднены low и high, затем пяти моделям назначен одинаковый вес. Числа могут отличаться от экрана лидерборда из-за агрегации. Сводные доли взяты из `cells.csv`, интервалы пересчитаны по `trials.csv.gz`. Обе контрольные суммы SHA-256 подтверждены по `index.json` версии 0.1.14. [Индекс выгрузки](https://huggingface.co/buckets/harness-hub/harness-leaderboard/resolve/results/index.json)

Контроль — `mini-swe-agent` 2.4.6. По каждой задаче рассчитана разница средних по засчитанным попыткам между кандидатом и контролем. 95%-е интервалы получены из 5 000 парных bootstrap-выборок задач с seed `20261205` и одинаковыми индексами задач для моделей внутри бенчмарка. Показаны исследовательские интервалы без поправки на множественные сравнения. Они описывают неопределённость на этих задачах, при этих пяти моделях. Исключённые организатором ошибки инфраструктуры не превращались в неуспехи. [Данные и правила зачёта](https://huggingface.co/buckets/harness-hub/harness-leaderboard/resolve/results/README.md) · [Код baseline](https://github.com/SWE-agent/mini-swe-agent)

| Харнесс | Terminal-Bench, % | DeepSWE, % | Δ Terminal-Bench и 95%-й интервал, п. п. | Δ DeepSWE и 95%-й интервал, п. п. |
|---|---:|---:|---|---|
| OpenCode | 60,1 | 43,9 | +2,2 [−0,8; +5,1] | +3,2 [+0,9; +5,5] |
| Pi | 57,2 | 42,3 | −0,8 [−3,6; +2,1] | +1,6 [−0,8; +4,2] |
| DeepSeek Harness | 55,6 | 43,4 | −2,3 [−6,6; +1,4] | +2,7 [+0,5; +4,9] |
| Kimi Code CLI | 56,7 | 42,5 | −1,3 [−3,8; +1,3] | +1,8 [−0,5; +4,0] |
| Cline | 59,9 | 38,0 | +2,0 [−1,6; +5,4] | −2,6 [−4,7; −0,5] |
| Codex CLI | 58,8 | 36,4 | +0,8 [−2,6; +4,3] | −4,3 [−6,8; −1,9] |
| Hermes Agent | 55,1 | 41,4 | −2,9 [−5,9; +0,2] | +0,7 [−1,9; +3,3] |
| OpenHands SDK | 56,8 | 33,7 | −1,1 [−4,2; +2,0] | −7,0 [−9,3; −4,7] |
| oh-my-pi | 52,4 | 38,1 | −5,5 [−9,4; −1,9] | −2,6 [−5,1; −0,03] |
| mini-swe-agent | 57,9 | 40,7 | Контроль | Контроль |

Контрольные суммы SHA-256 файлов v0.1.14. `cells.csv` — `91f867c56537d682183cfd062a914bd0ccb3d21cd8fcdabb9ee7fba11d573508`. `trials.csv.gz` — `92f34c16a831ab5d076fe725d09bf9ebe169d7f321ac1c97d3e95b3e1c9c00d5`.

## Лицензии

MIT у [OpenCode](https://github.com/anomalyco/opencode), [Pi](https://github.com/earendil-works/pi), [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness), [Kimi Code CLI](https://github.com/MoonshotAI/kimi-code), [OpenHands SDK](https://github.com/OpenHands/software-agent-sdk), [Hermes Agent](https://github.com/NousResearch/hermes-agent) и [Freehand](https://github.com/microsoft/FreeHand). Apache 2.0 у [Codex CLI](https://github.com/openai/codex) и [Cline](https://github.com/cline/cline). У Harnessly ядро AGPL‑3.0‑only и SDK Apache 2.0. Это лицензии указанных открытых компонентов. Режимы доступа к моделям и коммерческие сервисы поставщиков имеют собственные условия. [Лицензии Harnessly](https://github.com/ly-solutions/harnessly/blob/e5ae5c3a9c7d9417ff35230108d9a88ab6783e29/README.md#license)

## Независимые и авторские исследования

- **OpenCode и переносимость.** *When Agents Fail* сравнивает OpenCode, Pi, Codex CLI и DeepAgents на общем прямоугольнике из трёх моделей и шести бенчмарков. Cross-Model Fit учитывает качество и валидность завершения. Таблицы 5–6 показывают первое место OpenCode, устойчивое к исключению одной модели или одного бенчмарка. Это отдельный препринт с собственной метрикой. [Текст, раздел 6.3](https://arxiv.org/html/2610.32483v1#S6.SS3)
- **Pi и стоимость.** *HarnessTax* сравнивает три харнесса, восемь моделей и четыре бенчмарка. Pi оказался на границе Парето по цене и доле решений во всех четырёх. Для Fable 5 на Terminal-Bench 4.0 Claude Code стоил в 2,1 раза больше Pi при отсутствии статистически обнаруженного разрыва по успешности. В абляции включение подагентов Codex утроило цену Terminal-Bench 2.0 без улучшения доли решений. [Препринт и приложения](https://arxiv.org/html/2612.05657v1)
- **Freehand и перенос между семействами.** В авторском исследовании сравниваются 11 сочетаний на пяти бенчмарках с GPT‑6 Astra, Claude Opus 5.5 и Gemini 4 Carbon. Среднее +5,1 п. п. и −49% цены относятся к сравнению со штатными харнессами этих моделей. Прямой сравнительный эксперимент с OpenCode, Pi, DeepSeek Harness и mini-swe-agent приведён отдельно. У младших моделей вывод меняется. [Страница исследования](https://microsoft.github.io/FreeHand/) · [Таблица результатов](https://github.com/microsoft/FreeHand#results)
- **Сжатие и подагенты.** *Beyond the Model*, разделы 5.2–5.3, исследует отдельные компоненты на ProgramBench с Qwen3.7-Max и DeepSeek‑V4‑Pro. Конкретное сжатие уменьшило входные токены и снизило долю решений. Специализированные подагенты дали более стабильный выигрыш, чем универсальные. Другой препринт предлагает измерять качество в цепочках взаимозависимых изменений, где контекст сжимается несколько раз. [Beyond the Model](https://arxiv.org/html/2609.32459v1#S5.SS3) · [CompactionBench](https://www.microsoft.com/en-us/research/publication/benchmarking-long-horizon-agent-context-compaction-with-compactionbench/)
- **Самоулучшение.** *Rethinking the Evaluation of Harness Evolution for Agents* проверяет перенос найденных изменений на скрытые задачи и сравнивает с простыми альтернативами при сопоставимом бюджете. [Препринт](https://arxiv.org/html/2607.12227v1)
- **Hermes и перенос опыта.** *PAST-Bench* измеряет перенос памяти и процедур между свежими сессиями в 26 сценариях. Авторы отдельно проверяют исходный Hermes и Hermes+ с пятью вмешательствами. Числа Hermes+ описывают исследовательскую сборку. [Препринт](https://arxiv.org/abs/2608.04003)

Публичный пересчёт измеряет качество решения задач. Поддержка функций сверена по открытым репозиториям и документации. Причинный вклад каждой функции и пригодность для конкретной команды требуют отдельно поставленных прогонов.
