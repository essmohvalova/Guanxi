# M0 — исторический отбор CPU-задач через Inspect Harbor

> Актуальный манифест, порядок пилота и допуск задач разработки описаны в [проверке Native Harbor](m0-native-harbor-corpus.md). Ниже сохранено свидетельство Inspect от 22.12.2026. Тогда рассматривался путь через Inspect и `.eval`. Текущие требования #31 и #70 перевели этот путь в архив.

**Проверено 22.12.2026.** Исследование для [#67](https://github.com/essmohvalova/Guanxi/issues/67), [эпика #31](https://github.com/essmohvalova/Guanxi/issues/31) и передачи в [#70](https://github.com/essmohvalova/Guanxi/issues/70). База Guanxi `2f69e3a`. Пилот M0 входит в [план экспериментов](../experiments/evals-methodology-and-budget.md). Здесь зафиксированы выборка и проверка загрузки. Оценка модели и выполнение Oracle относятся к последующим задачам.

## Версия и загрузка

| Что фиксируем | Значение и источник |
| --- | --- |
| Полный набор | Harbor Hub `terminal-bench/terminal-bench`, версия `4.1.0`, ревизия `5`, 66 задач, опубликован 03.11.2026. [Harbor Hub, ревизия 5](https://hub.harborframework.com/orgs/terminal-bench/datasets/terminal-bench/5/readme) |
| Исходный релиз | Тег `v4.1.0`, коммит `4070d6cef56a7d20cb5dc98d5e10ada88a6b9440`. [Релиз Terminal-Bench](https://github.com/harbor-framework/terminal-bench/releases/tag/v4.1.0) |
| Harbor CLI | Официальная страница использует `-d terminal-bench/terminal-bench@4.1.0`. Карточка ревизии даёт команду загрузки `harbor download terminal-bench/terminal-bench@5`. [Terminal-Bench Run](https://www.tbench.ai/run), [Harbor Hub](https://hub.harborframework.com/orgs/terminal-bench/datasets/terminal-bench/5/readme) |
| Inspect | `inspect-harbor==1.0.1`, `inspect-ai==0.3.298`, Python 3.12 по окружению [#66](https://github.com/essmohvalova/Guanxi/issues/66). Для Hub вызов `harbor(package_name="terminal-bench/terminal-bench", package_ref="5", ...)`. [Руководство Inspect Harbor](https://meridianlabs-ai.github.io/inspect_harbor/advanced.html), [загрузчик v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/task.py) |

В Inspect `package_name` и `package_ref` разрешаются через Hub. Параметр `dataset_name_version` обращается к другому источнику, реестру `registry.json`. Каталожный `terminal_bench_2` относится к отдельному набору. Для передачи в #70 используем полный опубликованный набор с allowlist, чтобы provenance совпадал с 66-задачным корпусом из методики. В частности, CPU-набор в [каталоге Inspect](https://meridianlabs-ai.github.io/inspect_harbor/registry.html) зарегистрирован как `terminal-bench/terminal-bench-cpu-only` со своей [историей ревизий](https://hub.harborframework.com/orgs/terminal-bench/datasets/terminal-bench-cpu-only/latest/versions). [Документация разрешения наборов](https://meridianlabs-ai.github.io/inspect_harbor/advanced.html)

**Проверка загрузки в WSL.** В отдельном Python 3.12 окружении с lock-файлом [#66](https://github.com/essmohvalova/Guanxi/issues/66) (`60bc77c`) публичные refs `@5` и `@4.1.0` дали один digest `sha256:5881c1b1c74a96f07baef00a7c869e09802704bc0dc912c870e7acccc11440da` и одинаковые 66 ссылок на версии задач. `harbor()` с `package_ref="5"` и пятью slug вернул ровно пять ожидаемых `Sample.id`. Для `react-lead-form` и `session-window-debug` загрузчик предупредил о схеме `2.0` при версии схемы загрузчика `1.4`, затем продолжил загрузку. Контейнеры, решения и вызовы моделей не запускались.

В релизных заметках указан `terminal-bench-cpu@4.1.0`. Этот slug в Hub вернул `Dataset not found` как с `4.1.0`, так и с `latest`. Фактически разрешился `terminal-bench/terminal-bench-cpu-only@4.1.0`, ревизия `2`, digest `sha256:ff571d9450cd190a7c4b3b5e0d53cb287943c3de493a3c443efceeaf2c7a7a73`. Его 63 ссылки совпали с полным набором по slug и digest версии задачи. Исключены `fp8-rmsnorm-gemm`, `jax-speedrun-gpu` и `math-eval-grader`. Число CPU-задач само по себе не подтверждает пригодность для ноутбука. [Релиз](https://github.com/harbor-framework/terminal-bench/releases/tag/v4.1.0), [CPU-набор в Hub](https://hub.harborframework.com/orgs/terminal-bench/datasets/terminal-bench-cpu-only/latest/versions)

Содержимое двух Dockerfile и двух скриптов для каждой из пяти задач совпало с GitHub `v4.1.0` по Git blob ID. В `task.toml` опубликованных пакетов Hub обнаружены `docker_image` и явный ресурсный блок `[verifier.environment]` с собственным образом. Лимиты и режимы сверены по опубликованным пакетам. Пять digest версий задач разрешаются из списка ссылок ревизии `5`. У `session-window-debug` GPU не задан и в опубликованном блоке агента, в остальных указан ноль.

## CPU-кандидаты

Лимиты в таблице заявлены авторами задач. Для предварительного отбора использованы 2 CPU, до 4096 `memory_mb`, отсутствие требования GPU, локальные входы и возможность запуска по одной задаче. Для обеих сред каждого кандидата опубликованы `cpus=2`, `memory_mb=4096`, `storage_mb=10240` и `build_timeout_sec=600`. У агента таймаут 28 800 с. У отдельного verifier значения GPU совпадают с агентскими, а таймаут приведён в таблице. Все пять используют отдельный verifier и имеют `solution/solve.sh`, `tests/test.sh` и `tests/Dockerfile`. Пакеты Hub содержат отдельные digest-pinned образы агента и verifier. Сетевые зависимости Dockerfile относятся к сборке из репозитория upstream. При наличии `docker_image` Inspect использует образ агента без сборки; доступность образов и размер pull не проверены. Проверка пригодности для WSL зависит от пиковых затрат и совместимости verifier.

| Роль | Точный ID для Hub-фильтра | Версия задачи | CPU / RAM (memory_mb) / GPU, каждая фаза | Verifier, с | Окружение и сеть | Основание для отбора |
| --- | --- | --- | --- | --- | --- | --- |
| Первый smoke | `terminal-bench/sound-change-cascade` | `2.0.8` | 2 / 4096 / 0 | 300 | Python slim и локальные пары строк. Dockerfile использует APT, Docker Hub, GHCR и PyPI. Входы и проверка локальные по рассмотренным файлам. | Небольшой вход, без браузера и БД. Для проверки передаются два выходных файла. [Исходники задачи](https://github.com/harbor-framework/terminal-bench/tree/v4.1.0/tasks/sound-change-cascade) |
| Основной | `terminal-bench/session-window-debug` | `2.3.0` | 2 / 4096 / поле GPU отсутствует | 300 | Python slim и локальный процессор событий. Dockerfile использует APT, Docker Hub, GHCR и PyPI. Verifier запускает локальный pytest. | Однопоточная обработка, локальные фикстуры. Проверить перенос дерева исходников и отчёт pytest. [Исходники задачи](https://github.com/harbor-framework/terminal-bench/tree/v4.1.0/tasks/session-window-debug) |
| Основной | `terminal-bench/react-lead-form` | `2.3.0` | 2 / 4096 / 0 | 900 | Node slim, локальные JSON и npm-скрипты. Dockerfile использует APT, Docker Hub, GHCR, npm и загрузку Python через uv. | Проверяет сборку и воспроизводимость файловой обработки. Дополнительный риск расхода памяти и места при работе с npm. [Исходники задачи](https://github.com/harbor-framework/terminal-bench/tree/v4.1.0/tasks/react-lead-form) |
| Резерв 1 | `terminal-bench/risk-scorer-replay` | `2.2.1` | 2 / 4096 / 0 | 300 | Python slim, сборка локальной C-утилиты, файловая обработка и SQLite. Dockerfile использует APT, Docker Hub, GHCR и PyPI. | Автономное воспроизведение расчётов по локальной выборке. Verifier требует свой Python venv и подготовленные инструменты. [Исходники задачи](https://github.com/harbor-framework/terminal-bench/tree/v4.1.0/tasks/risk-scorer-replay) |
| Резерв 2 | `terminal-bench/fin-saccr-rwa` | `3.0.6` | 2 / 4096 / 0 | 600 | Python slim и локальные CSV/XLSX. Dockerfile verifier использует Docker Hub, GHCR и PyPI. Oracle устанавливает `openpyxl==3.1.5` при запуске. | Небольшие табличные входы. Использовать после подтверждения воспроизводимого доступа к зависимости Oracle. [Исходники задачи](https://github.com/harbor-framework/terminal-bench/tree/v4.1.0/tasks/fin-saccr-rwa) |

`storage_mb` характеризует заявленный ресурс задачи. Общий расход Docker включает базовые слои, кеш сборки, распакованные файлы, рабочие данные и среду verifier. Inspect Harbor v1.0.1 без override поднимает лимит RAM основного сервиса с 4096 до `6144m` (6 ГиБ). Это потолок потребления контейнера. `storage_mb` в квоту Compose не переносится. В WSL при статической проверке было 8 069 476 352 байта общей памяти (7,52 ГиБ) и 6 637 735 936 байт доступной (6,18 ГиБ). При полном использовании лимита остаётся примерно 0,18 ГиБ от наблюдавшегося доступного объёма. Поэтому соответствие 4096 в TOML служит только предварительным фильтром. Для smoke нужны одна задача, отсутствие одновременно запущенной модели и замер на выбранном daemon. Отсутствие явной сетевой политики в TOML не гарантирует офлайн-режим. В рассмотренных точках входа первых четырёх Oracle и verifier нет явной установки пакетов во время выполнения. Транзитивные обращения, доступность реестров, размеры загрузок и образов, пик RAM, влияние swap, время сборки, egress во время фаз и ресурсы совместно с локальной моделью требуется проверить на целевом Docker daemon. [Конвертер v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/converters.py), [сетевые настройки v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/models.py)

Пропускать задачи с обязательным ускорителем, с памятью выше порога либо с дополнительной графической или многосервисной инфраструктурой для этого пилота. Например, `fp8-rmsnorm-gemm` требует GPU и `16384 memory_mb`, `vba-userform-port` требует `8192 memory_mb` и `20480 storage_mb`, `legacy-utility-triage` добавляет VNC и сервисы. Резерв задействуется по фиксированному порядку только при зафиксированном инфраструктурном блокере основной задачи. Решаемость моделью и лидерборды в отборе не использовались. [FP8](https://github.com/harbor-framework/terminal-bench/blob/v4.1.0/tasks/fp8-rmsnorm-gemm/task.toml), [VBA](https://github.com/harbor-framework/terminal-bench/blob/v4.1.0/tasks/vba-userform-port/task.toml), [VNC](https://github.com/harbor-framework/terminal-bench/blob/v4.1.0/tasks/legacy-utility-triage/task.toml)

## Воспроизводимый фильтр

В активированном окружении #66 выполнить из временного каталога вне checkout. Это загрузка метаданных и файлов выбранных задач через `harbor()`. Модель и Docker для вызова не требуются. Hub-фильтр применяется до загрузки архивов, сравнение идёт с полным slug через `fnmatch`. Явно проверяем точное множество `Sample.id` и число записей. Порядок выдачи определяет Hub, приоритет пилота задаёт таблица. Для одного smoke оставьте один ID, при замене фиксируйте прежний ID, новый ID и причину. [Загрузчик](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/task.py), [фильтр](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/local.py)

```bash
export INSPECT_HARBOR_CACHE_DIR="$(mktemp -d)"
export INSPECT_HARBOR_NO_TELEMETRY=1
python - <<'PY'
from inspect_harbor import harbor

expected = [
    "terminal-bench/sound-change-cascade",
    "terminal-bench/session-window-debug",
    "terminal-bench/react-lead-form",
]
task = harbor(
    package_name="terminal-bench/terminal-bench",
    package_ref="5",
    dataset_task_names=expected,
)
actual = [sample.id for sample in task.dataset]
if sorted(actual) != sorted(expected):
    raise SystemExit(f"Unexpected sample IDs: {actual!r}")
print(*actual, sep="\n")
PY
```

## Блокер Oracle и передача в #70

**Подтверждено по исходникам.** В пяти конфигурациях `[verifier].environment_mode = "separate"`. Harbor запускает verifier в свежем sandbox. У этих пакетов Hub публикует отдельный `[verifier.environment].docker_image`, а `tests/Dockerfile` задаёт образ при сборке из исходников. Harbor переносит объявленные `artifacts` и автоматически собранный `/logs/artifacts/`. В Inspect Harbor v1.0.1 `harbor_scorer` копирует `tests/` и вызывает `test.sh` в текущем sandbox. Compose-конвертер строит агентское окружение. Наличие полей `verifier` и `artifacts` в метаданных и успешная загрузка `Task` сами по себе не подтверждают эту семантику. У `session-window-debug` штатный verifier, например, получает свой pytest при сборке `tests/Dockerfile`. Смена кандидата внутри таблицы сохраняет этот блокер. [Среда verifier в Harbor](https://docs.harborframework.com/tasks/verifier#separate-verifier-environment), [перенос артефактов в Harbor](https://docs.harborframework.com/jobs/artifact-collection#separate-verifier), [scorer v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/scorer.py), [Compose-конвертер v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/converters.py), [пример verifier](https://github.com/harbor-framework/terminal-bench/blob/v4.1.0/tasks/session-window-debug/tests/Dockerfile)

Для всех пяти это блокер штатного изолированного Oracle через scorer Inspect Harbor v1.0.1. В #70 требуется путь с раздельным verifier, передачей файлов, штатным scorer и читаемым Inspect `.eval`. Нативный Harbor может дать диагностический контроль исходной семантики. Переход на другой runner или scorer требует решения в #70. Подмена verifier на shared меняет семантику корпуса. [Критерии #70](https://github.com/essmohvalova/Guanxi/issues/70)

Чеклист для #70 после разрешения блокера:

1. Зафиксировать версию и дайджест набора, ID и ревизию пакета задачи, версии runner и sandbox, контекст Docker, CPU, RAM, свободное место в WSL и хранилище daemon. Проверить последовательность фаз, лимиты и фактическую доступность сети отдельно для сборки и исполнения. Для исходной проверки выделить один CPU-sample одновременно.
2. Убедиться, что запускается штатный `solution/solve.sh` без вызова модели, verifier получает только штатный набор артефактов и видит тесты из своего образа. Для Inspect явно выбрать режим без модели. Проверить код выхода `solve.sh` отдельно от verifier и задать явный предел длительности smoke. Сравнить точное значение reward, код выхода тестов, логи и доступные поля `.eval` с ожидаемыми по тестам задачи. Ошибку сборки, timeout, отсутствующий reward, сбой тестовой инфраструктуры и отрицательную оценку учитывать раздельно. [Oracle solver v1.0.1](https://github.com/meridianlabs-ai/inspect_harbor/blob/v1.0.1/src/inspect_harbor/_harbor/solver.py), [режим без модели в Inspect](https://inspect.aisi.org.uk/models.html#no-model)
3. Повторить запуск с теми же входами. Проверить освобождение созданных ресурсов в нормальном и аварийном завершении. Сохранить `.eval`, журналы и сырые данные вне Git. Отчёт Oracle подтверждает стенд, а результат M0 будет получен отдельным прогоном модели.

## Критерии исходного исследования

| Критерий | Доказательство |
| --- | --- |
| Версия, ревизия, ссылки, способ загрузки либо блокер | Таблица источников и проверка фильтра. Ограничение отдельного verifier описано для #70. |
| 3–5 CPU-кандидатов с точными ID и обоснованием | Три основных ID и два резерва. Ресурсы сверены в пакетах Hub. Dockerfile и скрипты сверены с upstream-тегом. |
| Неизвестные ограничения, Oracle и исключения | Правила отбора, границы статической проверки, блокер scorer и чеклист #70. |

Независимое ревью сверило фильтр, ресурсы обеих сред, сетевые зависимости и семантику verifier. По замечаниям уточнены приоритет предсобранного образа в Harbor, перенос `/logs/artifacts/`, лимиты опубликованного verifier и источники зависимостей резервной задачи.
