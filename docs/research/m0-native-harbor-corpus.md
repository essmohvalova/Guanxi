# M0 — манифест CPU-задач Native Harbor

[#67](https://github.com/essmohvalova/Guanxi/issues/67) закрепляет корпус для [#31](https://github.com/essmohvalova/Guanxi/issues/31), [#70](https://github.com/essmohvalova/Guanxi/issues/70), #71, #74 и B05. [Манифест](../../bench/corpus/m0.json) содержит идентичность набора и задач, проверенные digest, конфигурацию обеих сред, порядок и единый журнал разработки. [Исторический отбор через Inspect Harbor](m0-terminal-bench-selection.md) хранится отдельно.

## Сверка Native Harbor

2 января 2027 г., macOS 26.6 arm64, uv 0.14.0, CPython 3.12.16 и Harbor 0.32.0. Сверка публичных метаданных проведена в отдельной среде uv для macOS с пином Harbor. Целевая установка с Linux x86_64 lock и проверкой Docker описана в [PR #75](https://github.com/essmohvalova/Guanxi/pull/75). Она предназначена для Ubuntu/WSL 2. Свидетельство #75 относится к окружению.

- Тег [Terminal-Bench v4.1.0](https://github.com/harbor-framework/terminal-bench/releases/tag/v4.1.0) указывает на `4070d6cef56a7d20cb5dc98d5e10ada88a6b9440`.
- Harbor 0.32.0 разрешил [Hub `@5`](https://hub.harborframework.com/orgs/terminal-bench/datasets/terminal-bench/5/readme) и `@4.1.0` в ревизию 5 с одинаковым набором из 66 ID, версий, ревизий и digest задач. Hub сообщил digest набора `sha256:5881c1b1c74a96f07baef00a7c869e09802704bc0dc912c870e7acccc11440da`. Отдельный `task_index_sha256` фиксирует карту всех 66 ID, версий, ревизий и digest задач. Он считается по UTF-8 JSON с сортировкой ключей и без пробелов.
- Загружены пять пакетов по digest из набора. Полный хеш каждого распакованного пакета пересчитан алгоритмом Native Harbor и совпал с Hub. Два Dockerfile, `solution/solve.sh` и `tests/test.sh` каждой задачи побайтно совпали с тегом. У всех пяти опубликованный `task.toml` отличается от исходника тега. Для прогона источником конфигурации служит пакет Hub с образами, каждый TOML зафиксирован своим SHA-256.
- Для десяти digest образов Docker Hub вернул HTTP 200 и совпадающий `Docker-Content-Digest` на HEAD-запросы. Доступность слоёв, платформа образа и работа Docker на целевой машине требуют отдельной проверки.

| Порядок | Task ID в Hub | Ревизия пакета | Версия Hub | Версия `task.toml` | Семейство |
| --- | --- | --- | --- | --- | --- |
| Основной 1 | `terminal-bench/sound-change-cascade` | 5 | 3.0.0 | 2.0.8 | `historical-phonology-rule-induction` |
| Основной 2 | `terminal-bench/session-window-debug` | 5 | 3.0.0 | 2.3.0 | `event-time-session-windowing` |
| Основной 3 | `terminal-bench/react-lead-form` | 5 | 2.1.0 | 2.3.0 | `crm-lead-intake` |
| Резерв 1 | `terminal-bench/risk-scorer-replay` | 5 | 3.0.0 | 2.2.1 | `legacy-model-scorer-parity` |
| Резерв 2 | `terminal-bench/fin-saccr-rwa` | 5 | 2.1.0 | 3.0.6 | `counterparty-credit-risk-capital` |

### Ресурсы и сеть по фазам

Обе среды всех пяти задач объявляют 2 CPU, `memory_mb=4096`, `storage_mb=10240` и 600 с на сборку. GPU равен 0, у `session-window-debug` поле отсутствует в обеих средах. Таймаут агента 28 800 с. Oracle использует среду агента. Verifier объявлен отдельным, с таймаутами 300, 300, 900, 300 и 600 с по порядку таблицы. В TOML явного ограничения runtime-сети нет. Native Harbor разрешает у обеих сред базовую политику `public`, а агент и verifier наследуют её из своей среды. При допуске B05 и #70 нужно проверить применённую политику, изоляцию и ресурсы фактического backend. [Отдельная среда verifier](https://docs.harborframework.com/tasks/separate-verifier) · [Сетевые политики](https://docs.harborframework.com/tasks/network-policies)

| Задача | Сборка агента из исходников | Сборка verifier из исходников | Зависимости исполнения по изученным точкам входа |
| --- | --- | --- | --- |
| `sound-change-cascade` | Docker Hub, APT | Docker Hub, APT, GHCR, PyPI | Локальные входы и скрипты. |
| `session-window-debug` | Docker Hub, APT, GHCR, PyPI | Docker Hub, APT, GHCR, PyPI | Локальный процессор событий и pytest в образе verifier. |
| `react-lead-form` | Docker Hub, APT, npm | Docker Hub, APT, GHCR, npm, PyPI и загрузка CPython через uv | Oracle и verifier вызывают npm-скрипты с собранными зависимостями. |
| `risk-scorer-replay` | Docker Hub, APT | Docker Hub, APT, GHCR, PyPI | Локальная C-утилита и Python, данные и SQLite локальные. |
| `fin-saccr-rwa` | Docker Hub | Docker Hub, GHCR, PyPI | Oracle вызывает `python3 -m pip install --no-cache-dir openpyxl==3.1.5`. Проверка и входы используют локальные CSV/XLSX. |

При использовании опубликованных образов daemon должен получить их из Docker Hub. Таблица сборки описывает запасной путь из upstream. Зависимость `openpyxl` установлена по точной строке Oracle. Запрос к PyPI через `uv pip compile --python-version 3.11 --python-platform x86_64-unknown-linux-gnu` разрешил `openpyxl==3.1.5` и `et-xmlfile==2.0.0`. Извлечение пакета на целевом хосте, доступ к зависимостям Oracle, транзитивный egress, время, пик CPU/RAM и общий диск daemon ещё не измерены. Профиль участника может отдельно требовать свой маршрут к модели. Для #70 сохранить разрешённые пути из `artifacts` и штатный `/logs/artifacts/`, сверить хеши на исходных путях и зафиксировать ID двух сред. [Перенос артефактов](https://docs.harborframework.com/jobs/artifact-collection)

### Воспроизведение

Для целевого Linux x86_64 взять среду #75 на `df74af066e8917e3044effe642e7110e3cc749c8`. Пока #75 открыт, держать его checkout отдельно. Изолировать настройку Harbor от локальных ключей и кэша. Команда делает публичные запросы к Hub и GitHub, скачивает только пять зафиксированных задач, сверяет файлы, делает HEAD-запросы к манифестам Docker Hub и удаляет временные пакеты.

```bash
# В checkout #75 с uv 0.14.0.
cd "$GUANXI_75/bench/env/harbor"
uv sync --locked --managed-python --no-build

# GUANXI_76 и GUANXI_75 — абсолютные пути двух checkout.
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
(
  cd "$scratch"
  env -i HOME="$scratch" TMPDIR="$scratch" PATH="$PATH" LITELLM_LOCAL_MODEL_COST_MAP=True \
    "$GUANXI_75/bench/env/harbor/.venv/bin/python" "$GUANXI_76/bench/verify_m0_harbor.py"
)
```

Очищенный вывод проверки.

```text
Native Harbor 0.32.0: 2 dataset refs, 66 task identities, 5 rehashed packages, 20 upstream file matches, 10 image manifest digests
```

Контрольный результат содержит метаданные. До исполняемой пробы нужен допуск A2 на целевой машине. [PR #161](https://github.com/essmohvalova/Guanxi/pull/161) подтверждает синтетические проверки реестра. Два Oracle, измерения, проверка verifier и отрицательные контроли переданы в #70. Платных вызовов моделей, запуска задач, образов и Oracle при сверке #67 не было.

## Замены и D5

Порядок заморожен до первого результата M0. Первый smoke после допуска #70 использует `sound-change-cascade`. Для замены воспроизвести на целевом backend один из заранее допустимых инфраструктурных блокеров. Допустимы недоступный закреплённый образ, подтверждённое ограничение ресурсов среды, недоступная штатная зависимость или несовместимый отдельный verifier. Один временный сетевой сбой, неизвестный исход, низкий reward и ошибка агента основания не дают. Использовать прежние параметры задачи и приложить команды, версии, конфигурацию целевой машины и наблюдаемый отказ. Сбой механизма проверки, общий для кандидатов, останавливает допуск до устранения или решения #70.

До запуска на замене записать в `replacement_log` выбывший ID `outgoing`, следующий резерв `incoming`, `outcome=infra_error`, код `reason` из [списка preflight](../../bench/m0_corpus.py) и SHA-256 воспроизводимого свидетельства `evidence_digest`. Приложить очищенное свидетельство к решению и сохранить допустимый оригинал по правилам A2. Резерв занимает слот выбывшей задачи и становится задачей разработки. Выбывшая задача остаётся в исключениях вместе со своим семейством. Журнал пополняется в порядке принятых решений. Для каждого допуска взять через `--previous` последний принятый снимок из Git. Он фиксирует неизменность корпуса и сохранение записей. Для первого допуска исходным снимком служит принятая ревизия этого PR. Для новой записи preflight требует `--evidence-dir` с файлом, который назван своим SHA-256. Рецензент сверяет воспроизводимость по содержанию отчёта. Источники и все физические попытки учитываются отдельно по схеме #68.

Реестр общий для #71, #74, первого M1, проб Live, D07, D10 и D11. Три основные задачи изначально зарезервированы под разработку. Для нового ID или ревизии обновить `additional_development` до запуска участника. Сохранить `task_id`, `suite`, `revision`, `task_digest`, `family` и `source`. Сначала искать пригодный ID среди уже выделенных. В `disclosures` фиксировать фактическое раскрытие с ID, ревизией, временем с часовым поясом и назначением пробы. Семейства определять по общему происхождению или механизму задачи, включая варианты между сьютами. Названия семейств пяти задач приняты для этого манифеста. При последующей разметке корпуса сохранить их или согласовать общее соответствие до проверки. Смена ревизии сохраняет исключение по ID и семейству.

Перед допуском каждого участника сверить актуальный список подтверждающего корпуса, включая уже зарезервированные ID и семейства. Вход `--confirmation` содержит непустой массив объектов `task_id` и `family`. Передать отдельно SHA-256 принятого актуального снимка из плана или решения команды. Допустим предварительный подтверждающий список без профилей M1–M5. По итогам preflight сохранить квитанцию с SHA-256 обоих снимков и числом проверенных ID из stderr. При пересечении остановиться, согласовать изменение корпуса и повторить зависимые расчёты по D5. Повторить сверку перед #45, #48, тегом и #50. После тега пересечение останавливает затронутую серию. [D5](https://github.com/essmohvalova/Guanxi/issues/160) · [Ограничения матрицы #158](https://github.com/essmohvalova/Guanxi/issues/158)

```bash
git show "${LAST_ACCEPTED_67}:bench/corpus/m0.json" > "$PREVIOUS_CORPUS"
python3 bench/m0_corpus.py --previous "$PREVIOUS_CORPUS" \
  --confirmation "$CONFIRMATION_TASKS" --confirmation-digest "$CONFIRMATION_SHA256" --m0-order
python3 bench/m0_corpus.py --previous "$PREVIOUS_CORPUS" \
  --confirmation "$CONFIRMATION_TASKS" --confirmation-digest "$CONFIRMATION_SHA256" \
  --task terminal-bench/sound-change-cascade 5
```

`--task` выдаёт поля `task_id`, `suite`, `revision`, `task_digest` и `purpose` для `plan.tasks[]` формата [#68, PR #77](https://github.com/essmohvalova/Guanxi/pull/77). Для M0 выбирать ID из текущего `--m0-order`. Выбывший ID остаётся доступен как задача разработки для других проб. Вес, число эпох, профиль, слоты и оценщик добавляет будущий план. Тесты проверяют пересечения на синтетических списках по ID разных ревизий и по семейству. Окончательный подтверждающий список #45 ещё не утверждён. Его сверка нужна перед допуском участника, а профили M1–M5 можно фиксировать позже.
