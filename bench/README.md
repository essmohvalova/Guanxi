# Guanxi Bench · окружение M0

[#66](https://github.com/essmohvalova/Guanxi/issues/66) готовит среду для
[#70](https://github.com/essmohvalova/Guanxi/issues/70) в рамках
[эпика #31](https://github.com/essmohvalova/Guanxi/issues/31).
Проверка не требует guanxid, ключей LLM, контейнеров или загрузки датасета.
[Методика и бюджет](../docs/experiments/evals-methodology-and-budget.md) относятся к будущим прогонам.

## Native Harbor · #66

Кандидат до решения #157. Для Ubuntu x86_64 или WSL 2 нужны Bash, системный Python с pip,
Git, Docker Engine с Compose и сеть для PyPI и загрузки CPython. Проверка не меняет системный Python.
Скрипт принимает только локальный Unix-сокет. Он отклоняет SSH и TCP в активном контексте
или DOCKER_HOST до обращения к серверу. Выбранный сокет закрепляется на время проверки.
Прокси и Docker Desktop могут направлять локальный сокет в другую VM. Сверяйте ресурсы
Linux и сервера Docker отдельно. Из чистого checkout выполните из корня:

```bash
bash bench/env/harbor/check.sh
```

[Скрипт](env/harbor/check.sh) проверяет сервер Docker и снимает ресурсы Linux, устанавливает
uv 0.14.0 по SHA-256 во временный каталог, дважды создаёт отдельные окружения CPython 3.12.16
с разными кэшами, проверяет зависимости, импорт TrialResult и CLI, сравнивает списки пакетов.
Окружения удаляются при выходе. Не используйте для проверки переданные извне UV_* переопределения.
[Проект](env/harbor/pyproject.toml) и [uv.lock](env/harbor/uv.lock) отделены от базового Python ≥3.11.
Для сохранения среды с уже установленным uv 0.14.0:

```bash
cd bench/env/harbor
uv sync --locked --managed-python --no-build
uv pip check --python .venv/bin/python
.venv/bin/harbor --version
```

При расхождении версий или хешей остановитесь. Обновляйте lock через `uv lock` только при
намеренной смене пинов с повторной проверкой. До #70 необходимы A2 и подтверждение изоляции.
В WSL снимите также сведения хоста из PowerShell. Сравните с выводом Linux, отдельно укажите
диск Docker и ограничения VM. Не публикуйте локальные пути, имена узлов и значения переменных.

```powershell
wsl.exe --version
wsl.exe -l -v
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture, FreePhysicalMemory
Get-CimInstance Win32_ComputerSystem | Select-Object NumberOfLogicalProcessors, TotalPhysicalMemory
Get-Volume | Select-Object DriveLetter, Size, SizeRemaining
docker context show
docker context inspect --format '{{.Endpoints.docker.Host}}'
```

## Docker и память

Ручной вывод контекста предназначен только для локальной диагностики. До обращения к серверу
из PowerShell проверьте DOCKER_HOST, DOCKER_CONTEXT и локальный endpoint Docker Desktop
(npipe). Если они указывают на удалённый сервер или их происхождение неизвестно, остановитесь.
Только после проверки сравните `docker version`, `docker compose version` и `docker info`
с выводом check.sh в Linux.

### Архив Inspect · до перехода на Native Harbor

[Прежний lock](requirements.lock) сохранён для [исследования #76](https://github.com/essmohvalova/Guanxi/pull/76).
[Команды pip без ensurepip](https://github.com/essmohvalova/Guanxi/blob/60bc77c/bench/README.md)
относятся только к Inspect. Не устанавливайте этот lock поверх Native Harbor.

**Результаты 22.12.2026** · база Git `2f69e3a` + изменения #66.

| Проверка | Наблюдение в Ubuntu 24.04.3 LTS, WSL 2, linux/amd64 |
| --- | --- |
| Python 3.12.3, pip 24.0 | Установка прошла, `No broken requirements found.`, импорт завершился с кодом 0, версии `0.3.298 1.0.1` |
| Контекст до и после | `default`, `unix:///var/run/docker.sock` |
| Клиент / сервер / Compose | 29.0.0 / 29.0.0 (Ubuntu) / v2.40.3 |
| RAM | Сервер MemTotal 8 069 476 352 байт, в WSL available 6 543 794 176 байт на момент проверки |

**Диагностика.** В PowerShell на том же компьютере `docker context show` дал
`desktop-linux`, а `docker info` показал Docker Desktop. Совпадение MemTotal
не доказывает, что команды обращаются к одному серверу.

- Если виден только Client или ошибка соединения, сравните в обеих оболочках
  `docker context ls`, `docker version` и `docker info --format '{{.OperatingSystem}}'`.
  Проверьте локально, заданы ли DOCKER_HOST и DOCKER_CONTEXT. Они могут менять
  выбор сервера. Не публикуйте адреса удалённых узлов и содержимое окружения.
- Если ожидался Desktop, проверьте `wsl.exe -l -v` в PowerShell, состояние Desktop,
  режим Linux containers и Settings → Resources → WSL Integration для нужного дистрибутива.
  Возможная причина расхождения — отдельный Engine в Ubuntu.
  При ошибке прав проверьте `id` и `ls -l /var/run/docker.sock`.
- Для разовой проверки известного контекста из списка используйте
  `docker --context ИМЯ version`. Глобальный контекст менять не требуется.
  См. [Docker contexts](https://docs.docker.com/engine/manage-resources/contexts/)
  и [WSL Integration](https://docs.docker.com/desktop/features/wsl/).

**Границы проверки и передача #70.** Повторите диагностику в оболочке запуска.
При недоступном Server, отсутствии Compose или неожиданном сервере остановитесь.
Достаточность памяти для конкретной задачи и запуск контейнеров не проверялись.
Ожидаем совместимость с аналогичной Ubuntu вне WSL, но испытаний на ней,
Windows Python 3.14.6, macOS, ARM64 и других версиях Python не проводили.
Модели и датасеты не запускались. Тяжёлые evals остаются вне PR CI.

Лёгкие тесты из корня репозитория в отдельной оболочке:

```bash
python3 -m unittest discover -s bench/tests
python3 -m unittest bench/cedar_verify_test.py -v
```

## Бенчмарк Cedar (`#93`, `ADR-0010`)

Методология, границы таймеров, оговорка по `ADR-0002` и рецепт сверки `#44`/`#113`: [docs/research/cedar-bench.md](../docs/research/cedar-bench.md).

```bash
# Реакция на дефект от обнаружения до записи предупреждения и безопасного отказа
python3 -B bench/cedar_reaction.py run target/cedar-reaction
python3 -B bench/cedar_reaction.py verify target/cedar-reaction > target/cedar-reaction/summary.json

# Smoke-прогон и независимая проверка
cargo run --release -p guanxid --example cedar_bench -- --mode smoke --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-smoke
python3 bench/cedar_verify.py verify bench/out/cedar-smoke --out-md bench/out/cedar-smoke/report.md

# Короткий профиль #44: --enforce-slo допустим только для release core44/full
cargo run --release -p guanxid --example cedar_bench -- --mode core44 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-core44
python3 bench/cedar_verify.py verify bench/out/cedar-core44 --enforce-slo --out-md bench/out/cedar-core44/report.md

# Полный release-прогон целевых нормативов и проверка полноты/SLO
cargo run --release -p guanxid --example cedar_bench -- --mode full --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-full
python3 bench/cedar_verify.py verify bench/out/cedar-full --enforce-slo --out-md bench/out/cedar-full/report.md --out-json bench/out/cedar-full/summary.json

# Opt-in реальный 4ч soak (14400с при 100/с = 1 440 000 решений, один повтор)
cargo run --release -p guanxid --example cedar_bench -- --mode soak --soak-seconds 14400 --soak-rps 100 --git-sha "$(git rev-parse HEAD)" --out bench/out/cedar-soak
python3 bench/cedar_verify.py compare-soak bench/out/cedar-full bench/out/cedar-soak --out-json bench/out/cedar-soak/compare.json
```

Для [профиля реакции на дефект](../docs/research/cedar-reaction.md) обёртка сама определяет SHA.
Для запуска нужны чистое дерево и новый каталог.

Для `cedar_bench` `--git-sha` обязателен и должен быть полным 40-символьным lowercase hex SHA текущего
коммита; `unknown`/короткие/некорректные значения отклоняются генератором до записи и
независимо верификатором. `verify` для исправных `smoke`, `core44` и короткого `soak`
успешен (SLO-флаг по-прежнему только для release `full`/`core44`). Напротив,
`compare-soak` даёт зелёную приёмку только для пары release `full` (1 440 000 решений) и
реального `soak` 4ч = 14 400с при 100/с с равным объёмом когорт; короткая пара
`smoke` + 2с `soak` остаётся диагностической и явно неполной (код возврата 1).
Суточный `#113` — отдельное сравнение равных когорт; 24ч само по себе не закрывает `#113`.

Верификатор потоково читает `samples.ndjson` по одной группе `(series_id, repeat_idx)`,
не доверяет `manifest.required_series` и пересчитывает точные перцентили, решения и срезы.
Smoke проверяется без `--enforce-slo`; флаг SLO предназначен только для release `full`/`core44`.
Прогрев записывается в `series.warmup_iters` и сверяется с `manifest.warmup_iters`; для чистого
Cedar `prep_ns = null`. В `p2_adapter_files` файловые классы обязаны иметь `file_size_bytes` и
`file_io_ns`, а не файловые — `null`. Режим `soak` сохраняет `soak_seconds`/`soak_rps`/
`soak_window_secs` в манифесте, дожидается монотонного конца окна и проверяет по ним RPS и окна.
Для каждого запроса soak дедлайн 5 мс считается по монотонному времени (через
`evaluate_with_hook`, с учётом ожидания от расписания); `queue_wait_ns` и логическая глубина
очереди по расписанию одного обработчика проверяются по окнам вместе с RSS/peak RSS и
фактическими сменами generation/версий. Поздний `Allow` (`allow_execution=true` после
дедлайна) — ошибка серии/верификатора; `TimeoutOrLateResult` даёт безопасный отказ
(`allow_execution=false`, `executor_called=false`) и учитывается как потеря.
