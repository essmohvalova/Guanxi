# Guanxi Bench · окружение M0

[#66](https://github.com/essmohvalova/Guanxi/issues/66) готовит среду для
[#70](https://github.com/essmohvalova/Guanxi/issues/70) в рамках
[эпика #31](https://github.com/essmohvalova/Guanxi/issues/31).
Проверка не требует guanxid, ключей LLM, контейнеров или загрузки датасета.
[Методика и бюджет](../docs/experiments/evals-methodology-and-budget.md) относятся к будущим прогонам.

## Чистая установка

Из корня checkout в Bash на Ubuntu 24.04 x86_64 (WSL 2).
Нужны CPython 3.12 с модулем venv, pip с поддержкой
[--python](https://pip.pypa.io/en/stable/topics/python-option/), доступ к PyPI,
Docker CLI с Compose и доступный сервер. Выполняйте блоки в одной оболочке.
При ошибке остановитесь. Временный каталог находится вне репозитория.

```bash
cd bench &&
python3 -V &&
python3 -m pip --version &&
venv=$(mktemp -d) &&
python3 -m venv --without-pip "$venv" &&
python3 -m pip --python "$venv" install --only-binary=:all: --require-hashes -r requirements.lock &&
python3 -m pip --python "$venv" check &&
source "$venv/bin/activate" &&
python3 -c "import inspect_ai, inspect_harbor" &&
python3 -c "from importlib.metadata import version; print(version('inspect-ai'), version('inspect-harbor'))"
```

В этой Ubuntu обычный venv завершился ошибкой отсутствия ensurepip.
Поэтому системный pip устанавливает пакеты в явно указанное пустое окружение
до активации. Для повторной установки начните с новой оболочки и нового каталога.
Внутри venv нет pip. Для выхода после всех проверок выполните `deactivate`.

[Inspect AI 0.3.298](https://pypi.org/project/inspect-ai/0.3.298/) требует Python ≥3.11.
[inspect-harbor 1.0.1](https://pypi.org/project/inspect-harbor/1.0.1/) требует Python ≥3.12
и inspect-ai ≥0.3.264. Прежний минимум проекта 3.10 недостаточен.
В [pyproject.toml](pyproject.toml) выбрана ветка 3.12 по установленному Python WSL.
[requirements.lock](requirements.lock) фиксирует прямые и транзитивные зависимости
с SHA-256 конкретных wheels для этой платформы. При обновлении обеих спецификаций
повторите установку с проверкой хешей в новом venv.

## Docker и память

```bash
docker context show
docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}'
docker version
docker compose version
docker info --format '{{.OperatingSystem}} {{.MemTotal}}'
free -b
docker context show
```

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
```
