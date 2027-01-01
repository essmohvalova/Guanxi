# Inspect AI, inspect-harbor и корпус M0

**Историческое окружение Inspect.** Команды и прежние ограничения Python — в [срезе #75](https://github.com/essmohvalova/Guanxi/blob/60bc77c/bench/README.md).
Основной кандидат #66 описан в [карточке Native Harbor](native-harbor.md).
[requirements.lock](../../bench/requirements.lock) фиксирует SHA-256 пакетов для Ubuntu 24.04 x86_64.

| Релиз и метаданные PyPI | Лицензия пакета | Требования релиза |
| --- | --- | --- |
| [inspect-ai 0.3.298](https://pypi.org/project/inspect-ai/0.3.298/) | MIT | Python ≥3.11 |
| [inspect-harbor 1.0.1](https://pypi.org/project/inspect-harbor/1.0.1/) | MIT | Python ≥3.12 и inspect-ai ≥0.3.264 |

## Проверка окружения

Python 3.12 — минимальная общая версия. Установка и импорт обеих библиотек прошли 22.12.2026 на CPython 3.12.3 в Ubuntu 24.04.3 под WSL 2.

- В этой Ubuntu отсутствовал ensurepip. Создали venv с `--without-pip` и установили зависимости через [pip --python](https://pip.pypa.io/en/stable/topics/python-option/) до активации окружения.
- Windows использовала Docker Desktop (`desktop-linux`), а WSL — сервер Ubuntu (`default`). Перед запуском сравните `docker version` и `docker info` в обеих оболочках. Для разовой проверки используйте [docker --context](https://docs.docker.com/engine/manage-resources/contexts/) без смены глобального контекста.
- Контейнеры, модели и датасеты не запускали. Достаточность RAM для пилота и переносимость lock-файла на другие платформы не проверены.

## План экспериментов

[Методика Guanxi](../experiments/evals-methodology-and-budget.md) определяет требования к будущим прогонам M0–M5.
Документация инструментов — [Inspect AI](https://inspect.aisi.org.uk) и [Terminal-Bench](https://www.tbench.ai).

1. **Исходный ориентир до исключений и разделения эпох Live:** `66` задач `Terminal-Bench 4.1` + `14` свежих стратифицированных задач `SWE-bench Live` (всегда репортить сводно и раздельно по сьютам).
2. **Бюджетный ограничитель:** все прогоны обязаны передавать `--max-budget-usd` и писать `run_manifest.json` (`git_sha`, модель, сид `20261215`, железо, стоимость).
3. **Отделение от PR CI:** тяжёлые LLM-evals запускаются только вручную или по расписанию (`.github/workflows/evals.yml`), никогда на PR (`unit.sh` и `e2e.sh` = `$0` LLM).
