# Native Harbor и uv

## Версии и статус

Кандидат для M0 до #70 и #157. [Harbor 0.32.0](https://pypi.org/project/harbor/0.32.0/)
(Apache-2.0), [uv 0.14.0](https://pypi.org/project/uv/0.14.0/) (MIT или Apache-2.0).
Целевой профиль — CPython 3.12.16, Linux x86_64 с glibc, Docker Engine и Compose ≥ 2.
Версии клиента, сервера и Compose фиксируются при каждой проверке.

## Официальная документация

[Исходники TrialResult](https://github.com/harbor-framework/harbor/blob/v0.32.0/src/harbor/models/trial/result.py),
[синхронизация uv](https://docs.astral.sh/uv/concepts/projects/sync/),
[дистрибутивы Python](https://docs.astral.sh/uv/concepts/python-versions/),
[Docker и WSL](https://docs.docker.com/desktop/features/wsl/).

## Использование и ограничения

[Инструкция](../../bench/README.md) и [проверка](../../bench/env/harbor/check.sh) запускаются
отдельно от базового набора тестов. Установка только из колёс, без сборки из исходников.
Нужен доступ к PyPI и python-build-standalone. В WSL и Windows возможны разные Docker Engine.
Успешный импорт не подтверждает доступ к образам, независимость verifier, перенос артефактов
или готовность платных каналов. CI не запускает Oracle, модели или задания.
