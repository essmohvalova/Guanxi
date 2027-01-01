# cryptography для закрытого хранилища Bench

## Инструмент и версия

MVP A2, [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/), Apache-2.0 OR BSD-3-Clause.
Транзитивные пакеты [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) и
[pycparser 3.12](https://pypi.org/project/pycparser/3.12/) закреплены с хешами в
[requirements-a2.lock](../../bench/requirements-a2.lock).

## Официальная документация

[AEAD и AESGCM](https://cryptography.io/en/latest/hazmat/primitives/aead/),
[установка](https://cryptography.io/en/latest/installation/),
[проверка хешей pip](https://pip.pypa.io/en/stable/topics/secure-installs/).

## Где используется в Guanxi

[Хранилище](../../bench/guanxi_bench/storage.py) шифрует снимок контроллера A2.
[Проверки CI](../../.github/scripts/unit.sh) устанавливают проверенные колёса только в отдельное окружение.
Python для остальных тестов не меняется.

## Инженерные ограничения

Каждая запись требует свежего 96-битного nonce. 256-битный ключ выдаёт оператор вне Git.
Неверный ключ или изменение файла блокируют открытие. Привязка к пути и идентичности каталога
исключает прозрачный перенос копированием. Нужна отдельная процедура миграции.
Защита от отката доверенным администратором и от чтения памяти процесса не заявлена.
