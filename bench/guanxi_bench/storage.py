"""Локальное закрытое хранилище контроллера A2. Только POSIX, один доверенный UID."""

import fcntl
import json
import os
import secrets
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STATE = "registry.a2"
PENDING = ".registry.a2.pending"
MAX_BYTES = 16 * 1024 * 1024
OVERHEAD = 12 + 16  # nonce и тег AES-GCM


def encoded(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def check_size(size):
    check(size + OVERHEAD <= MAX_BYTES, "Переполнение реестра")


def check(ok, reason):
    if not ok:
        raise PermissionError(reason)


def _location(root, synthetic):
    check(root.is_absolute() and root.resolve(strict=False) == root, "Нужен прямой абсолютный путь")
    check(synthetic or not any(k in os.environ for k in ("CI", "GITHUB_ACTIONS", "GITHUB_WORKSPACE")),
          "В CI допустима только синтетика")
    if synthetic:
        check(Path(tempfile.gettempdir()).resolve() in root.parents, "Только временная синтетика")
    for parent in (root, *root.parents):
        bare = (parent / "HEAD").exists() and (parent / "objects").exists()
        check(not os.path.lexists(parent / ".git") and not bare, "Каталог внутри Git")


def _private(info, mode):
    check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode,
          "Неверный владелец или права")
    if mode == 0o600:
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Недопустимый файл")


class Store:
    def __init__(self, path, key, *, synthetic=False):
        self.path = Path(path)
        self.synthetic = synthetic
        _location(self.path, synthetic)
        check(len(key) == 32, "Нужен внешний ключ 256 бит")
        self._cipher = AESGCM(key)
        info = self.path.lstat()
        self._identity = (info.st_dev, info.st_ino)
        self._aad = json.dumps(["A2/1", str(self.path), self._identity, synthetic]).encode()

    @classmethod
    def create(cls, path, key, *, quota, synthetic=False):
        path = Path(path)
        _location(path, synthetic)
        check(type(quota) is int and 0 < quota <= MAX_BYTES // 2, "Неверная квота")
        path.mkdir(mode=0o700, exist_ok=False)
        store = cls(path, key, synthetic=synthetic)
        with store.locked() as fd:
            store.save(fd, {"quota": quota, "attempts": {}, "plans": {}, "cancelled": [],
                            "debts": {}, "raw": {}})
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        return store

    @contextmanager
    def locked(self):
        _location(self.path, self.synthetic)
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.verify(fd)
            yield fd
        finally:
            os.close(fd)

    def verify(self, fd):
        _location(self.path, self.synthetic)
        info = os.fstat(fd)
        _private(info, 0o700)
        check((info.st_dev, info.st_ino) == self._identity and
              os.path.samestat(info, self.path.lstat()), "Каталог заменён")
        check(set(os.listdir(fd)) <= {STATE, PENDING}, "Посторонние файлы")

    def confirm(self, fd, expected):
        self.verify(fd)
        check(set(os.listdir(fd)) == {STATE}, "Неожиданный файл перед отправкой")
        check(self._read(fd, STATE) == expected, "Снимок изменён")

    def _read(self, fd, name):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            _private(info, 0o600)
            check(OVERHEAD <= info.st_size <= MAX_BYTES, "Неверный размер снимка")
            data = stream.read(MAX_BYTES + 1)
        return json.loads(self._cipher.decrypt(data[:12], data[12:], self._aad))

    def load(self, fd):
        result = self._read(fd, STATE)
        # До rename действителен старый снимок. Удаляем только собственный временный файл.
        if PENDING in os.listdir(fd):
            self._read(fd, PENDING)
            os.unlink(PENDING, dir_fd=fd)
            os.fsync(fd)
        return result

    def save(self, fd, state):
        body = encoded(state)
        check_size(len(body))
        nonce = secrets.token_bytes(12)
        blob = nonce + self._cipher.encrypt(nonce, body, self._aad)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        with os.fdopen(os.open(PENDING, flags, 0o600, dir_fd=fd), "wb") as stream:
            _private(os.fstat(stream.fileno()), 0o600)
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(PENDING, STATE, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
