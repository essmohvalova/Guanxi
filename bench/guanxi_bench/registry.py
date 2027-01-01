"""Журнал A2. Интерфейс доверенного контроллера, без зависимостей от Harbor и Guanxi."""

import base64
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass, field
from uuid import uuid4

from .storage import check

DAY = 86400
FINAL = {"finished", "not_accepted", "stopped"}


def _hash(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()
    return hashlib.sha256(data).hexdigest()


def _id(value):
    check(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9._:/-]{1,200}", value),
          "Недопустимый ID")
    return value


def _slot(manifest, slot_id):
    check(manifest["schema_version"] == "guanxi.bench.run/2.0" and
          manifest["attempt_schema_version"] == "guanxi.bench.attempt/2.0", "Версия #68")
    plan = manifest["plan"]
    check(_hash(plan) == manifest["plan_digest"], "План изменён")
    _id(plan["plan_id"])
    slots = plan["slots"]
    check(len({_id(s["slot_id"]) for s in slots}) == len(slots), "Повтор slot_id")
    triples = set()
    for s in slots:
        profile, task, epoch = _id(s["profile"]), _id(s["task_id"]), s["epoch"]
        check(profile in plan["profiles"] and type(epoch) is int and epoch > 0, "Слот")
        check(sum(t["task_id"] == task for t in plan["tasks"]) == 1, "Задача")
        triples.add((profile, task, epoch))
    check(len(triples) == len(slots), "Повтор логического слота")
    check(any(s["slot_id"] == slot_id for s in slots), "Неизвестный слот")
    return next(s for s in slots if s["slot_id"] == slot_id)


@dataclass(frozen=True)
class Intent:
    plan_id: str
    plan_digest: str
    slot_id: str
    attempt_id: str
    attempt_no: int
    owner: str
    directory: str
    key: str = field(repr=False)
    backend: str


@dataclass(frozen=True)
class Isolation:
    """Результат отрицательных проб адаптера на текущей конфигурации."""
    plan_digest: str
    slot_id: str
    backend: str
    keys_blocked: bool
    control_blocked: bool
    peer_blocked: bool


@dataclass(frozen=True)
class Evidence:
    """Ответ только от доверенного адаптера чтения. None означает отсутствие доказательств."""
    backend: str
    attempt_id: str
    plan_digest: str
    status: str
    job_id: str | None


class Registry:
    def __init__(self, store, *, clock=time.time):
        self.store = store
        self.clock = clock

    def _load(self, fd):
        state = self.store.load(fd)
        now = int(self.clock())
        changed = False
        for aid, entry in state["attempts"].items():
            if now >= entry["expires"] and not entry.get("deleted"):
                state["raw"].pop(aid, None)
                entry["reserved"] = 0
                entry["deleted"] = True
                changed = True
        for aid, debt in list(state["debts"].items()):
            if now >= debt["expires"]:
                del state["debts"][aid]
                changed = True
        if changed:
            self.store.save(fd, state)
        return state

    def sweep(self):
        with self.store.locked() as fd:
            self._load(fd)

    def start(self, manifest, slot_id, *, backend, reader, expires, raw_limit, preflight, submit):
        """Сохранить намерение и один раз передать его адаптеру под той же блокировкой."""
        manifest = json.loads(json.dumps(manifest, allow_nan=False))
        slot = _slot(manifest, slot_id)
        pid = manifest["plan"]["plan_id"]
        digest = manifest["plan_digest"]
        target = _hash([slot["profile"], slot["task_id"], slot["epoch"]])
        check(isinstance(reader, bytes) and len(reader) == 32, "Нужен токен профиля")
        with self.store.locked() as fd:
            state = self._load(fd)
            check(pid not in state["cancelled"], "План отменён")
            check(state["plans"].setdefault(pid, digest) == digest, "Подмена плана")
            reader_hash = hashlib.sha256(reader).hexdigest()
            for previous in state["attempts"].values():
                check(previous["profile"] == slot["profile"] or previous.get("reader") != reader_hash,
                      "Токен принадлежит другому профилю")
                old = previous["intent"]
                check((old["plan_id"], old["slot_id"]) != (pid, slot_id), "Слот занят")
                check(previous["target"] != target or previous["status"] in FINAL,
                      "Не закрыта прежняя попытка")
            check(not self.store.synthetic or backend == "mock", "В CI только имитатор")
            proof = preflight()
            check(isinstance(proof, Isolation) and
                  (proof.plan_digest, proof.slot_id, proof.backend) == (digest, slot_id, backend)
                  and all(flag is True for flag in
                          (proof.keys_blocked, proof.control_blocked, proof.peer_blocked)),
                  "Не подтверждена изоляция ключей, управления и профилей")
            now = int(self.clock())
            check(type(expires) is int and now < expires <= now + 30 * DAY, "Срок удаления")
            check(type(raw_limit) is int and 0 < raw_limit <= state["quota"] - self._used(state),
                  "Нет места для результата")
            aid = str(uuid4())
            intent = Intent(pid, digest, slot_id, aid, 1, f"{os.geteuid()}:{os.getpid()}",
                            f"raw/{aid}", secrets.token_hex(32), _id(backend))
            entry = {"intent": asdict(intent), "target": target, "status": "unknown",
                     "job_id": None, "expires": expires, "profile": slot["profile"],
                     "reader": reader_hash, "isolation": asdict(proof), "reserved": raw_limit}
            state["attempts"][aid] = entry
            self.store.save(fd, state)
            # При любом разрыве после fsync осталась блокировка с неизвестным исходом.
            check(int(self.clock()) < expires, "Допуск истёк до отправки")
            job = submit(intent)
            entry.update(status="accepted", job_id=_id(job))
            self.store.save(fd, state)
            return aid

    def cancel(self, plan_id):
        with self.store.locked() as fd:
            state = self._load(fd)
            if plan_id not in state["cancelled"]:
                state["cancelled"].append(_id(plan_id))
                self.store.save(fd, state)

    def pending(self):
        with self.store.locked() as fd:
            state = self._load(fd)
            return [(Intent(**e["intent"]), e["job_id"], e["intent"]["plan_id"] in state["cancelled"])
                    for e in state["attempts"].values() if e["status"] not in FINAL]

    def reconcile(self, aid, evidence):
        with self.store.locked() as fd:
            state = self._load(fd)
            e = state["attempts"][aid]
            intent = e["intent"]
            if evidence is None:
                return e["status"]
            check((evidence.backend, evidence.attempt_id, evidence.plan_digest) ==
                  (intent["backend"], aid, intent["plan_digest"]), "Чужое свидетельство")
            status = evidence.status
            check(status in FINAL | {"accepted"}, "Неизвестный статус")
            if status == "not_accepted":
                check(evidence.job_id is None and e["job_id"] is None, "Запрос уже принят")
            else:
                check(e["job_id"] in (None, _id(evidence.job_id)), "Конфликт job")
            if e["status"] in FINAL:
                check(e["status"] == status, "Конфликт исходов")
                return status
            e.update(status=status, job_id=evidence.job_id)
            if status == "not_accepted":
                e["reserved"] = 0
            if status in FINAL:
                e["expires"] = min(e["expires"], int(self.clock()) + 14 * DAY)
            self.store.save(fd, state)
            return status

    @staticmethod
    def _used(state):
        raw = sum(item["size"] for item in state["raw"].values())
        return raw + sum(e["reserved"] for e in state["attempts"].values())

    def put(self, aid, data):
        """Однократная запись закрытого пакета контроллером."""
        with self.store.locked() as fd:
            state = self._load(fd)
            entry = state["attempts"][aid]
            check(not entry.get("deleted") and aid not in state["raw"], "Запись закрыта")
            check(type(data) is bytes and 0 < len(data) <= entry["reserved"],
                  "Квота raw")
            entry["reserved"] = 0
            entry["raw_digest"] = hashlib.sha256(data).hexdigest()
            state["raw"][aid] = {"size": len(data), "data": base64.b64encode(data).decode()}
            self.store.save(fd, state)

    def read(self, aid, profile, reader):
        with self.store.locked() as fd:
            state = self._load(fd)
            entry = state["attempts"][aid]
            check(not entry.get("deleted") and entry["profile"] == profile and
                  secrets.compare_digest(entry["reader"], hashlib.sha256(reader).hexdigest()),
                  "Нет доступа")
            return base64.b64decode(state["raw"][aid]["data"], validate=True)

    def hold(self, aid, amount, expires):
        """Сумма в целых 10⁻¹² USD. Само резервирование относится к #73."""
        with self.store.locked() as fd:
            state = self._load(fd)
            check(aid in state["attempts"] and type(amount) is int and amount >= 0
                  and type(expires) is int and expires > self.clock(), "Некорректный долг")
            debt = {"amount": amount, "status": "unsettled", "expires": expires}
            check(state["debts"].setdefault(aid, debt) == debt, "Конфликт долга")
            self.store.save(fd, state)
