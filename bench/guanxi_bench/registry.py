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

from .storage import check, check_size, encoded

DAY = 86400
FINAL = {"finished", "not_accepted", "stopped"}


def _hash(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()
    return hashlib.sha256(data).hexdigest()


def _id(value):
    check(isinstance(value, str) and value, "Недопустимый ID")
    return value


def _digest(value):
    check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "Неверный digest")
    return value


def _slot(manifest, slot_id):
    check(manifest["schema_version"] == "guanxi.bench.run/2.0" and
          manifest["attempt_schema_version"] == "guanxi.bench.attempt/2.0", "Версия #68")
    plan = manifest["plan"]
    check(_hash(plan) == manifest["plan_digest"], "План изменён")
    _id(plan["plan_id"])
    profiles = plan.get("profiles")
    check(isinstance(profiles, dict), "Нужны digest профилей")
    tasks = {}
    for task in plan["tasks"]:
        name = _id(task["task_id"])
        check(name not in tasks and task.get("suite") in ("TB", "LIVE"), "Задача")
        tasks[name] = (task["suite"], _id(task.get("revision")), _digest(task.get("task_digest")))
    slots = {}
    targets = set()
    for slot in plan["slots"]:
        sid = _id(slot["slot_id"])
        profile, task = _id(slot["profile"]), _id(slot["task_id"])
        epoch = slot["epoch"]
        check(sid not in slots and task in tasks and type(epoch) is int and epoch > 0, "Слот")
        # В 2.0 без отдельного условия используем единое базовое условие.
        condition = _id(slot.get("condition", "default"))
        target = _hash([*tasks[task], _digest(profiles.get(profile)), epoch, condition])
        check(target not in targets, "Повтор логического слота")
        targets.add(target)
        slots[sid] = (slot, target)
    check(slot_id in slots, "Неизвестный слот")
    return slots[slot_id]


# Размер непрозрачного идентификатора на диске вместе с JSON-экранированием.
MAX_JOB_BYTES = 4096


def _job(value):
    check(isinstance(value, str) and value and len(encoded(value)) <= MAX_JOB_BYTES,
          "Нужна обратимая привязка внешнего ID")
    return value


def _reserve_snapshot(state):
    """Верхняя граница всех уже обещанных записей без выделения буферов под raw."""
    attempts = {}
    raw = dict(state["raw"])
    extra = 0
    for aid, entry in state["attempts"].items():
        # Резервируем и позднее противоречивое свидетельство после финального исхода.
        worst = dict(entry, status="not_accepted", conflict="0" * 64, deleted=False)
        if entry["job_id"] is None and entry["status"] == "unknown":
            extra += MAX_JOB_BYTES - len(encoded(None))
        size = entry.get("reserved", 0)
        if size:
            raw[aid] = {"size": size, "data": ""}
            extra += 4 * ((size + 2) // 3)
            worst["raw_digest"] = "0" * 64
        attempts[aid] = worst
    cancelled = sorted(set(state["cancelled"]).union(state["plans"]))
    projected = dict(state, attempts=attempts, raw=raw, cancelled=cancelled)
    check_size(len(encoded(projected)) + extra)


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
            if not entry.get("deleted") and now >= entry["expires"]:
                if "deleted" not in entry:  # Снимок до введения постоянного флага
                    entry.pop("expires")
                state["raw"].pop(aid, None)
                entry.pop("reserved", None)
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
        slot, target = _slot(manifest, slot_id)
        pid = manifest["plan"]["plan_id"]
        digest = manifest["plan_digest"]
        check(isinstance(reader, bytes) and len(reader) == 32, "Нужен токен профиля")
        with self.store.locked() as fd:
            state = self._load(fd)
            check(pid not in state["cancelled"], "План отменён")
            check(state["plans"].get(pid, digest) == digest, "Подмена плана")
            reader_hash = hashlib.sha256(reader).hexdigest()
            profile_digest = manifest["plan"]["profiles"][slot["profile"]]
            for previous in state["attempts"].values():
                check(previous.get("reader") != reader_hash or
                      (previous["profile"] == slot["profile"] and
                       previous.get("profile_digest") == profile_digest),
                      "Токен принадлежит другому профилю")
                old = previous["intent"]
                check((old["plan_id"], old["slot_id"]) != (pid, slot_id), "Слот занят")
                check(previous["status"] in FINAL or
                      (previous.get("target_version") == 2 and previous["target"] != target),
                      "Не закрыта прежняя попытка")
            check(not self.store.synthetic or backend == "mock", "В CI только имитатор")
            proof = preflight()
            check(isinstance(proof, Isolation) and
                  (proof.plan_digest, proof.slot_id, proof.backend) == (digest, slot_id, backend)
                  and all(flag is True for flag in
                          (proof.keys_blocked, proof.control_blocked, proof.peer_blocked)),
                  "Не подтверждена изоляция ключей, управления и профилей")
            self.store.confirm(fd, state)
            now = int(self.clock())
            check(type(expires) is int and now < expires <= now + 30 * DAY, "Срок удаления")
            check(type(raw_limit) is int and 0 < raw_limit <= state["quota"] - self._used(state),
                  "Нет места для результата")
            aid = str(uuid4())
            intent = Intent(pid, digest, slot_id, aid, 1, f"{os.geteuid()}:{os.getpid()}",
                            f"raw/{aid}", secrets.token_hex(32), _id(backend))
            entry = {"intent": asdict(intent), "target": target, "target_version": 2,
                     "status": "unknown", "deleted": False,
                     "job_id": None, "expires": expires, "profile": slot["profile"],
                     "profile_digest": profile_digest, "reader": reader_hash,
                     "isolation": asdict(proof), "reserved": raw_limit}
            state["plans"][pid] = digest
            state["attempts"][aid] = entry
            _reserve_snapshot(state)
            self.store.save(fd, state)
            # При любом разрыве после fsync осталась блокировка с неизвестным исходом.
            self.store.confirm(fd, state)
            if int(self.clock()) >= expires:
                entry.update(status="not_accepted", reserved=0, deleted=True)
                self.store.save(fd, state)
                raise PermissionError("Допуск истёк до отправки")
            job = submit(intent)
            entry.update(status="accepted", job_id=_job(job))
            self.store.save(fd, state)
            return aid

    def cancel(self, plan_id):
        with self.store.locked() as fd:
            state = self._load(fd)
            if plan_id not in state["cancelled"]:
                state["cancelled"].append(_id(plan_id))
                if plan_id not in state["plans"]:
                    _reserve_snapshot(state)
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
            check(e["status"] != "conflict", "Требуется ручная сверка")
            if status == "not_accepted":
                check(evidence.job_id is None, "Лишний job_id")
                mismatch = e["job_id"] is not None
            else:
                mismatch = e["job_id"] not in (None, evidence.job_id)
                if not mismatch and e["status"] != "not_accepted":
                    _job(evidence.job_id)
            if not mismatch and status == "accepted" and e["status"] in ("finished", "stopped"):
                return e["status"]  # Поздняя доставка прежнего подтверждения того же job.
            if mismatch or (e["status"] in FINAL and e["status"] != status):
                # У старых записей нет запаса места. Их хеш имён больше не участвует
                # в проверке цели. Заменяем его более коротким отпечатком конфликта.
                if "target_version" not in e:
                    e.pop("target", None)
                fingerprint = bytes.fromhex(_hash([e["status"], status, evidence.job_id]))
                e["conflict"] = base64.b64encode(fingerprint).decode()
                e["status"] = "conflict"
                self.store.save(fd, state)
                raise PermissionError("Конфликт свидетельств, требуется ручная сверка")
            if e["status"] in FINAL:
                return status
            e.update(status=status, job_id=evidence.job_id)
            if status == "not_accepted" and not e.get("deleted"):
                e["reserved"] = 0
            if status in FINAL and not e.get("deleted"):
                e["expires"] = min(e["expires"], int(self.clock()) + 14 * DAY)
            self.store.save(fd, state)
            return status

    @staticmethod
    def _used(state):
        raw = sum(item["size"] for item in state["raw"].values())
        return raw + sum(e.get("reserved", 0) for e in state["attempts"].values())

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
            _reserve_snapshot(state)
            self.store.save(fd, state)
