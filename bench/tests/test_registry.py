"""Приёмка A2 исключительно с синтетическими маркерами."""

import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if os.name != "posix":
    raise unittest.SkipTest("A2 требует локальную POSIX-ФС")
try:
    from cryptography.exceptions import InvalidTag
    from guanxi_bench.registry import DAY, Registry, Evidence, Isolation
    from guanxi_bench.storage import STATE, PENDING, Store
except ModuleNotFoundError as error:
    if error.name != "cryptography" or os.getenv("GUANXI_REQUIRE_A2"):
        raise
    raise unittest.SkipTest("Для A2 установить requirements-a2.lock") from error


def example():
    return json.loads((Path(__file__).parent / "fixtures/a2/run_manifest.json").read_bytes())


def seal(plan):
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False).encode())
    return {"schema_version": "guanxi.bench.run/2.0", "attempt_schema_version": "guanxi.bench.attempt/2.0",
            "plan": plan, "plan_digest": digest.hexdigest()}


def manifest(pid="plan", profile="M0", slot="slot"):
    plan = example()["plan"]
    plan["plan_id"] = pid
    plan["profiles"] = {profile: hashlib.sha256(profile.encode()).hexdigest()}
    plan["tasks"] = [dict(plan["tasks"][0], k=1, weight="1")]
    plan["slots"] = [dict(plan["slots"][0], slot_id=slot, profile=profile)]
    return seal(plan)


def start(reg, **options):
    args = dict(manifest=manifest(), slot_id="slot", backend="mock", reader=b"a" * 32,
                expires=30 * DAY, raw_limit=6, submit=lambda i: "job")
    args.update(options)
    if "preflight" not in options:
        args["preflight"] = lambda: Isolation(args["manifest"]["plan_digest"], args["slot_id"],
                                              args["backend"], True, True, True)
    return reg.start(**args)


def worker(path, key, gate, mode):
    reg = Registry(Store(path, key, synthetic=True), clock=lambda: 1)

    def send(intent):
        if mode == "before":
            os._exit(10)
        with (path.parent / "jobs").open("a") as out:
            out.write(intent.attempt_id + "\n")
        if mode == "after":
            os._exit(11)
        return "job"

    gate.wait(10)
    try:
        start(reg, submit=send)
    except PermissionError:
        raise SystemExit(12)


class A2(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "private"
        self.key = secrets.token_bytes(32)
        self.store = Store.create(self.path, self.key, synthetic=True, quota=12)
        self.now = 1
        self.reg = self.reopen()

    def reopen(self):
        return Registry(Store(self.path, self.key, synthetic=True), clock=lambda: self.now)

    def snapshot(self):
        with self.store.locked() as fd:
            return self.store.load(fd)

    def run_workers(self, *modes):
        ctx = multiprocessing.get_context("spawn")
        gate = ctx.Event()
        children = [ctx.Process(target=worker, args=(self.path, self.key, gate, mode))
                    for mode in modes]
        for child in children:
            child.start()
        gate.set()
        for child in children:
            child.join(20)
            if child.is_alive():
                child.kill()
                child.join()
                self.fail("Процесс не завершился")
        return sorted(child.exitcode for child in children)

    def test_concurrent_processes(self):
        self.assertEqual(self.run_workers("normal", "normal"), [0, 12])
        self.assertEqual(len((self.root / "jobs").read_text().splitlines()), 1)
        intent, job, cancelled = self.reg.pending()[0]
        self.assertEqual((job, cancelled), ("job", False))
        self.assertEqual(intent.directory, "raw/" + intent.attempt_id)
        self.assertTrue(intent.owner and intent.key and intent.slot_id)
        self.assertNotIn(intent.key, repr(intent))

    def test_crash_before_acceptance_and_cancel(self):
        self.assertEqual(self.run_workers("before"), [10])
        intent, job, _ = self.reg.pending()[0]
        self.assertIsNone(job)
        self.reg.cancel("plan")
        self.reopen().cancel("plan")
        with self.assertRaises(PermissionError):
            start(self.reopen(), manifest=manifest(slot="new"), slot_id="new")
        self.assertTrue(self.reg.pending()[0][2])
        self.reg.reconcile(intent.attempt_id, Evidence("mock", intent.attempt_id,
                           intent.plan_digest, "not_accepted", None))
        self.assertFalse((self.root / "jobs").exists())

    def test_lost_reply_and_new_key(self):
        self.assertEqual(self.run_workers("after"), [11])
        intent, _, _ = self.reg.pending()[0]
        aid = intent.attempt_id
        self.assertEqual((self.root / "jobs").read_text().splitlines(), [aid])
        self.assertEqual(self.reg.reconcile(aid, None), "unknown")
        with self.assertRaises(PermissionError):
            self.reg.reconcile(aid, Evidence("other", aid, intent.plan_digest, "finished", "job"))
        with self.assertRaises(PermissionError):
            start(self.reopen(), manifest=manifest("other", slot="new"), slot_id="new")
        self.reg.cancel("plan")
        for status in ("accepted", "stopped", "stopped"):
            self.reg.reconcile(aid, Evidence("mock", aid, intent.plan_digest, status, "job"))
        self.assertFalse(self.reg.pending())
        with self.assertRaises(PermissionError):
            self.reg.reconcile(aid, Evidence("mock", aid, intent.plan_digest, "finished", "job"))
        with self.assertRaises(PermissionError):
            start(self.reopen())

    def test_isolation_receipt(self):
        for flags in ((False, True, True), (True, False, True), (True, True, False), (1, True, True)):
            proof = Isolation(manifest()["plan_digest"], "slot", "mock", *flags)
            with self.assertRaises(PermissionError):
                start(self.reg, preflight=lambda: proof)
        with self.assertRaises(PermissionError):
            start(self.reg, preflight=lambda: Isolation("old", "slot", "mock", True, True, True))
        self.assertFalse(self.reg.pending())

    def test_denied_before_effect(self):
        for opts in ({"preflight": lambda: False}, {"expires": 1}, {"backend": "remote"},
                     {"manifest": manifest() | {"plan_digest": "bad"}}):
            with self.subTest(opts=opts), self.assertRaises(PermissionError):
                start(self.reg, submit=lambda _: self.fail("Отправка"), **opts)
        with patch("os.replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            start(self.reg, submit=lambda _: self.fail("Отправка"))
        self.assertFalse(self.reopen().pending())

    def test_access_and_quota(self):
        aid = start(self.reg, raw_limit=12)
        self.reg.put(aid, b"secret-token")
        self.assertNotIn(b"secret-token", (self.path / STATE).read_bytes())
        self.assertEqual(self.reg.read(aid, "M0", b"a"*32), b"secret-token")
        for profile, key in (("M1", b"a"*32), ("M0", b"b"*32)):
            with self.assertRaises(PermissionError):
                self.reg.read(aid, profile, key)
        with self.assertRaises(PermissionError):
            start(self.reg, manifest=manifest("other", "M1"), reader=b"b"*32)
        with self.assertRaises(InvalidTag):
            Registry(Store(self.path, secrets.token_bytes(32), synthetic=True)).pending()

    def test_reserve_before_effect(self):
        aid = start(self.reg, raw_limit=10)
        with self.assertRaises(PermissionError):
            start(self.reg, manifest=manifest("other", "M1"), reader=b"b"*32,
                  raw_limit=3, submit=lambda _: self.fail("Нет резерва"))
        self.reg.put(aid, b"x")
        start(self.reg, manifest=manifest("other", "M1"), reader=b"b"*32, raw_limit=11)

    def test_reader_cannot_change_profile_after_expiry(self):
        start(self.reg, expires=10)
        self.now = 10
        self.reg.sweep()
        with self.assertRaises(PermissionError):
            start(self.reopen(), manifest=manifest("other", "M1"))
        start(self.reg, manifest=manifest("other", "M1"), reader=b"b"*32)

    def test_retention_and_debt(self):
        aid = start(self.reg)
        other = start(self.reg, manifest=manifest("other", "M1"), reader=b"b"*32)
        self.reg.put(aid, b"raw-A")
        with self.assertRaises(PermissionError):
            self.reg.put(other, b"too-large")
        self.reg.put(other, b"raw-B")
        self.reg.hold(aid, 250, 40 * DAY)
        self.reg.reconcile(aid, Evidence("mock", aid, manifest()["plan_digest"], "finished", "job"))
        self.now += 14 * DAY
        self.reopen().sweep()
        with self.assertRaises(PermissionError):
            self.reg.read(aid, "M0", b"a"*32)
        self.assertEqual(self.reg.read(other, "M1", b"b"*32), b"raw-B")
        self.now = 30 * DAY
        self.reg.sweep()
        self.assertEqual(self.snapshot()["raw"], {})
        self.assertEqual(self.snapshot()["debts"], {aid: {"amount": 250, "status": "unsettled",
                                                         "expires": 40 * DAY}})
        self.assertEqual(len(self.reg.pending()), 1)
        self.now = 40 * DAY
        self.reg.sweep()
        self.assertEqual(self.snapshot()["debts"], {})

    def test_foreign_file_and_permissions(self):
        self.path.chmod(0o755)
        with self.assertRaises(PermissionError):
            start(self.reg)
        self.path.chmod(0o700)
        foreign = self.root / "other"
        foreign.write_bytes(b"keep")
        (self.path / PENDING).symlink_to(foreign)
        with self.assertRaises(OSError):
            self.reg.sweep()
        self.assertEqual(foreign.read_bytes(), b"keep")

    def test_location_and_corruption(self):
        with patch.dict(os.environ, CI="true"), self.assertRaises(PermissionError):
            Store.create(self.root / "real", self.key, quota=1)
        (self.root / ".git").mkdir()
        with self.assertRaises(PermissionError):
            start(self.reg)
        (self.root / ".git").rmdir()
        (self.path / STATE).write_bytes(b"x"*50)
        with self.assertRaises(InvalidTag):
            start(self.reg)

    def test_full_manifest(self):
        fixture = example()
        for slot in fixture["plan"]["slots"]:
            start(self.reg, manifest=fixture, slot_id=slot["slot_id"], raw_limit=1,
                  reader=slot["profile"].encode() * 16, submit=lambda i: i.attempt_id)
        self.assertEqual(len(self.reopen().pending()), 8)

    def test_effect_aliases_survive_restart(self):
        sent = []

        def lost(intent):
            sent.append(intent.attempt_id)
            raise TimeoutError

        original = example()
        with self.assertRaises(TimeoutError):
            start(self.reg, manifest=original, slot_id="M0-tb1", submit=lost)
        for alias in ("profile", "task", "both"):
            plan = example()["plan"]
            plan["plan_id"] = "next"
            if alias != "task":
                plan["profiles"]["Alias"] = plan["profiles"].pop("M0")
                for slot in plan["slots"]:
                    if slot["profile"] == "M0":
                        slot["profile"] = "Alias"
            if alias != "profile":
                plan["tasks"][0]["task_id"] = "renamed"
                for slot in plan["slots"]:
                    if slot["task_id"] == "tb":
                        slot["task_id"] = "renamed"
            with self.subTest(alias=alias), self.assertRaises(PermissionError):
                start(self.reopen(), manifest=seal(plan), slot_id="M0-tb1",
                      reader=b"x"*32, submit=lost)
        self.assertEqual(len(sent), 1)
        start(self.reopen(), manifest=original, slot_id="M0-live1")

    def test_missing_target_identity(self):
        for field in ("task_digest", "revision", "profiles", "profile_digest"):
            plan = manifest()["plan"]
            if field == "profiles":
                plan[field] = ["M0"]
            elif field == "profile_digest":
                plan["profiles"]["M0"] = "bad"
            else:
                del plan["tasks"][0][field]
            with self.subTest(field=field), self.assertRaises(PermissionError):
                start(self.reg, manifest=seal(plan), submit=lambda _: self.fail("submit"))

    def test_durable_conflict(self):
        with self.assertRaises(TimeoutError):
            start(self.reg, submit=lambda _: self._timeout())
        intent, _, _ = self.reg.pending()[0]
        aid = intent.attempt_id
        negative = Evidence("mock", aid, intent.plan_digest, "not_accepted", None)
        positive = Evidence("mock", aid, intent.plan_digest, "accepted", "job")
        self.reg.reconcile(aid, negative)
        for proof in (positive, negative, positive):
            with self.assertRaises(PermissionError):
                self.reopen().reconcile(aid, proof)
            self.assertEqual(self.reopen().reconcile(aid, None), "conflict")
            self.assertEqual(len(self.reopen().pending()), 1)
            with self.assertRaises(PermissionError):
                start(self.reopen(), manifest=manifest("other"))

    @staticmethod
    def _timeout():
        raise TimeoutError

    def test_long_external_id(self):
        job = "mock:задача-" + "я"*1000
        aid = start(self.reg, submit=lambda _: job)
        intent, observed, _ = self.reopen().pending()[0]
        self.assertEqual(observed, job)
        evidence = Evidence("mock", aid, intent.plan_digest, "finished", job)
        self.assertEqual(self.reopen().reconcile(aid, evidence), "finished")

    def test_replaced_directory(self):
        def replace():
            self.path.rename(self.root / "moved")
            self.path.mkdir(mode=0o700)
            return Isolation(manifest()["plan_digest"], "slot", "mock", True, True, True)

        with self.assertRaises(PermissionError):
            start(self.reg, preflight=replace, submit=lambda _: self.fail("submit"))

    def test_expired_before_submit(self):
        with patch.object(self.reg, "clock", side_effect=[1, 1, 2]), self.assertRaises(PermissionError):
            start(self.reg, expires=2, submit=lambda _: self.fail("submit"))
        self.assertFalse(self.reopen().pending())
        self.assertEqual(Registry._used(self.snapshot()), 0)

    def test_no_room_for_reply(self):
        with patch("guanxi_bench.storage.MAX_BYTES", 2000), self.assertRaises(PermissionError):
            start(self.reg, submit=lambda _: self.fail("submit"))
        self.assertFalse(self.reopen().pending())

    def test_full_snapshot_expiry(self):
        aid = start(self.reg, raw_limit=1, expires=10)
        self.reg.put(aid, b"x")
        for i in range(10):
            start(self.reg, manifest=manifest(str(i), "P"+str(i)), raw_limit=1,
                  reader=bytes([i])*32, expires=10, submit=lambda j: j.attempt_id)
        size = (self.path / STATE).stat().st_size
        with patch("guanxi_bench.storage.MAX_BYTES", size):
            self.now = 10
            self.reopen().sweep()
            self.assertFalse(self.snapshot()["raw"])
            self.assertLessEqual((self.path / STATE).stat().st_size, size)

    def test_large_history_blocks_before_submit(self):
        # Реальный лимит 16 MiB. Счётчик raw свободен, но пакет после base64 не поместится.
        size = 8 * 1024 * 1024
        with self.store.locked() as fd:
            state = self.store.load(fd)
            state["cancelled"] = [str(i).zfill(200) for i in range(30000)]
            state["quota"] = size
            self.store.save(fd, state)
        with self.assertRaisesRegex(PermissionError, "Переполнение"):
            start(self.reg, raw_limit=size, submit=lambda _: self.fail("submit"))
        self.assertFalse(self.reg.pending())

    def test_reserve_cannot_be_consumed_by_other_writes(self):
        with patch("guanxi_bench.storage.MAX_BYTES", 6500):
            with self.assertRaises(TimeoutError):
                start(self.reg, raw_limit=12, submit=lambda _: self._timeout())
            intent, _, _ = self.reg.pending()[0]
            aid = intent.attempt_id
            with self.assertRaisesRegex(PermissionError, "Переполнение"):
                for i in range(40):
                    self.reg.cancel(str(i).zfill(200))
            self.reopen().cancel("plan")
            job = "я" * 2047
            self.reg.reconcile(aid, Evidence("mock", aid, intent.plan_digest, "finished", job))
            self.reg.put(aid, b"x"*12)
            self.assertEqual(self.reg.read(aid, "M0", b"a"*32), b"x"*12)
            self.assertEqual(self.reg.reconcile(aid, Evidence("mock", aid, intent.plan_digest,
                                                             "accepted", job)), "finished")
            with self.assertRaises(PermissionError):
                self.reg.reconcile(aid, Evidence("mock", aid, intent.plan_digest, "stopped", job))
            self.assertEqual(self.reopen().reconcile(aid, None), "conflict")

    def test_legacy_unknown_requires_reconciliation(self):
        aid = start(self.reg, expires=10)
        with self.store.locked() as fd:
            state = self.store.load(fd)
            e = state["attempts"][aid]
            for field in ("target_version", "profile_digest", "deleted"):
                del e[field]
            self.store.save(fd, state)
        self.now = 10
        with self.assertRaises(PermissionError):
            start(self.reopen(), manifest=manifest("other", "M1"), reader=b"b"*32)
        self.assertEqual(self.reg.reconcile(aid, Evidence("mock", aid, manifest()["plan_digest"],
                                                         "finished", "job")), "finished")
        start(self.reopen(), manifest=manifest("other", "M1"), reader=b"b"*32)

    def test_renamed_profile_cannot_reuse_reader(self):
        start(self.reg)
        plan = manifest("second")["plan"]
        plan["profiles"]["M0"] = "b" * 64
        with self.assertRaises(PermissionError):
            start(self.reopen(), manifest=seal(plan))
        start(self.reopen(), manifest=seal(plan), reader=b"b"*32)

    def test_duplicate_effect_within_plan(self):
        plan = manifest()["plan"]
        plan["profiles"]["alias"] = plan["profiles"]["M0"]
        plan["slots"].append(dict(plan["slots"][0], slot_id="other", profile="alias"))
        with self.assertRaises(PermissionError):
            start(self.reg, manifest=seal(plan))

    def test_rights_changed_after_commit(self):
        save = self.reg.store.save

        def revoke(fd, state):
            save(fd, state)
            (self.path / STATE).chmod(0o644)

        with patch.object(self.reg.store, "save", side_effect=revoke), self.assertRaises(PermissionError):
            start(self.reg, submit=lambda _: self.fail("submit"))

    def test_unexpected_pending_after_commit(self):
        save = self.reg.store.save

        def leave_pending(fd, state):
            save(fd, state)
            (self.path / PENDING).touch(mode=0o600)

        with patch.object(self.reg.store, "save", side_effect=leave_pending), self.assertRaises(PermissionError):
            start(self.reg, submit=lambda _: self.fail("submit"))
        self.assertTrue((self.path / PENDING).exists())

    def test_opaque_plan_ids(self):
        pid = "план №" + "я"*201
        plan = manifest(pid, "профиль №1", "слот №1")["plan"]
        plan["tasks"][0].update(task_id="задача №1", revision="ревизия 1")
        plan["slots"][0].update(task_id="задача №1")
        start(self.reg, manifest=seal(plan), slot_id="слот №1")
        self.reg.cancel(pid)
        intent, _, cancelled = self.reopen().pending()[0]
        self.assertTrue(cancelled)
        self.assertEqual((intent.plan_id, intent.slot_id), (pid, "слот №1"))

    def test_legacy_expiry_at_capacity(self):
        aid = start(self.reg, expires=10)
        with self.store.locked() as fd:
            state = self.store.load(fd)
            for field in ("target_version", "profile_digest", "deleted"):
                del state["attempts"][aid][field]
            self.store.save(fd, state)
        size = (self.path / STATE).stat().st_size
        with patch("guanxi_bench.storage.MAX_BYTES", size):
            self.now = 10
            self.reopen().sweep()
            self.assertTrue(self.snapshot()["attempts"][aid]["deleted"])
            self.assertEqual(self.reg._used(self.snapshot()), 0)

    def test_conflicting_job_after_finish(self):
        aid = start(self.reg)
        digest = manifest()["plan_digest"]
        self.reg.reconcile(aid, Evidence("mock", aid, digest, "finished", "job"))
        self.assertEqual(self.reopen().reconcile(aid, Evidence("mock", aid, digest, "accepted", "job")),
                         "finished")
        with self.assertRaises(PermissionError):
            self.reg.reconcile(aid, Evidence("mock", aid, digest, "accepted", "other"))
        self.assertEqual(self.reopen().reconcile(aid, None), "conflict")
