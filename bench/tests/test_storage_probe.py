"""Deterministic unit and negative-data tests for bench/check_storage_probe.py (#79)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

BENCH_DIR = Path(__file__).resolve().parents[1]
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import check_storage_probe as csp  # noqa: E402


def _make_record(
    platform: str,
    pid: int,
    ppid: int,
    event: str,
    *,
    call: str | None = None,
    **counter_overrides: int,
) -> dict[str, object]:
    rec: dict[str, object] = {
        "platform": platform,
        "pid": pid,
        "ppid": ppid,
        "event": event,
    }
    if call is not None:
        rec["call"] = call
    for name in csp.REQUIRED_COUNTERS:
        rec[name] = counter_overrides.get(name, 0)
    return rec


def _to_ndjson(records: list[dict[str, object]]) -> str:
    return "\n".join(json.dumps(r) for r in records) + "\n"


def _valid_storage_records(platform: str = "macos", root_pid: int = 1000) -> list[dict[str, object]]:
    # 1 root (start + exit) + 5 clean children (start + exit) + 2 SIGKILL children (start only)
    records = [_make_record(platform, root_pid, 1, "start")]
    for child_pid in range(root_pid + 1, root_pid + 6):
        records.append(_make_record(platform, child_pid, root_pid, "start"))
        records.append(_make_record(platform, child_pid, root_pid, "exit"))
    for crash_pid in range(root_pid + 6, root_pid + 8):
        records.append(_make_record(platform, crash_pid, root_pid, "start"))
    records.append(_make_record(platform, root_pid, 1, "exit"))
    return records


def _valid_control_records(platform: str = "macos", pid: int = 2000) -> list[dict[str, object]]:
    records = [
        _make_record(platform, pid, 1, "start"),
        _make_record(platform, pid, 1, "call", call="mlock", mlock_calls=1),
        _make_record(platform, pid, 1, "call", call="munlock", mlock_calls=1, munlock_calls=1),
    ]
    if platform == "linux":
        records.append(
            _make_record(
                platform,
                pid,
                1,
                "call",
                call="mmap(MAP_LOCKED)",
                mlock_calls=1,
                munlock_calls=1,
                mmap_locked_calls=1,
            )
        )
        records.append(
            _make_record(
                platform,
                pid,
                1,
                "exit",
                mlock_calls=1,
                munlock_calls=1,
                mmap_locked_calls=1,
            )
        )
    else:
        records.append(
            _make_record(platform, pid, 1, "exit", mlock_calls=1, munlock_calls=1)
        )
    return records


def _valid_build_info_line(
    *,
    omit_in_pragma: str = "false",
    sqlcipher_version: str = "4.21.0 community",
    sqlite_version: str = "3.54.1",
    cipher_memory_security: str = "0",
    locking_mode: str = "exclusive",
    journal_mode: str = "wal",
    temp_store: str = "2",
    synchronous: str = "2",
    zeroizing: str = "true",
    mlock_status: str = "unmeasured_in_process_use_bench_storage_mlock_probe",
    compile_options: list[str] | None = None,
) -> str:
    opts = ["ATOMIC_INTRINSICS=1", "HAS_CODEC", "TEMP_STORE=2"] if compile_options is None else compile_options
    return (
        f"STORAGE_BUILD_INFO "
        f"sqlcipher_version={sqlcipher_version} "
        f"sqlite_version={sqlite_version} "
        f"cipher_provider=openssl "
        f"actual_cipher_memory_security={cipher_memory_security} "
        f"omit_memlock_in_compile_options={omit_in_pragma} "
        f"zeroizing_allocator_installed={zeroizing} "
        f"actual_locking_mode={locking_mode} "
        f"actual_journal_mode={journal_mode} "
        f"actual_temp_store={temp_store} "
        f"actual_synchronous={synchronous} "
        f"actual_cache_size=-1024 "
        f"actual_wal_autocheckpoint=64 "
        f"actual_page_size=4096 "
        f"actual_foreign_keys=1 "
        f"actual_trusted_schema=0 "
        f"attached_limit=0 "
        f"schema_version=2 "
        f"mlock_measurement_status={mlock_status} "
        f"compile_options={json.dumps(opts)}"
    )


class PlatformConfigTests(unittest.TestCase):
    def test_supported_platforms_and_windows_explicit_rejection(self) -> None:
        mac = csp.platform_config("darwin")
        self.assertEqual(mac.name, "macos")
        self.assertEqual(mac.inject_env_var, "DYLD_INSERT_LIBRARIES")
        self.assertTrue(mac.lib_filename.endswith(".dylib"))

        lin = csp.platform_config("linux")
        self.assertEqual(lin.name, "linux")
        self.assertEqual(lin.inject_env_var, "LD_PRELOAD")
        self.assertTrue(lin.lib_filename.endswith(".so"))

        with self.assertRaisesRegex(csp.ProbeError, r"#53"):
            csp.platform_config("win32")


class CargoConfigTests(unittest.TestCase):
    def _write_config(self, tmp: Path, content: str) -> None:
        cfg_dir = tmp / ".cargo"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.toml").write_text(content, encoding="utf-8")

    def test_valid_config_passes_and_notes_caller_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_config(
                root,
                '[env]\nLIBSQLITE3_FLAGS = { value = "-O2 -DOMIT_MEMLOCK", force = true }\n',
            )
            res = csp.verify_cargo_config_omit_memlock(root, caller_env={})
            self.assertTrue(res["force"])
            self.assertFalse(res["caller_env_override_present"])
            self.assertIn("-DOMIT_MEMLOCK", res["tokens"])

            res2 = csp.verify_cargo_config_omit_memlock(
                root, caller_env={"LIBSQLITE3_FLAGS": "-UOMIT_MEMLOCK"}
            )
            self.assertTrue(res2["caller_env_override_present"])

    def test_invalid_configs_rejected(self) -> None:
        cases = {
            "missing_env": '[build]\njobs = 4\n',
            "missing_key": '[env]\nOTHER = { value = "1", force = true }\n',
            "string_not_table": '[env]\nLIBSQLITE3_FLAGS = "-DOMIT_MEMLOCK"\n',
            "force_false": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK", force = false }\n',
            "force_omitted": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK" }\n',
            "force_string": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK", force = "true" }\n',
            "empty_value": '[env]\nLIBSQLITE3_FLAGS = { value = "   ", force = true }\n',
            "missing_flag": '[env]\nLIBSQLITE3_FLAGS = { value = "-O2", force = true }\n',
            "substring_trap": '[env]\nLIBSQLITE3_FLAGS = { value = "-DNO_OMIT_MEMLOCK", force = true }\n',
            "override_zero": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK -DOMIT_MEMLOCK=0", force = true }\n',
            "override_split_zero": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK -D OMIT_MEMLOCK=0", force = true }\n',
            "override_split_one": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK -D OMIT_MEMLOCK=1", force = true }\n',
            "undef_combined": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK -UOMIT_MEMLOCK", force = true }\n',
            "undef_split": '[env]\nLIBSQLITE3_FLAGS = { value = "-DOMIT_MEMLOCK -U OMIT_MEMLOCK", force = true }\n',
            "bad_toml": "[env\nLIBSQLITE3_FLAGS =",
        }
        for name, content in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                self._write_config(root, content)
                with self.assertRaises(csp.ProbeError):
                    csp.verify_cargo_config_omit_memlock(root, caller_env={})

    def test_missing_config_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(csp.ProbeError):
                csp.verify_cargo_config_omit_memlock(Path(td), caller_env={})


class CargoLockAndArtifactTests(unittest.TestCase):
    def test_native_sqlcipher_selected_over_wasm_branch(self) -> None:
        lock_toml = """
version = 4

[[package]]
name = "libsqlite3-sys"
version = "0.41.0"
dependencies = [
  "sqlcipher-src 421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2",
]

[[package]]
name = "sqlite-wasm-rs"
version = "0.7.1"
dependencies = [
  "sqlcipher-src 422.0.0+sqlcipher-4.22.0-sqlite-3.55.0-libtomcrypt-1.18.2",
]

[[package]]
name = "sqlcipher-src"
version = "421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2"

[[package]]
name = "sqlcipher-src"
version = "422.0.0+sqlcipher-4.22.0-sqlite-3.55.0-libtomcrypt-1.18.2"
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text(lock_toml, encoding="utf-8")
            res = csp.parse_cargo_lock_native_sqlcipher(root)
            self.assertEqual(res["expected_sqlcipher_version"], "4.21.0")
            self.assertEqual(res["expected_sqlite_version"], "3.54.1")

    def test_unversioned_and_registry_annotated_deps_supported(self) -> None:
        for dep in (
            "sqlcipher-src",
            "sqlcipher-src 421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2 (registry+https://github.com/rust-lang/crates.io-index)",
        ):
            with self.subTest(dep=dep), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                lock_toml = f"""
[[package]]
name = "libsqlite3-sys"
version = "0.41.0"
dependencies = ["{dep}"]

[[package]]
name = "sqlcipher-src"
version = "421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2"
"""
                (root / "Cargo.lock").write_text(lock_toml, encoding="utf-8")
                res = csp.parse_cargo_lock_native_sqlcipher(root)
                self.assertEqual(res["expected_sqlcipher_version"], "4.21.0")

    def test_missing_or_ambiguous_lock_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(csp.ProbeError):
                csp.parse_cargo_lock_native_sqlcipher(root)

            (root / "Cargo.lock").write_text(
                """
[[package]]
name = "libsqlite3-sys"
version = "0.41.0"
dependencies = ["sqlcipher-src"]

[[package]]
name = "sqlcipher-src"
version = "421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2"

[[package]]
name = "sqlcipher-src"
version = "422.0.0+sqlcipher-4.22.0-sqlite-3.55.0-libtomcrypt-1.18.2"
""",
                encoding="utf-8",
            )
            with self.assertRaises(csp.ProbeError):
                csp.parse_cargo_lock_native_sqlcipher(root)

    def test_cargo_json_resolution_and_failure_modes(self) -> None:
        build_script = {
            "reason": "build-script-executed",
            "package_id": "registry+https://github.com/rust-lang/crates.io-index#libsqlite3-sys@0.41.0",
            "out_dir": "/tmp/target/debug/build/libsqlite3-sys-abc/out",
        }
        wrong_kind = {
            "reason": "compiler-artifact",
            "target": {"name": "storage_profile", "kind": ["bin"]},
            "profile": {"test": False},
            "executable": "/tmp/target/debug/storage_profile",
        }
        right = {
            "reason": "compiler-artifact",
            "target": {"name": "storage_profile", "kind": ["test"]},
            "profile": {"test": True},
            "executable": "/tmp/target/debug/deps/storage_profile-1234",
        }
        stream = "\n".join(
            [
                "non-json noise",
                json.dumps(build_script),
                json.dumps(wrong_kind),
                json.dumps(right),
            ]
        )
        art = csp.parse_cargo_test_json_messages(stream)
        self.assertEqual(art.executable, Path("/tmp/target/debug/deps/storage_profile-1234").resolve())
        self.assertIn("libsqlite3-sys", art.libsqlite3_sys_package_id)

        # Missing build-script-executed must fail.
        with self.assertRaises(csp.ProbeError):
            csp.parse_cargo_test_json_messages(json.dumps(right))

        # Missing test executable must fail.
        with self.assertRaises(csp.ProbeError):
            csp.parse_cargo_test_json_messages(json.dumps(build_script))

        # Ambiguous executables must fail.
        dup = dict(right, executable="/tmp/target/debug/deps/storage_profile-5678")
        with self.assertRaises(csp.ProbeError):
            csp.parse_cargo_test_json_messages(
                "\n".join([json.dumps(build_script), json.dumps(right), json.dumps(dup)])
            )


class BuildInfoAndLibtestTests(unittest.TestCase):
    def test_build_info_does_not_rely_on_pragma_omit_memlock(self) -> None:
        for flag in ("false", "true"):
            with self.subTest(omit_in_pragma=flag):
                parsed = csp.parse_storage_build_info(_valid_build_info_line(omit_in_pragma=flag))
                res = csp.validate_storage_build_info(
                    parsed,
                    expected_sqlcipher_version="4.21.0",
                    expected_sqlite_version="3.54.1",
                )
                self.assertEqual(res["actual_cipher_memory_security"], 0)
                self.assertEqual(res["compile_options"], parsed["compile_options"])
                self.assertIn("TEMP_STORE=2", res["compile_options"])
                self.assertEqual(
                    res["omit_memlock_in_compile_options_informational_only"],
                    flag == "true",
                )

    def test_build_info_accepts_exact_libtest_single_threaded_output(self) -> None:
        line = _valid_build_info_line()
        stdout = "\n".join(
            [
                "running 7 tests",
                f"{csp.STORAGE_BUILD_INFO_LIBTEST_PREFIX}{line}",
                "ok",
                "test passphrase_open_reopen_and_raw_literal_rejection ... ok",
                "test process_kill_before_and_after_commit_and_corrupted_copy_check ... ok",
                "test second_process_owner_is_rejected_while_held ... ok",
                "test subprocess_helper_entry ... ok",
                "test synthetic_marker_hidden_in_active_wal_and_after_restart_with_positive_control ... ok",
                "test open_existing_during_create_new_window_returns_already_owned ... ok",
                "",
                "test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s",
            ]
        )
        self.assertEqual(csp.validate_libtest_summary(stdout)["passed"], 7)
        parsed = csp.parse_storage_build_info(stdout)
        res = csp.validate_storage_build_info(
            parsed,
            expected_sqlcipher_version="4.21.0",
            expected_sqlite_version="3.54.1",
        )
        self.assertEqual(res["sqlcipher_version"], "4.21.0 community")
        self.assertEqual(res["sqlite_version"], "3.54.1")

    def test_build_info_rejects_arbitrary_or_wrong_prefix(self) -> None:
        line = _valid_build_info_line()
        prefixed = f"{csp.STORAGE_BUILD_INFO_LIBTEST_PREFIX}{line}"
        for bad in (
            f"garbage {line}",
            f"test other_test ... {line}",
            f" {line}",
            f" {prefixed}",
            f"{line} extra",
            f"{prefixed}\ngarbage {line}",
        ):
            with self.subTest(bad=bad[:80]):
                with self.assertRaises(csp.ProbeError):
                    csp.parse_storage_build_info(bad)

    def test_build_info_rejects_bad_runtime_invariants(self) -> None:
        bad_lines = [
            _valid_build_info_line(cipher_memory_security="1"),
            _valid_build_info_line(zeroizing="false"),
            _valid_build_info_line(locking_mode="normal"),
            _valid_build_info_line(journal_mode="delete"),
            _valid_build_info_line(temp_store="1"),
            _valid_build_info_line(synchronous="1"),
            _valid_build_info_line(sqlcipher_version="4.21.00 community"),
            _valid_build_info_line(sqlcipher_version="4.22.0 community"),
            _valid_build_info_line(sqlite_version="3.55.0"),
            _valid_build_info_line(mlock_status="measured_zero"),
            _valid_build_info_line(compile_options=["ATOMIC_INTRINSICS=1"]),
        ]
        for line in bad_lines:
            with self.subTest(line=line[:120]):
                parsed = csp.parse_storage_build_info(line)
                with self.assertRaises(csp.ProbeError):
                    csp.validate_storage_build_info(
                        parsed,
                        expected_sqlcipher_version="4.21.0",
                        expected_sqlite_version="3.54.1",
                    )

        with self.assertRaises(csp.ProbeError):
            csp.parse_storage_build_info("no build info here")
        two = _valid_build_info_line() + "\n" + _valid_build_info_line()
        with self.assertRaises(csp.ProbeError):
            csp.parse_storage_build_info(two)

    def test_libtest_summary_rejects_skipped_or_filtered(self) -> None:
        ok = "test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s"
        self.assertEqual(csp.validate_libtest_summary(ok)["passed"], 7)

        for bad in (
            "test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.42s",
            "test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.42s",
            "test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s",
            "test result: FAILED. 6 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s",
            "no summary",
            ok + "\n" + ok,
        ):
            with self.subTest(line=bad[:80]):
                with self.assertRaises(csp.ProbeError):
                    csp.validate_libtest_summary(bad)


class StorageProfileLogValidatorTests(unittest.TestCase):
    def test_valid_macos_and_linux_logs(self) -> None:
        for plat in ("macos", "linux"):
            with self.subTest(platform=plat):
                text = _to_ndjson(_valid_storage_records(plat, root_pid=1000))
                res = csp.validate_storage_profile_log(
                    text, expected_platform=plat, expected_parent_pid=1000
                )
                self.assertEqual(res["root_pid"], 1000)
                self.assertEqual(len(res["child_pids"]), 7)
                self.assertEqual(len(res["clean_exit_pids"]), 6)
                self.assertEqual(len(res["crash_only_pids"]), 2)
                self.assertEqual(res["call_events"], 0)
                self.assertTrue(res["all_counters_zero"])

    def test_empty_malformed_and_spoofed_json_rejected(self) -> None:
        for bad in (
            "",
            "   \n\n",
            "{not json}\n",
            "[]\n",
            json.dumps(_make_record("macos", 1, 1, "start"))
            + "\n\n"
            + json.dumps(_make_record("macos", 1, 1, "exit"))
            + "\n",
            '{"platform":"macos","pid":1,"ppid":1,"event":"start","mlock_calls":1,"mlock_calls":0,'
            '"munlock_calls":0,"mlock2_calls":0,"mlockall_calls":0,"munlockall_calls":0,"mmap_locked_calls":0}\n',
        ):
            with self.subTest(bad=bad[:60]):
                with self.assertRaises(csp.ProbeError):
                    csp.validate_storage_profile_log(bad, expected_platform="macos")

    def test_bool_and_negative_and_missing_counter_rejected(self) -> None:
        recs = _valid_storage_records("macos")
        recs[0]["mlock_calls"] = False  # bool is a subclass of int in Python
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        recs = _valid_storage_records("macos")
        recs[0]["pid"] = True
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        recs = _valid_storage_records("macos")
        recs[0]["munlock_calls"] = -1
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        recs = _valid_storage_records("macos")
        del recs[0]["mmap_locked_calls"]
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

    def test_any_call_event_or_nonzero_counter_rejected(self) -> None:
        # Single call event on SIGKILL crash child (counters spoofed to 0!) must fail.
        recs = _valid_storage_records("macos", root_pid=1000)
        recs.append(_make_record("macos", 1007, 1000, "call", call="mlock"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Unexpected call attribute on start/exit must fail.
        recs = _valid_storage_records("macos", root_pid=1000)
        recs[0]["call"] = "mlock"
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Every single counter field non-zero must fail even without a call event.
        for counter_name in csp.REQUIRED_COUNTERS:
            with self.subTest(counter=counter_name):
                recs = _valid_storage_records("linux", root_pid=1000)
                recs[-1][counter_name] = 1
                with self.assertRaises(csp.ProbeError):
                    csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="linux")

    def test_pid_topology_and_lifecycle_errors_rejected(self) -> None:
        # Wrong platform.
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(
                _to_ndjson(_valid_storage_records("linux")), expected_platform="macos"
            )

        # Parent PID mismatch.
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(
                _to_ndjson(_valid_storage_records("macos", root_pid=1000)),
                expected_platform="macos",
                expected_parent_pid=9999,
            )

        # Only 7 PIDs (missing one crash child).
        recs = [r for r in _valid_storage_records("macos", 1000) if r["pid"] != 1007]
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # 9 PIDs (extra child).
        recs = _valid_storage_records("macos", 1000)
        recs.append(_make_record("macos", 1008, 1000, "start"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Only 5 exits (3 crash-only instead of 2).
        recs = [
            r
            for r in _valid_storage_records("macos", 1000)
            if not (r["pid"] == 1005 and r["event"] == "exit")
        ]
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # 7 exits (only 1 crash-only).
        recs = _valid_storage_records("macos", 1000)
        recs.append(_make_record("macos", 1006, 1000, "exit"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Root missing exit.
        recs = [
            r
            for r in _valid_storage_records("macos", 1000)
            if not (r["pid"] == 1000 and r["event"] == "exit")
        ]
        recs.append(_make_record("macos", 1006, 1000, "exit"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Child with wrong ppid.
        recs = _valid_storage_records("macos", 1000)
        for r in recs:
            if r["pid"] == 1007:
                r["ppid"] = 1001
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Duplicate start.
        recs = _valid_storage_records("macos", 1000)
        recs.append(_make_record("macos", 1001, 1000, "start"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Duplicate exit.
        recs = _valid_storage_records("macos", 1000)
        recs.append(_make_record("macos", 1001, 1000, "exit"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")

        # Exit before start.
        recs = _valid_storage_records("macos", 1000)
        recs.insert(0, _make_record("macos", 1001, 1000, "exit"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_storage_profile_log(_to_ndjson(recs), expected_platform="macos")


class PositiveControlLogValidatorTests(unittest.TestCase):
    def test_valid_macos_and_linux_controls(self) -> None:
        mac = csp.validate_positive_control_log(
            _to_ndjson(_valid_control_records("macos", pid=2000)),
            expected_platform="macos",
            expected_pid=2000,
        )
        self.assertEqual(mac["call_events"], 2)
        self.assertEqual(mac["observed_calls"], {"mlock": 1, "munlock": 1})

        lin = csp.validate_positive_control_log(
            _to_ndjson(_valid_control_records("linux", pid=2001)),
            expected_platform="linux",
            expected_pid=2001,
        )
        self.assertEqual(lin["call_events"], 3)
        self.assertEqual(
            lin["observed_calls"],
            {"mlock": 1, "munlock": 1, "mmap(MAP_LOCKED)": 1},
        )

    def test_false_zero_and_mismatch_rejected(self) -> None:
        # False zero (0 calls, all counters 0).
        false_zero = [
            _make_record("macos", 2000, 1, "start"),
            _make_record("macos", 2000, 1, "exit"),
        ]
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(false_zero), expected_platform="macos")

        # Missing munlock.
        only_mlock = [
            _make_record("macos", 2000, 1, "start"),
            _make_record("macos", 2000, 1, "call", call="mlock", mlock_calls=1),
            _make_record("macos", 2000, 1, "exit", mlock_calls=1),
        ]
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(only_mlock), expected_platform="macos")

        # Linux missing mmap(MAP_LOCKED).
        linux_missing_mmap = [
            _make_record("linux", 2000, 1, "start"),
            _make_record("linux", 2000, 1, "call", call="mlock", mlock_calls=1),
            _make_record("linux", 2000, 1, "call", call="munlock", mlock_calls=1, munlock_calls=1),
            _make_record("linux", 2000, 1, "exit", mlock_calls=1, munlock_calls=1),
        ]
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(
                _to_ndjson(linux_missing_mmap), expected_platform="linux"
            )

        # Call events present but exit counters spoofed to 0.
        recs = _valid_control_records("macos", pid=2000)
        recs[-1]["mlock_calls"] = 0
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(recs), expected_platform="macos")

        # Exit counters claim 1 without call event.
        spoofed_exit = [
            _make_record("macos", 2000, 1, "start"),
            _make_record("macos", 2000, 1, "exit", mlock_calls=1, munlock_calls=1),
        ]
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(spoofed_exit), expected_platform="macos")

        # Unexpected extra call (mlockall).
        recs = _valid_control_records("macos", pid=2000)
        recs.insert(3, _make_record("macos", 2000, 1, "call", call="mlockall", mlock_calls=1, munlock_calls=1, mlockall_calls=1))
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(recs), expected_platform="macos")

        # Unexpected extra PID.
        recs = _valid_control_records("macos", pid=2000)
        recs.append(_make_record("macos", 2001, 2000, "start"))
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(recs), expected_platform="macos")

        # Expected PID mismatch.
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(
                _to_ndjson(_valid_control_records("macos", pid=2000)),
                expected_platform="macos",
                expected_pid=9999,
            )

        # Missing exit.
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(
                _to_ndjson(_valid_control_records("macos", pid=2000)[:-1]),
                expected_platform="macos",
            )

        # Non-zero counter on start.
        recs = _valid_control_records("macos", pid=2000)
        recs[0]["mlock_calls"] = 1
        with self.assertRaises(csp.ProbeError):
            csp.validate_positive_control_log(_to_ndjson(recs), expected_platform="macos")


class IsolatedEnvTests(unittest.TestCase):
    def test_env_sanitized_without_mutating_caller(self) -> None:
        caller = {
            "PATH": "/usr/bin",
            "DYLD_INSERT_LIBRARIES": "/evil.dylib",
            "LD_PRELOAD": "/evil.so",
            "GUANXI_MLOCK_LOG": "/old.ndjson",
            "GUANXI_STORAGE_TEST_HELPER": "hold_lock",
            "GUANXI_ST_ARG_0": "/tmp/x.db",
        }
        spec = csp.platform_config("linux")
        env = csp.build_isolated_probe_env(
            caller,
            spec=spec,
            probe_lib_path=Path("/tmp/libgx.so"),
            log_path=Path("/tmp/new.ndjson"),
            temp_dir=Path("/tmp/run"),
        )
        self.assertEqual(caller["LD_PRELOAD"], "/evil.so")
        self.assertNotIn("DYLD_INSERT_LIBRARIES", env)
        self.assertNotIn("GUANXI_STORAGE_TEST_HELPER", env)
        self.assertNotIn("GUANXI_ST_ARG_0", env)
        self.assertEqual(env["LD_PRELOAD"], "/tmp/libgx.so")
        self.assertEqual(env["GUANXI_MLOCK_LOG"], "/tmp/new.ndjson")
        self.assertEqual(env["TMPDIR"], "/tmp/run")
        self.assertEqual(env["SQLITE_TMPDIR"], "/tmp/run")


if __name__ == "__main__":
    unittest.main()
