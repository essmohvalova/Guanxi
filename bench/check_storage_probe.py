#!/usr/bin/env python3
"""Reproducible SQLCipher build-flag and runtime mlock probe verifier (#32 / #79).

Checks, strictly using Python stdlib and temporary directories (no network, no global
environment mutation, no product binary replacement):
  1. `.cargo/config.toml` enforces `LIBSQLITE3_FLAGS` with `force = true` and the
     standalone `-DOMIT_MEMLOCK` token (without `-UOMIT_MEMLOCK`).
  2. `Cargo.lock` resolves a single native `sqlcipher-src` package under `libsqlite3-sys`.
  3. Builds `storage_profile` from `cwd = <repo_root>` via
     `cargo test --locked -p guanxid --test storage_profile --no-run --message-format json`,
     resolving the exact test executable and `libsqlite3-sys` build-script artifact.
  4. Compiles `bench/storage_mlock_probe.c` into a temporary shared library and runs an
     isolated C positive control against it, requiring real intercepted non-zero calls
     (false zero is rejected).
  5. Runs only the resolved `storage_profile` test binary (`--test-threads=1 --nocapture`)
     with the same temporary probe library, requiring:
       - `7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;`
       - valid `STORAGE_BUILD_INFO` matching runtime invariants and `Cargo.lock` versions
         (never treating `PRAGMA compile_options` as proof of `-DOMIT_MEMLOCK`)
       - valid NDJSON across all 8 PIDs (1 parent exit + 5 clean child exits + 2 SIGKILL
         crash children with `start` only), 0 `call` events, and 0 across all 6 counters.

Supported runtime platforms: macOS (`DYLD_INSERT_LIBRARIES`) and Linux (`LD_PRELOAD`).
Windows runtime/`VirtualLock`/DACL verification is tracked separately in #53.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import platform
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]
CARGO_CONFIG_REL = Path(".cargo/config.toml")
CARGO_LOCK_REL = Path("Cargo.lock")
PROBE_SOURCE_REL = Path("bench/storage_mlock_probe.c")

REQUIRED_COUNTERS = (
    "mlock_calls",
    "munlock_calls",
    "mlock2_calls",
    "mlockall_calls",
    "munlockall_calls",
    "mmap_locked_calls",
)
VALID_EVENTS = frozenset({"start", "call", "exit"})

EXPECTED_TOTAL_PIDS = 8
EXPECTED_CHILD_PIDS = 7
EXPECTED_EXIT_PIDS = 6
EXPECTED_CRASH_PIDS = 2
EXPECTED_STORAGE_TESTS = 7

EXPECTED_STORAGE_BUILD_KEYS = (
    "sqlcipher_version",
    "sqlite_version",
    "cipher_provider",
    "actual_cipher_memory_security",
    "omit_memlock_in_compile_options",
    "zeroizing_allocator_installed",
    "actual_locking_mode",
    "actual_journal_mode",
    "actual_temp_store",
    "actual_synchronous",
    "actual_cache_size",
    "actual_wal_autocheckpoint",
    "actual_page_size",
    "actual_foreign_keys",
    "actual_trusted_schema",
    "attached_limit",
    "schema_version",
    "mlock_measurement_status",
    "compile_options",
)

EXPECTED_BUILD_INFO_VALUES: dict[str, int | bool | str] = {
    "actual_cipher_memory_security": 0,
    "zeroizing_allocator_installed": True,
    "actual_locking_mode": "exclusive",
    "actual_journal_mode": "wal",
    "actual_temp_store": 2,
    "actual_synchronous": 2,
    "actual_cache_size": -1024,
    "actual_wal_autocheckpoint": 64,
    "actual_page_size": 4096,
    "actual_foreign_keys": 1,
    "actual_trusted_schema": 0,
    "attached_limit": 0,
    "schema_version": 2,
    "mlock_measurement_status": "unmeasured_in_process_use_bench_storage_mlock_probe",
}

STORAGE_BUILD_INFO_PREFIX = "STORAGE_BUILD_INFO "
# `libtest` under `--test-threads=1 --nocapture` prints `test <name> ... ` without a newline
# before the test body emits `STORAGE_BUILD_INFO ...`.
STORAGE_BUILD_INFO_LIBTEST_PREFIX = (
    "test open_create_reopen_rejects_all_failure_modes_without_mutating_existing_db ... "
)

EXPECTED_POSITIVE_CALLS: dict[str, dict[str, tuple[str, int]]] = {
    "macos": {
        "mlock": ("mlock_calls", 1),
        "munlock": ("munlock_calls", 1),
    },
    "linux": {
        "mlock": ("mlock_calls", 1),
        "munlock": ("munlock_calls", 1),
        "mmap(MAP_LOCKED)": ("mmap_locked_calls", 1),
    },
}

_BUILD_INFO_RE = re.compile(
    rf"^(?:{re.escape(STORAGE_BUILD_INFO_LIBTEST_PREFIX)})?"
    + re.escape(STORAGE_BUILD_INFO_PREFIX)
    + r" ".join(
        f"{key}=(?P<{key}>\\[.*\\])"
        if key == "compile_options"
        else f"{key}=(?P<{key}>.+?)"
        for key in EXPECTED_STORAGE_BUILD_KEYS
    )
    + r"$"
)

_LIBTEST_SUMMARY_RE = re.compile(
    r"^test result: (?P<status>\w+)\. "
    r"(?P<passed>\d+) passed; "
    r"(?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; "
    r"(?P<measured>\d+) measured; "
    r"(?P<filtered>\d+) filtered out;"
)

_SQLCIPHER_SRC_VER_RE = re.compile(
    r"\+sqlcipher-(?P<sqlcipher>[0-9]+(?:\.[0-9]+)+)-sqlite-(?P<sqlite>[0-9]+(?:\.[0-9]+)+)"
)

POSITIVE_CONTROL_C = r"""
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        fprintf(stderr, "positive_control: invalid page size\n");
        return 2;
    }
    size_t len = (size_t)ps;
#if defined(MAP_ANONYMOUS)
    int anon_flag = MAP_ANONYMOUS;
#elif defined(MAP_ANON)
    int anon_flag = MAP_ANON;
#else
#error "neither MAP_ANONYMOUS nor MAP_ANON is defined"
#endif
    void *buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | anon_flag, -1, 0);
    if (buf == MAP_FAILED) {
        perror("positive_control: mmap");
        return 3;
    }
    volatile unsigned char *touch = (volatile unsigned char *)buf;
    touch[0] = 0x5A;
    (void)mlock(buf, len);
    (void)munlock(buf, len);
    (void)munmap(buf, len);
#if defined(__linux__) && defined(MAP_LOCKED)
    void *locked = mmap(
        NULL,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | anon_flag | MAP_LOCKED,
        -1,
        0
    );
    if (locked != MAP_FAILED) {
        (void)munmap(locked, len);
    }
#endif
    printf("POSITIVE_CONTROL_DONE\n");
    return 0;
}
"""


class ProbeError(RuntimeError):
    """Raised when any strict storage/mlock probe invariant fails."""


@dataclass(frozen=True)
class PlatformSpec:
    name: str
    inject_env_var: str
    lib_filename: str
    compile_flags: tuple[str, ...]
    link_flags: tuple[str, ...]


@dataclass(frozen=True)
class CargoBuildArtifact:
    executable: Path
    libsqlite3_sys_package_id: str
    libsqlite3_sys_out_dir: str
    libsqlite3_sys_build_dir_exists: bool
    libsqlite3_sys_invoked_timestamp_exists: bool


def platform_config(sys_platform: str | None = None) -> PlatformSpec:
    plat = sys.platform if sys_platform is None else sys_platform
    if plat == "darwin":
        return PlatformSpec(
            name="macos",
            inject_env_var="DYLD_INSERT_LIBRARIES",
            lib_filename="libgx_mlock_probe.dylib",
            compile_flags=("-dynamiclib", "-O2", "-Wall", "-Wextra"),
            link_flags=(),
        )
    if plat.startswith("linux"):
        return PlatformSpec(
            name="linux",
            inject_env_var="LD_PRELOAD",
            lib_filename="libgx_mlock_probe.so",
            compile_flags=("-shared", "-fPIC", "-O2", "-Wall", "-Wextra"),
            link_flags=("-ldl",),
        )
    raise ProbeError(
        f"unsupported runtime platform {plat!r}: storage_mlock_probe supports macOS and Linux "
        "only (Windows runtime/VirtualLock/DACL verification is tracked in #53)"
    )


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ProbeError(f"duplicate JSON key {key!r} in NDJSON record")
        obj[key] = value
    return obj


def _require_strict_int(
    obj: Mapping[str, Any],
    field: str,
    *,
    min_value: int,
    label: str,
) -> int:
    if field not in obj:
        raise ProbeError(f"{label}: missing required field {field!r}")
    value = obj[field]
    if type(value) is not int:
        raise ProbeError(
            f"{label}: field {field!r} must be an integer, got {type(value).__name__}"
        )
    if value < min_value:
        raise ProbeError(f"{label}: field {field!r} must be >= {min_value}, got {value}")
    return value


def parse_ndjson_records(text: str, *, label: str) -> list[dict[str, Any]]:
    if not text or not text.strip():
        raise ProbeError(f"{label}: NDJSON log is empty (false zero forbidden)")
    records: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            raise ProbeError(f"{label}: unexpected blank line at line {line_no}")
        try:
            obj = json.loads(raw_line, object_pairs_hook=_no_dup_object_pairs)
        except json.JSONDecodeError as exc:
            raise ProbeError(f"{label}: malformed JSON at line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ProbeError(
                f"{label}: line {line_no} must be a JSON object, got {type(obj).__name__}"
            )
        records.append(obj)
    if not records:
        raise ProbeError(f"{label}: no NDJSON records parsed (false zero forbidden)")
    return records


def _validate_common_record(
    rec: Mapping[str, Any],
    *,
    expected_platform: str,
    label: str,
    line_no: int,
) -> tuple[int, int, str, dict[str, int]]:
    ctx = f"{label} line {line_no}"
    plat = rec.get("platform")
    if plat != expected_platform:
        raise ProbeError(
            f"{ctx}: expected platform {expected_platform!r}, got {plat!r}"
        )
    pid = _require_strict_int(rec, "pid", min_value=1, label=ctx)
    ppid = _require_strict_int(rec, "ppid", min_value=1, label=ctx)
    event = rec.get("event")
    if not isinstance(event, str) or event not in VALID_EVENTS:
        raise ProbeError(f"{ctx}: invalid event {event!r}")
    counters: dict[str, int] = {}
    for counter_name in REQUIRED_COUNTERS:
        counters[counter_name] = _require_strict_int(
            rec, counter_name, min_value=0, label=ctx
        )
    return pid, ppid, event, counters


def validate_storage_profile_log(
    text: str,
    *,
    expected_platform: str,
    expected_parent_pid: int | None = None,
) -> dict[str, Any]:
    if expected_platform not in EXPECTED_POSITIVE_CALLS:
        raise ProbeError(f"unsupported expected_platform {expected_platform!r}")
    records = parse_ndjson_records(text, label="storage_profile mlock log")

    starts: dict[int, int] = {}
    exits: dict[int, int] = {}
    for line_no, rec in enumerate(records, start=1):
        pid, ppid, event, counters = _validate_common_record(
            rec,
            expected_platform=expected_platform,
            label="storage_profile mlock log",
            line_no=line_no,
        )
        if event == "call" or "call" in rec:
            raise ProbeError(
                f"storage_profile mlock log line {line_no}: unexpected memory-locking call "
                f"event={event!r} call={rec.get('call')!r} pid={pid}"
            )
        nonzero = {k: v for k, v in counters.items() if v != 0}
        if nonzero:
            raise ProbeError(
                f"storage_profile mlock log line {line_no}: non-zero memory-locking counter(s) "
                f"{nonzero} on pid={pid} event={event!r}"
            )
        if event == "start":
            if pid in starts:
                raise ProbeError(
                    f"storage_profile mlock log line {line_no}: duplicate start for pid={pid}"
                )
            starts[pid] = ppid
        elif event == "exit":
            if pid not in starts:
                raise ProbeError(
                    f"storage_profile mlock log line {line_no}: exit without prior start for pid={pid}"
                )
            if pid in exits:
                raise ProbeError(
                    f"storage_profile mlock log line {line_no}: duplicate exit for pid={pid}"
                )
            if starts[pid] != ppid:
                raise ProbeError(
                    f"storage_profile mlock log line {line_no}: inconsistent ppid for pid={pid} "
                    f"(start ppid={starts[pid]}, exit ppid={ppid})"
                )
            exits[pid] = ppid

    if len(starts) != EXPECTED_TOTAL_PIDS:
        raise ProbeError(
            f"storage_profile mlock log: expected {EXPECTED_TOTAL_PIDS} distinct started PIDs "
            f"(1 parent + {EXPECTED_CHILD_PIDS} children), got {len(starts)}: {sorted(starts)}"
        )

    roots = sorted(pid for pid, ppid in starts.items() if ppid not in starts)
    if len(roots) != 1:
        raise ProbeError(
            f"storage_profile mlock log: expected exactly 1 root PID, got {roots}"
        )
    root_pid = roots[0]
    if expected_parent_pid is not None and root_pid != expected_parent_pid:
        raise ProbeError(
            f"storage_profile mlock log: root pid mismatch "
            f"(expected {expected_parent_pid}, got {root_pid})"
        )

    child_pids = sorted(pid for pid in starts if pid != root_pid)
    if len(child_pids) != EXPECTED_CHILD_PIDS:
        raise ProbeError(
            f"storage_profile mlock log: expected {EXPECTED_CHILD_PIDS} child PIDs, "
            f"got {len(child_pids)}"
        )
    wrong_parent = {pid: starts[pid] for pid in child_pids if starts[pid] != root_pid}
    if wrong_parent:
        raise ProbeError(
            f"storage_profile mlock log: child PID(s) do not share root ppid={root_pid}: "
            f"{wrong_parent}"
        )

    if root_pid not in exits:
        raise ProbeError(
            f"storage_profile mlock log: root pid={root_pid} is missing clean exit event"
        )
    if len(exits) != EXPECTED_EXIT_PIDS:
        raise ProbeError(
            f"storage_profile mlock log: expected {EXPECTED_EXIT_PIDS} clean exit PIDs "
            f"(1 parent + 5 clean children), got {len(exits)}: {sorted(exits)}"
        )
    crash_only_pids = sorted(pid for pid in child_pids if pid not in exits)
    if len(crash_only_pids) != EXPECTED_CRASH_PIDS:
        raise ProbeError(
            f"storage_profile mlock log: expected {EXPECTED_CRASH_PIDS} SIGKILL child PIDs "
            f"with start only, got {len(crash_only_pids)}: {crash_only_pids}"
        )

    return {
        "platform": expected_platform,
        "total_records": len(records),
        "root_pid": root_pid,
        "child_pids": child_pids,
        "clean_exit_pids": sorted(exits),
        "crash_only_pids": crash_only_pids,
        "call_events": 0,
        "all_counters_zero": True,
    }


def validate_positive_control_log(
    text: str,
    *,
    expected_platform: str,
    expected_pid: int | None = None,
) -> dict[str, Any]:
    if expected_platform not in EXPECTED_POSITIVE_CALLS:
        raise ProbeError(f"unsupported expected_platform {expected_platform!r}")
    expected_map = EXPECTED_POSITIVE_CALLS[expected_platform]
    records = parse_ndjson_records(text, label="positive control mlock log")

    seen_pids: set[int] = set()
    recorded_ppid: int | None = None
    saw_start = False
    exit_counters: dict[str, int] | None = None
    observed_calls: dict[str, int] = {}

    for line_no, rec in enumerate(records, start=1):
        pid, ppid, event, counters = _validate_common_record(
            rec,
            expected_platform=expected_platform,
            label="positive control mlock log",
            line_no=line_no,
        )
        seen_pids.add(pid)
        if len(seen_pids) > 1:
            raise ProbeError(
                f"positive control mlock log: expected single PID, got {sorted(seen_pids)}"
            )
        if recorded_ppid is None:
            recorded_ppid = ppid
        elif ppid != recorded_ppid:
            raise ProbeError(
                f"positive control mlock log line {line_no}: inconsistent ppid "
                f"(expected {recorded_ppid}, got {ppid})"
            )

        if event == "start":
            if saw_start:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: duplicate start event"
                )
            if "call" in rec:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: unexpected call field on start"
                )
            nonzero = {k: v for k, v in counters.items() if v != 0}
            if nonzero:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: non-zero counters on start: {nonzero}"
                )
            saw_start = True
        elif event == "call":
            if not saw_start:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: call event before start"
                )
            if exit_counters is not None:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: call event after exit"
                )
            call_name = rec.get("call")
            if not isinstance(call_name, str) or not call_name:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: missing/invalid call name"
                )
            if call_name not in expected_map:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: unexpected call {call_name!r}"
                )
            observed_calls[call_name] = observed_calls.get(call_name, 0) + 1
            counter_key, _ = expected_map[call_name]
            if counters[counter_key] != observed_calls[call_name]:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: counter {counter_key}="
                    f"{counters[counter_key]} does not match observed {call_name} count "
                    f"{observed_calls[call_name]}"
                )
        elif event == "exit":
            if not saw_start:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: exit event before start"
                )
            if exit_counters is not None:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: duplicate exit event"
                )
            if "call" in rec:
                raise ProbeError(
                    f"positive control mlock log line {line_no}: unexpected call field on exit"
                )
            exit_counters = counters

    only_pid = next(iter(seen_pids))
    if expected_pid is not None and only_pid != expected_pid:
        raise ProbeError(
            f"positive control mlock log: PID mismatch (expected {expected_pid}, got {only_pid})"
        )
    if not saw_start:
        raise ProbeError("positive control mlock log: missing start event")
    if exit_counters is None:
        raise ProbeError("positive control mlock log: missing exit event")

    expected_exit_counters = {name: 0 for name in REQUIRED_COUNTERS}
    for call_name, (counter_key, expected_count) in expected_map.items():
        actual_count = observed_calls.get(call_name, 0)
        if actual_count != expected_count:
            raise ProbeError(
                f"positive control mlock log: expected {expected_count} {call_name!r} call "
                f"event(s), got {actual_count} (false zero forbidden)"
            )
        expected_exit_counters[counter_key] = expected_count

    if exit_counters != expected_exit_counters:
        raise ProbeError(
            f"positive control mlock log: exit counters mismatch "
            f"(expected {expected_exit_counters}, got {exit_counters})"
        )

    return {
        "platform": expected_platform,
        "pid": only_pid,
        "total_records": len(records),
        "call_events": sum(observed_calls.values()),
        "observed_calls": observed_calls,
        "exit_counters": exit_counters,
    }


def verify_cargo_config_omit_memlock(
    repo_root: Path,
    *,
    caller_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    config_path = repo_root / CARGO_CONFIG_REL
    if not config_path.is_file():
        raise ProbeError(f"missing {config_path}")
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ProbeError(f"failed to parse {config_path}: {exc}") from exc

    env_section = data.get("env")
    if not isinstance(env_section, dict):
        raise ProbeError(f"{config_path}: missing [env] table")
    entry = env_section.get("LIBSQLITE3_FLAGS")
    if not isinstance(entry, dict):
        raise ProbeError(
            f"{config_path}: [env].LIBSQLITE3_FLAGS must be a table with value and force = true"
        )
    if entry.get("force") is not True:
        raise ProbeError(
            f"{config_path}: [env].LIBSQLITE3_FLAGS.force must be boolean true"
        )
    raw_value = entry.get("value")
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ProbeError(
            f"{config_path}: [env].LIBSQLITE3_FLAGS.value must be a non-empty string"
        )
    try:
        tokens = shlex.split(raw_value)
    except ValueError as exc:
        raise ProbeError(
            f"{config_path}: invalid shell quoting in LIBSQLITE3_FLAGS: {exc}"
        ) from exc

    if "-DOMIT_MEMLOCK" not in tokens:
        raise ProbeError(
            f"{config_path}: LIBSQLITE3_FLAGS is missing standalone -DOMIT_MEMLOCK token "
            f"(tokens={tokens!r})"
        )
    for idx, tok in enumerate(tokens):
        nxt = tokens[idx + 1] if idx + 1 < len(tokens) else ""
        if tok == "-UOMIT_MEMLOCK" or tok.startswith("-DOMIT_MEMLOCK="):
            raise ProbeError(
                f"{config_path}: conflicting token {tok!r} in LIBSQLITE3_FLAGS"
            )
        if (tok == "-U" and nxt == "OMIT_MEMLOCK") or (
            tok == "-D" and nxt.startswith("OMIT_MEMLOCK=")
        ):
            raise ProbeError(
                f"{config_path}: conflicting flags {tok!r} {nxt!r} in LIBSQLITE3_FLAGS"
            )

    env_map = os.environ if caller_env is None else caller_env
    caller_override = "LIBSQLITE3_FLAGS" in env_map
    return {
        "config_path": str(config_path),
        "tokens": tokens,
        "force": True,
        "caller_env_override_present": caller_override,
    }


def _match_sqlcipher_src_dep(
    dep_entry: str,
    sqlcipher_pkgs: list[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    if dep_entry == "sqlcipher-src":
        if len(sqlcipher_pkgs) == 1:
            return sqlcipher_pkgs[0]
        if len(sqlcipher_pkgs) > 1:
            raise ProbeError("Cargo.lock: ambiguous unversioned sqlcipher-src dependency")
        return None
    if dep_entry.startswith("sqlcipher-src "):
        parts = dep_entry.split(" ", 2)
        if len(parts) < 2:
            return None
        target_ver = parts[1]
        matches = [pkg for pkg in sqlcipher_pkgs if pkg.get("version") == target_ver]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ProbeError(
                f"Cargo.lock: multiple sqlcipher-src packages match version {target_ver!r}"
            )
    return None


def parse_cargo_lock_native_sqlcipher(repo_root: Path) -> dict[str, str]:
    lock_path = repo_root / CARGO_LOCK_REL
    if not lock_path.is_file():
        raise ProbeError(f"missing {lock_path}")
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ProbeError(f"failed to parse {lock_path}: {exc}") from exc

    packages = data.get("package")
    if not isinstance(packages, list):
        raise ProbeError(f"{lock_path}: missing [[package]] array")

    libsqlite_pkgs = [
        pkg
        for pkg in packages
        if isinstance(pkg, dict) and pkg.get("name") == "libsqlite3-sys"
    ]
    if len(libsqlite_pkgs) != 1:
        raise ProbeError(
            f"{lock_path}: expected exactly 1 libsqlite3-sys package, found {len(libsqlite_pkgs)}"
        )
    sqlcipher_pkgs = [
        pkg
        for pkg in packages
        if isinstance(pkg, dict) and pkg.get("name") == "sqlcipher-src"
    ]
    if not sqlcipher_pkgs:
        raise ProbeError(f"{lock_path}: missing sqlcipher-src package")

    deps = libsqlite_pkgs[0].get("dependencies")
    if not isinstance(deps, list):
        raise ProbeError(f"{lock_path}: libsqlite3-sys has no dependencies list")

    matched: list[Mapping[str, Any]] = []
    for dep in deps:
        if not isinstance(dep, str):
            continue
        pkg = _match_sqlcipher_src_dep(dep, sqlcipher_pkgs)
        if pkg is not None:
            matched.append(pkg)

    if len(matched) != 1:
        raise ProbeError(
            f"{lock_path}: expected exactly 1 native sqlcipher-src dependency under "
            f"libsqlite3-sys, found {len(matched)}"
        )

    version = matched[0].get("version")
    if not isinstance(version, str) or not version:
        raise ProbeError(f"{lock_path}: sqlcipher-src entry missing version")
    m = _SQLCIPHER_SRC_VER_RE.search(version)
    if not m:
        raise ProbeError(
            f"{lock_path}: cannot extract sqlcipher/sqlite versions from {version!r}"
        )
    return {
        "libsqlite3_sys_version": str(libsqlite_pkgs[0].get("version", "")),
        "sqlcipher_src_version": version,
        "expected_sqlcipher_version": m.group("sqlcipher"),
        "expected_sqlite_version": m.group("sqlite"),
    }


def parse_cargo_test_json_messages(stdout: str) -> CargoBuildArtifact:
    executables: set[Path] = set()
    libsqlite_scripts: list[tuple[str, str]] = []

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        reason = msg.get("reason")
        if reason == "build-script-executed":
            pkg_id = msg.get("package_id")
            out_dir = msg.get("out_dir")
            if isinstance(pkg_id, str) and "libsqlite3-sys" in pkg_id and isinstance(out_dir, str):
                libsqlite_scripts.append((pkg_id, out_dir))
        elif reason == "compiler-artifact":
            target = msg.get("target") or {}
            profile = msg.get("profile") or {}
            kinds = target.get("kind") or []
            exe = msg.get("executable")
            if (
                isinstance(target, dict)
                and target.get("name") == "storage_profile"
                and isinstance(kinds, list)
                and "test" in kinds
                and isinstance(profile, dict)
                and profile.get("test") is True
                and isinstance(exe, str)
                and exe
            ):
                executables.add(Path(exe).resolve())

    if len(executables) != 1:
        raise ProbeError(
            f"expected exactly 1 storage_profile test executable from cargo JSON, "
            f"found {len(executables)}: {[str(p) for p in sorted(executables)]}"
        )
    if len(libsqlite_scripts) != 1:
        raise ProbeError(
            f"expected exactly 1 libsqlite3-sys build-script-executed record from cargo JSON, "
            f"found {len(libsqlite_scripts)}"
        )

    executable = next(iter(executables))
    pkg_id, out_dir = libsqlite_scripts[0]
    build_dir = Path(out_dir).parent
    return CargoBuildArtifact(
        executable=executable,
        libsqlite3_sys_package_id=pkg_id,
        libsqlite3_sys_out_dir=out_dir,
        libsqlite3_sys_build_dir_exists=build_dir.is_dir(),
        libsqlite3_sys_invoked_timestamp_exists=(build_dir / "invoked.timestamp").is_file(),
    )


def parse_storage_build_info(stdout: str) -> dict[str, Any]:
    candidates = [
        line for line in stdout.splitlines() if STORAGE_BUILD_INFO_PREFIX in line
    ]
    valid_matches = [m for line in candidates if (m := _BUILD_INFO_RE.match(line)) is not None]
    if len(candidates) != 1 or len(valid_matches) != 1:
        raise ProbeError(
            f"expected exactly 1 valid STORAGE_BUILD_INFO line, "
            f"saw {len(candidates)} line(s) and {len(valid_matches)} valid match(es)"
        )
    m = valid_matches[0]
    parsed: dict[str, Any] = m.groupdict()
    try:
        compile_opts = json.loads(parsed["compile_options"])
    except json.JSONDecodeError as exc:
        raise ProbeError(f"failed to parse STORAGE_BUILD_INFO compile_options: {exc}") from exc
    if not isinstance(compile_opts, list) or not all(isinstance(x, str) for x in compile_opts):
        raise ProbeError("STORAGE_BUILD_INFO compile_options must be a JSON list of strings")
    if not compile_opts:
        raise ProbeError("STORAGE_BUILD_INFO compile_options must not be empty")
    parsed["compile_options"] = compile_opts
    return parsed


def validate_storage_build_info(
    info: Mapping[str, Any],
    *,
    expected_sqlcipher_version: str,
    expected_sqlite_version: str,
) -> dict[str, Any]:
    for key, typed_expected in EXPECTED_BUILD_INFO_VALUES.items():
        expected = (
            str(typed_expected).lower()
            if type(typed_expected) is bool
            else str(typed_expected)
        )
        actual = info.get(key)
        if actual != expected:
            raise ProbeError(
                f"STORAGE_BUILD_INFO mismatch for {key}: expected {expected!r}, got {actual!r}"
            )

    sqlcipher_ver = info.get("sqlcipher_version")
    if not isinstance(sqlcipher_ver, str) or not sqlcipher_ver.strip():
        raise ProbeError("STORAGE_BUILD_INFO: empty sqlcipher_version")
    if sqlcipher_ver.split()[0] != expected_sqlcipher_version:
        raise ProbeError(
            f"STORAGE_BUILD_INFO sqlcipher_version mismatch: expected {expected_sqlcipher_version!r} "
            f"from Cargo.lock, got {sqlcipher_ver!r}"
        )

    sqlite_ver = info.get("sqlite_version")
    if sqlite_ver != expected_sqlite_version:
        raise ProbeError(
            f"STORAGE_BUILD_INFO sqlite_version mismatch: expected {expected_sqlite_version!r} "
            f"from Cargo.lock, got {sqlite_ver!r}"
        )

    provider = info.get("cipher_provider")
    if not isinstance(provider, str) or not provider.strip():
        raise ProbeError("STORAGE_BUILD_INFO: empty cipher_provider")

    compile_opts = info.get("compile_options")
    if not isinstance(compile_opts, list) or "HAS_CODEC" not in compile_opts:
        raise ProbeError("STORAGE_BUILD_INFO compile_options is missing HAS_CODEC")

    omit_flag = info.get("omit_memlock_in_compile_options")
    if omit_flag not in ("true", "false"):
        raise ProbeError(
            f"STORAGE_BUILD_INFO omit_memlock_in_compile_options must be true/false, got {omit_flag!r}"
        )

    return {
        "sqlcipher_version": sqlcipher_ver,
        "sqlite_version": sqlite_ver,
        "cipher_provider": provider,
        "omit_memlock_in_compile_options_informational_only": omit_flag == "true",
        **EXPECTED_BUILD_INFO_VALUES,
        "compile_options": compile_opts,
        "compile_options_count": len(compile_opts),
    }


def validate_libtest_summary(stdout: str, *, expected_passed: int = EXPECTED_STORAGE_TESTS) -> dict[str, int]:
    matches = [
        _LIBTEST_SUMMARY_RE.match(line.strip())
        for line in stdout.splitlines()
        if line.strip().startswith("test result:")
    ]
    valid = [m for m in matches if m is not None]
    if len(matches) != 1 or len(valid) != 1:
        raise ProbeError(
            f"expected exactly 1 valid libtest summary line, found {len(matches)}"
        )
    m = valid[0]
    status = m.group("status")
    passed = int(m.group("passed"))
    failed = int(m.group("failed"))
    ignored = int(m.group("ignored"))
    measured = int(m.group("measured"))
    filtered = int(m.group("filtered"))
    if status != "ok" or failed != 0 or ignored != 0 or filtered != 0 or passed != expected_passed:
        raise ProbeError(
            f"storage_profile test summary failed strict gate: status={status!r}, "
            f"passed={passed} (expected {expected_passed}), failed={failed}, "
            f"ignored={ignored}, filtered_out={filtered} (skipped tests are not success)"
        )
    return {
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "measured": measured,
        "filtered_out": filtered,
    }


def build_isolated_probe_env(
    base_env: Mapping[str, str],
    *,
    spec: PlatformSpec,
    probe_lib_path: Path,
    log_path: Path,
    temp_dir: Path,
) -> dict[str, str]:
    env = dict(base_env)
    for key in list(env):
        if key in (
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "GUANXI_MLOCK_LOG",
            "GUANXI_STORAGE_TEST_HELPER",
        ) or key.startswith("GUANXI_ST_ARG_"):
            env.pop(key, None)
    env[spec.inject_env_var] = str(probe_lib_path)
    env["GUANXI_MLOCK_LOG"] = str(log_path)
    env["TMPDIR"] = str(temp_dir)
    env["SQLITE_TMPDIR"] = str(temp_dir)
    return env


def _find_cc_cmd() -> list[str]:
    cc_env = os.environ.get("CC")
    if cc_env:
        parts = shlex.split(cc_env)
        if parts and shutil.which(parts[0]):
            return parts
        raise ProbeError(f"CC={cc_env!r} is not executable")
    for candidate in ("cc", "clang", "gcc"):
        found = shutil.which(candidate)
        if found:
            return [found]
    raise ProbeError("no C compiler found (checked CC, cc, clang, gcc)")


def _run_cargo_build(
    repo_root: Path,
    *,
    clean_libsqlite3_sys: bool,
    timeout_seconds: float,
) -> CargoBuildArtifact:
    if clean_libsqlite3_sys:
        clean_proc = subprocess.run(
            ["cargo", "clean", "-p", "libsqlite3-sys"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if clean_proc.returncode != 0:
            raise ProbeError(
                f"cargo clean -p libsqlite3-sys failed (rc={clean_proc.returncode}): "
                f"{clean_proc.stderr.strip()[-1000:]}"
            )

    proc = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "guanxid",
            "--test",
            "storage_profile",
            "--no-run",
            "--message-format",
            "json",
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0:
        raise ProbeError(
            f"cargo test --no-run failed (rc={proc.returncode}): "
            f"{proc.stderr.strip()[-2000:]}"
        )
    artifact = parse_cargo_test_json_messages(proc.stdout)
    if not artifact.executable.is_file() or not os.access(artifact.executable, os.X_OK):
        raise ProbeError(f"resolved storage_profile executable is not runnable: {artifact.executable}")
    if not artifact.libsqlite3_sys_build_dir_exists:
        raise ProbeError(
            f"missing libsqlite3-sys build dir for out_dir={artifact.libsqlite3_sys_out_dir!r}"
        )
    return artifact


def run_probe(
    repo_root: Path,
    *,
    clean_libsqlite3_sys: bool = False,
    timeout_seconds: float = 180.0,
) -> dict[str, Any]:
    spec = platform_config()
    repo_root = repo_root.resolve()
    probe_source = repo_root / PROBE_SOURCE_REL
    if not probe_source.is_file():
        raise ProbeError(f"missing probe source: {probe_source}")

    config_report = verify_cargo_config_omit_memlock(repo_root)
    lock_report = parse_cargo_lock_native_sqlcipher(repo_root)
    artifact = _run_cargo_build(
        repo_root,
        clean_libsqlite3_sys=clean_libsqlite3_sys,
        timeout_seconds=timeout_seconds,
    )
    cc_cmd = _find_cc_cmd()

    with tempfile.TemporaryDirectory(prefix="gx-mlock-probe-") as tmp_str:
        tmp_dir = Path(tmp_str)
        probe_lib = tmp_dir / spec.lib_filename
        ctrl_src = tmp_dir / "positive_control.c"
        ctrl_bin = tmp_dir / "positive_control"
        ctrl_log = tmp_dir / "positive_control.ndjson"
        ctrl_tmp = tmp_dir / "ctrl_tmp"
        ctrl_tmp.mkdir(mode=0o700)
        storage_log = tmp_dir / "storage_profile.ndjson"
        storage_tmp = tmp_dir / "storage_tmp"
        storage_tmp.mkdir(mode=0o700)

        compile_probe = subprocess.run(
            [*cc_cmd, *spec.compile_flags, "-o", str(probe_lib), str(probe_source), *spec.link_flags],
            cwd=str(tmp_dir),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if compile_probe.returncode != 0:
            raise ProbeError(
                f"failed to compile {probe_source} (rc={compile_probe.returncode}): "
                f"{compile_probe.stderr.strip()[-1500:]}"
            )

        ctrl_src.write_text(POSITIVE_CONTROL_C, encoding="utf-8")
        compile_ctrl = subprocess.run(
            [*cc_cmd, "-O2", "-Wall", "-Wextra", "-o", str(ctrl_bin), str(ctrl_src)],
            cwd=str(tmp_dir),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if compile_ctrl.returncode != 0:
            raise ProbeError(
                f"failed to compile positive control (rc={compile_ctrl.returncode}): "
                f"{compile_ctrl.stderr.strip()[-1500:]}"
            )

        ctrl_env = build_isolated_probe_env(
            os.environ,
            spec=spec,
            probe_lib_path=probe_lib,
            log_path=ctrl_log,
            temp_dir=ctrl_tmp,
        )
        ctrl_proc = subprocess.Popen(
            [str(ctrl_bin)],
            cwd=str(tmp_dir),
            env=ctrl_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ctrl_out, ctrl_err = ctrl_proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            ctrl_proc.kill()
            ctrl_proc.wait()
            raise ProbeError("positive control timed out") from exc
        if ctrl_proc.returncode != 0 or "POSITIVE_CONTROL_DONE" not in ctrl_out:
            raise ProbeError(
                f"positive control failed (rc={ctrl_proc.returncode}): "
                f"stdout={ctrl_out!r} stderr={ctrl_err!r}"
            )
        if not ctrl_log.is_file():
            raise ProbeError("positive control did not emit NDJSON log (false zero forbidden)")
        ctrl_report = validate_positive_control_log(
            ctrl_log.read_text(encoding="utf-8"),
            expected_platform=spec.name,
            expected_pid=ctrl_proc.pid,
        )

        storage_env = build_isolated_probe_env(
            os.environ,
            spec=spec,
            probe_lib_path=probe_lib,
            log_path=storage_log,
            temp_dir=storage_tmp,
        )
        storage_proc = subprocess.Popen(
            [str(artifact.executable), "--test-threads=1", "--nocapture"],
            cwd=str(repo_root),
            env=storage_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            storage_out, storage_err = storage_proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            storage_proc.kill()
            storage_proc.wait()
            raise ProbeError("storage_profile timed out") from exc
        if storage_proc.returncode != 0:
            raise ProbeError(
                f"storage_profile failed (rc={storage_proc.returncode}):\n"
                f"stdout:\n{storage_out[-2000:]}\nstderr:\n{storage_err[-2000:]}"
            )

        libtest_report = validate_libtest_summary(storage_out)
        raw_build_info = parse_storage_build_info(storage_out)
        build_info_report = validate_storage_build_info(
            raw_build_info,
            expected_sqlcipher_version=lock_report["expected_sqlcipher_version"],
            expected_sqlite_version=lock_report["expected_sqlite_version"],
        )
        if not storage_log.is_file():
            raise ProbeError("storage_profile did not emit NDJSON log (false zero forbidden)")
        mlock_report = validate_storage_profile_log(
            storage_log.read_text(encoding="utf-8"),
            expected_platform=spec.name,
            expected_parent_pid=storage_proc.pid,
        )

    return {
        "status": "passed",
        "platform": spec.name,
        "inject_env_var": spec.inject_env_var,
        "repo_root": str(repo_root),
        "cargo_config": config_report,
        "cargo_lock": lock_report,
        "build_artifact": {
            "executable": str(artifact.executable),
            "libsqlite3_sys_package_id": artifact.libsqlite3_sys_package_id,
            "libsqlite3_sys_out_dir": artifact.libsqlite3_sys_out_dir,
            "libsqlite3_sys_build_dir_exists": artifact.libsqlite3_sys_build_dir_exists,
            "libsqlite3_sys_invoked_timestamp_exists": artifact.libsqlite3_sys_invoked_timestamp_exists,
            "build_freshness": (
                "cleaned_libsqlite3_sys"
                if clean_libsqlite3_sys
                else "cargo_cache_reused_unless_invalidated"
            ),
            "note": (
                "PRAGMA compile_options does not prove or disprove -DOMIT_MEMLOCK; "
                "enforcement relies on .cargo/config.toml (force=true, cwd=repo_root) "
                "plus runtime interposer results across all PIDs and positive control. "
                "libsqlite3-sys build_dir existence is checked; invoked.timestamp is informational."
            ),
        },
        "positive_control": ctrl_report,
        "libtest": libtest_report,
        "storage_build_info": build_info_report,
        "storage_mlock_probe": mlock_report,
        "unverified_boundaries": [
            "mmap64 and raw syscalls are not intercepted by bench/storage_mlock_probe.c",
            "Windows runtime, VirtualLock, and .gxlock DACL checks are tracked in #53",
            "SIGKILL does not replace physical power-loss testing",
            "marker absence in DB/WAL/temp/logs does not prove absence across RAM/swap",
        ],
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify SQLCipher -DOMIT_MEMLOCK config, build info, and runtime mlock=0 (#79)."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Path to the Guanxi repository root (default: inferred from script location).",
    )
    parser.add_argument(
        "--clean-libsqlite3-sys",
        action="store_true",
        help="Run `cargo clean -p libsqlite3-sys` from repo root before building.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=180.0,
        help="Per-command timeout in seconds (default: 180).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON report (ASCII-escaped).",
    )
    parser.add_argument(
        "--print-json",
        action="store_true",
        help="Print the structured JSON report to stdout instead of the short summary.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        report = run_probe(
            args.repo_root,
            clean_libsqlite3_sys=args.clean_libsqlite3_sys,
            timeout_seconds=args.timeout_seconds,
        )
    except ProbeError as exc:
        print(f"STORAGE PROBE FAILED: {exc}", file=sys.stderr)
        return 1

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.print_json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        pc = report["positive_control"]
        mp = report["storage_mlock_probe"]
        bi = report["storage_build_info"]
        lt = report["libtest"]
        # Publish only build parameters; working paths and process identifiers
        # belong in the explicit local JSON report.
        evidence = {
            "platform": report["platform"],
            "machine": platform.machine(),
            "LIBSQLITE3_FLAGS": report["cargo_config"]["tokens"],
            "force": report["cargo_config"]["force"],
            "build": bi,
        }
        print("STORAGE BUILD " + json.dumps(evidence, sort_keys=True))
        print(
            "STORAGE PROBE PASSED "
            f"(platform={report['platform']}, "
            f"sqlcipher={bi['sqlcipher_version']!r}, sqlite={bi['sqlite_version']}, "
            f"provider={bi['cipher_provider']}, "
            f"cipher_memory_security={bi['actual_cipher_memory_security']}, "
            f"omit_memlock_in_pragma_informational_only={bi['omit_memlock_in_compile_options_informational_only']}, "
            f"tests={lt['passed']}/7 (ignored={lt['ignored']}, filtered={lt['filtered_out']}), "
            f"pids={len(mp['child_pids']) + 1} (exits={len(mp['clean_exit_pids'])}, crash_only={len(mp['crash_only_pids'])}), "
            f"mlock_calls=0, positive_control_calls={pc['call_events']})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
