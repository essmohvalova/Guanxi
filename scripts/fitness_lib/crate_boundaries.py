"""Crate boundary verification: cargo metadata (--no-deps), Cargo.lock, patch/replace/source, and Rust source includes."""
from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

from .paths import (
    DEFAULT_SYMLINK_BUDGET,
    DirEntriesCache,
    SymlinkCache,
    _resolve_repo_path_strict,
    _resolve_safe_repo_dir,
    _safe_exists_or_symlink,
    _safe_is_dir,
    _safe_is_file,
    _safe_is_symlink,
    _safe_iterdir,
    _safe_rglob,
    record_check,
)

# Core crates must depend only on guanxi-contract, never cross-import each other's internals,
# and guanxi-contract must never depend on any subsystem crate.
ISOLATED_FORBIDDEN: dict[str, set[str]] = {
    "guanxi-contract": {"guanxid", "guanxi-dendrem", "guanxi-orchestrator"},
    "guanxid": {"guanxi-dendrem", "guanxi-orchestrator"},
    "guanxi-dendrem": {"guanxid", "guanxi-orchestrator"},
    "guanxi-orchestrator": {"guanxid", "guanxi-dendrem"},
}

CARGO_METADATA_TIMEOUT_SECONDS = 60

_RUST_INCLUDE_MACRO_NAMES = frozenset({"include", "include_str", "include_bytes"})


def find_cargo() -> str | None:
    cargo = shutil.which("cargo")
    if cargo:
        p = Path(cargo)
        if _safe_is_file(p) and os.access(cargo, os.X_OK):
            return cargo
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    if _safe_is_file(candidate) and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _run_cargo_metadata(cargo: str, manifest: Path, timeout: float) -> tuple[dict | None, str | None]:
    try:
        proc = subprocess.run(
            [cargo, "metadata", "--format-version", "1", "--no-deps", "--manifest-path", str(manifest)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, f"cargo metadata timed out after {timeout}s for {manifest}"
    except OSError as exc:
        return None, f"failed to invoke cargo metadata for {manifest}: {exc}"

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        return None, f"cargo metadata failed for {manifest}: {detail}"

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"Failed to parse cargo metadata JSON for {manifest}: {exc}"
    if not isinstance(data, dict):
        return None, f"Unexpected cargo metadata root type for {manifest}: {type(data).__name__}"
    return data, None


def _validate_manifest_contained(
    root_resolved: Path,
    root: Path,
    manifest_path: Path,
    errors: list[str],
    *,
    label: str,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> Path | None:
    """Ensure a Cargo.toml manifest is a regular non-symlink file strictly inside `root_resolved`."""
    try:
        if manifest_path.is_absolute():
            if manifest_path.is_relative_to(root_resolved):
                rel = manifest_path.relative_to(root_resolved).as_posix()
            elif manifest_path.is_relative_to(root):
                rel = manifest_path.relative_to(root).as_posix()
            else:
                # Try resolving only if lexical path is under root via symlink? Refuse directly.
                errors.append(f"{label} escapes repository root: {manifest_path}")
                return None
        else:
            rel = manifest_path.as_posix()
    except ValueError:
        errors.append(f"{label} escapes repository root: {manifest_path}")
        return None

    resolved, err_kind = _resolve_repo_path_strict(
        root_resolved,
        root,
        root_resolved,
        rel,
        require_dir=False,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if err_kind == "symlink_budget":
        errors.append(f"Symlink expansion budget exceeded while checking {label}: {rel}")
        return None
    if err_kind == "escape":
        errors.append(f"{label} escapes repository root: {rel}")
        return None
    if resolved is None or not _safe_is_file(resolved):
        errors.append(f"Missing or invalid {label}: {rel}")
        return None

    cur = root_resolved
    for part in Path(rel).parts:
        cur = cur / part
        is_sym = _safe_is_symlink(cur)
        if is_sym is None:
            errors.append(f"Unreadable {label}: {rel}")
            return None
        if is_sym:
            errors.append(f"Forbidden symlinked {label}: {rel}")
            return None
    return resolved


def _read_toml_safe(
    root_resolved: Path,
    root: Path,
    toml_path: Path,
    errors: list[str],
    *,
    label: str,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> dict | None:
    resolved = _validate_manifest_contained(
        root_resolved,
        root,
        toml_path,
        errors,
        label=label,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if resolved is None:
        return None
    try:
        raw = resolved.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"Failed to parse {label} ({toml_path}): {exc}")
        return None
    if not isinstance(data, dict):
        errors.append(f"Unexpected TOML root in {label}: {toml_path}")
        return None
    return data


def _extract_manifest_deps(data: dict) -> list[tuple[str, str, dict]]:
    """Return `(dep_key, target_pkg_name, spec_dict)` across normal/dev/build/target dependency tables."""
    deps: list[tuple[str, str, dict]] = []

    def _collect(tbl: object) -> None:
        if not isinstance(tbl, dict):
            return
        for key, raw_spec in tbl.items():
            if isinstance(raw_spec, dict):
                target_name = raw_spec.get("package") if isinstance(raw_spec.get("package"), str) else key
                deps.append((key, target_name, raw_spec))
            elif isinstance(raw_spec, str):
                deps.append((key, key, {"version": raw_spec}))

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        _collect(data.get(section))
    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg_tbl in targets.values():
            if isinstance(cfg_tbl, dict):
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    _collect(cfg_tbl.get(section))
    return deps


def _normalize_repo_manifest_key(root_resolved: Path, root: Path, manifest_path: Path) -> Path:
    norm = Path(os.path.normpath(str(manifest_path)))
    if norm.is_relative_to(root_resolved):
        return norm
    if norm.is_relative_to(root):
        return root_resolved / norm.relative_to(root)
    return norm


def _resolve_relative_manifest(base_dir: Path, raw_rel_path: str) -> Path:
    p = Path(raw_rel_path)
    if p.is_absolute():
        return p / "Cargo.toml"
    # Use os.path.normpath rather than Path.resolve() so symlink escapes remain detectable.
    return Path(os.path.normpath(str(base_dir / p / "Cargo.toml")))


def _check_cargo_lock(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    patch_redirect_nodes: dict[str, set[tuple[str, str, str]]],
    patch_edges: dict[tuple[str, str, str], set[tuple[str, str, str]]],
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> None:
    lock_path = root / "Cargo.lock"
    exists_or_sym = _safe_exists_or_symlink(lock_path)
    if exists_or_sym is None:
        errors.append("Unreadable Cargo.lock")
        return
    if not exists_or_sym:
        return

    lock_data = _read_toml_safe(
        root_resolved,
        root,
        lock_path,
        errors,
        label="Cargo.lock",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if lock_data is None:
        return

    raw_packages = lock_data.get("package", [])
    if not isinstance(raw_packages, list):
        errors.append("Invalid Cargo.lock: 'package' must be an array of tables")
        return

    NodeKey = tuple[str, str, str]
    nodes: dict[NodeKey, list[str]] = {}
    by_name: dict[str, list[NodeKey]] = {}
    by_name_ver: dict[tuple[str, str], list[NodeKey]] = {}

    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        source = pkg.get("source") if isinstance(pkg.get("source"), str) else ""
        key: NodeKey = (name, version, source)
        deps_raw = pkg.get("dependencies", [])
        deps = [d for d in deps_raw if isinstance(d, str)] if isinstance(deps_raw, list) else []
        nodes[key] = deps
        by_name.setdefault(name, []).append(key)
        by_name_ver.setdefault((name, version), []).append(key)

    def _resolve_dep_spec(dep_spec: str) -> list[NodeKey]:
        parts = dep_spec.split()
        if not parts:
            return []
        dep_name = parts[0]
        if len(parts) == 1:
            return by_name.get(dep_name, [])
        dep_ver = parts[1]
        if len(parts) >= 3:
            src_tok = parts[2].strip("()")
            exact = (dep_name, dep_ver, src_tok)
            if exact in nodes:
                return [exact]
        return by_name_ver.get((dep_name, dep_ver), by_name.get(dep_name, []))

    adj: dict[NodeKey, set[NodeKey]] = {k: set() for k in nodes}
    for k, targets in patch_edges.items():
        adj.setdefault(k, set()).update(targets)

    for key, deps in nodes.items():
        for dep_spec in deps:
            dep_name = dep_spec.split()[0] if dep_spec.split() else ""
            for target_key in _resolve_dep_spec(dep_spec):
                adj[key].add(target_key)
                if dep_name in patch_redirect_nodes:
                    adj[key].update(patch_redirect_nodes[dep_name])
                if target_key[0] in patch_redirect_nodes:
                    adj[key].update(patch_redirect_nodes[target_key[0]])
            if dep_name in patch_redirect_nodes:
                adj[key].update(patch_redirect_nodes[dep_name])

    reported: set[tuple[str, str]] = set()
    for start_key in sorted(nodes):
        crate = start_key[0]
        forbidden = ISOLATED_FORBIDDEN.get(crate)
        if not forbidden:
            continue
        queue: deque[list[NodeKey]] = deque([[start_key]])
        visited: set[NodeKey] = {start_key}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            for nxt in sorted(adj.get(curr, ())):
                nxt_name = nxt[0]
                if nxt_name in forbidden and (crate, nxt_name) not in reported:
                    chain = " -> ".join(f"{k[0]}@{k[1]}" for k in path + [nxt])
                    errors.append(
                        f"Boundary violation in Cargo.lock: crate '{crate}' reaches forbidden crate '{nxt_name}' via {chain}"
                    )
                    reported.add((crate, nxt_name))
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])


def _inspect_patch_and_source_configs(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> tuple[dict[str, set[tuple[str, str, str]]], dict[tuple[str, str, str], set[tuple[str, str, str]]]]:
    """Inspect root Cargo.toml, .cargo/config.toml, and .cargo/config for [patch.*], [replace],
    and [source.*.replace-with]. Returns `(patch_redirect_nodes, patch_edges)`."""
    NodeKey = tuple[str, str, str]
    patch_redirect_nodes: dict[str, set[NodeKey]] = {}
    patch_edges: dict[NodeKey, set[NodeKey]] = {}
    visited_patch_manifests: dict[Path, NodeKey] = {}

    def _walk_local_manifest(manifest_path: Path, source_label: str) -> NodeKey | None:
        norm = Path(os.path.normpath(str(manifest_path)))
        if norm in visited_patch_manifests:
            return visited_patch_manifests[norm]
        data = _read_toml_safe(
            root_resolved,
            root,
            norm,
            errors,
            label=source_label,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if data is None:
            return None
        pkg_tbl = data.get("package")
        pkg_name = pkg_tbl.get("name") if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("name"), str) else norm.parent.name
        pkg_ver = pkg_tbl.get("version") if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("version"), str) else "0.0.0"
        node_key: NodeKey = (pkg_name, pkg_ver, f"path+{norm}")
        visited_patch_manifests[norm] = node_key
        patch_edges.setdefault(node_key, set())

        manifest_dir = norm.parent
        for _dep_key, target_name, spec in _extract_manifest_deps(data):
            dep_path = spec.get("path")
            if isinstance(dep_path, str):
                child_manifest = _resolve_relative_manifest(manifest_dir, dep_path)
                child_key = _walk_local_manifest(child_manifest, f"patched local dependency ({dep_path})")
                if child_key is not None:
                    patch_edges[node_key].add(child_key)
                else:
                    patch_edges[node_key].add((target_name, "*", f"path+{child_manifest}"))
            else:
                patch_edges[node_key].add((target_name, "*", ""))
        return node_key

    def _process_patch_entry(
        section_label: str,
        entry_key: str,
        raw_spec: object,
        base_dir: Path,
        *,
        is_replace: bool = False,
    ) -> None:
        raw_name = entry_key.split(":", 1)[0] if is_replace else entry_key
        target_pkg = raw_name
        if isinstance(raw_spec, dict) and isinstance(raw_spec.get("package"), str):
            target_pkg = raw_spec["package"]

        if raw_name in ISOLATED_FORBIDDEN or target_pkg in ISOLATED_FORBIDDEN:
            errors.append(
                f"Boundary violation: forbidden {section_label} override for isolated crate '{entry_key}' -> '{target_pkg}'"
            )

        if not isinstance(raw_spec, dict):
            errors.append(f"Invalid {section_label} entry '{entry_key}': expected inline table")
            return

        rel_path = raw_spec.get("path")
        if isinstance(rel_path, str):
            manifest_path = _resolve_relative_manifest(base_dir, rel_path)
            node_key = _walk_local_manifest(manifest_path, f"{section_label} manifest '{entry_key}'")
            if node_key is None:
                return
            for alias in {raw_name, target_pkg, node_key[0]}:
                patch_redirect_nodes.setdefault(alias, set()).add(node_key)
            # Also directly check whether the patched crate is itself a forbidden crate target.
            if node_key[0] in ISOLATED_FORBIDDEN:
                errors.append(
                    f"Boundary violation: {section_label} entry '{entry_key}' redirects to isolated crate '{node_key[0]}'"
                )

    config_candidates: list[tuple[Path, str, Path]] = [
        (root / "Cargo.toml", "workspace Cargo.toml", root_resolved),
    ]
    cargo_dir = root / ".cargo"
    cargo_dir_exists = _safe_exists_or_symlink(cargo_dir)
    if cargo_dir_exists is None:
        errors.append("Unreadable .cargo directory")
    elif cargo_dir_exists:
        safe_cargo_dir = _resolve_safe_repo_dir(
            root_resolved,
            root,
            ".cargo",
            errors,
            "Missing .cargo/",
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if safe_cargo_dir is not None:
            is_sym = _safe_is_symlink(cargo_dir)
            if is_sym:
                errors.append("Forbidden symlinked directory: .cargo")
            else:
                for cfg_name in ("config.toml", "config"):
                    cfg_path = cargo_dir / cfg_name
                    cfg_exists = _safe_exists_or_symlink(cfg_path)
                    if cfg_exists is None:
                        errors.append(f"Unreadable .cargo/{cfg_name}")
                    elif cfg_exists:
                        # Cargo resolves relative paths in .cargo/config*.toml [patch] against project root.
                        config_candidates.append((cfg_path, f".cargo/{cfg_name}", root_resolved))

    for toml_path, label, base_dir in config_candidates:
        data = _read_toml_safe(
            root_resolved,
            root,
            toml_path,
            errors,
            label=label,
            symlink_cache=symlink_cache,
            symlink_budget=symlink_budget,
            dir_entries_cache=dir_entries_cache,
        )
        if data is None:
            continue

        patch_tbl = data.get("patch")
        if patch_tbl is not None:
            if not isinstance(patch_tbl, dict):
                errors.append(f"Invalid [patch] section in {label}")
            else:
                for registry_name, entries in patch_tbl.items():
                    if not isinstance(entries, dict):
                        errors.append(f"Invalid [patch.{registry_name}] section in {label}")
                        continue
                    for entry_key, spec in entries.items():
                        _process_patch_entry(f"[patch.{registry_name}] in {label}", entry_key, spec, base_dir)

        replace_tbl = data.get("replace")
        if replace_tbl is not None:
            if not isinstance(replace_tbl, dict):
                errors.append(f"Invalid [replace] section in {label}")
            else:
                for entry_key, spec in replace_tbl.items():
                    _process_patch_entry(f"[replace] in {label}", entry_key, spec, base_dir, is_replace=True)

        source_tbl = data.get("source")
        if source_tbl is not None:
            if not isinstance(source_tbl, dict):
                errors.append(f"Invalid [source] section in {label}")
            else:
                for src_name, src_spec in source_tbl.items():
                    if not isinstance(src_spec, dict):
                        continue
                    if "replace-with" in src_spec:
                        errors.append(
                            f"Boundary violation: forbidden [source.{src_name}.replace-with] in {label} (source replacement bypasses manifest verification)"
                        )
                    src_dir = src_spec.get("directory")
                    if isinstance(src_dir, str):
                        dir_candidate = Path(os.path.normpath(str(base_dir / src_dir)))
                        rel_try: str | None
                        try:
                            if dir_candidate.is_relative_to(root_resolved):
                                rel_try = dir_candidate.relative_to(root_resolved).as_posix()
                            else:
                                rel_try = None
                        except ValueError:
                            rel_try = None
                        if rel_try is None:
                            errors.append(
                                f"Boundary violation: [source.{src_name}].directory escapes repository root in {label}: {src_dir}"
                            )
                        else:
                            resolved_dir, err_kind = _resolve_repo_path_strict(
                                root_resolved,
                                root,
                                root_resolved,
                                rel_try,
                                require_dir=True,
                                symlink_cache=symlink_cache,
                                symlink_budget=symlink_budget,
                                dir_entries_cache=dir_entries_cache,
                            )
                            if err_kind is not None or resolved_dir is None:
                                errors.append(
                                    f"Invalid [source.{src_name}].directory in {label}: {src_dir}"
                                )

    return patch_redirect_nodes, patch_edges


def _parse_rust_normal_string(src: str, quote_pos: int) -> tuple[str | None, int]:
    """Parse a Rust normal/byte string literal starting at `quote_pos` (`"`)."""
    n = len(src)
    i = quote_pos + 1
    out: list[str] = []
    while i < n:
        ch = src[i]
        if ch == "\\":
            if i + 1 >= n:
                return None, n
            nxt = src[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt in ("\\", '"', "'"):
                out.append(nxt)
            elif nxt == "\n":
                i += 2
                while i < n and src[i] in (" ", "\t"):
                    i += 1
                continue
            else:
                out.append(nxt)
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    return None, n


def _parse_rust_raw_string(src: str, pos: int) -> tuple[str | None, int]:
    """Parse `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#` starting at the `r`."""
    n = len(src)
    i = pos + 1
    hashes = 0
    while i < n and src[i] == "#":
        hashes += 1
        i += 1
    if i >= n or src[i] != '"':
        return None, pos + 1
    closing = '"' + ("#" * hashes)
    end_idx = src.find(closing, i + 1)
    if end_idx == -1:
        return None, n
    return src[i + 1 : end_idx], end_idx + len(closing)


def _tokenize_rust_directives(src: str) -> list[tuple[str, str]]:
    """Lex Rust source skipping comments and string/char literals, extracting `(kind, literal_path)`
    for `#[path = "..."]`, `#![path = "..."]`, `include!("...")`, `include_str!("...")`, and
    `include_bytes!("...")`."""
    n = len(src)
    i = 0
    findings: list[tuple[str, str]] = []

    def _skip_ws_and_comments(idx: int) -> int:
        while idx < n:
            ch = src[idx]
            if ch in (" ", "\t", "\r", "\n"):
                idx += 1
            elif ch == "/" and idx + 1 < n and src[idx + 1] == "/":
                nl = src.find("\n", idx + 2)
                idx = n if nl == -1 else nl + 1
            elif ch == "/" and idx + 1 < n and src[idx + 1] == "*":
                depth = 1
                idx += 2
                while idx < n and depth > 0:
                    if src[idx] == "/" and idx + 1 < n and src[idx + 1] == "*":
                        depth += 1
                        idx += 2
                    elif src[idx] == "*" and idx + 1 < n and src[idx + 1] == "/":
                        depth -= 1
                        idx += 2
                    else:
                        idx += 1
            else:
                break
        return idx

    def _read_string_literal(idx: int) -> tuple[str | None, int]:
        if idx >= n:
            return None, idx
        if src[idx] == '"':
            return _parse_rust_normal_string(src, idx)
        if src[idx] == "r" and idx + 1 < n and src[idx + 1] in ('"', "#"):
            return _parse_rust_raw_string(src, idx)
        if src[idx] in ("b", "c") and idx + 1 < n:
            if src[idx + 1] == '"':
                return _parse_rust_normal_string(src, idx + 1)
            if src[idx + 1] == "r" and idx + 2 < n and src[idx + 2] in ('"', "#"):
                return _parse_rust_raw_string(src, idx + 1)
        return None, idx

    while i < n:
        ch = src[i]
        # Line comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Nested block comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        # Attribute `#[path = "..."]` / `#![path = "..."]`.
        if ch == "#":
            j = i + 1
            if j < n and src[j] == "!":
                j += 1
            j = _skip_ws_and_comments(j)
            if j < n and src[j] == "[":
                j = _skip_ws_and_comments(j + 1)
                if src.startswith("path", j) and (
                    j + 4 >= n or not (src[j + 4].isalnum() or src[j + 4] == "_")
                ):
                    j = _skip_ws_and_comments(j + 4)
                    if j < n and src[j] == "=":
                        j = _skip_ws_and_comments(j + 1)
                        lit, next_j = _read_string_literal(j)
                        if lit is not None:
                            findings.append(("#[path]", lit))
                            i = next_j
                            continue
            i += 1
            continue
        # String literals (normal, byte, C, raw).
        if ch == '"':
            _, i = _parse_rust_normal_string(src, i)
            continue
        if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
            _, i = _parse_rust_normal_string(src, i + 1)
            continue
        if ch in ("b", "c") and i + 2 < n and src[i + 1] == "r" and src[i + 2] in ('"', "#"):
            _, i = _parse_rust_raw_string(src, i + 1)
            continue
        if ch == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            _, i = _parse_rust_raw_string(src, i)
            continue
        # Char literal vs lifetime: `'x'`, `'\''`, `'\\'` vs `'a`.
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                end_q = src.find("'", i + 3)
                if end_q != -1 and end_q - i <= 12:
                    i = end_q + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'":
                i += 3
                continue
            i += 1
            continue
        # Identifiers: check `include!` / `include_str!` / `include_bytes!`.
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            ident = src[start:i]
            if ident in _RUST_INCLUDE_MACRO_NAMES:
                # Ignore method/path calls preceded by `.` or `::`? Only `.` (e.g. s.include! invalid anyway).
                j = _skip_ws_and_comments(i)
                if j < n and src[j] == "!":
                    j = _skip_ws_and_comments(j + 1)
                    if j < n and src[j] in ("(", "[", "{"):
                        j = _skip_ws_and_comments(j + 1)
                        lit, next_j = _read_string_literal(j)
                        if lit is not None:
                            findings.append((f"{ident}!", lit))
                            i = next_j
                            continue
            continue
        i += 1

    return findings


def _check_rust_source_includes(
    root: Path,
    root_resolved: Path,
    errors: list[str],
    *,
    symlink_cache: SymlinkCache,
    symlink_budget: list[int],
    dir_entries_cache: DirEntriesCache,
) -> None:
    crates_dir = _resolve_safe_repo_dir(
        root_resolved,
        root,
        "crates",
        errors,
        "Missing crates/ directory",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if crates_dir is None or symlink_budget[0] < 0:
        return

    crate_entries = _safe_iterdir(crates_dir, errors, "crates/")
    if crate_entries is None:
        return

    crate_dirs: list[Path] = []
    for entry in crate_entries:
        rel_entry = entry.relative_to(root).as_posix()
        is_sym = _safe_is_symlink(entry)
        if is_sym:
            errors.append(f"Forbidden symlinked crate directory: {rel_entry}")
            continue
        if _safe_is_dir(entry):
            crate_dirs.append(entry)

    source_subdirs = ("src", "tests", "benches", "examples")
    for crate_dir in crate_dirs:
        crate_name = crate_dir.name
        crate_resolved = crate_dir.resolve()
        rs_files: list[Path] = []
        build_rs = crate_dir / "build.rs"
        build_exists = _safe_exists_or_symlink(build_rs)
        if build_exists is None:
            errors.append(f"Unreadable build script: crates/{crate_name}/build.rs")
        elif build_exists:
            rs_files.append(build_rs)

        for sub in source_subdirs:
            sub_dir = crate_dir / sub
            sub_exists = _safe_exists_or_symlink(sub_dir)
            if sub_exists is None:
                errors.append(f"Unreadable directory: crates/{crate_name}/{sub}")
                continue
            if not sub_exists:
                continue
            if _safe_is_symlink(sub_dir):
                errors.append(f"Forbidden symlinked source directory: crates/{crate_name}/{sub}")
                continue
            found = _safe_rglob(sub_dir, "*.rs", errors, f"crates/{crate_name}/{sub}/")
            if found is not None:
                rs_files.extend(found)

        for rs_path in sorted(rs_files):
            rel_rs = rs_path.relative_to(root).as_posix()
            resolved_rs = _validate_manifest_contained(
                root_resolved,
                root,
                rs_path,
                errors,
                label="Rust source file",
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if resolved_rs is None:
                continue
            try:
                src = resolved_rs.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"Failed to read Rust source file {rel_rs}: {exc}")
                continue

            parent_resolved = resolved_rs.parent
            for kind, raw_target in _tokenize_rust_directives(src):
                if "\x00" in raw_target or Path(raw_target).is_absolute():
                    errors.append(
                        f"Boundary violation: absolute or invalid path in {kind} in {rel_rs}: '{raw_target}'"
                    )
                    continue
                target_posix = raw_target.replace("\\", "/")
                resolved_target, err_kind = _resolve_repo_path_strict(
                    root_resolved,
                    root,
                    parent_resolved,
                    target_posix,
                    require_dir=False,
                    symlink_cache=symlink_cache,
                    symlink_budget=symlink_budget,
                    dir_entries_cache=dir_entries_cache,
                )
                if err_kind == "symlink_budget":
                    errors.append(f"Symlink expansion budget exceeded while checking {rel_rs}")
                    return
                if err_kind == "escape":
                    errors.append(
                        f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                    )
                    continue
                if resolved_target is None:
                    # Only flag unresolvable path if it lexically points outside owning crate dir or repo.
                    norm_target = Path(os.path.normpath(str(parent_resolved / target_posix)))
                    if not norm_target.is_relative_to(root_resolved):
                        errors.append(
                            f"Boundary violation: {kind} escapes repository root in {rel_rs}: '{raw_target}'"
                        )
                    elif norm_target.is_relative_to(root_resolved / "crates") and not norm_target.is_relative_to(
                        crate_resolved
                    ):
                        errors.append(
                            f"Boundary violation: {kind} crosses into another crate in {rel_rs}: '{raw_target}'"
                        )
                    continue

                crates_resolved = root_resolved / "crates"
                if resolved_target.is_relative_to(crates_resolved) and not resolved_target.is_relative_to(
                    crate_resolved
                ):
                    errors.append(
                        f"Boundary violation: {kind} in {rel_rs} accesses another crate: '{raw_target}'"
                    )


def check_crate_boundaries(
    root: Path,
    errors: list[str],
    cargo_bin: str | None = None,
    *,
    timeout: float = CARGO_METADATA_TIMEOUT_SECONDS,
    symlink_cache: SymlinkCache | None = None,
    symlink_budget: list[int] | None = None,
    dir_entries_cache: DirEntriesCache | None = None,
) -> None:
    """Verify crate isolation via `cargo metadata --no-deps`, Cargo.lock, patch/replace/source, and Rust source includes."""
    root_resolved = root.resolve()
    if symlink_cache is None:
        symlink_cache = {}
    if symlink_budget is None:
        symlink_budget = [DEFAULT_SYMLINK_BUDGET]
    if dir_entries_cache is None:
        dir_entries_cache = {}

    manifest = root / "Cargo.toml"
    exists_or_sym = _safe_exists_or_symlink(manifest)
    record_check(errors, bool(exists_or_sym), "Missing workspace Cargo.toml")
    if not exists_or_sym:
        return

    safe_root_manifest = _validate_manifest_contained(
        root_resolved,
        root,
        manifest,
        errors,
        label="workspace Cargo.toml",
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    if safe_root_manifest is None:
        return

    patch_redirect_nodes, patch_edges = _inspect_patch_and_source_configs(
        root,
        root_resolved,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    _check_cargo_lock(
        root,
        root_resolved,
        errors,
        patch_redirect_nodes=patch_redirect_nodes,
        patch_edges=patch_edges,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )
    _check_rust_source_includes(
        root,
        root_resolved,
        errors,
        symlink_cache=symlink_cache,
        symlink_budget=symlink_budget,
        dir_entries_cache=dir_entries_cache,
    )

    cargo = cargo_bin if cargo_bin is not None else find_cargo()
    if not cargo:
        errors.append(
            "Cannot verify crate boundaries: 'cargo' executable was not found on PATH or ~/.cargo/bin."
        )
        return

    metadata, meta_err = _run_cargo_metadata(cargo, safe_root_manifest, timeout)
    if meta_err is not None or metadata is None:
        errors.append(meta_err or "cargo metadata failed")
        return

    # Key nodes by `(name, version, manifest_path)` so two local non-workspace path crates
    # sharing the same name with different versions never overwrite each other.
    NodeKey = tuple[str, str, str]
    nodes: dict[NodeKey, dict] = {}
    nodes_by_name: dict[str, list[NodeKey]] = {}
    nodes_by_manifest: dict[Path, list[NodeKey]] = {}
    pending_paths: deque[Path] = deque()
    seen_manifests: set[Path] = {safe_root_manifest}

    def _register_pkg(pkg: dict, expected_manifest: Path | None = None) -> NodeKey | None:
        if not isinstance(pkg, dict):
            return None
        name = pkg.get("name")
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else "0.0.0"
        if not isinstance(name, str):
            return None
        raw_mp = pkg.get("manifest_path")
        if isinstance(raw_mp, str) and raw_mp:
            mp = Path(os.path.normpath(raw_mp))
            safe_mp = _validate_manifest_contained(
                root_resolved,
                root,
                mp,
                errors,
                label=f"package manifest for '{name}'",
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if safe_mp is None:
                return None
        elif expected_manifest is not None:
            safe_mp = expected_manifest
        else:
            return None

        key: NodeKey = (name, version, str(safe_mp))
        if key not in nodes:
            nodes[key] = pkg
            nodes_by_name.setdefault(name, []).append(key)
            nodes_by_manifest.setdefault(safe_mp, []).append(key)
        return key

    for pkg in metadata.get("packages", []):
        _register_pkg(pkg)

    def _enqueue_dep_paths(pkg: dict) -> None:
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, dict):
                continue
            dep_path = dep.get("path")
            if not dep_path:
                continue
            dep_manifest = _normalize_repo_manifest_key(root_resolved, root, Path(dep_path) / "Cargo.toml")
            if dep_manifest in seen_manifests:
                continue
            seen_manifests.add(dep_manifest)
            safe_dep_manifest = _validate_manifest_contained(
                root_resolved,
                root,
                dep_manifest,
                errors,
                label=f"local path dependency manifest for '{dep.get('name', '?')}'",
                symlink_cache=symlink_cache,
                symlink_budget=symlink_budget,
                dir_entries_cache=dir_entries_cache,
            )
            if safe_dep_manifest is None:
                continue
            if safe_dep_manifest not in nodes_by_manifest:
                pending_paths.append(safe_dep_manifest)

    for pkg in list(nodes.values()):
        _enqueue_dep_paths(pkg)

    while pending_paths:
        dep_manifest = pending_paths.popleft()
        sub_meta, sub_err = _run_cargo_metadata(cargo, dep_manifest, timeout)
        if sub_err is not None or sub_meta is None:
            errors.append(sub_err or f"cargo metadata failed for {dep_manifest}")
            continue
        for sub_pkg in sub_meta.get("packages", []):
            key = _register_pkg(sub_pkg, expected_manifest=dep_manifest)
            if key is not None:
                _enqueue_dep_paths(nodes[key])

    for crate in sorted(ISOLATED_FORBIDDEN):
        record_check(errors, crate in nodes_by_name, f"Missing expected workspace crate in cargo metadata: '{crate}'")

    # Build adjacency graph over NodeKey including patch/replace redirects.
    all_nodes: dict[NodeKey, None] = {k: None for k in nodes}
    adj: dict[NodeKey, set[NodeKey]] = {k: set() for k in nodes}
    for pk, targets in patch_edges.items():
        all_nodes.setdefault(pk, None)
        adj.setdefault(pk, set()).update(targets)
        for t in targets:
            all_nodes.setdefault(t, None)

    direct_violations: set[tuple[str, str]] = set()
    for node_key, pkg in nodes.items():
        crate_name = node_key[0]
        forbidden = ISOLATED_FORBIDDEN.get(crate_name, set())
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, dict):
                continue
            dep_name = dep.get("name", "")
            alias = dep.get("rename")
            kind = dep.get("kind") or "normal"
            if dep_name in forbidden:
                alias_note = f" (aliased as '{alias}')" if alias else ""
                errors.append(
                    f"Boundary violation: crate '{crate_name}' depends on forbidden crate '{dep_name}'{alias_note} [{kind}]"
                )
                direct_violations.add((crate_name, dep_name))

            dep_path = dep.get("path")
            if dep_path:
                dep_manifest = _normalize_repo_manifest_key(root_resolved, root, Path(dep_path) / "Cargo.toml")
                matched = [k for k in nodes_by_manifest.get(dep_manifest, []) if k[0] == dep_name]
                if matched:
                    adj[node_key].update(matched)
                else:
                    adj[node_key].update(nodes_by_name.get(dep_name, []))
            else:
                adj[node_key].update(nodes_by_name.get(dep_name, []))

            for lookup in (dep_name, alias):
                if isinstance(lookup, str) and lookup in patch_redirect_nodes:
                    adj[node_key].update(patch_redirect_nodes[lookup])

    for crate, forbidden in sorted(ISOLATED_FORBIDDEN.items()):
        for start_key in nodes_by_name.get(crate, []):
            queue: deque[list[NodeKey]] = deque([[start_key]])
            visited: set[NodeKey] = {start_key}
            while queue:
                path = queue.popleft()
                curr = path[-1]
                for nxt in sorted(adj.get(curr, ())):
                    nxt_name = nxt[0]
                    if nxt_name in forbidden and (crate, nxt_name) not in direct_violations and len(path) >= 2:
                        chain = " -> ".join(f"{k[0]}@{k[1]}" for k in path + [nxt])
                        errors.append(
                            f"Boundary violation: crate '{crate}' transitively depends on forbidden crate '{nxt_name}' via {chain}"
                        )
                        direct_violations.add((crate, nxt_name))
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(path + [nxt])
