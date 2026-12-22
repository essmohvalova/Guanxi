#!/usr/bin/env python3
"""Enforce Guanxi PR policy: Draft start, assignee, labels, size/critical paths, and partner review."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable

TYPE_LABELS = {
    "type:feature",
    "type:bug",
    "type:docs",
    "type:planning",
    "type:research",
    "type:chore",
}
AREA_LABELS = {
    "area:orchestration",
    "area:runtime",
    "area:contract",
    "area:repo",
}
TEAM_PARTNER = {
    "mattoyuzuru": "essmohvalova",
    "essmohvalova": "MattoYuzuru",
}
TEAM_MEMBERS_CANONICAL: tuple[str, ...] = ("MattoYuzuru", "essmohvalova")
PR_SIZE_THRESHOLD = 400
EXCLUDED_SIZE_PREFIXES = (
    "packages/contract-ts/",
    "fixtures/golden/",
    "fixtures/schema/",
)
EXCLUDED_SIZE_FILES = {
    "Cargo.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "package-lock.json",
}
CRITICAL_PATH_PREFIXES = (
    "crates/guanxi-contract/",
    "policy/",
    "vault/",
    ".github/",
    "docs/adrs/",
    "scripts/fitness_lib/",
    ".cargo/",
)
CRITICAL_PATH_FILES = frozenset(
    {
        "scripts/arch_fitness.py",
        "Cargo.toml",
    }
)
_CRITICAL_PATH_PREFIXES_LOWER = tuple(p.lower() for p in CRITICAL_PATH_PREFIXES)
_CRITICAL_PATH_FILES_LOWER = frozenset(p.lower() for p in CRITICAL_PATH_FILES)
DECISIVE_REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}
BLOCKING_CHECK_CONCLUSIONS = frozenset(
    {
        "failure",
        "timed_out",
        "cancelled",
        "action_required",
        "startup_failure",
    }
)
SUPERSESSION_CONCLUSIONS = BLOCKING_CHECK_CONCLUSIONS | frozenset({"success"})
_BLOCKING_CONCLUSION_PRIORITY = {
    "failure": 0,
    "startup_failure": 1,
    "timed_out": 2,
    "action_required": 3,
    "cancelled": 4,
}
GH_API_TIMEOUT_SECONDS = 30
MAX_CHECK_RUN_PAGES = 50


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass
class PolicyResult:
    summary_lines: list[str]
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    net_loc: int = 0
    critical_hits: list[str] = field(default_factory=list)
    needs_partner_review: bool = False
    files_complete: bool = True

    @property
    def exit_code(self) -> int:
        return 1 if self.errors else 0


GhApiFn = Callable[[list[str], bool], CommandResult]


def _parse_json_object(raw: str, label: str) -> dict:
    """Decode JSON strictly requiring a top-level object (`dict`)."""
    if not raw.strip():
        raise ValueError(f"Empty JSON response for {label}")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object for {label}, got {type(data).__name__}")
    return data


def _is_non_bool_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _escape_workflow_command(msg: str) -> str:
    return msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_md_cell(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>").replace("|", r"\|")


def _sanitize_untrusted_md(text: object) -> str:
    """Collapse newlines and neutralize Markdown/HTML metacharacters in untrusted API strings."""
    s = str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    for ch, repl in (
        ("\\", r"\\"),
        ("<", "&lt;"),
        (">", "&gt;"),
        ("`", "'"),
        ("[", r"\["),
        ("]", r"\]"),
        ("|", r"\|"),
        ("#", r"\#"),
        ("*", r"\*"),
    ):
        s = s.replace(ch, repl)
    return s


def _sanitize_md_list_item(text: str) -> str:
    """Guarantee a note/error bullet stays on a single line in GITHUB_STEP_SUMMARY."""
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _require_non_empty_str(value: object, field_label: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or not value.strip():
        return None, f"В ответе PR отсутствует корректное непустое поле `{field_label}` ({_sanitize_untrusted_md(repr(value))})."
    return value, None


def _is_blocking_conclusion(value: object) -> bool:
    return isinstance(value, str) and value in BLOCKING_CHECK_CONCLUSIONS


def _should_replace_same_id(prev_run: dict, new_run: dict) -> bool:
    """Deterministic fail-closed tie-breaker for equal check-run IDs."""
    prev_c = prev_run.get("conclusion")
    new_c = new_run.get("conclusion")
    prev_block = _is_blocking_conclusion(prev_c)
    new_block = _is_blocking_conclusion(new_c)
    if new_block and not prev_block:
        return True
    if new_block and prev_block:
        assert isinstance(new_c, str) and isinstance(prev_c, str)
        return _BLOCKING_CONCLUSION_PRIORITY[new_c] < _BLOCKING_CONCLUSION_PRIORITY[prev_c]
    return False


def _is_self_pr_policy_check(run: dict) -> bool:
    """Skip only an active GitHub Actions self check-run named 'PR policy'."""
    if run.get("name") != "PR policy":
        return False
    status = run.get("status")
    if not isinstance(status, str) or status not in {"queued", "in_progress"}:
        return False
    if run.get("conclusion") is not None:
        return False
    app = run.get("app")
    if app is None:
        return True
    return isinstance(app, dict) and app.get("slug") == "github-actions"


def _dedupe_latest_check_runs(runs: list[dict]) -> list[dict]:
    """Keep only the latest authoritative check-run per `(app.slug, name)` by numeric `id`.

    GitHub's `/commits/{sha}/check-runs` returns one entry per `(check_suite_id, name)`, so
    concurrent `PR policy` triggers (`edited` -> `ready_for_review` with `cancel-in-progress`)
    or re-running a failed CI workflow leave superseded `cancelled`/`failure` runs alongside the
    newer `success` or active self check-run.

    Fail-closed guarantees:
    - Entries without a positive integer `id`, non-empty `name`, or dict `app.slug` are never
      deduplicated (`unkeyed`).
    - Only `status == "completed"` runs whose `conclusion` is a string in
      `SUPERSESSION_CONCLUSIONS` (`"success"` or a blocking conclusion) can supersede an earlier
      run; `"stale"`, `"skipped"`, `"neutral"`, empty/unknown, or non-string conclusions go to
      `unkeyed` so they can never erase a prior blocking failure.
    - For GitHub Actions `PR policy` itself, only an active self run (`_is_self_pr_policy_check`)
      or a completed run with `conclusion in SUPERSESSION_CONCLUSIONS` participates in
      `latest_self`.
    - Equal-ID duplicates deterministically prefer blocking conclusions via
      `_BLOCKING_CONCLUSION_PRIORITY`.
    """
    latest_self: tuple[int, dict] | None = None
    latest_completed: dict[tuple[str, str], tuple[int, dict]] = {}
    unkeyed: list[dict] = []

    for run in runs:
        run_id = run.get("id")
        run_name = run.get("name")
        app = run.get("app")
        app_slug = app.get("slug") if isinstance(app, dict) else None
        status = run.get("status")
        conclusion = run.get("conclusion")
        keyable = (
            _is_non_bool_int(run_id)
            and run_id > 0
            and isinstance(run_name, str)
            and bool(run_name)
            and isinstance(app_slug, str)
            and bool(app_slug)
        )
        if not keyable:
            unkeyed.append(run)
            continue

        assert isinstance(run_id, int)
        assert isinstance(run_name, str)
        assert isinstance(app_slug, str)
        is_authoritative_completed = (
            status == "completed"
            and isinstance(conclusion, str)
            and conclusion in SUPERSESSION_CONCLUSIONS
        )
        if app_slug == "github-actions" and run_name == "PR policy":
            if _is_self_pr_policy_check(run) or is_authoritative_completed:
                if (
                    latest_self is None
                    or run_id > latest_self[0]
                    or (run_id == latest_self[0] and _should_replace_same_id(latest_self[1], run))
                ):
                    latest_self = (run_id, run)
            else:
                unkeyed.append(run)
            continue

        if is_authoritative_completed:
            key = (app_slug, run_name)
            prev = latest_completed.get(key)
            if (
                prev is None
                or run_id > prev[0]
                or (run_id == prev[0] and _should_replace_same_id(prev[1], run))
            ):
                latest_completed[key] = (run_id, run)
        elif conclusion is not None:
            unkeyed.append(run)

    deduped: list[dict] = []
    if latest_self is not None:
        deduped.append(latest_self[1])
    deduped.extend(entry[1] for entry in latest_completed.values())
    deduped.extend(unkeyed)
    return deduped


def _safe_login_list(raw_items: object) -> list[str]:
    if not isinstance(raw_items, list):
        return []
    logins: list[str] = []
    for item in raw_items:
        if isinstance(item, dict) and isinstance(item.get("login"), str):
            logins.append(item["login"])
    return logins


def _safe_label_list(raw_items: object) -> list[str]:
    if not isinstance(raw_items, list):
        return []
    names: list[str] = []
    for item in raw_items:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append(item["name"])
    return names


def default_gh_api(args: list[str], check: bool = True) -> CommandResult:
    try:
        proc = subprocess.run(
            ["gh", "api", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            timeout=GH_API_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        res = CommandResult(
            returncode=124,
            stdout="",
            stderr=f"gh api timed out after {GH_API_TIMEOUT_SECONDS}s",
        )
        if check:
            raise RuntimeError(f"gh api {' '.join(args)} failed: {res.stderr}")
        return res
    except UnicodeDecodeError as exc:
        res = CommandResult(
            returncode=125,
            stdout="",
            stderr=f"failed to decode gh api output as UTF-8: {exc}",
        )
        if check:
            raise RuntimeError(f"gh api {' '.join(args)} failed: {res.stderr}")
        return res
    except OSError as exc:
        res = CommandResult(returncode=127, stdout="", stderr=str(exc))
        if check:
            raise RuntimeError(f"gh api {' '.join(args)} failed: {res.stderr}")
        return res
    if check and proc.returncode != 0:
        raise RuntimeError(f"gh api {' '.join(args)} failed: {proc.stderr.strip()}")
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def parse_paginated_json_array(raw: str) -> list[dict]:
    """Parse one or more concatenated JSON arrays returned by `gh api --paginate`."""
    if not raw.strip():
        raise ValueError("Empty JSON response")
    decoder = json.JSONDecoder()
    idx = 0
    items: list[dict] = []
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx].isspace():
            idx += 1
        if idx >= length:
            break
        page, idx = decoder.raw_decode(raw, idx)
        if not isinstance(page, list):
            raise ValueError(f"Expected JSON array page, got {type(page).__name__}")
        for entry in page:
            if not isinstance(entry, dict):
                raise ValueError(f"Expected JSON object entry in array page, got {type(entry).__name__}")
            items.append(entry)
    return items


def is_critical_path(path: str) -> bool:
    if not path:
        return False
    norm = path.lower()
    return (
        norm in _CRITICAL_PATH_FILES_LOWER
        or any(norm.startswith(prefix) for prefix in _CRITICAL_PATH_PREFIXES_LOWER)
        or "/policy/" in norm
        or "/vault/" in norm
        or "/.cargo/" in norm
    )


def is_excluded_size_path(path: str) -> bool:
    if not path:
        return False
    base = os.path.basename(path)
    return base in EXCLUDED_SIZE_FILES or any(path.startswith(prefix) for prefix in EXCLUDED_SIZE_PREFIXES)


def inspect_pr_files(files: list[dict]) -> tuple[int, list[str]]:
    """Compute net LOC (counted once per file entry) and critical hits (checking both new and old paths).
    Requires strict non-bool non-negative integers for `additions` and `deletions`."""
    net_loc = 0
    critical_hits: list[str] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError(f"Некорректный элемент в списке файлов PR: ожидался объект, получено {type(entry).__name__}")
        raw_fname = entry.get("filename")
        if not isinstance(raw_fname, str) or not raw_fname:
            raise ValueError(f"Некорректное поле `filename` в списке файлов PR ({_sanitize_untrusted_md(repr(raw_fname))})")
        raw_prev = entry.get("previous_filename")
        if raw_prev is not None and not isinstance(raw_prev, str):
            raise ValueError(
                f"Некорректное поле `previous_filename` для файла {_sanitize_untrusted_md(raw_fname)} "
                f"({_sanitize_untrusted_md(repr(raw_prev))})"
            )
        fname = raw_fname
        prev = raw_prev or ""
        additions = entry.get("additions")
        deletions = entry.get("deletions")
        if not _is_non_bool_int(additions) or additions < 0:
            raise ValueError(
                f"Некорректное поле `additions` ({_sanitize_untrusted_md(repr(additions))}) "
                f"для файла {_sanitize_untrusted_md(fname)}"
            )
        if not _is_non_bool_int(deletions) or deletions < 0:
            raise ValueError(
                f"Некорректное поле `deletions` ({_sanitize_untrusted_md(repr(deletions))}) "
                f"для файла {_sanitize_untrusted_md(fname)}"
            )
        if is_critical_path(fname) or is_critical_path(prev):
            critical_hits.append(f"{prev} -> {fname}" if prev else fname)
        excluded = is_excluded_size_path(fname) and (not prev or is_excluded_size_path(prev))
        if excluded:
            continue
        net_loc += additions + deletions
    return net_loc, critical_hits


def _fetch_all_reviews(
    repo: str,
    pr_number: str,
    gh_api: GhApiFn,
) -> tuple[list[dict] | None, str | None]:
    res = gh_api(["--paginate", f"repos/{repo}/pulls/{pr_number}/reviews?per_page=100"], check=False)
    if res.returncode != 0:
        return None, res.stderr.strip() or f"exit {res.returncode}"
    try:
        return parse_paginated_json_array(res.stdout), None
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"некорректный JSON отзывов PR: {exc}"


def _is_approved_in_reviews(reviews: list[dict], login: str, head_sha: str) -> bool:
    target = login.casefold()
    latest_decisive: dict | None = None
    for review in reviews:
        user = review.get("user")
        reviewer = user.get("login") if isinstance(user, dict) else None
        if not isinstance(reviewer, str) or reviewer.casefold() != target:
            continue
        if review.get("state") in DECISIVE_REVIEW_STATES:
            latest_decisive = review
    if latest_decisive is None:
        return False
    return (
        latest_decisive.get("state") == "APPROVED" and latest_decisive.get("commit_id") == head_sha
    )


def has_current_partner_approval(
    repo: str,
    pr_number: str,
    partner: str,
    head_sha: str,
    gh_api: GhApiFn,
) -> tuple[bool, str | None]:
    """Return True if partner's latest decisive review is APPROVED for the current head_sha."""
    reviews, err = _fetch_all_reviews(repo, pr_number, gh_api)
    if err is not None or reviews is None:
        return False, err
    return _is_approved_in_reviews(reviews, partner, head_sha), None


def _fetch_all_check_runs(
    repo: str,
    head_sha: str,
    gh_api: GhApiFn,
) -> tuple[list[dict] | None, str | None]:
    """Paginate `/check-runs?per_page=100&page=N` safely (never bare `--paginate` on a JSON object)."""
    all_runs: list[dict] = []
    expected_total: int | None = None
    for page in range(1, MAX_CHECK_RUN_PAGES + 1):
        res = gh_api(
            [f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100&page={page}"],
            False,
        )
        if res.returncode != 0:
            detail = res.stderr.strip() or f"exit {res.returncode}"
            return None, f"ошибка запроса check-runs (page {page}): {detail}"
        try:
            payload = _parse_json_object(res.stdout, f"check-runs page {page}")
        except (json.JSONDecodeError, ValueError) as exc:
            return None, f"некорректный JSON check-runs (page {page}): {exc}"

        page_runs = payload.get("check_runs")
        if not isinstance(page_runs, list):
            return None, f"в ответе check-runs (page {page}) отсутствует список `check_runs`"
        for run in page_runs:
            if not isinstance(run, dict):
                return None, f"некорректный элемент в `check_runs` (page {page})"
            all_runs.append(run)

        raw_total = payload.get("total_count")
        if raw_total is not None:
            if not _is_non_bool_int(raw_total) or raw_total < 0:
                return None, f"некорректное поле `total_count` ({raw_total!r}) в check-runs (page {page})"
            expected_total = raw_total if expected_total is None else max(expected_total, raw_total)

        if not page_runs:
            break
        if expected_total is not None and len(all_runs) >= expected_total:
            break
        if len(page_runs) < 100:
            break
    else:
        return None, f"превышен лимит страниц check-runs ({MAX_CHECK_RUN_PAGES})"

    if expected_total is not None and len(all_runs) < expected_total:
        return None, (
            f"список check-runs неполон: получено {len(all_runs)}, ожидалось `total_count={expected_total}`"
        )
    return all_runs, None


def evaluate_pr(
    repo: str,
    pr_number: str,
    event_action: str,
    is_fork: bool,
    gh_api: GhApiFn = default_gh_api,
) -> PolicyResult:
    pr = _parse_json_object(gh_api([f"repos/{repo}/pulls/{pr_number}"], True).stdout, "PR")
    user_obj = pr.get("user")
    head_obj = pr.get("head")
    node_id, node_err = _require_non_empty_str(pr.get("node_id"), "node_id")
    author, author_err = _require_non_empty_str(
        user_obj.get("login") if isinstance(user_obj, dict) else None,
        "user.login",
    )
    head_sha, sha_err = _require_non_empty_str(
        head_obj.get("sha") if isinstance(head_obj, dict) else None,
        "head.sha",
    )
    raw_draft = pr.get("draft")
    draft_err = (
        None
        if isinstance(raw_draft, bool)
        else f"В ответе PR отсутствует корректное булево поле `draft` ({_sanitize_untrusted_md(repr(raw_draft))})."
    )
    field_errors = [e for e in (node_err, author_err, sha_err, draft_err) if e is not None]
    if field_errors or node_id is None or author is None or head_sha is None or not isinstance(raw_draft, bool):
        summary_lines = [
            "## PR Policy Summary",
            "",
            "| Правило | Статус | Детали |",
            "| --- | --- | --- |",
            "| Метаданные PR | ❌ Ошибка проверки | не удалось достоверно прочитать обязательные поля PR |",
            "",
            "### Что нужно исправить",
            *[f"- {_sanitize_md_list_item(e)}" for e in field_errors],
        ]
        return PolicyResult(
            summary_lines=summary_lines,
            errors=field_errors,
            files_complete=False,
        )

    is_draft = raw_draft
    body = pr.get("body") if isinstance(pr.get("body"), str) else ""
    assignees = _safe_login_list(pr.get("assignees"))
    labels = _safe_label_list(pr.get("labels"))
    requested_reviewers = _safe_login_list(pr.get("requested_reviewers"))
    milestone_obj = pr.get("milestone")
    raw_milestone_title = milestone_obj.get("title") if isinstance(milestone_obj, dict) else None
    milestone = raw_milestone_title.strip() or None if isinstance(raw_milestone_title, str) else None
    expected_changed_files = pr.get("changed_files")
    safe_author = _sanitize_untrusted_md(author)

    notes: list[str] = []
    errors: list[str] = []

    # 1. New PRs must start as Draft until checks pass.
    if event_action == "opened" and not is_draft and not is_fork:
        res = gh_api(
            [
                "graphql",
                "-f",
                "query=mutation($id: ID!) { convertPullRequestToDraft(input: { pullRequestId: $id }) { pullRequest { isDraft } } }",
                "-f",
                f"id={node_id}",
            ],
            False,
        )
        converted = False
        convert_err = ""
        if res.returncode != 0:
            convert_err = _sanitize_untrusted_md(res.stderr.strip() or f"exit {res.returncode}")
        else:
            try:
                gql_payload = _parse_json_object(res.stdout, "convertPullRequestToDraft")
            except (json.JSONDecodeError, ValueError) as exc:
                convert_err = f"некорректный JSON ответа GraphQL: {_sanitize_untrusted_md(exc)}"
            else:
                gql_errors = gql_payload.get("errors")
                if gql_errors:
                    convert_err = f"GraphQL errors: {_sanitize_untrusted_md(gql_errors)}"
                else:
                    data_obj = gql_payload.get("data")
                    conv_obj = data_obj.get("convertPullRequestToDraft") if isinstance(data_obj, dict) else None
                    pr_obj = conv_obj.get("pullRequest") if isinstance(conv_obj, dict) else None
                    if isinstance(pr_obj, dict) and pr_obj.get("isDraft") is True:
                        converted = True
                    else:
                        convert_err = "в ответе GraphQL `isDraft` не подтверждён как `true`"
        if converted:
            is_draft = True
            notes.append("PR был открыт не в Draft и автоматически переведён в Draft до прохождения всех проверок.")
        else:
            errors.append(f"Не удалось автоматически перевести PR в Draft: {convert_err}.")

    # 2. Auto-assign PR author when no assignee is set.
    if not assignees and not is_fork:
        res = gh_api(
            [
                "-X",
                "POST",
                f"repos/{repo}/issues/{pr_number}/assignees",
                "-f",
                f"assignees[]={author}",
            ],
            False,
        )
        if res.returncode == 0:
            try:
                updated = _parse_json_object(res.stdout, "assignees")
            except (json.JSONDecodeError, ValueError) as exc:
                notes.append(f"Не удалось разобрать ответ назначения `@{safe_author}`: {_sanitize_untrusted_md(exc)}")
            else:
                assignees = _safe_login_list(updated.get("assignees"))
                if assignees:
                    notes.append(f"Автоматически назначен assignee: `@{safe_author}`.")
        else:
            notes.append(f"Не удалось автоматически назначить `@{safe_author}`: {_sanitize_untrusted_md(res.stderr.strip())}")

    if not assignees:
        errors.append("Укажите хотя бы одного `assignee` (обычно автора PR).")

    # 3. Validate required curated labels.
    matched_types = sorted(lbl for lbl in labels if lbl in TYPE_LABELS)
    matched_areas = sorted(lbl for lbl in labels if lbl in AREA_LABELS)

    if not matched_types:
        errors.append(
            "Добавьте минимум один лейбл типа (`type:feature`, `type:bug`, `type:docs`, `type:planning`, `type:research`, `type:chore`)."
        )
    if not matched_areas:
        errors.append(
            "Добавьте минимум один лейбл подсистемы (`area:orchestration`, `area:runtime`, `area:contract`, `area:repo`)."
        )

    # 4. Inspect changed files for PR size threshold (>400 net LOC) & critical paths (fail-closed).
    files_res = gh_api(["--paginate", f"repos/{repo}/pulls/{pr_number}/files?per_page=100"], False)
    net_loc = 0
    critical_hits: list[str] = []
    files_complete = False

    if files_res.returncode != 0:
        err_detail = _sanitize_untrusted_md(files_res.stderr.strip() or f"exit {files_res.returncode}")
        errors.append(f"Не удалось получить список файлов PR: {err_detail}.")
    else:
        try:
            chunks = parse_paginated_json_array(files_res.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(f"Не удалось разобрать список файлов PR: {_sanitize_untrusted_md(exc)}.")
        else:
            if not _is_non_bool_int(expected_changed_files) or expected_changed_files < 0:
                errors.append(
                    f"В ответе PR отсутствует корректное поле `changed_files` ({_sanitize_untrusted_md(repr(expected_changed_files))})."
                )
            elif len(chunks) != expected_changed_files:
                errors.append(
                    f"Список файлов PR неполон: получено {len(chunks)}, ожидалось `changed_files={expected_changed_files}`."
                )
            else:
                try:
                    net_loc, critical_hits = inspect_pr_files(chunks)
                except ValueError as exc:
                    errors.append(f"Некорректные данные файлов PR: {exc}.")
                else:
                    files_complete = True

    needs_partner_review = (
        "area:contract" in labels
        or (files_complete and (net_loc > PR_SIZE_THRESHOLD or bool(critical_hits)))
    )

    label_write_failed = False
    label_write_err = ""
    if needs_partner_review and "needs:joint-review" not in labels and not is_fork:
        res = gh_api(
            [
                "-X",
                "POST",
                f"repos/{repo}/issues/{pr_number}/labels",
                "-f",
                "labels[]=needs:joint-review",
            ],
            False,
        )
        if res.returncode == 0:
            labels.append("needs:joint-review")
            reasons = []
            if "area:contract" in labels:
                reasons.append("`area:contract`")
            if net_loc > PR_SIZE_THRESHOLD:
                reasons.append(f"`{net_loc} > {PR_SIZE_THRESHOLD}` чистых строк")
            if critical_hits:
                reasons.append(f"критичные пути ({len(critical_hits)})")
            notes.append("Добавлен лейбл `needs:joint-review` (" + ", ".join(reasons) + ").")
        else:
            label_write_failed = True
            label_write_err = _sanitize_untrusted_md(res.stderr.strip() or f"exit {res.returncode}")
            notes.append(f"Не удалось автоматически добавить лейбл `needs:joint-review`: {label_write_err}")

    partner = TEAM_PARTNER.get(author.casefold())
    requested_cf = {r.casefold() for r in requested_reviewers}
    review_write_failed = False
    review_write_err = ""
    fallback_review_needed = False

    if needs_partner_review and not is_fork and not is_draft:
        if partner is not None:
            if partner.casefold() not in requested_cf:
                already_approved, _ = has_current_partner_approval(repo, pr_number, partner, head_sha, gh_api)
                if not already_approved:
                    res = gh_api(
                        [
                            "-X",
                            "POST",
                            f"repos/{repo}/pulls/{pr_number}/requested_reviewers",
                            "-f",
                            f"reviewers[]={partner}",
                        ],
                        False,
                    )
                    if res.returncode == 0:
                        requested_reviewers.append(partner)
                        requested_cf.add(partner.casefold())
                        notes.append(f"Запрошено обязательное человеческое ревью партнёра: `@{partner}`.")
                    else:
                        review_write_failed = True
                        review_write_err = _sanitize_untrusted_md(res.stderr.strip() or f"exit {res.returncode}")
                        notes.append(f"Не удалось автоматически запросить ревью `@{partner}`: {review_write_err}")
        else:
            # 3rd-party / bot author on an internal Ready PR requiring joint review:
            # require at least one canonical team member to be requested or have current approval.
            fallback_review_needed = True
            has_team_request = any(m.casefold() in requested_cf for m in TEAM_MEMBERS_CANONICAL)
            reviews, _ = _fetch_all_reviews(repo, pr_number, gh_api)
            has_team_approval = bool(
                reviews and any(_is_approved_in_reviews(reviews, m, head_sha) for m in TEAM_MEMBERS_CANONICAL)
            )
            if not has_team_request and not has_team_approval:
                req_args = [
                    "-X",
                    "POST",
                    f"repos/{repo}/pulls/{pr_number}/requested_reviewers",
                ]
                for member in TEAM_MEMBERS_CANONICAL:
                    req_args.extend(["-f", f"reviewers[]={member}"])
                res = gh_api(req_args, False)
                if res.returncode == 0:
                    for member in TEAM_MEMBERS_CANONICAL:
                        requested_reviewers.append(member)
                        requested_cf.add(member.casefold())
                    notes.append(
                        f"Автор `@{safe_author}` не входит в пару `TEAM_PARTNER`: запрошено обязательное ревью "
                        + ", ".join(f"`@{m}`" for m in TEAM_MEMBERS_CANONICAL)
                        + "."
                    )
                else:
                    review_write_failed = True
                    review_write_err = _sanitize_untrusted_md(res.stderr.strip() or f"exit {res.returncode}")
                    notes.append(
                        f"Автор `@{safe_author}` не входит в пару `TEAM_PARTNER`; не удалось запросить резервных ревьюеров: {review_write_err}"
                    )

    # Re-verify joint-review requirements on write failure for internal Ready PRs.
    if needs_partner_review and not is_fork and not is_draft and (label_write_failed or review_write_failed):
        refetch_res = gh_api([f"repos/{repo}/pulls/{pr_number}"], False)
        if refetch_res.returncode == 0:
            try:
                latest_pr = _parse_json_object(refetch_res.stdout, "PR refetch")
                labels = _safe_label_list(latest_pr.get("labels"))
                requested_reviewers = _safe_login_list(latest_pr.get("requested_reviewers"))
                requested_cf = {r.casefold() for r in requested_reviewers}
            except (json.JSONDecodeError, ValueError) as exc:
                notes.append(f"Не удалось разобрать повторный ответ PR API: {_sanitize_untrusted_md(exc)}")
        else:
            notes.append(f"Не удалось повторно получить состояние PR: {_sanitize_untrusted_md(refetch_res.stderr.strip())}")

        if label_write_failed and "needs:joint-review" not in labels:
            errors.append(
                f"Не удалось выставить обязательный лейбл `needs:joint-review` ({label_write_err}), "
                "и после повторной проверки лейбл отсутствует на PR."
            )

        if review_write_failed and partner is not None:
            approved_now, rev_err = has_current_partner_approval(repo, pr_number, partner, head_sha, gh_api)
            if partner.casefold() not in requested_cf and not approved_now:
                extra = f" (ошибка проверки ревью: {_sanitize_untrusted_md(rev_err)})" if rev_err else ""
                errors.append(
                    f"Не удалось запросить обязательное ревью `@{partner}` ({review_write_err}); "
                    f"после повторной проверки нет ни запроса ревью, ни актуального одобрения для `{_sanitize_untrusted_md(head_sha[:7])}`{extra}."
                )
        elif review_write_failed and fallback_review_needed:
            reviews, rev_err = _fetch_all_reviews(repo, pr_number, gh_api)
            has_team_req_now = any(m.casefold() in requested_cf for m in TEAM_MEMBERS_CANONICAL)
            has_team_app_now = bool(
                reviews and any(_is_approved_in_reviews(reviews, m, head_sha) for m in TEAM_MEMBERS_CANONICAL)
            )
            if not has_team_req_now and not has_team_app_now:
                extra = f" (ошибка проверки ревью: {_sanitize_untrusted_md(rev_err)})" if rev_err else ""
                errors.append(
                    f"Автор `@{safe_author}` не входит в пару `TEAM_PARTNER`, и не удалось запросить обязательное ревью "
                    f"({', '.join(f'@{m}' for m in TEAM_MEMBERS_CANONICAL)}): {review_write_err}{extra}."
                )

    # 5. Check failed CI runs if PR is Ready for review (not Draft) — fail-closed.
    failed_checks: list[str] = []
    if not is_draft:
        runs, checks_err = _fetch_all_check_runs(repo, head_sha, gh_api)
        if checks_err is not None or runs is None:
            errors.append(
                f"Не удалось достоверно проверить статусы check-runs для `{_sanitize_untrusted_md(head_sha[:7])}`: {_sanitize_untrusted_md(checks_err)}."
            )
        else:
            for run in _dedupe_latest_check_runs(runs):
                if _is_self_pr_policy_check(run):
                    continue
                run_name = run.get("name")
                conclusion = run.get("conclusion")
                if _is_blocking_conclusion(conclusion):
                    safe_run = _sanitize_untrusted_md(run_name) if isinstance(run_name, str) and run_name else "(unnamed)"
                    failed_checks.append(f"{safe_run} ({_sanitize_untrusted_md(conclusion)})")
                elif conclusion is not None and not isinstance(conclusion, str):
                    safe_run = _sanitize_untrusted_md(run_name) if isinstance(run_name, str) and run_name else "(unnamed)"
                    failed_checks.append(f"{safe_run} (invalid:{_sanitize_untrusted_md(type(conclusion).__name__)})")
    if failed_checks:
        errors.append(
            "PR переведён в Ready for review при проваленных проверках CI: "
            + ", ".join(failed_checks)
            + ". Верните PR в Draft или исправьте ошибки."
        )

    # 6. Check Development link (closing/reference issue) & Milestone (informational).
    has_dev_ref = bool(
        re.search(r"\b(close[sd]?|fix(e[sd])?|resolve[sd]?|refs?|related to)\s+#\d+\b", body, re.IGNORECASE)
    )
    if not has_dev_ref:
        owner, name = repo.split("/", 1)
        gql = gh_api(
            [
                "graphql",
                "-f",
                "query=query($owner:String!,$name:String!,$num:Int!){repository(owner:$owner,name:$name){pullRequest(number:$num){closingIssuesReferences(first:5){totalCount}}}}",
                "-f",
                f"owner={owner}",
                "-f",
                f"name={name}",
                "-F",
                f"num={pr_number}",
            ],
            False,
        )
        if gql.returncode == 0:
            try:
                data = _parse_json_object(gql.stdout, "closingIssuesReferences")
            except (json.JSONDecodeError, ValueError) as exc:
                notes.append(f"Не удалось разобрать ответ GraphQL closingIssuesReferences: {_sanitize_untrusted_md(exc)}")
            else:
                if not data.get("errors"):
                    d_obj = data.get("data")
                    r_obj = d_obj.get("repository") if isinstance(d_obj, dict) else None
                    pr_obj = r_obj.get("pullRequest") if isinstance(r_obj, dict) else None
                    refs_obj = pr_obj.get("closingIssuesReferences") if isinstance(pr_obj, dict) else None
                    count = refs_obj.get("totalCount") if isinstance(refs_obj, dict) else 0
                    has_dev_ref = _is_non_bool_int(count) and count > 0

    if not files_complete:
        size_status = "❌ Ошибка проверки"
        size_details = "не удалось достоверно получить полный список файлов PR"
    elif needs_partner_review:
        size_status = "🤝 Joint review"
        size_details = f"`{net_loc}` чистых строк (порог `{PR_SIZE_THRESHOLD}`), критичных файлов: `{len(critical_hits)}`"
    else:
        size_status = "✅ В норме"
        size_details = f"`{net_loc}` чистых строк (порог `{PR_SIZE_THRESHOLD}`), критичных файлов: `{len(critical_hits)}`"

    assignee_cell = (
        ", ".join(f"`@{_sanitize_untrusted_md(a)}`" for a in assignees) if assignees else "не задан"
    )
    milestone_cell = (
        "<br>".join(
            _sanitize_untrusted_md(part)
            for part in str(milestone).replace("\r\n", "\n").replace("\r", "\n").split("\n")
        )
        if milestone
        else "не задан"
    )
    summary_lines = [
        "## PR Policy Summary",
        "",
        "| Правило | Статус | Детали |",
        "| --- | --- | --- |",
        f"| Статус PR | {'📝 Draft' if is_draft else '✅ Ready for review'} | При открытии PR начинается в Draft до зелёных проверок |",
        f"| Assignee | {'✅' if assignees else '❌'} | {assignee_cell} |",
        f"| Лейбл `type:*` | {'✅' if matched_types else '❌'} | {_escape_md_cell(', '.join(f'`{lbl}`' for lbl in matched_types) if matched_types else 'не задан')} |",
        f"| Лейбл `area:*` | {'✅' if matched_areas else '❌'} | {_escape_md_cell(', '.join(f'`{lbl}`' for lbl in matched_areas) if matched_areas else 'не задан')} |",
        f"| Размер и критичные пути | {size_status} | {_escape_md_cell(size_details)} |",
        f"| Milestone (рекомендуется) | {'✅' if milestone else '⚠️'} | {milestone_cell} |",
        f"| Development / Issue (рекомендуется) | {'✅' if has_dev_ref else '⚠️'} | {'связан с Issue' if has_dev_ref else 'добавьте `Closes #N` / `Refs #N` или поясните в описании PR'} |",
    ]
    if notes:
        summary_lines += ["", "### Автоматические действия", *[f"- {_sanitize_md_list_item(n)}" for n in notes]]
    if errors:
        summary_lines += ["", "### Что нужно исправить", *[f"- {_sanitize_md_list_item(e)}" for e in errors]]

    return PolicyResult(
        summary_lines=summary_lines,
        notes=notes,
        errors=errors,
        net_loc=net_loc,
        critical_hits=critical_hits,
        needs_partner_review=needs_partner_review,
        files_complete=files_complete,
    )


def main() -> int:
    result = evaluate_pr(
        repo=os.environ["REPO"],
        pr_number=os.environ["PR_NUMBER"],
        event_action=os.environ["EVENT_ACTION"],
        is_fork=os.environ.get("IS_FORK", "false").lower() == "true",
    )
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(result.summary_lines) + "\n")

    print("\n".join(result.summary_lines))
    for err in result.errors:
        print(f"::error::{_escape_workflow_command(err)}")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
