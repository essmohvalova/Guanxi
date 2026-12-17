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
    "MattoYuzuru": "essmohvalova",
    "essmohvalova": "MattoYuzuru",
}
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
)
DECISIVE_REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}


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


def default_gh_api(args: list[str], check: bool = True) -> CommandResult:
    proc = subprocess.run(
        ["gh", "api", *args],
        capture_output=True,
        text=True,
    )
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
        items.extend(page)
    return items


def is_critical_path(path: str) -> bool:
    if not path:
        return False
    return (
        any(path.startswith(prefix) for prefix in CRITICAL_PATH_PREFIXES)
        or "/policy/" in path
        or "/vault/" in path
    )


def is_excluded_size_path(path: str) -> bool:
    if not path:
        return False
    base = os.path.basename(path)
    return base in EXCLUDED_SIZE_FILES or any(path.startswith(prefix) for prefix in EXCLUDED_SIZE_PREFIXES)


def inspect_pr_files(files: list[dict]) -> tuple[int, list[str]]:
    """Compute net LOC (counted once per file entry) and critical hits (checking both new and old paths)."""
    net_loc = 0
    critical_hits: list[str] = []
    for entry in files:
        fname = entry.get("filename") or ""
        prev = entry.get("previous_filename") or ""
        if is_critical_path(fname) or is_critical_path(prev):
            critical_hits.append(f"{prev} -> {fname}" if prev else fname)
        excluded = is_excluded_size_path(fname) and (not prev or is_excluded_size_path(prev))
        if excluded:
            continue
        net_loc += int(entry.get("additions", 0)) + int(entry.get("deletions", 0))
    return net_loc, critical_hits


def has_current_partner_approval(
    repo: str,
    pr_number: str,
    partner: str,
    head_sha: str,
    gh_api: GhApiFn,
) -> tuple[bool, str | None]:
    """Return True if partner's latest decisive review is APPROVED for the current head_sha."""
    res = gh_api(["--paginate", f"repos/{repo}/pulls/{pr_number}/reviews?per_page=100"], check=False)
    if res.returncode != 0:
        return False, res.stderr.strip() or f"exit {res.returncode}"
    try:
        reviews = parse_paginated_json_array(res.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        return False, f"некорректный JSON отзывов PR: {exc}"

    latest_decisive: dict | None = None
    for review in reviews:
        reviewer = (review.get("user") or {}).get("login")
        if reviewer != partner:
            continue
        if review.get("state") in DECISIVE_REVIEW_STATES:
            latest_decisive = review

    if latest_decisive is None:
        return False, None
    return (
        latest_decisive.get("state") == "APPROVED" and latest_decisive.get("commit_id") == head_sha,
        None,
    )


def evaluate_pr(
    repo: str,
    pr_number: str,
    event_action: str,
    is_fork: bool,
    gh_api: GhApiFn = default_gh_api,
) -> PolicyResult:
    pr = json.loads(gh_api([f"repos/{repo}/pulls/{pr_number}"], True).stdout)
    node_id = pr["node_id"]
    author = pr["user"]["login"]
    is_draft = bool(pr.get("draft"))
    head_sha = pr["head"]["sha"]
    body = pr.get("body") or ""
    assignees = [a["login"] for a in pr.get("assignees") or []]
    labels = [lbl["name"] for lbl in pr.get("labels") or []]
    requested_reviewers = [r["login"] for r in pr.get("requested_reviewers") or []]
    milestone = (pr.get("milestone") or {}).get("title")
    expected_changed_files = pr.get("changed_files")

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
        if res.returncode == 0:
            is_draft = True
            notes.append("PR был открыт не в Draft и автоматически переведён в Draft до прохождения всех проверок.")
        else:
            notes.append(f"Не удалось автоматически перевести PR в Draft: {res.stderr.strip()}")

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
            updated = json.loads(res.stdout)
            assignees = [a["login"] for a in updated.get("assignees") or []]
            if assignees:
                notes.append(f"Автоматически назначен assignee: `@{author}`.")
        else:
            notes.append(f"Не удалось автоматически назначить `@{author}`: {res.stderr.strip()}")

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
        err_detail = files_res.stderr.strip() or f"exit {files_res.returncode}"
        errors.append(f"Не удалось получить список файлов PR: {err_detail}.")
    else:
        try:
            chunks = parse_paginated_json_array(files_res.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(f"Не удалось разобрать список файлов PR: {exc}.")
        else:
            if not isinstance(expected_changed_files, int) or expected_changed_files < 0:
                errors.append(
                    f"В ответе PR отсутствует корректное поле `changed_files` ({expected_changed_files!r})."
                )
            elif len(chunks) != expected_changed_files:
                errors.append(
                    f"Список файлов PR неполон: получено {len(chunks)}, ожидалось `changed_files={expected_changed_files}`."
                )
            else:
                files_complete = True
                net_loc, critical_hits = inspect_pr_files(chunks)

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
            label_write_err = res.stderr.strip() or f"exit {res.returncode}"
            notes.append(f"Не удалось автоматически добавить лейбл `needs:joint-review`: {label_write_err}")

    partner = TEAM_PARTNER.get(author)
    review_write_failed = False
    review_write_err = ""
    if needs_partner_review and partner and not is_fork and not is_draft:
        if partner not in requested_reviewers:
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
                    notes.append(f"Запрошено обязательное человеческое ревью партнёра: `@{partner}`.")
                else:
                    review_write_failed = True
                    review_write_err = res.stderr.strip() or f"exit {res.returncode}"
                    notes.append(f"Не удалось автоматически запросить ревью `@{partner}`: {review_write_err}")

    # Re-verify joint-review requirements on write failure for internal Ready PRs.
    if needs_partner_review and not is_fork and not is_draft and (label_write_failed or review_write_failed):
        refetch_res = gh_api([f"repos/{repo}/pulls/{pr_number}"], False)
        if refetch_res.returncode == 0:
            try:
                latest_pr = json.loads(refetch_res.stdout)
                labels = [lbl["name"] for lbl in latest_pr.get("labels") or []]
                requested_reviewers = [r["login"] for r in latest_pr.get("requested_reviewers") or []]
            except json.JSONDecodeError as exc:
                notes.append(f"Не удалось разобрать повторный ответ PR API: {exc}")
        else:
            notes.append(f"Не удалось повторно получить состояние PR: {refetch_res.stderr.strip()}")

        if label_write_failed and "needs:joint-review" not in labels:
            errors.append(
                f"Не удалось выставить обязательный лейбл `needs:joint-review` ({label_write_err}), "
                "и после повторной проверки лейбл отсутствует на PR."
            )

        if review_write_failed and partner:
            approved_now, rev_err = has_current_partner_approval(repo, pr_number, partner, head_sha, gh_api)
            if partner not in requested_reviewers and not approved_now:
                extra = f" (ошибка проверки ревью: {rev_err})" if rev_err else ""
                errors.append(
                    f"Не удалось запросить обязательное ревью `@{partner}` ({review_write_err}); "
                    f"после повторной проверки нет ни запроса ревью, ни актуального одобрения для `{head_sha[:7]}`{extra}."
                )

    # 5. Check failed CI runs if PR is Ready for review (not Draft).
    failed_checks: list[str] = []
    if not is_draft:
        checks_res = gh_api([f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"], False)
        if checks_res.returncode == 0:
            runs = json.loads(checks_res.stdout).get("check_runs", [])
            for run in runs:
                if run.get("name") == "PR policy":
                    continue
                if run.get("conclusion") in {"failure", "timed_out", "cancelled", "action_required"}:
                    failed_checks.append(f"{run['name']} ({run['conclusion']})")
        else:
            notes.append(f"Не удалось получить статусы check-runs для `{head_sha[:7]}`: {checks_res.stderr.strip()}")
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
            data = json.loads(gql.stdout)
            count = (
                data.get("data", {})
                .get("repository", {})
                .get("pullRequest", {})
                .get("closingIssuesReferences", {})
                .get("totalCount", 0)
            )
            has_dev_ref = count > 0

    if not files_complete:
        size_status = "❌ Ошибка проверки"
        size_details = "не удалось достоверно получить полный список файлов PR"
    elif needs_partner_review:
        size_status = "🤝 Joint review"
        size_details = f"`{net_loc}` чистых строк (порог `{PR_SIZE_THRESHOLD}`), критичных файлов: `{len(critical_hits)}`"
    else:
        size_status = "✅ В норме"
        size_details = f"`{net_loc}` чистых строк (порог `{PR_SIZE_THRESHOLD}`), критичных файлов: `{len(critical_hits)}`"

    summary_lines = [
        "## PR Policy Summary",
        "",
        "| Правило | Статус | Детали |",
        "| --- | --- | --- |",
        f"| Статус PR | {'📝 Draft' if is_draft else '✅ Ready for review'} | При открытии PR начинается в Draft до зелёных проверок |",
        f"| Assignee | {'✅' if assignees else '❌'} | {', '.join(f'`@{a}`' for a in assignees) if assignees else 'не задан'} |",
        f"| Лейбл `type:*` | {'✅' if matched_types else '❌'} | {', '.join(f'`{lbl}`' for lbl in matched_types) if matched_types else 'не задан'} |",
        f"| Лейбл `area:*` | {'✅' if matched_areas else '❌'} | {', '.join(f'`{lbl}`' for lbl in matched_areas) if matched_areas else 'не задан'} |",
        f"| Размер и критичные пути | {size_status} | {size_details} |",
        f"| Milestone (рекомендуется) | {'✅' if milestone else '⚠️'} | {milestone or 'не задан'} |",
        f"| Development / Issue (рекомендуется) | {'✅' if has_dev_ref else '⚠️'} | {'связан с Issue' if has_dev_ref else 'добавьте `Closes #N` / `Refs #N` или поясните в описании PR'} |",
    ]
    if notes:
        summary_lines += ["", "### Автоматические действия", *[f"- {n}" for n in notes]]
    if errors:
        summary_lines += ["", "### Что нужно исправить", *[f"- {e}" for e in errors]]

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
        print(f"::error::{err}")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
