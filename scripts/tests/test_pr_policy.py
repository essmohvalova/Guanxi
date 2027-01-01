import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / ".github" / "scripts" / "pr_policy.py"
SPEC = importlib.util.spec_from_file_location("pr_policy", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
pr_policy = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = pr_policy
SPEC.loader.exec_module(pr_policy)

CommandResult = pr_policy.CommandResult


def make_pr(
    *,
    author: str = "MattoYuzuru",
    draft: bool = False,
    head_sha: str = "23c8472cc1033e12379afc7e85bea054c6235292",
    labels: list[str] | None = None,
    requested_reviewers: list[str] | None = None,
    changed_files: int = 1,
    body: str = "Closes #29",
) -> dict:
    return {
        "node_id": "PR_node_54",
        "user": {"login": author},
        "draft": draft,
        "head": {"sha": head_sha},
        "body": body,
        "assignees": [{"login": author}],
        "labels": [{"name": name} for name in (labels if labels is not None else ["type:chore", "area:repo"])],
        "requested_reviewers": [{"login": r} for r in (requested_reviewers or [])],
        "milestone": {"title": "S0"},
        "changed_files": changed_files,
    }


class MockGhApi:
    """Deterministic fake for `gh api` calls used by `pr_policy.evaluate_pr`."""

    def __init__(
        self,
        *,
        pr_responses: list[dict],
        files_response: CommandResult,
        label_post_response: CommandResult | None = None,
        review_post_response: CommandResult | None = None,
        reviews_responses: list[CommandResult] | None = None,
        check_runs_response: CommandResult | None = None,
    ) -> None:
        self.pr_responses = list(pr_responses)
        self.files_response = files_response
        self.label_post_response = label_post_response or CommandResult(0, "[]")
        self.review_post_response = review_post_response or CommandResult(0, "{}")
        self.reviews_responses = list(reviews_responses or [CommandResult(0, "[]")])
        self.check_runs_response = check_runs_response or CommandResult(0, json.dumps({"check_runs": []}))
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], check: bool = True) -> CommandResult:
        self.calls.append(list(args))
        joined = " ".join(args)

        if "-X POST" in joined and "/labels" in joined:
            res = self.label_post_response
        elif "-X POST" in joined and "/requested_reviewers" in joined:
            res = self.review_post_response
        elif "/files" in joined:
            res = self.files_response
        elif "/reviews" in joined:
            res = self.reviews_responses.pop(0) if len(self.reviews_responses) > 1 else self.reviews_responses[0]
        elif "/check-runs" in joined:
            res = self.check_runs_response
        elif args[-1].startswith("repos/") and "/pulls/" in args[-1] and "-X" not in args:
            pr = self.pr_responses.pop(0) if len(self.pr_responses) > 1 else self.pr_responses[0]
            res = CommandResult(0, json.dumps(pr))
        else:
            res = CommandResult(0, "{}")

        if check and res.returncode != 0:
            raise RuntimeError(f"mock gh api failed: {res.stderr}")
        return res


class TestPrPolicyFailClosed(unittest.TestCase):
    def test_files_api_error_fails_closed(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(1, "", "HTTP 502 Bad Gateway"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.files_complete)
        self.assertTrue(any("Не удалось получить список файлов PR" in e for e in result.errors))
        self.assertNotIn("✅ В норме", "\n".join(result.summary_lines))

    def test_incomplete_files_list_fails_closed(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=3)],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 2, "deletions": 1}]),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.files_complete)
        self.assertTrue(any("неполон" in e and "changed_files=3" in e for e in result.errors))
        self.assertNotIn("✅ В норме", "\n".join(result.summary_lines))

    def test_label_write_failure_on_ready_pr_fails_when_still_missing(self) -> None:
        pr = make_pr(changed_files=1)
        mock = MockGhApi(
            pr_responses=[pr, pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 3, "deletions": 1}]),
            ),
            label_post_response=CommandResult(1, "", "HTTP 403 Forbidden"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("needs:joint-review" in e for e in result.errors))

    def test_label_write_failure_passes_when_recheck_finds_label(self) -> None:
        pr_before = make_pr(changed_files=1, labels=["type:chore", "area:repo"])
        pr_after = make_pr(changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        mock = MockGhApi(
            pr_responses=[pr_before, pr_after],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 3, "deletions": 1}]),
            ),
            label_post_response=CommandResult(1, "", "HTTP 500 Internal Server Error"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.errors, [])

    def test_review_request_failure_on_ready_pr_fails_without_request_or_current_approval(self) -> None:
        pr = make_pr(changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        stale_approval = [{"user": {"login": "essmohvalova"}, "state": "APPROVED", "commit_id": "old_commit_sha"}]
        mock = MockGhApi(
            pr_responses=[pr, pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": ".github/workflows/ci.yml", "additions": 4, "deletions": 1}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 403 Forbidden"),
            reviews_responses=[
                CommandResult(0, json.dumps(stale_approval)),
                CommandResult(0, json.dumps(stale_approval)),
            ],
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("@essmohvalova" in e for e in result.errors))

    def test_review_request_failure_passes_when_recheck_finds_current_approval(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        pr = make_pr(head_sha=sha, changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        current_approval = [
            {"user": {"login": "essmohvalova"}, "state": "APPROVED", "commit_id": sha},
            {"user": {"login": "essmohvalova"}, "state": "COMMENTED", "commit_id": sha},
        ]
        mock = MockGhApi(
            pr_responses=[pr, pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": ".github/workflows/ci.yml", "additions": 4, "deletions": 1}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 422 Unprocessable Entity"),
            reviews_responses=[
                CommandResult(0, "[]"),
                CommandResult(0, json.dumps(current_approval)),
            ],
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.errors, [])

    def test_review_request_failure_fails_when_approval_was_overridden_by_changes_requested(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        pr = make_pr(head_sha=sha, changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        reviews = [
            {"user": {"login": "essmohvalova"}, "state": "APPROVED", "commit_id": sha},
            {"user": {"login": "essmohvalova"}, "state": "CHANGES_REQUESTED", "commit_id": sha},
        ]
        mock = MockGhApi(
            pr_responses=[pr, pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "crates/guanxi-contract/src/lib.rs", "additions": 2, "deletions": 1}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 403 Forbidden"),
            reviews_responses=[
                CommandResult(0, json.dumps(reviews)),
                CommandResult(0, json.dumps(reviews)),
            ],
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("@essmohvalova" in e for e in result.errors))

    def test_review_request_failure_passes_when_recheck_finds_requested_reviewer(self) -> None:
        pr_before = make_pr(changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        pr_after = make_pr(
            changed_files=1,
            labels=["type:chore", "area:repo", "needs:joint-review"],
            requested_reviewers=["essmohvalova"],
        )
        mock = MockGhApi(
            pr_responses=[pr_before, pr_after],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 1, "deletions": 0}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 500 Internal Server Error"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.errors, [])

    def test_already_approved_current_head_skips_duplicate_review_request(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        pr = make_pr(head_sha=sha, changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        mock = MockGhApi(
            pr_responses=[pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 1, "deletions": 0}]),
            ),
            reviews_responses=[
                CommandResult(0, json.dumps([{"user": {"login": "essmohvalova"}, "state": "APPROVED", "commit_id": sha}]))
            ],
        )
        result = pr_policy.evaluate_pr("o/r", "54", "labeled", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(any("/requested_reviewers" in " ".join(call) for call in mock.calls))

    def test_draft_pr_label_write_failure_logs_note_without_failing_draft(self) -> None:
        pr = make_pr(draft=True, changed_files=1)
        mock = MockGhApi(
            pr_responses=[pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 3, "deletions": 1}]),
            ),
            label_post_response=CommandResult(1, "", "HTTP 403 Forbidden"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "synchronize", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(any("needs:joint-review" in n for n in result.notes))

    def test_fork_pr_skips_writes_but_fails_closed_on_files_error(self) -> None:
        pr = make_pr(changed_files=1)
        mock = MockGhApi(
            pr_responses=[pr],
            files_response=CommandResult(1, "", "API unavailable"),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", True, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(any("-X POST" in " ".join(call) for call in mock.calls))

    def test_empty_files_stdout_fails_closed(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=0)],
            files_response=CommandResult(0, "   "),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.files_complete)

    def test_dismissed_partner_approval_does_not_satisfy_recheck(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        pr = make_pr(head_sha=sha, changed_files=1, labels=["type:chore", "area:repo", "needs:joint-review"])
        reviews = [{"user": {"login": "essmohvalova"}, "state": "DISMISSED", "commit_id": sha}]
        mock = MockGhApi(
            pr_responses=[pr, pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 1, "deletions": 0}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 403 Forbidden"),
            reviews_responses=[
                CommandResult(0, json.dumps(reviews)),
                CommandResult(0, json.dumps(reviews)),
            ],
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("@essmohvalova" in e for e in result.errors))

    def test_refetch_failure_after_write_error_still_fails_closed(self) -> None:
        pr = make_pr(changed_files=1, labels=["type:chore", "area:repo"])

        class FailingRefetchApi(MockGhApi):
            def __init__(self) -> None:
                super().__init__(
                    pr_responses=[pr],
                    files_response=CommandResult(
                        0,
                        json.dumps([{"filename": "docs/adrs/ADR-0001.md", "additions": 1, "deletions": 0}]),
                    ),
                    label_post_response=CommandResult(1, "", "HTTP 500"),
                )
                self.pr_reads = 0

            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args[-1] == "repos/o/r/pulls/54" and "-X" not in args:
                    self.pr_reads += 1
                    if self.pr_reads > 1:
                        return CommandResult(1, "", "HTTP 503 Service Unavailable")
                return super().__call__(args, check)

        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=FailingRefetchApi())
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("needs:joint-review" in e for e in result.errors))


class TestPrPolicyRenamesAndSize(unittest.TestCase):
    def test_rename_out_of_critical_dir_triggers_joint_review_and_counts_loc_once(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "docs/archive.md",
                            "previous_filename": "docs/adrs/ADR-0001-example.md",
                            "status": "renamed",
                            "additions": 2,
                            "deletions": 1,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.needs_partner_review)
        self.assertEqual(result.net_loc, 3)
        self.assertEqual(len(result.critical_hits), 1)
        self.assertTrue(any("/labels" in " ".join(call) for call in mock.calls))
        self.assertTrue(any("/requested_reviewers" in " ".join(call) for call in mock.calls))

    def test_rename_into_critical_dir_triggers_joint_review(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "crates/guanxi-contract/src/new_port.rs",
                            "previous_filename": "docs/scratch_port.rs",
                            "status": "renamed",
                            "additions": 10,
                            "deletions": 0,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.needs_partner_review)
        self.assertEqual(result.net_loc, 10)
        self.assertEqual(len(result.critical_hits), 1)

    def test_ordinary_rename_outside_critical_dirs_does_not_trigger_and_counts_loc_once(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "docs/new-name.md",
                            "previous_filename": "docs/old-name.md",
                            "status": "renamed",
                            "additions": 205,
                            "deletions": 195,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.needs_partner_review)
        self.assertEqual(result.net_loc, 400)
        self.assertEqual(result.critical_hits, [])
        self.assertFalse(any("/labels" in " ".join(call) for call in mock.calls))
        self.assertFalse(any("/requested_reviewers" in " ".join(call) for call in mock.calls))

    def test_paginated_files_response_parsed_across_multiple_arrays(self) -> None:
        page1 = json.dumps([{"filename": "docs/a.md", "additions": 10, "deletions": 0}])
        page2 = json.dumps([{"filename": "docs/b.md", "additions": 5, "deletions": 2}])
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=2)],
            files_response=CommandResult(0, page1 + "\n" + page2),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.files_complete)
        self.assertEqual(result.net_loc, 17)
        self.assertFalse(result.needs_partner_review)

    def test_rename_out_of_github_dir_triggers_joint_review(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "scripts/old_ci.yml",
                            "previous_filename": ".github/workflows/old_ci.yml",
                            "status": "renamed",
                            "additions": 1,
                            "deletions": 1,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.needs_partner_review)
        self.assertEqual(result.net_loc, 2)
        self.assertEqual(len(result.critical_hits), 1)

    def test_rename_regular_file_into_excluded_dir_still_counts_loc(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "packages/contract-ts/src/moved.ts",
                            "previous_filename": "apps/guanxi-ui/src/moved.ts",
                            "status": "renamed",
                            "additions": 401,
                            "deletions": 0,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "54", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.net_loc, 401)
        self.assertTrue(result.needs_partner_review)

    def test_schema_fixture_changes_are_excluded_from_net_loc(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "fixtures/schema/guanxi-contract-v0.9.schema.json",
                            "status": "modified",
                            "additions": 650,
                            "deletions": 120,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "56", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.net_loc, 0)
        self.assertFalse(result.needs_partner_review)

    def test_rename_regular_file_into_schema_dir_still_counts_loc(self) -> None:
        mock = MockGhApi(
            pr_responses=[make_pr(changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps(
                    [
                        {
                            "filename": "fixtures/schema/moved.json",
                            "previous_filename": "apps/guanxi-ui/src/moved.json",
                            "status": "renamed",
                            "additions": 401,
                            "deletions": 0,
                        }
                    ]
                ),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "56", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.net_loc, 401)
        self.assertTrue(result.needs_partner_review)


class TestPrPolicyHardening(unittest.TestCase):
    def test_graphql_null_chain_and_bad_json_fail_safely(self) -> None:
        class CustomApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args and args[0] == "graphql":
                    return CommandResult(0, json.dumps({"data": {"repository": None}}))
                return super().__call__(args, check)

        mock = CustomApi(
            pr_responses=[make_pr(body="no issue ref", changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": None, "deletions": None}]),
            ),
        )
        result = pr_policy.evaluate_pr("o/r", "70", "ready_for_review", False, gh_api=mock)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.files_complete)
        self.assertTrue(any("additions" in e for e in result.errors))

        # Non-object assignees JSON does not crash with AttributeError.
        class BadAssigneesApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if "-X" in args and "/assignees" in " ".join(args):
                    return CommandResult(0, "[]")
                return super().__call__(args, check)

        pr_no_assignee = make_pr(changed_files=1)
        pr_no_assignee["assignees"] = []
        res_bad = pr_policy.evaluate_pr(
            "o/r",
            "71",
            "ready_for_review",
            False,
            gh_api=BadAssigneesApi(
                pr_responses=[pr_no_assignee],
                files_response=CommandResult(
                    0,
                    json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
                ),
            ),
        )
        self.assertEqual(res_bad.exit_code, 1)
        self.assertTrue(any("assignee" in e for e in res_bad.errors))

    def test_check_runs_pagination_startup_failure_and_fail_closed(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        page1 = {
            "total_count": 101,
            "check_runs": [{"name": f"ok-{i}", "conclusion": "success"} for i in range(100)],
        }
        page2 = {
            "total_count": 101,
            "check_runs": [{"name": "Unit tests", "conclusion": "startup_failure"}],
        }

        class MultiPageChecksApi(MockGhApi):
            def __init__(self) -> None:
                super().__init__(
                    pr_responses=[make_pr(head_sha=sha, changed_files=1)],
                    files_response=CommandResult(
                        0,
                        json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
                    ),
                )
                self.check_pages: list[str] = []

            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if "/check-runs" in " ".join(args):
                    self.check_pages.append(args[-1])
                    if args[-1].endswith("&page=1"):
                        return CommandResult(0, json.dumps(page1))
                    if args[-1].endswith("&page=2"):
                        return CommandResult(0, json.dumps(page2))
                return super().__call__(args, check)

        api = MultiPageChecksApi()
        result = pr_policy.evaluate_pr("o/r", "72", "ready_for_review", False, gh_api=api)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(len(api.check_pages), 2)
        self.assertTrue(any("startup_failure" in e for e in result.errors))

        # Ready PR with HTTP 502 on check-runs fails closed.
        api_err = MockGhApi(
            pr_responses=[make_pr(head_sha=sha, changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
            ),
            check_runs_response=CommandResult(1, "", "HTTP 502"),
        )
        res_err = pr_policy.evaluate_pr("o/r", "73", "ready_for_review", False, gh_api=api_err)
        self.assertEqual(res_err.exit_code, 1)
        self.assertTrue(any("check-runs" in e for e in res_err.errors))

        # Incomplete check-runs (`len(runs) < total_count`) fails closed.
        api_short = MockGhApi(
            pr_responses=[make_pr(head_sha=sha, changed_files=1)],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
            ),
            check_runs_response=CommandResult(0, json.dumps({"total_count": 5, "check_runs": []})),
        )
        res_short = pr_policy.evaluate_pr("o/r", "74", "ready_for_review", False, gh_api=api_short)
        self.assertEqual(res_short.exit_code, 1)
        self.assertTrue(any("неполон" in e for e in res_short.errors))

    def test_convert_pull_request_to_draft_checks_graphql_response(self) -> None:
        # rc=0 with GraphQL errors must NOT pretend PR became Draft.
        class GqlErrApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args and args[0] == "graphql" and "convertPullRequestToDraft" in " ".join(args):
                    return CommandResult(0, json.dumps({"errors": [{"message": "forbidden"}]}))
                return super().__call__(args, check)

        res_err = pr_policy.evaluate_pr(
            "o/r",
            "75",
            "opened",
            False,
            gh_api=GqlErrApi(
                pr_responses=[make_pr(draft=False, changed_files=1)],
                files_response=CommandResult(
                    0,
                    json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
                ),
            ),
        )
        self.assertEqual(res_err.exit_code, 1)
        self.assertTrue(any("Draft" in e for e in res_err.errors))
        self.assertIn("Ready for review", "\n".join(res_err.summary_lines))

        # Valid isDraft: true converts cleanly and skips Ready-PR check-runs error.
        class GqlOkApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args and args[0] == "graphql" and "convertPullRequestToDraft" in " ".join(args):
                    return CommandResult(
                        0,
                        json.dumps({"data": {"convertPullRequestToDraft": {"pullRequest": {"isDraft": True}}}}),
                    )
                return super().__call__(args, check)

        res_ok = pr_policy.evaluate_pr(
            "o/r",
            "76",
            "opened",
            False,
            gh_api=GqlOkApi(
                pr_responses=[make_pr(draft=False, changed_files=1)],
                files_response=CommandResult(
                    0,
                    json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
                ),
                check_runs_response=CommandResult(1, "", "HTTP 502"),
            ),
        )
        self.assertEqual(res_ok.exit_code, 0)
        self.assertIn("Draft", "\n".join(res_ok.summary_lines))

    def test_case_insensitive_logins_and_third_party_author_fallback(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        # Author lowercase, requested reviewer uppercase: matches without duplicate POST.
        api_ci = MockGhApi(
            pr_responses=[
                make_pr(
                    author="mattoyuzuru",
                    head_sha=sha,
                    changed_files=1,
                    labels=["type:chore", "area:repo", "needs:joint-review"],
                    requested_reviewers=["ESSMOHVALOVA"],
                )
            ],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "Cargo.toml", "additions": 1, "deletions": 0}]),
            ),
        )
        res_ci = pr_policy.evaluate_pr("o/r", "77", "ready_for_review", False, gh_api=api_ci)
        self.assertEqual(res_ci.exit_code, 0)
        self.assertTrue(res_ci.needs_partner_review)
        self.assertFalse(any("/requested_reviewers" in " ".join(call) for call in api_ci.calls))

        # 3rd-party / bot author on critical Ready PR triggers fallback reviewer request and fails closed on error.
        api_bot = MockGhApi(
            pr_responses=[
                make_pr(
                    author="dependabot[bot]",
                    head_sha=sha,
                    changed_files=1,
                    labels=["type:chore", "area:repo"],
                ),
                make_pr(
                    author="dependabot[bot]",
                    head_sha=sha,
                    changed_files=1,
                    labels=["type:chore", "area:repo", "needs:joint-review"],
                ),
            ],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "scripts/arch_fitness.py", "additions": 2, "deletions": 1}]),
            ),
            review_post_response=CommandResult(1, "", "HTTP 403"),
        )
        res_bot = pr_policy.evaluate_pr("o/r", "78", "ready_for_review", False, gh_api=api_bot)
        self.assertEqual(res_bot.exit_code, 1)
        self.assertTrue(any("TEAM_PARTNER" in e for e in res_bot.errors))

    def test_new_critical_paths_and_escaping(self) -> None:
        self.assertTrue(pr_policy.is_critical_path("scripts/arch_fitness.py"))
        self.assertTrue(pr_policy.is_critical_path("scripts/fitness_lib/checks.py"))
        self.assertTrue(pr_policy.is_critical_path("Cargo.toml"))
        self.assertTrue(pr_policy.is_critical_path(".cargo/config.toml"))
        self.assertTrue(pr_policy.is_critical_path("crates/guanxid/.cargo/config.toml"))
        # CR4-C-01: case-insensitive critical-path matching (fail-closed on macOS/Windows).
        for mixed_case in (
            ".CARGO/config.toml",
            "crates/guanxid/.CARGO/config.toml",
            "POLICY/a.cedar",
            "crates/guanxid/VAULT/secret.txt",
            "Cargo.TOML",
        ):
            self.assertTrue(
                pr_policy.is_critical_path(mixed_case),
                f"Expected case-insensitive critical path hit for {mixed_case!r}",
            )
        self.assertFalse(pr_policy.is_critical_path("Cargo.toml.bak"))
        self.assertFalse(pr_policy.is_critical_path("Cargo.TOML.bak"))
        self.assertFalse(pr_policy.is_critical_path("scripts/other.py"))

        self.assertEqual(pr_policy._escape_workflow_command("a%b\rc\nd"), "a%25b%0Dc%0Ad")
        self.assertEqual(pr_policy._escape_md_cell("a|b\nc\r\nd"), r"a\|b<br>c<br>d")

        pr_ms = make_pr(changed_files=1)
        pr_ms["milestone"] = {"title": "S1 | Alpha\nBeta"}
        api = MockGhApi(
            pr_responses=[pr_ms],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
            ),
        )
        res = pr_policy.evaluate_pr("o/r", "79", "ready_for_review", False, gh_api=api)
        summary = "\n".join(res.summary_lines)
        self.assertIn(r"S1 \| Alpha<br>Beta", summary)

    def test_default_gh_api_handles_timeout(self) -> None:
        from unittest import mock as umock

        with umock.patch(
            "pr_policy.subprocess.run",
            side_effect=pr_policy.subprocess.TimeoutExpired(cmd="gh", timeout=30),
        ):
            res = pr_policy.default_gh_api(["repos/o/r/pulls/1"], check=False)
            self.assertEqual(res.returncode, 124)
            self.assertIn("timed out", res.stderr)

    def test_default_gh_api_uses_explicit_utf8_and_handles_decode_error(self) -> None:
        from unittest import mock as umock

        fake_proc = umock.Mock(returncode=0, stdout="{}", stderr="")
        with umock.patch("pr_policy.subprocess.run", return_value=fake_proc) as mocked_run:
            res = pr_policy.default_gh_api(["repos/o/r/pulls/1"], check=True)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(mocked_run.call_args.kwargs.get("encoding"), "utf-8")
        self.assertEqual(mocked_run.call_args.kwargs.get("errors"), "strict")

        with umock.patch(
            "pr_policy.subprocess.run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ):
            res_err = pr_policy.default_gh_api(["repos/o/r/pulls/1"], check=False)
            self.assertEqual(res_err.returncode, 125)
            self.assertIn("UTF-8", res_err.stderr)
            with self.assertRaisesRegex(RuntimeError, "UTF-8"):
                pr_policy.default_gh_api(["repos/o/r/pulls/1"], check=True)

    def test_inspect_pr_files_rejects_invalid_additions_and_deletions(self) -> None:
        for bad_val in (None, -1, "5", True, False, 1.5):
            with self.assertRaises(ValueError, msg=f"additions={bad_val!r} must fail closed"):
                pr_policy.inspect_pr_files([{"filename": "README.md", "additions": bad_val, "deletions": 0}])
            with self.assertRaises(ValueError, msg=f"deletions={bad_val!r} must fail closed"):
                pr_policy.inspect_pr_files([{"filename": "README.md", "additions": 0, "deletions": bad_val}])
        net_loc, hits = pr_policy.inspect_pr_files([{"filename": "README.md", "additions": 0, "deletions": 3}])
        self.assertEqual((net_loc, hits), (3, []))

    def test_missing_or_null_pr_metadata_fields_fail_closed(self) -> None:
        for mut_name, mut_fn in (
            ("null_user", lambda p: p.__setitem__("user", None)),
            ("empty_login", lambda p: p["user"].__setitem__("login", "  ")),
            ("null_head", lambda p: p.__setitem__("head", None)),
            ("empty_sha", lambda p: p["head"].__setitem__("sha", "")),
            ("missing_node_id", lambda p: p.pop("node_id")),
        ):
            pr = make_pr(changed_files=1)
            mut_fn(pr)
            api = MockGhApi(
                pr_responses=[pr],
                files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
            )
            res = pr_policy.evaluate_pr("o/r", "80", "ready_for_review", False, gh_api=api)
            self.assertEqual(res.exit_code, 1, f"{mut_name} must fail closed")
            self.assertTrue(res.errors, f"{mut_name} must record an error")

    def test_pr_policy_check_run_skip_cannot_be_spoofed(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        # Active github-actions 'PR policy' self-check is skipped.
        for self_run in (
            {"name": "PR policy", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
            {"name": "PR policy", "status": "queued", "conclusion": None},
        ):
            api = MockGhApi(
                pr_responses=[make_pr(head_sha=sha, changed_files=1)],
                files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
                check_runs_response=CommandResult(0, json.dumps({"total_count": 1, "check_runs": [self_run]})),
            )
            res = pr_policy.evaluate_pr("o/r", "81", "ready_for_review", False, gh_api=api)
            self.assertEqual(res.exit_code, 0, f"Genuine self check should pass: {res.errors}")

        # Completed failed 'PR policy' check, non-null conclusion, non-active status, OR spoofed app MUST fail.
        for spoof_run in (
            {"name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"name": "PR policy", "status": "in_progress", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"name": "PR policy", "status": None, "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"name": "PR policy", "status": "waiting", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"name": "PR policy", "status": "in_progress", "conclusion": "failure", "app": {"slug": "evil-app"}},
            {"name": "PR policy", "status": "in_progress", "conclusion": "failure", "app": "evil"},
        ):
            api = MockGhApi(
                pr_responses=[make_pr(head_sha=sha, changed_files=1)],
                files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
                check_runs_response=CommandResult(0, json.dumps({"total_count": 1, "check_runs": [spoof_run]})),
            )
            res = pr_policy.evaluate_pr("o/r", "82", "ready_for_review", False, gh_api=api)
            self.assertEqual(res.exit_code, 1, f"Spoofed/completed failed PR policy check must block: {spoof_run}")
            self.assertTrue(any("PR policy" in e for e in res.errors))

    def test_non_bool_draft_fails_closed(self) -> None:
        for bad_draft in ("false", "true", None, 0, 1):
            pr = make_pr(changed_files=1)
            pr["draft"] = bad_draft
            api = MockGhApi(
                pr_responses=[pr],
                files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
            )
            res = pr_policy.evaluate_pr("o/r", "84", "ready_for_review", False, gh_api=api)
            self.assertEqual(res.exit_code, 1, f"draft={bad_draft!r} must fail closed")
            self.assertTrue(any("draft" in e for e in res.errors), f"Expected draft metadata error: {res.errors}")

    def test_milestone_and_closing_issues_error_are_sanitized(self) -> None:
        class BadClosingRefsApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args and args[0] == "graphql" and "closingIssuesReferences" in " ".join(args):
                    return CommandResult(0, "{bad")
                return super().__call__(args, check)

        pr = make_pr(body="no issue ref", changed_files=1)
        pr["milestone"] = {"title": "S1\n## EvilMs\n<script>alert(1)</script>`[pwn](https://evil)`"}
        api = BadClosingRefsApi(
            pr_responses=[pr],
            files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
        )
        from unittest import mock as umock

        with umock.patch.object(
            pr_policy,
            "_parse_json_object",
            wraps=pr_policy._parse_json_object,
        ) as mocked_parse:
            def side_effect(raw: str, label: str) -> dict:
                if label == "closingIssuesReferences":
                    raise ValueError("oops\n### EvilRefs\n<img src=x>`[bad](https://evil)`")
                return pr_policy.json.loads(raw)

            mocked_parse.side_effect = side_effect
            res = pr_policy.evaluate_pr("o/r", "85", "ready_for_review", False, gh_api=api)

        summary = "\n".join(res.summary_lines)
        for forbidden in ("## EvilMs", "### EvilRefs", "<script>", "<img src=x>", r"`[pwn](https://evil)`", r"`[bad](https://evil)`"):
            self.assertNotIn(forbidden, summary, f"Unsanitized string leaked into summary:\n{summary}")

    def test_summary_sanitizes_untrusted_notes_and_errors(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"
        evil_author = "bot\n## InjectedHeading\n- FakeItem"
        evil_run = "Unit\n## FakeCheck\n<script>x</script>`[pwn](https://evil)`"

        class EvilGqlApi(MockGhApi):
            def __call__(self, args: list[str], check: bool = True) -> CommandResult:
                if args and args[0] == "graphql" and "convertPullRequestToDraft" in " ".join(args):
                    return CommandResult(0, json.dumps({"errors": [{"message": "boom\n### EvilGql"}]}))
                if "-X" in args and "/assignees" in " ".join(args):
                    return CommandResult(1, "", "denied\n## EvilStderr")
                return super().__call__(args, check)

        pr = make_pr(author=evil_author, draft=False, head_sha=sha, changed_files=1)
        pr["assignees"] = []
        api = EvilGqlApi(
            pr_responses=[pr],
            files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
            check_runs_response=CommandResult(
                0,
                json.dumps({"total_count": 1, "check_runs": [{"name": evil_run, "conclusion": "failure"}]}),
            ),
        )
        res = pr_policy.evaluate_pr("o/r", "83", "opened", False, gh_api=api)
        self.assertEqual(res.exit_code, 1)
        summary = "\n".join(res.summary_lines)
        for forbidden_line in ("## InjectedHeading", "- FakeItem", "## FakeCheck", "### EvilGql", "## EvilStderr"):
            self.assertNotIn(f"\n{forbidden_line}", summary, f"Unescaped injection in summary:\n{summary}")
        self.assertNotIn("<script>", summary)

    def test_author_backtick_code_span_breakout_and_whitespace_milestone(self) -> None:
        # CR3-C-07: backticks inside untrusted author must never break out of `@{author}` code span,
        # and whitespace-only milestone title must render as unset (`⚠️ | не задан`).
        evil_author = "bot`[pwn](https://evil.com)`"
        pr = make_pr(author=evil_author, changed_files=1)
        pr["milestone"] = {"title": "   "}
        api = MockGhApi(
            pr_responses=[pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
            ),
        )
        res = pr_policy.evaluate_pr("o/r", "86", "ready_for_review", False, gh_api=api)
        self.assertEqual(res.exit_code, 0)
        summary = "\n".join(res.summary_lines)
        self.assertNotIn(r"\`", summary)
        self.assertNotIn("[pwn](https://evil.com)", summary)
        assignee_lines = [line for line in res.summary_lines if line.startswith("| Assignee |")]
        self.assertEqual(len(assignee_lines), 1)
        self.assertEqual(assignee_lines[0].count("`"), 2, f"Code-span breakout in: {assignee_lines[0]}")
        self.assertIn(r"`@bot'\[pwn\](https://evil.com)'`", assignee_lines[0])
        self.assertIn("| Milestone (рекомендуется) | ⚠️ | не задан |", res.summary_lines)

    def test_assignee_pipe_is_escaped_once_not_double_escaped(self) -> None:
        # CR4-C-04: Assignee cell must not wrap already-sanitized text in _escape_md_cell().
        pr = make_pr(author="bot|evil", changed_files=1)
        api = MockGhApi(
            pr_responses=[pr],
            files_response=CommandResult(
                0,
                json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}]),
            ),
        )
        res = pr_policy.evaluate_pr("o/r", "87", "ready_for_review", False, gh_api=api)
        self.assertEqual(res.exit_code, 0)
        summary = "\n".join(res.summary_lines)
        assignee_lines = [line for line in res.summary_lines if line.startswith("| Assignee |")]
        self.assertEqual(len(assignee_lines), 1)
        self.assertIn(r"`@bot\|evil`", assignee_lines[0])
        self.assertNotIn(r"\\|", summary)

    def test_dedupe_latest_check_runs_handles_cancelled_self_and_reruns_fail_closed(self) -> None:
        sha = "23c8472cc1033e12379afc7e85bea054c6235292"

        def _eval(check_runs: list[dict]) -> pr_policy.PolicyResult:
            api = MockGhApi(
                pr_responses=[make_pr(head_sha=sha, changed_files=1)],
                files_response=CommandResult(0, json.dumps([{"filename": "README.md", "additions": 1, "deletions": 0}])),
                check_runs_response=CommandResult(
                    0,
                    json.dumps({"total_count": len(check_runs), "check_runs": check_runs}),
                ),
            )
            return pr_policy.evaluate_pr("o/r", "88", "ready_for_review", False, gh_api=api)

        # 1. Superseded cancelled/failed 'PR policy' runs from edited/labeled events are cleared by active self run.
        res_self = _eval([
            {"id": 100, "name": "PR policy", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
            {"id": 101, "name": "PR policy", "status": "completed", "conclusion": "cancelled", "app": {"slug": "github-actions"}},
            {"id": 102, "name": "PR policy", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
            {"id": 103, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_self.exit_code, 0, f"Active self run should supersede cancelled self run: {res_self.errors}")

        # 2. A completed passing re-run supersedes an earlier failed run of the same (app.slug, name).
        res_rerun_ok = _eval([
            {"id": 200, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"id": 201, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_rerun_ok.exit_code, 0, f"Newer completed success should supersede older failure: {res_rerun_ok.errors}")

        # 3. An in_progress re-run MUST NOT clear an older completed failure.
        res_rerun_wip = _eval([
            {"id": 200, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"id": 201, "name": "Unit tests", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_rerun_wip.exit_code, 1)
        self.assertTrue(any("Unit tests (failure)" in e for e in res_rerun_wip.errors))

        # 4. A newer completed failure overrides an older success.
        res_regress = _eval([
            {"id": 200, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
            {"id": 201, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_regress.exit_code, 1)
        self.assertTrue(any("Unit tests (failure)" in e for e in res_regress.errors))

        # 5. Third-party app named 'PR policy' is NEVER collapsed with github-actions and MUST still block.
        res_spoof_app = _eval([
            {"id": 300, "name": "PR policy", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
            {"id": 301, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "evil-app"}},
        ])
        self.assertEqual(res_spoof_app.exit_code, 1)
        self.assertTrue(any("PR policy (failure)" in e for e in res_spoof_app.errors))

        # 6. Malformed/non-active 'PR policy' status cannot mask an older completed failure.
        res_waiting = _eval([
            {"id": 400, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"id": 401, "name": "PR policy", "status": "waiting", "conclusion": None, "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_waiting.exit_code, 1)
        self.assertTrue(any("PR policy (failure)" in e for e in res_waiting.errors))

        # 7. Equal-ID duplicate entries fail closed (prefer blocking conclusion) regardless of order.
        for ordered in (
            [
                {"id": 500, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
                {"id": 500, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
            ],
            [
                {"id": 500, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
                {"id": 500, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            ],
        ):
            res_dup = _eval(ordered)
            self.assertEqual(res_dup.exit_code, 1)
            self.assertTrue(any("Unit tests (failure)" in e for e in res_dup.errors))

        # 8. Non-completed run with non-blocking conclusion cannot hide an older completed failure.
        res_fake_wip_ok = _eval([
            {"id": 600, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            {"id": 601, "name": "Unit tests", "status": "in_progress", "conclusion": "success", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_fake_wip_ok.exit_code, 1)
        self.assertTrue(any("Unit tests (failure)" in e for e in res_fake_wip_ok.errors))

        # 9. Non-passing / malformed completed conclusions MUST NOT clear a prior blocking failure,
        # while a standalone optional skipped check (e.g. E2E tests) remains non-blocking.
        res_skipped_only = _eval([
            {"id": 650, "name": "E2E tests", "status": "completed", "conclusion": "skipped", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_skipped_only.exit_code, 0)

        for non_passing in ("stale", "skipped", "neutral", "", "bogus", False, 0, [], {}):
            for check_name in ("Unit tests", "PR policy"):
                res_np = _eval([
                    {"id": 700, "name": check_name, "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
                    {"id": 701, "name": check_name, "status": "completed", "conclusion": non_passing, "app": {"slug": "github-actions"}},
                ])
                self.assertEqual(res_np.exit_code, 1, f"{check_name} conclusion={non_passing!r} must not clear failure")
                self.assertTrue(any(f"{check_name} (failure)" in e for e in res_np.errors))

        # 10. Unhashable status / conclusion MUST fail closed cleanly without raising TypeError.
        res_unhashable_status = _eval([
            {"id": 750, "name": "PR policy", "status": {}, "conclusion": None, "app": {"slug": "github-actions"}},
            {"id": 751, "name": "Unit tests", "status": "completed", "conclusion": [], "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_unhashable_status.exit_code, 1)
        self.assertTrue(any("Unit tests (invalid:list)" in e for e in res_unhashable_status.errors))

        # 11. Equal-ID PR policy (in_progress vs failure) and blocking-vs-blocking determinism.
        for ordered_self in (
            [
                {"id": 800, "name": "PR policy", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
                {"id": 800, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            ],
            [
                {"id": 800, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
                {"id": 800, "name": "PR policy", "status": "in_progress", "conclusion": None, "app": {"slug": "github-actions"}},
            ],
        ):
            res_eq_self = _eval(ordered_self)
            self.assertEqual(res_eq_self.exit_code, 1)
            self.assertTrue(any("PR policy (failure)" in e for e in res_eq_self.errors))

        for ordered_blk in (
            [
                {"id": 810, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
                {"id": 810, "name": "PR policy", "status": "completed", "conclusion": "cancelled", "app": {"slug": "github-actions"}},
            ],
            [
                {"id": 810, "name": "PR policy", "status": "completed", "conclusion": "cancelled", "app": {"slug": "github-actions"}},
                {"id": 810, "name": "PR policy", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
            ],
        ):
            res_blk = _eval(ordered_blk)
            self.assertEqual(res_blk.exit_code, 1)
            self.assertTrue(any("PR policy (failure)" in e for e in res_blk.errors), f"Expected deterministic failure, got: {res_blk.errors}")

        # 12. Reversed ID order, queued self run superseding cancelled, and lone cancelled PR policy.
        res_rev_queued = _eval([
            {"id": 902, "name": "PR policy", "status": "queued", "conclusion": None, "app": {"slug": "github-actions"}},
            {"id": 901, "name": "PR policy", "status": "completed", "conclusion": "cancelled", "app": {"slug": "github-actions"}},
            {"id": 904, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
            {"id": 903, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_rev_queued.exit_code, 0, f"Reversed IDs + queued self should pass: {res_rev_queued.errors}")

        res_lone_cancelled = _eval([
            {"id": 905, "name": "PR policy", "status": "completed", "conclusion": "cancelled", "app": {"slug": "github-actions"}},
        ])
        self.assertEqual(res_lone_cancelled.exit_code, 1)
        self.assertTrue(any("PR policy (cancelled)" in e for e in res_lone_cancelled.errors))

        # 13. Unkeyed check-runs neither mask keyed failures nor get masked by keyed successes.
        unkeyed_templates = (
            {"id": 0, "name": "Unit tests", "app": {"slug": "github-actions"}},
            {"id": -1, "name": "Unit tests", "app": {"slug": "github-actions"}},
            {"id": True, "name": "Unit tests", "app": {"slug": "github-actions"}},
            {"id": None, "name": "Unit tests", "app": {"slug": "github-actions"}},
            {"id": "123", "name": "Unit tests", "app": {"slug": "github-actions"}},
            {"id": 950, "name": "Unit tests"},
            {"id": 951, "name": "Unit tests", "app": "bad"},
            {"id": 952, "name": "", "app": {"slug": "github-actions"}},
            {"id": 953, "name": "Unit tests", "app": {"slug": []}},
            {"id": 954, "name": "Unit tests", "app": {"slug": ""}},
        )
        for tpl in unkeyed_templates:
            bad_fail = {**tpl, "status": "completed", "conclusion": "failure"}
            res_unkeyed_fail = _eval([
                bad_fail,
                {"id": 999, "name": "Unit tests", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
            ])
            self.assertEqual(res_unkeyed_fail.exit_code, 1, f"Unkeyed failure must not be masked: {bad_fail}")

            bad_ok = {**tpl, "status": "completed", "conclusion": "success"}
            res_unkeyed_ok = _eval([
                {"id": 100, "name": "Unit tests", "status": "completed", "conclusion": "failure", "app": {"slug": "github-actions"}},
                bad_ok,
            ])
            self.assertEqual(res_unkeyed_ok.exit_code, 1, f"Unkeyed success must not mask keyed failure: {bad_ok}")
            self.assertTrue(any("Unit tests (failure)" in e for e in res_unkeyed_ok.errors))


if __name__ == "__main__":
    unittest.main()
