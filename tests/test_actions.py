"""Tests for risk routing and approval authorization."""

import asyncio
from collections.abc import Awaitable, Callable

import pytest

from actions import (
    ActionRequest,
    ActionRouter,
    ActionType,
    ApprovalProvider,
    GitHubActionExecutor,
    GitHubApprovalProvider,
    parse_github_issue_url,
)
from validate import validate_code_gen_output


class MockGitHub:
    def __init__(self):
        self.comments: list[tuple[str, str, int, str]] = []

    async def post_comment(self, owner: str, repo: str, issue_number: int, body: str) -> None:
        self.comments.append((owner, repo, issue_number, body))


def test_github_issue_url_requires_real_github_host():
    with pytest.raises(ValueError):
        parse_github_issue_url("https://evil.example/github.com/org/repo/issues/1")

    with pytest.raises(ValueError):
        parse_github_issue_url("https://github.com.evil.example/org/repo/issues/1")

    assert parse_github_issue_url("https://github.com/org/repo/pull/42") == (
        "org",
        "repo",
        "pull",
        42,
    )


def test_approval_is_rejected_without_authorizer_or_on_wrong_issue():
    async def run():
        github = MockGitHub()
        provider = GitHubApprovalProvider(github, "org", "repo")
        request = ActionRequest(
            ActionType.CLOSE_ISSUE,
            0.5,
            {},
            "https://github.com/org/repo/issues/8",
        )
        called: list[bool] = []

        async def callback(approved: bool) -> None:
            called.append(approved)

        request_id = await provider.request_approval(request, callback)
        command = f"/approve {request_id}"

        assert not await provider.handle_comment(
            command, "untrusted", "https://github.com/org/repo/issues/8"
        )
        assert request_id in provider._pending
        assert not await provider.handle_comment(
            command, "maintainer", "https://github.com/org/repo/issues/9"
        )
        assert called == []

    asyncio.run(run())


def test_only_authorized_maintainer_can_approve_once():
    async def run():
        github = MockGitHub()
        authorized: list[tuple[str, str, int, str]] = []
        provider = GitHubApprovalProvider(
            github,
            "org",
            "repo",
            permission_checker=lambda owner, repo, issue, user: _is_maintainer(
                authorized, owner, repo, issue, user
            ),
        )
        request = ActionRequest(
            ActionType.CLOSE_ISSUE,
            0.5,
            {},
            "https://github.com/org/repo/issues/8",
        )
        outcomes = []

        async def callback(approved):
            outcomes.append(approved)

        request_id = await provider.request_approval(request, callback)
        assert await provider.handle_comment(
            f"/approve {request_id}", "maintainer", "https://github.com/org/repo/issues/8"
        )
        assert not await provider.handle_comment(
            f"/approve {request_id}", "maintainer", "https://github.com/org/repo/issues/8"
        )
        assert outcomes == [True]
        assert authorized == [("org", "repo", 8, "maintainer")]

    asyncio.run(run())


async def _is_maintainer(
    records: list[tuple[str, str, int, str]],
    owner: str,
    repo: str,
    issue: int,
    user: str,
) -> bool:
    records.append((owner, repo, issue, user))
    return user == "maintainer"


@pytest.mark.parametrize(
    "action_type",
    [
        ActionType.DEPLOY,
        ActionType.MERGE_PR,
        ActionType.CREATE_PR,
        ActionType.UPDATE_PR,
        ActionType.PUSH_COMMIT,
    ],
)
def test_critical_action_is_submitted_for_approval(action_type):
    class ApprovalStub(ApprovalProvider):
        def __init__(self):
            self.requests: list[tuple[ActionRequest, Callable[[bool], Awaitable[None]]]] = []

        async def request_approval(
            self,
            request: ActionRequest,
            callback: Callable[[bool], Awaitable[None]],
        ) -> str:
            self.requests.append((request, callback))
            return "approval-id"

        async def cancel_approval(self, request_id: str) -> bool:
            return True

    async def run():
        provider = ApprovalStub()
        router = ActionRouter(provider, lambda request: asyncio.sleep(0))
        request = ActionRequest(
            action_type,
            1.0,
            {},
            "https://github.com/org/repo/issues/8",
        )

        decision = await router.route(request)

        assert decision.requires_approval
        assert not decision.should_execute
        assert decision.approval_request_id == "approval-id"
        assert len(provider.requests) == 1

    asyncio.run(run())


def test_action_confidence_must_be_valid():
    with pytest.raises(ValueError):
        ActionRequest(ActionType.ADD_LABEL, 1.1, {}, "https://github.com/org/repo/issues/1")

    with pytest.raises(ValueError):
        ActionRequest(ActionType.ADD_LABEL, True, {}, "https://github.com/org/repo/issues/1")


def test_executor_rejects_repositories_outside_allowlist():
    executor = GitHubActionExecutor(MockGitHub(), {("org", "repo")})
    request = ActionRequest(
        ActionType.ADD_COMMENT,
        1.0,
        {"body": "comment"},
        "https://github.com/other/repo/issues/8",
    )

    with pytest.raises(PermissionError):
        asyncio.run(executor.execute(request))


def test_merge_action_requires_pull_request_url():
    executor = GitHubActionExecutor(MockGitHub(), {("org", "repo")})
    request = ActionRequest(
        ActionType.MERGE_PR,
        1.0,
        {"method": "squash"},
        "https://github.com/org/repo/issues/8",
    )

    with pytest.raises(ValueError):
        asyncio.run(executor.execute(request))


def test_new_file_diff_is_validated_and_traversal_is_rejected():
    new_file = """```diff
--- /dev/null
+++ b/src/new_module.py
@@ -0,0 +1 @@
+print("hello")
```"""
    result = validate_code_gen_output(new_file)
    assert result is not None
    assert result.files_changed == ["src/new_module.py"]

    traversal = """```diff
--- a/../../outside.py
+++ b/../../outside.py
@@ -1 +1 @@
-old
+new
```"""
    assert validate_code_gen_output(traversal) is None
