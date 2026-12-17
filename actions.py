"""Action routing with risk-based human-in-the-loop approval."""

import logging
import math
import re
import uuid
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import Enum
from html import escape
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_GITHUB_ISSUE_PATH = re.compile(
    r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(issues|pull)/([1-9]\d*)/?$"
)


def parse_github_issue_url(url: str) -> tuple[str, str, str, int]:
    """Parse and validate a canonical GitHub issue or pull request URL."""
    if not isinstance(url, str):
        raise TypeError("GitHub issue URL must be a string")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid GitHub issue URL") from error
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Expected an https://github.com issue or pull request URL")
    match = _GITHUB_ISSUE_PATH.fullmatch(parsed.path)
    if not match:
        raise ValueError("Expected a GitHub URL ending in /owner/repo/issues/N or /pull/N")
    owner, repo, kind, number = match.groups()
    if owner in {".", ".."} or repo in {".", ".."}:
        raise ValueError("Invalid GitHub repository path")
    return owner, repo, kind, int(number)


class ActionRisk(Enum):
    """Risk levels for bot actions."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionType(Enum):
    """Types of actions the bot can take."""

    # Low risk
    ADD_LABEL = "add_label"
    REMOVE_LABEL = "remove_label"
    ADD_COMMENT = "add_comment"
    ADD_REACTION = "add_reaction"

    # Medium risk
    CLOSE_ISSUE = "close_issue"
    REOPEN_ISSUE = "reopen_issue"
    ASSIGN_USER = "assign_user"
    UNASSIGN_USER = "unassign_user"
    LOCK_ISSUE = "lock_issue"
    UNLOCK_ISSUE = "unlock_issue"
    EDIT_COMMENT = "edit_comment"
    DELETE_COMMENT = "delete_comment"

    # High risk
    MERGE_PR = "merge_pr"
    CREATE_PR = "create_pr"
    UPDATE_PR = "update_pr"
    REQUEST_REVIEW = "request_review"
    DISMISS_REVIEW = "dismiss_review"
    PUSH_COMMIT = "push_commit"

    # Critical risk
    DEPLOY = "deploy"
    RELEASE = "release"
    DELETE_RESOURCE = "delete_resource"
    MANAGE_SECRETS = "manage_secrets"
    MODIFY_PERMISSIONS = "modify_permissions"
    RUN_WORKFLOW = "run_workflow"


# Risk classification mapping
ACTION_RISK_MAP = {
    # Low
    ActionType.ADD_LABEL: ActionRisk.LOW,
    ActionType.REMOVE_LABEL: ActionRisk.LOW,
    ActionType.ADD_COMMENT: ActionRisk.LOW,
    ActionType.ADD_REACTION: ActionRisk.LOW,
    # Medium
    ActionType.CLOSE_ISSUE: ActionRisk.MEDIUM,
    ActionType.REOPEN_ISSUE: ActionRisk.MEDIUM,
    ActionType.ASSIGN_USER: ActionRisk.MEDIUM,
    ActionType.UNASSIGN_USER: ActionRisk.MEDIUM,
    ActionType.LOCK_ISSUE: ActionRisk.MEDIUM,
    ActionType.UNLOCK_ISSUE: ActionRisk.MEDIUM,
    ActionType.EDIT_COMMENT: ActionRisk.MEDIUM,
    ActionType.DELETE_COMMENT: ActionRisk.MEDIUM,
    # High
    ActionType.REQUEST_REVIEW: ActionRisk.HIGH,
    ActionType.DISMISS_REVIEW: ActionRisk.HIGH,
    # Code changes always require human approval, regardless of confidence.
    ActionType.MERGE_PR: ActionRisk.CRITICAL,
    ActionType.CREATE_PR: ActionRisk.CRITICAL,
    ActionType.UPDATE_PR: ActionRisk.CRITICAL,
    ActionType.PUSH_COMMIT: ActionRisk.CRITICAL,
    # Critical
    ActionType.DEPLOY: ActionRisk.CRITICAL,
    ActionType.RELEASE: ActionRisk.CRITICAL,
    ActionType.DELETE_RESOURCE: ActionRisk.CRITICAL,
    ActionType.MANAGE_SECRETS: ActionRisk.CRITICAL,
    ActionType.MODIFY_PERMISSIONS: ActionRisk.CRITICAL,
    ActionType.RUN_WORKFLOW: ActionRisk.CRITICAL,
}


# Confidence thresholds for auto-execution
RISK_THRESHOLDS = {
    ActionRisk.LOW: 0.75,  # Auto-execute if confidence >= 75%
    ActionRisk.MEDIUM: 0.90,  # Require approval unless 90%+
    ActionRisk.HIGH: 0.98,  # Require approval unless 98%+
    ActionRisk.CRITICAL: 1.0,  # ALWAYS require human approval
}


def classify_risk(action: str | ActionType) -> ActionRisk:
    """Return the risk level for an action name or action type."""
    if isinstance(action, str):
        try:
            action = ActionType(action)
        except ValueError:
            if action in {"merge", "deploy", "delete", "secret", "release", "publish"}:
                return ActionRisk.CRITICAL
            if action in {"close", "reopen", "assign", "unassign", "lock", "unlock"}:
                return ActionRisk.MEDIUM
            return ActionRisk.HIGH
    return ACTION_RISK_MAP.get(action, ActionRisk.HIGH)


def should_auto_execute(action: str | ActionType, confidence: float) -> bool:
    """Determine whether an action can execute without approval."""
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not math.isfinite(confidence)
        or not 0 <= confidence <= 1
    ):
        return False
    risk = classify_risk(action)
    return risk != ActionRisk.CRITICAL and confidence >= RISK_THRESHOLDS[risk]


@dataclass
class ActionRequest:
    """A request to perform an action."""

    action_type: ActionType
    confidence: float
    payload: dict
    issue_url: str
    reasoning: str = ""
    metadata: dict | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not math.isfinite(self.confidence)
            or not 0 <= self.confidence <= 1
        ):
            raise ValueError("confidence must be a finite number between 0 and 1")
        if not isinstance(self.action_type, ActionType):
            raise TypeError("action_type must be an ActionType")
        if not isinstance(self.payload, dict):
            raise TypeError("payload must be a dictionary")
        if not isinstance(self.reasoning, str):
            raise TypeError("reasoning must be a string")
        parse_github_issue_url(self.issue_url)
        if self.metadata is None:
            self.metadata = {}
        elif not isinstance(self.metadata, dict):
            raise TypeError("metadata must be a dictionary")


@dataclass
class ActionDecision:
    """Decision on whether to execute an action."""

    should_execute: bool
    requires_approval: bool
    reason: str
    approval_request_id: str | None = None


class ApprovalProvider(ABC):
    """Abstract base for approval mechanisms."""

    @abstractmethod
    async def request_approval(
        self, request: ActionRequest, callback: Callable[[bool], Awaitable[None]]
    ) -> str:
        """
        Request human approval for an action.

        Args:
            request: The action request
            callback: Called with True (approved) or False (denied)

        Returns:
            Approval request ID for tracking
        """
        pass

    @abstractmethod
    async def cancel_approval(self, request_id: str) -> bool:
        """Cancel a pending approval request."""
        pass


class GitHubApprovalProvider(ApprovalProvider):
    """Request approval via GitHub issue comments."""

    def __init__(
        self,
        github_client: Any,
        repo_owner: str,
        repo_name: str,
        permission_checker: Callable[[str, str, int, str], Awaitable[bool]] | None = None,
    ):
        self.github = github_client
        self.repo_owner = repo_owner
        self.repo_name = repo_name
        self.permission_checker = permission_checker
        self._pending: dict[str, tuple[ActionRequest, Callable[[bool], Awaitable[None]]]] = {}

    async def request_approval(
        self, request: ActionRequest, callback: Callable[[bool], Awaitable[None]]
    ) -> str:
        owner, repo, _, issue_number = parse_github_issue_url(request.issue_url)
        if (owner.casefold(), repo.casefold()) != (
            self.repo_owner.casefold(),
            self.repo_name.casefold(),
        ):
            raise ValueError("Approval request URL does not match the configured repository")
        request_id = uuid.uuid4().hex

        # Format approval comment
        risk = ACTION_RISK_MAP[request.action_type]
        action_name = request.action_type.value.replace("_", " ").title()

        safe_reasoning = escape(request.reasoning or "N/A").replace("`", "&#96;")
        comment = (
            f"🤖 **Bot Action Requires Approval**\n\n"
            f"**Action:** {action_name}\n"
            f"**Risk Level:** {risk.value.upper()}\n"
            f"**Confidence:** {request.confidence:.0%}\n"
            f"**Reasoning:** {safe_reasoning[:1000]}\n\n"
            f"**Details:**\n"
        )
        for key, value in request.payload.items():
            safe_key = escape(str(key)).replace("`", "&#96;")
            safe_value = escape(str(value)).replace("`", "&#96;").replace("\n", " ")
            comment += f"- {safe_key}: {safe_value[:500]}\n"

        comment += (
            f"\n---\n"
            f"Reply **`/approve {request_id}`** to approve\n"
            f"Reply **`/deny {request_id}`** to deny\n"
            f"Request ID: `{request_id}`"
        )

        self._pending[request_id] = (request, callback)
        try:
            await self.github.post_comment(self.repo_owner, self.repo_name, issue_number, comment)
        except Exception:
            self._pending.pop(request_id, None)
            raise

        logger.info(f"Approval requested: {request_id} for {action_name}")
        return request_id

    async def cancel_approval(self, request_id: str) -> bool:
        if request_id in self._pending:
            del self._pending[request_id]
            return True
        return False

    async def handle_comment(self, comment_body: str, commenter: str, issue_url: str) -> bool:
        """Handle a maintainer approval or denial on the request's original issue."""
        command = re.fullmatch(
            r"\s*/(approve|deny)\s+([a-f0-9]{32})\s*", comment_body, re.IGNORECASE
        )
        if not command or self.permission_checker is None or not commenter:
            return False

        owner, repo, comment_kind, issue_number = parse_github_issue_url(issue_url)
        if (owner.casefold(), repo.casefold()) != (
            self.repo_owner.casefold(),
            self.repo_name.casefold(),
        ):
            return False

        request_id = command.group(2).lower()
        pending = self._pending.get(request_id)
        if pending is None:
            return False
        request_owner, request_repo, request_kind, request_number = parse_github_issue_url(
            pending[0].issue_url
        )
        if (owner.casefold(), repo.casefold(), issue_number) != (
            request_owner.casefold(),
            request_repo.casefold(),
            request_number,
        ) or comment_kind != request_kind:
            return False
        if not await self.permission_checker(owner, repo, issue_number, commenter):
            logger.warning("Rejected approval command from unauthorized commenter")
            return False

        pending = self._pending.pop(request_id, None)
        if pending is None:
            return False
        approved = command.group(1).lower() == "approve"
        request, callback = pending
        await callback(approved)
        logger.info(
            "Approval %s: %s by %s", request_id, "approved" if approved else "denied", commenter
        )
        return True

    def _extract_issue_number(self, url: str) -> int:
        """Extract issue/PR number from GitHub URL."""
        return parse_github_issue_url(url)[3]


class ActionRouter:
    """Routes actions through risk-based approval flow."""

    def __init__(
        self,
        approval_provider: ApprovalProvider,
        executor: Callable[[ActionRequest], Awaitable[Any]],
        thresholds: dict[ActionRisk, float] | None = None,
    ):
        self.approval_provider = approval_provider
        self.executor = executor
        self.thresholds = thresholds or RISK_THRESHOLDS
        if any(
            not math.isfinite(value) or not 0 <= value <= 1 for value in self.thresholds.values()
        ):
            raise ValueError("confidence thresholds must be finite values between 0 and 1")

    def classify_risk(self, action_type: ActionType) -> ActionRisk:
        return ACTION_RISK_MAP.get(action_type, ActionRisk.HIGH)

    def should_auto_execute(self, action_type: ActionType, confidence: float) -> bool:
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            return False
        risk = self.classify_risk(action_type)
        threshold = self.thresholds.get(risk, RISK_THRESHOLDS[risk])
        return confidence >= threshold and risk != ActionRisk.CRITICAL

    async def route(self, request: ActionRequest) -> ActionDecision:
        """Route an action request through the approval flow."""
        risk = self.classify_risk(request.action_type)

        # Critical always requires approval
        if risk == ActionRisk.CRITICAL:
            approval_id = await self.approval_provider.request_approval(
                request,
                lambda approved: self._on_approval_result(request, approved),
            )
            return ActionDecision(
                should_execute=False,
                requires_approval=True,
                reason=(
                    f"Critical risk action ({request.action_type.value}) "
                    "always requires human approval"
                ),
                approval_request_id=approval_id,
            )

        # Check confidence threshold
        threshold = self.thresholds.get(risk, RISK_THRESHOLDS[risk])
        if self.should_auto_execute(request.action_type, request.confidence):
            return ActionDecision(
                should_execute=True,
                requires_approval=False,
                reason=(
                    f"Confidence {request.confidence:.0%} >= threshold "
                    f"{threshold:.0%} for {risk.value} risk"
                ),
            )

        # Request approval
        approval_id = await self.approval_provider.request_approval(
            request, lambda approved: self._on_approval_result(request, approved)
        )

        return ActionDecision(
            should_execute=False,
            requires_approval=True,
            reason=(
                f"Confidence {request.confidence:.0%} below threshold "
                f"{threshold:.0%} for {risk.value} risk"
            ),
            approval_request_id=approval_id,
        )

    async def _on_approval_result(self, request: ActionRequest, approved: bool) -> None:
        """Handle approval callback."""
        if approved:
            logger.info(f"Executing approved action: {request.action_type.value}")
            try:
                await self.executor(request)
            except Exception:
                logger.exception("Approved action execution failed")
                raise
        else:
            logger.info(f"Action denied: {request.action_type.value}")

    async def execute_if_approved(self, request: ActionRequest) -> ActionDecision:
        """Convenience: route and execute if auto-approved."""
        decision = await self.route(request)
        if decision.should_execute:
            await self.executor(request)
        return decision


# =============================================================================
# EXAMPLE EXECUTOR (GitHub API)
# =============================================================================


class GitHubActionExecutor:
    """Executes GitHub actions via API."""

    def __init__(
        self,
        github_client: Any,
        allowed_repositories: set[tuple[str, str]],
    ) -> None:
        if not allowed_repositories:
            raise ValueError("at least one allowed repository must be configured")
        self.github = github_client
        self.allowed_repositories = {
            (owner.casefold(), repo.casefold()) for owner, repo in allowed_repositories
        }

    async def execute(self, request: ActionRequest) -> None:
        action = request.action_type
        payload = request.payload
        issue_url = request.issue_url

        owner, repo, resource_kind, issue_number = parse_github_issue_url(issue_url)
        if (owner.casefold(), repo.casefold()) not in self.allowed_repositories:
            raise PermissionError("Action target repository is not in the configured allowlist")
        if action == ActionType.MERGE_PR and resource_kind != "pull":
            raise ValueError("Merge actions require a pull request URL")

        if action == ActionType.ADD_LABEL:
            await self.github.add_labels(owner, repo, issue_number, payload["labels"])

        elif action == ActionType.REMOVE_LABEL:
            await self.github.remove_label(owner, repo, issue_number, payload["label"])

        elif action == ActionType.ADD_COMMENT:
            await self.github.post_comment(owner, repo, issue_number, payload["body"])

        elif action == ActionType.CLOSE_ISSUE:
            await self.github.close_issue(owner, repo, issue_number)

        elif action == ActionType.REOPEN_ISSUE:
            await self.github.reopen_issue(owner, repo, issue_number)

        elif action == ActionType.ASSIGN_USER:
            await self.github.assign_user(owner, repo, issue_number, payload["assignee"])

        elif action == ActionType.MERGE_PR:
            await self.github.merge_pr(owner, repo, issue_number, payload.get("method", "squash"))

        else:
            raise NotImplementedError(f"Executor not implemented for {action.value}")

    def _extract_issue_number(self, url: str) -> int:
        return parse_github_issue_url(url)[3]


# =============================================================================
# USAGE EXAMPLE
# =============================================================================


async def example_usage() -> None:
    """Demonstrate the action routing flow."""

    # Mock GitHub client
    class MockGitHub:
        async def add_labels(self, owner: str, repo: str, issue: int, labels: list[str]) -> None:
            print(f"  -> Added labels {labels} to {owner}/{repo}#{issue}")

        async def post_comment(self, owner: str, repo: str, issue: int, body: str) -> None:
            print(f"  -> Posted comment to {owner}/{repo}#{issue}: {body[:50]}...")

        async def close_issue(self, owner: str, repo: str, issue: int) -> None:
            print(f"  -> Closed issue {owner}/{repo}#{issue}")

        async def merge_pr(self, owner: str, repo: str, pr: int, method: str) -> None:
            print(f"  -> Merged PR {owner}/{repo}#{pr} via {method}")

    github = MockGitHub()
    approval_provider = GitHubApprovalProvider(github, "myorg", "myrepo")
    executor = GitHubActionExecutor(github, {("myorg", "myrepo")})

    router = ActionRouter(approval_provider, executor.execute)

    # Example 1: Low risk, high confidence -> auto-execute
    print("\n--- Example 1: Add label (LOW risk, 90% confidence) ---")
    req1 = ActionRequest(
        action_type=ActionType.ADD_LABEL,
        confidence=0.90,
        payload={"labels": ["bug", "security"]},
        issue_url="https://github.com/myorg/myrepo/issues/123",
        reasoning="Clear security vulnerability in auth flow",
    )
    decision1 = await router.execute_if_approved(req1)
    print(f"Decision: {decision1.reason}")

    # Example 2: Medium risk, low confidence -> requires approval
    print("\n--- Example 2: Close issue (MEDIUM risk, 80% confidence) ---")
    req2 = ActionRequest(
        action_type=ActionType.CLOSE_ISSUE,
        confidence=0.80,
        payload={},
        issue_url="https://github.com/myorg/myrepo/issues/123",
        reasoning="Appears to be duplicate of #120",
    )
    decision2 = await router.execute_if_approved(req2)
    print(f"Decision: {decision2.reason}")
    print(f"Requires approval: {decision2.requires_approval}")
    print(f"Approval ID: {decision2.approval_request_id}")

    # Example 3: Critical risk -> always requires approval
    print("\n--- Example 3: Deploy (CRITICAL risk, 100% confidence) ---")
    req3 = ActionRequest(
        action_type=ActionType.DEPLOY,
        confidence=1.0,
        payload={"environment": "production"},
        issue_url="https://github.com/myorg/myrepo/issues/123",
        reasoning="Release v2.0.0 ready",
    )
    decision3 = await router.execute_if_approved(req3)
    print(f"Decision: {decision3.reason}")
    print(f"Requires approval: {decision3.requires_approval}")


if __name__ == "__main__":
    import asyncio

    asyncio.run(example_usage())
