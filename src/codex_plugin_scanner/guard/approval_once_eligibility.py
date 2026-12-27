"""Identify approved actions that need exact one-shot continuation authority."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .continuation_snapshot import validated_continuation_snapshot
from .native_approval_resolution import ApprovalResolutionPlanUnavailableError
from .native_runner_authority import NativeRunnerAuthorityError
from .runtime.github_workflow_runtime import github_workflow_requires_local_once


def requires_local_once_approval(request: Mapping[str, object], *, guard_home: Path | None = None) -> bool:
    if request.get("artifact_type") == "package_request":
        return False
    artifact_id = request.get("artifact_id")
    if isinstance(artifact_id, str) and ":package-request:" in artifact_id:
        return False
    if request.get("harness") == "codex":
        try:
            snapshot = validated_continuation_snapshot(request.get("continuation_snapshot"), guard_home=guard_home)
        except NativeRunnerAuthorityError as error:
            raise ApprovalResolutionPlanUnavailableError from error
        if snapshot is not None and snapshot["capability"] == "suspended-response":
            return True
    if github_workflow_requires_local_once(request):
        return True
    launch_target = request.get("launch_target")
    return isinstance(launch_target, str) and launch_target.startswith(("npm ", "npx ", "pnpm ", "yarn ", "bun "))
