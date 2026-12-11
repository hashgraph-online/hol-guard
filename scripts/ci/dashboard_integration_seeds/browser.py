"""Seed data for the dashboard browser-card integration spec.

Queues pending Playwright browser calls through ``GuardStore.add_approval_request``.
The daemon builds each browser card from the stored action envelope when the
queue is read, so the spec checks the card the real read path produces rather
than a mocked API response.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.runtime.actions import GuardActionEnvelope

from . import SeedContext

WORKSPACE = "/workspace/browser-e2e"
CREATED_AT = "2026-10-02T10:{minute:02d}:00+00:00"
HARNESS = "claude-code"


@dataclass(frozen=True)
class _Seed:
    key: str
    tool: str
    tool_input: dict[str, Any]


_SEEDS: tuple[_Seed, ...] = (
    _Seed(
        key="navigate",
        tool="browser_navigate",
        tool_input={"url": "https://shop.example.test/cart"},
    ),
    _Seed(
        key="upload",
        tool="browser_file_upload",
        tool_input={"paths": ["/home/dev/reports/q3-summary.pdf", "/home/dev/.ssh/id_ed25519"]},
    ),
)


def _decision() -> dict[str, object]:
    return {
        "guard_action": "require-reapproval",
        "action": "ask",
        "reason": "Guard paused this browser action for review.",
        "user_title": "Approval required",
        "user_body": "HOL Guard needs your approval before this action can run.",
        "harness_message": "HOL Guard needs your approval before this action can run.",
        "dashboard_primary_detail": "HOL Guard needs your approval before this action can run.",
        "approval_scopes": ["artifact", "workspace", "harness", "global"],
        "retry_instruction": "Choose an approval scope, then retry in the harness.",
        "signals": [],
        "confidence": "likely",
    }


def _envelope(request_id: str, seed: _Seed) -> dict[str, object]:
    tool_name = f"mcp__playwright__{seed.tool}"
    return GuardActionEnvelope(
        schema_version=1,
        action_id=f"action-{request_id}",
        harness=HARNESS,
        event_name="PreToolUse",
        action_type="mcp_tool",
        workspace=WORKSPACE,
        workspace_hash=None,
        tool_name=tool_name,
        command=None,
        prompt_excerpt=None,
        prompt_text=None,
        target_paths=(),
        network_hosts=(),
        mcp_server="playwright",
        mcp_tool=seed.tool,
        package_manager=None,
        package_name=None,
        raw_payload_redacted={"tool_name": tool_name, "tool_input": dict(seed.tool_input)},
    ).to_dict()


def _request(seed: _Seed) -> GuardApprovalRequest:
    request_id = f"browser-e2e-{seed.key}"
    return GuardApprovalRequest(
        request_id=request_id,
        harness=HARNESS,
        artifact_id=f"{HARNESS}:project:tool-action:{request_id}",
        artifact_name=f"Browser e2e {seed.key}",
        artifact_type="tool_action_request",
        artifact_hash=f"hash-{request_id}",
        publisher="claude-code-local",
        policy_action="require-reapproval",
        recommended_scope="artifact",
        changed_fields=("tool_input",),
        source_scope="project",
        config_path=f"{WORKSPACE}/.mcp.json",
        workspace=WORKSPACE,
        launch_target=f"mcp__playwright__{seed.tool}",
        action_envelope_json=_envelope(request_id, seed),
        decision_v2_json=_decision(),
        review_command=f"hol-guard approvals approve {request_id}",
        approval_url=f"http://127.0.0.1:5474/requests/{request_id}",
    )


def seed(context: SeedContext) -> dict[str, Any]:
    requests: dict[str, str] = {}
    for minute, item in enumerate(_SEEDS):
        request = _request(item)
        context.store.add_approval_request(request, CREATED_AT.format(minute=minute))
        requests[item.key] = request.request_id
    return {"workspace": WORKSPACE, "requests": requests, "pendingCount": len(requests)}
