"""A held selector must leave independent work available in the same OMP session."""

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from tests.benign_fp_gate_fixture import BenignFixture
from tests.test_guard_benign_false_positive_gate import (
    GateCase,
    _decision,
    _quiet_allow,
    _review,
    gate_environment,  # noqa: F401
)

pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_omp_continues_while_selector_stays_pending(
    gate_environment: tuple[BenignFixture, HookWorker],  # noqa: F811
) -> None:
    fixture, worker = gate_environment
    selector = GateCase(
        "selector", "selector", "read", "omp", "read", {"path": "mcp://example/guide"}, "worktree", "not_allow"
    )
    held, created = _review(selector, fixture, worker)
    assert _decision(held) == "deny" and created == 1
    assert held["reason_code"] == "native_unsupported_omp_read_selector"
    reason = str(held["reason"])
    pending = worker.store.list_approval_requests(status="pending")
    assert len(pending) == 1
    resume = held["approval_resume"]
    assert isinstance(resume, dict) and resume["request_id"] == pending[0]["request_id"]

    check = GateCase(
        "tracked", "tracked", "git", "omp", "shell", {"command": "git ls-files -- README.md"}, "worktree", "allow"
    )
    result, created = _review(check, fixture, worker)
    assert _quiet_allow(result, created)
    assert worker.store.list_approval_requests(status="pending") == pending
    assert "next tool call" in reason and "approvals wait" not in reason
