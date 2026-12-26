"""A pending review must leave independent work available in the same OMP session."""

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


@pytest.mark.parametrize(
    ("tool", "tool_input", "code", "command"),
    [
        ("read", {"path": "mcp://example/guide"}, "native_unsupported_omp_read_selector", "git ls-files -- README.md"),
        (
            "eval",
            {"language": "js", "code": "print(typeof mystery)"},
            "native_pre_tool_unknown_review",
            "head -n 12 README.md",
        ),
    ],
    ids=["selector", "unknown_eval"],
)
def test_omp_continues_while_review_stays_pending(
    gate_environment: tuple[BenignFixture, HookWorker],  # noqa: F811
    tool: str,
    tool_input: dict[str, object],
    code: str,
    command: str,
) -> None:
    fixture, worker = gate_environment
    before = worker.store.count_approval_requests(status="pending")
    probe = GateCase(tool, tool, "omp", "omp", tool, tool_input, "worktree", "not_allow")
    held, created = _review(probe, fixture, worker)
    assert _decision(held) == "deny" and created == 1
    assert held["reason_code"] == code
    pending = worker.store.list_approval_requests(status="pending")
    assert len(pending) == before + 1
    resume = held["approval_resume"]
    assert isinstance(resume, dict)
    assert any(row["request_id"] == resume["request_id"] for row in pending)

    for index, read in enumerate((command, "head -n 12 src/settings.ts")):
        check = GateCase(
            f"{tool}-followup-{index}", "followup", "read", "omp", "shell", {"command": read}, "worktree", "allow"
        )
        result, created = _review(check, fixture, worker)
        assert _quiet_allow(result, created)
        assert worker.store.list_approval_requests(status="pending") == pending
    reason = str(held["reason"])
    assert "next tool call" in reason and "approvals wait" not in reason
    if tool == "eval":
        assert command in reason


def test_mixed_search_keeps_document_discovery_available(
    gate_environment: tuple[BenignFixture, HookWorker],  # noqa: F811
) -> None:
    fixture, worker = gate_environment

    def review(tool: str, name: str):
        path = "${HOME}/.codex/plans/" + name
        case = GateCase(name, "discovery", "read", "omp", tool, {"path": path}, "org", "allow")
        return _review(case, fixture, worker)

    held, created = review("glob", "*")
    assert _decision(held) == "deny" and created == 1
    assert held["reason_code"] == "native_file_read_review"
    assert "*.md" in held["reason"] and "fresh Guard check" in held["reason"]
    pending = worker.store.list_approval_requests(status="pending")
    assert any(row["request_id"] == held["approval_resume"]["request_id"] for row in pending)
    assert _quiet_allow(*review("glob", "*.md"))
    assert _quiet_allow(*review("read", "acme-plan-todo.md"))
    assert worker.store.list_approval_requests(status="pending") == pending


def test_selector_hold_keeps_the_local_line_window_available(
    gate_environment: tuple[BenignFixture, HookWorker],  # noqa: F811
) -> None:
    fixture, worker = gate_environment

    def read(path: str):
        case = GateCase(path, "selector", "read", "omp", "read", {"path": path}, "worktree", "allow")
        return _review(case, fixture, worker)

    held, created = read("README.md:raw:conflicts")
    assert _decision(held) == "deny" and created == 1
    assert held["reason_code"] == "native_unsupported_omp_read_selector"
    assert "README.md:1-10" in held["reason"] and "perform it another way" not in held["reason"]
    pending = worker.store.list_approval_requests(status="pending")
    assert any(row["request_id"] == held["approval_resume"]["request_id"] for row in pending)
    assert _quiet_allow(*read("README.md:1-10"))
    assert worker.store.list_approval_requests(status="pending") == pending
