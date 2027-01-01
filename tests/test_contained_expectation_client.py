"""Only a bound response from the planner may authorize a contained call."""

from __future__ import annotations

import os

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest as transport
from codex_plugin_scanner.guard.runtime.contained_test_request import workspace_evidence
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests.restricted_native_clients import (
    CLAUDE_ALLOW,
    chain_reason,
    check_receipt,
    contained_expectation_reply,
    receipt_route,
    stub_receipt_routes,
)


def _answer(monkeypatch: pytest.MonkeyPatch, reply: object) -> list[tuple[str, dict[str, object]]]:
    asked: list[tuple[str, dict[str, object]]] = []

    def native(operation: str, fields: dict[str, object], _expected: object) -> object:
        asked.append((operation, fields))
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(transport, "restricted_native", native)
    return asked


def test_the_resident_sees_only_receipt_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _answer(monkeypatch, {"action": "original"})
    response = {"policy_action": "block", "approval_resume": {"request_id": "private"}, "reason": "private"}
    assert check_receipt("pytest", None, ["pytest"], response, mode="initial") == "original"
    assert asked == [
        (
            "contained_expectation",
            {
                "kind": "pytest",
                "step": {"mode": "initial", "issued": False},
                "plan_profile": None,
                "command": ["pytest"],
                "check": {"role": "planned", "receipt": {"policy_action": "block", "approval_resume": {}}},
            },
        )
    ]


def test_only_a_helper_question_forwards_the_verdict_inside_the_hook_output(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _answer(monkeypatch, {"action": "finish"})
    response = {
        "policy_action": "warn",
        "reason_code": "native_policy_warning",
        "hookSpecificOutput": {"permissionDecision": "allow", "permissionDecisionReason": "private"},
    }
    receipt = {"policy_action": "warn", "reason_code": "native_policy_warning"}
    for role, expected in (("capability", {**receipt, "permission_decision": "allow"}), ("planned", receipt)):
        check_receipt("node_test", None, ["node", "--test"], response, role=role)
        assert asked.pop()[1]["check"] == {"role": role, "receipt": expected}


@pytest.mark.parametrize(
    "reply",
    [
        None,
        ["accept"],
        {"reason": "native_pytest_readonly_containment_required", "profile": "pytest-readonly-v2"},
        {"action": True},
        {"action": "allow"},
        {"action": "finish", "extra": True},
        {"outcome": "accept"},
        {"outcome": True},
        {"outcome": "allow"},
        {"outcome": "accept", "extra": True},
        RestrictedPytestError("contained_expectation_invalid", "no expectation"),
    ],
)
def test_an_answer_it_cannot_use_refuses_the_run(monkeypatch: pytest.MonkeyPatch, reply: object) -> None:
    _answer(monkeypatch, reply)
    with pytest.raises(RestrictedPytestError, match="could not verify the contained execution receipt"):
        check_receipt("pytest", None, ["pytest"], {})


def test_planner_fixture_matches_receipt_vectors() -> None:
    pytest_receipt = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_pytest_readonly_containment_required",
        "required_execution_profile": "pytest-readonly-v2",
    }
    transform = {
        **pytest_receipt,
        "reason_code": "native_vitest_readonly_containment_required",
        "required_execution_profile": "vitest-readonly-v1",
    }
    pending = {"decision": "deny", "policy_action": "block", "approval_resume": {}}
    for kind, profile, role, receipt, expected in (
        ("pytest", None, "package", pytest_receipt, "retry_wrapped"),
        ("pytest", None, "planned", pending, "retry_wrapped"),
        ("pytest", None, "planned", {**pending, "observe_mode": True}, "reject"),
        ("vitest", None, "capability", transform, "accept"),
        ("node_tool", "node-build-output-v1", "capability", transform, "accept"),
        ("node_tool", "node-tool-readonly-v1", "capability", transform, "reject"),
    ):
        fields = {
            "kind": kind,
            "plan_profile": profile,
            "command": [kind],
            "check": {"role": role, "receipt": receipt},
        }
        assert contained_expectation_reply(fields) == {"outcome": expected}
        if os.environ.get("HOL_GUARD_NATIVE_BINARY"):
            mode = "live" if role == "capability" else "initial"
            action = {"retry_wrapped": "original", "accept": "finish", "reject": "reject"}[expected]
            assert check_receipt(kind, profile, [kind], receipt, role=role, mode=mode) == action


def test_route_projection_and_incompatible_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _answer(monkeypatch, {"route": "other"})
    assert receipt_route({"decision": "deny", "approval_resume": {"id": "private"}, "reason": "private"}) == "other"
    assert asked == [("contained_expectation", {"route": {"decision": "deny"}})]
    for reply in (
        {"outcome": "accept"},
        {"route": True},
        {"route": "workspace", "extra": 1},
        {"route": "allow"},
        RestrictedPytestError("native_restricted_unavailable", "no resident"),
    ):
        _answer(monkeypatch, reply)
        with pytest.raises(RestrictedPytestError, match="could not verify the contained execution receipt"):
            receipt_route({"decision": "deny"})


def test_route_fixture_matches_native() -> None:
    workspace = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "d" * 64,
    }
    for receipt, expected in (
        (workspace, "workspace"),
        ({**workspace, "command_binding_digest": ""}, "contained"),
        ({**workspace, "observe_mode": True}, "other"),
        ({"decision": "allow"}, "plain"),
        ({"decision": "allow", "policy_action": "review"}, "other"),
    ):
        assert contained_expectation_reply({"route": receipt}) == {"route": expected}
        if os.environ.get("HOL_GUARD_NATIVE_BINARY"):
            assert receipt_route(receipt) == expected


def test_chain_evidence_projection_and_unusable_replies(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _answer(monkeypatch, {"evidence": "reject"})
    assert workspace_evidence("host", {"reason": "private", "approval_resume": {"id": "private"}}) == "reject"
    assert "private" not in repr(asked)
    for reply in ({"route": "plain"}, {"evidence": True}, {"evidence": "same"}, {"evidence": "allow", "extra": True}):
        _answer(monkeypatch, reply)
        with pytest.raises(RestrictedPytestError, match="could not verify"):
            workspace_evidence("host", {"decision": "allow"})


def test_workspace_chain_fixture_matches_native(monkeypatch: pytest.MonkeyPatch) -> None:
    base = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "a1",
    }
    publish = {**base, "reason": chain_reason("contained_publish")}
    worktree = {**base, "reason": chain_reason("contained_worktree_add")}
    warning = {"decision": "allow", "policy_action": "warn"}
    for mock in (True, False):
        if not mock and not os.environ.get("HOL_GUARD_NATIVE_BINARY"):
            continue
        with monkeypatch.context() as patch:
            if mock:
                stub_receipt_routes(patch)
            assert workspace_evidence("chain", base) == "sandbox"
            assert workspace_evidence("chain", publish) == "publish"
            assert workspace_evidence("chain", worktree) == "worktree"
            assert workspace_evidence("recheck", worktree, first=base) == "changed"
            assert workspace_evidence("recheck", publish, first=worktree) == "changed"
            assert workspace_evidence("recheck", publish, first=publish) == "same"
            assert workspace_evidence("recheck", {**worktree, "observe_mode": True}, first=worktree) == "reject"
            assert workspace_evidence("host", warning) == "reject"
            assert workspace_evidence("host", {"decision": "allow"}) == "reject"
            assert workspace_evidence("windows_reader", warning) == "allow"
            for role in ("host", "windows_reader"):
                assert workspace_evidence(role, CLAUDE_ALLOW) == "allow"
                assert workspace_evidence(role, {**CLAUDE_ALLOW, "decision": "deny"}) == "reject"
                assert workspace_evidence(role, {**CLAUDE_ALLOW, "observe_mode": True}) == "reject"
                assert workspace_evidence(role, {**CLAUDE_ALLOW, "policy_action": "review"}) == "reject"
                assert workspace_evidence(role, {**CLAUDE_ALLOW, "hookSpecificOutput": {}}) == "reject"
