"""Only a bound response from the planner may authorize a contained call."""

from __future__ import annotations

import os

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest as transport
from codex_plugin_scanner.guard.runtime.contained_test_request import check_receipt
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests.restricted_native_clients import contained_expectation_reply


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
    asked = _answer(monkeypatch, {"outcome": "retry_wrapped"})
    response = {"policy_action": "block", "approval_resume": {"request_id": "private"}, "reason": "private"}
    assert check_receipt("pytest", None, ["pytest"], response) == "retry_wrapped"
    assert asked == [
        (
            "contained_expectation",
            {
                "kind": "pytest",
                "plan_profile": None,
                "command": ["pytest"],
                "check": {"role": "planned", "receipt": {"policy_action": "block", "approval_resume": {}}},
            },
        )
    ]


@pytest.mark.parametrize(
    "reply",
    [
        None,
        ["accept"],
        {"reason": "native_pytest_readonly_containment_required", "profile": "pytest-readonly-v2"},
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
            assert check_receipt(kind, profile, [kind], receipt, role=role) == expected
