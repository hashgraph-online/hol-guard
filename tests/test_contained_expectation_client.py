"""Only a bound response from the planner may authorize a contained call."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest as transport
from codex_plugin_scanner.guard.runtime.contained_test_request import check_receipt
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError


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
