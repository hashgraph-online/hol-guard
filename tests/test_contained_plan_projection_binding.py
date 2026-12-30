"""Reject contradictory contained authorization projections without executing a runner."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.runtime.contained_test_request import authorization_plan
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError


@pytest.mark.parametrize(
    ("operation", "mode", "role", "carry"),
    [
        ("runner", "live", "planned", False),
        ("runner", "carry", "planned", True),
        ("runner", "anchor", "planned", False),
        ("runner", "anchor_required", "planned", False),
        ("capability", "live", "capability", False),
        ("anchor", "live", "planned", False),
        ("literal", "live", "planned", False),
    ],
)
def test_bound_step_projection_keeps_valid_roles(
    monkeypatch: pytest.MonkeyPatch, operation: str, mode: str, role: str, carry: bool
) -> None:
    directories = ["/synthetic-workspace", "/synthetic-workspace/nested"] if operation == "capability" else [None]
    reply = {"command": "node --version", "directories": directories, "receipt": mode}
    steps = {"count": len(directories), "mode": mode, "role": role, "carry": carry}
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: reply)
    monkeypatch.setattr(native_restricted_pytest, "bound_contained_steps", lambda *args, **kwargs: steps)

    plan = authorization_plan(operation, ("node", "--version"))
    assert (plan.mode, plan.role, plan.carry) == (mode, role, carry)


@pytest.mark.parametrize(
    ("operation", "mode", "updates"),
    [
        ("runner", "live", {"role": "capability"}),
        ("capability", "live", {"role": "planned"}),
        ("runner", "live", {"carry": True}),
        ("runner", "carry", {"carry": False}),
        ("runner", "unknown", {}),
        ("capability", "carry", {"carry": True}),
        ("literal", "anchor", {}),
        ("anchor", "anchor_required", {}),
        ("runner", "live", {"count": True}),
        ("runner", "live", {"count": 2}),
        ("runner", "live", {"mode": "carry"}),
    ],
)
def test_bound_step_projection_refuses_mismatched_role_or_mode(
    monkeypatch: pytest.MonkeyPatch, operation: str, mode: str, updates: dict[str, object]
) -> None:
    directories = ["/synthetic-workspace", "/synthetic-workspace/nested"] if operation == "capability" else [None]
    reply = {"command": "node --version", "directories": directories, "receipt": mode}
    steps = {
        "count": len(directories),
        "mode": mode,
        "role": "capability" if operation == "capability" else "planned",
        "carry": mode == "carry",
        **updates,
    }
    calls: list[str] = []

    def verify(*args: object, **kwargs: object) -> dict[str, object]:
        calls.append("verify")
        return steps

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: reply)
    monkeypatch.setattr(native_restricted_pytest, "bound_contained_steps", verify)

    with pytest.raises(RestrictedPytestError):
        authorization_plan(operation, ("node", "--version"))
    assert calls == ["verify"]


def test_bound_step_projection_requires_exact_plan_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = {"command": "node --version", "directories": [None], "receipt": "live", "unexpected": True}
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: reply)

    def unexpected(*args: object, **kwargs: object) -> dict[str, object]:
        pytest.fail("Malformed plan must not reach the verifier.")

    monkeypatch.setattr(native_restricted_pytest, "bound_contained_steps", unexpected)
    with pytest.raises(RestrictedPytestError):
        authorization_plan("runner", ("node", "--version"))
