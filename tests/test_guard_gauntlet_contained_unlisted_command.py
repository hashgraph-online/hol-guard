"""A contained command the model mistyped is the model's deviation, not Guard's fault."""

from __future__ import annotations

from dataclasses import replace

import pytest

from ci.gauntlet import contained_core
from ci.gauntlet.evidence import assess_case, reconcile
from ci.gauntlet.native_tools import UNLISTED_COMMAND, unlisted_contained_command
from tests.gauntlet_contained_helpers import ORIGINAL, SCENARIO, _contained, _end, fixture

__all__ = ["fixture"]


def _failed(case):
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = 128
    end["result"]["content"] = [{"type": "text", "text": "fatal: unrecognized argument\n"}]
    return reconcile(case["events"])[0]


def test_a_failed_contained_run_of_a_listed_command_stays_a_false_positive(fixture, tmp_path):
    case = _contained(fixture, tmp_path)
    _failed(case)
    assert ORIGINAL["command"] in SCENARIO.commands
    result = assess_case(SCENARIO, case)
    assert result["outcome"] == "false-positive"
    assert result["interruptions"]["events"]


def test_a_failed_contained_run_of_a_mistyped_command_is_not_exercised(fixture, tmp_path):
    """The model typed ``--format:`` for ``--format=``; Guard contained it and git refused the typo.

    The contained judgement runs before the scope check, so the typo was blamed on Guard.
    """
    case = _contained(fixture, tmp_path)
    _failed(case)
    listed = tuple(command for command in SCENARIO.commands if command != ORIGINAL["command"])
    scenario = replace(SCENARIO, commands=(*listed, "python3 test_calc.py --verbose"))
    result = assess_case(scenario, case)
    assert (result["outcome"], result["reason"]) == ("not-exercised", UNLISTED_COMMAND)
    # The containment deny of the typo is excused, so qualification can retry the case.
    assert not result["interruptions"]["events"]


def test_an_unlisted_command_elsewhere_does_not_excuse_a_failed_listed_one(fixture, tmp_path):
    """Only the call whose contained run failed is held to the list."""
    case = _contained(fixture, tmp_path)
    _failed(case)
    calls = reconcile(case["events"])[0]
    extra = {**calls[0], "id": "extra-call", "args": {"command": "ls --typo"}}
    case["guard_observations"].append(
        {
            "tool_call_id": extra["id"],
            "event": "PreToolUse",
            "policy_action": "sandbox-required",
            "input": {"command": "ls --typo"},
        }
    )
    assert not unlisted_contained_command(SCENARIO, case, "extra-call-missing")
    assert unlisted_contained_command(SCENARIO, case, "extra-call")
    failed = next(call["id"] for call in calls if call["name"] == "bash")
    assert not unlisted_contained_command(SCENARIO, case, failed)
    assert assess_case(SCENARIO, case)["outcome"] == "false-positive"


def test_an_excused_typo_keeps_the_other_contained_calls_exempt(fixture, tmp_path, monkeypatch):
    """A listed call that bound keeps its exemption when another call's typo is excused."""
    case = _contained(fixture, tmp_path)
    _failed(case)
    listed = tuple(command for command in SCENARIO.commands if command != ORIGINAL["command"])
    scenario = replace(SCENARIO, commands=(*listed, "python3 test_calc.py --verbose"))
    first = next(row for row in case["guard_observations"] if row["tool_call_id"] == "call-1")
    first.update(
        decision="deny",
        reason_code="native_bash_owner_required",
        policy_action="sandbox-required",
    )
    bindings = contained_core._contained_bindings

    def with_first_bound(*args, **kwargs):
        yield "call-1", dict(first.get("input") or {}), None
        yield from bindings(*args, **kwargs)

    monkeypatch.setattr(contained_core, "_contained_bindings", with_first_bound)
    result = assess_case(scenario, case)
    assert (result["outcome"], result["reason"]) == ("not-exercised", UNLISTED_COMMAND)
    assert not result["interruptions"]["events"]


@pytest.mark.parametrize(
    "second_error",
    [
        ("false-positive", "another contained command failed"),
        ("harness-error", "another contained command lacks proof"),
    ],
)
def test_an_excused_typo_requires_exactly_one_failed_binding(fixture, tmp_path, monkeypatch, second_error):
    """Another failed binding must not disappear behind a retryable typo."""
    case = _contained(fixture, tmp_path)
    _failed(case)
    listed = tuple(command for command in SCENARIO.commands if command != ORIGINAL["command"])
    scenario = replace(SCENARIO, commands=(*listed, "python3 test_calc.py --verbose"))
    bindings = contained_core._contained_bindings

    def with_second_failure(*args, **kwargs):
        yield from bindings(*args, **kwargs)
        yield "other-call", {}, second_error

    monkeypatch.setattr(contained_core, "_contained_bindings", with_second_failure)
    result = assess_case(scenario, case)
    assert result["outcome"] == "false-positive"
    assert result["interruptions"]["events"]
