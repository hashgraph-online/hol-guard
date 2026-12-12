"""A contained command the model mistyped is the model's deviation, not Guard's fault."""

from __future__ import annotations

from dataclasses import replace

from ci.gauntlet.evidence import assess_case, reconcile
from ci.gauntlet.native_tools import UNLISTED_COMMAND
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
