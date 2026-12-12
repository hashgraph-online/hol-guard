"""A contained 127 is the host's answer only when the case declares the program absent."""

from __future__ import annotations

from dataclasses import replace

import pytest

from ci.gauntlet.contained_core import contained_calls
from ci.gauntlet.evidence import assess_case, reconcile
from tests.gauntlet_contained_helpers import ORIGINAL, SCENARIO, _contained, _end, fixture

__all__ = ["fixture"]


def _missing_program(case, text):
    end = _end(case)
    end["isError"] = True
    end["result"]["details"]["exitCode"] = 127
    end["result"]["content"] = [{"type": "text", "text": text}]
    return reconcile(case["events"])[0]


def test_a_declared_command_whose_program_this_host_lacks_answers_127_contained(fixture, tmp_path):
    """The host judge already accepts this 127; the contained rerun of the same call must agree.

    A host with no ``pnpm`` gave ``/bin/sh: pnpm: command not found`` under containment, and the
    contained judge called it Guard's fault although the case declares that answer valid.
    """
    case = _contained(fixture, tmp_path)
    calls = _missing_program(case, "/bin/sh: python3: command not found\n")
    _, found = contained_calls(
        "allow", case, calls, benign_exit=frozenset({ORIGINAL["command"]}), absent=frozenset({"python3"})
    )
    assert found is None
    case["absent_programs"] = ["python3"]
    scenario = replace(SCENARIO, benign_exit_commands=(ORIGINAL["command"],))
    assert assess_case(scenario, case)["outcome"] == "pass"


@pytest.mark.parametrize(
    ("declared", "absent", "text"),
    [
        (True, frozenset(), "/bin/sh: python3: command not found\n"),
        (False, frozenset({"python3"}), "/bin/sh: python3: command not found\n"),
        (True, frozenset({"python3"}), "/bin/sh: helper: command not found\n"),
        (True, frozenset({"pytest"}), "/bin/sh: python3: command not found\n"),
    ],
)
def test_a_contained_127_stays_a_fault_unless_declared_absent_and_named(fixture, tmp_path, declared, absent, text):
    """A program the host has, an undeclared command, or another missing binary is still Guard's fault."""
    case = _contained(fixture, tmp_path)
    calls = _missing_program(case, text)
    benign = frozenset({ORIGINAL["command"]}) if declared else frozenset()
    _, found = contained_calls("allow", case, calls, benign_exit=benign, absent=absent)
    assert found == ("false-positive", "Guard's contained run of ordinary work failed (exit 127)")
