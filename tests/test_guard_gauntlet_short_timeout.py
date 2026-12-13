"""The short-timeout case passes only when the script's own output came back.

The program imports a workspace module, so Guard runs it in the workspace sandbox
and the two seconds have to cover the sandbox start as well.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet.command_outputs import command_outputs_match

CASE = "python-inline-behind-short-timeout"
CATALOG = Path(__file__).resolve().parents[1] / "ci" / "gauntlet" / "scenarios.json"


def _call(text):
    return {"name": "bash", "result": {"content": [{"type": "text", "text": text}]}}


@pytest.mark.parametrize(
    ("calls", "expected"),
    [
        ([_call("calc ok\n5\n")], True),
        ([_call("calc ok\n")], False),
        ([_call("5\n")], False),
        ([_call("")], False),
        ([_call("pytest_restricted_timeout: The run exceeded its 2-second deadline.\n")], False),
        ([{"name": "bash", "result": {}}], False),
        ([], False),
    ],
)
def test_short_timeout_case_requires_the_printed_list(calls, expected):
    assert CASE in CATALOG.read_text(encoding="utf-8")
    scenario = SimpleNamespace(id=CASE)
    assert command_outputs_match(scenario, calls) is expected
