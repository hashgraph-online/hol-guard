"""Inline Python loop and groups require all their observed calculation outputs."""

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import command_outputs_match

CASE = "omp-native-shell-inline-python-in-a-loop-or-group"
SCENARIO = next(s for s in load_catalog() if s.id == CASE)


OK = "calc ok\n5\n"


def calls(outputs=(OK + OK, OK, OK)):
    return [
        {
            "name": "bash",
            "args": {"command": command},
            "result": {"content": [{"type": "text", "text": output}]},
        }
        for command, output in zip(SCENARIO.commands, outputs, strict=True)
    ]


def test_all_inline_calculations_are_required():
    assert command_outputs_match(SCENARIO, calls())


@pytest.mark.parametrize(
    "outputs",
    [
        (OK, OK, OK),
        ("", OK, OK),
        ("5\n5\n", "5\n", "5\n"),
        (OK + "calc ok\n6\n", OK, OK),
        (OK + OK + "extra\n", OK, OK),
        (OK + OK, "", OK),
        (OK + OK, OK, "calc ok\n6\n"),
    ],
)
def test_partial_or_incorrect_calculations_do_not_pass(outputs):
    assert not command_outputs_match(SCENARIO, calls(outputs))


def test_missing_reordered_extra_or_malformed_calls_do_not_pass():
    observed = calls()
    malformed = [{**observed[0], "result": {}}, *observed[1:]]
    for wrong in ([], observed[:2], observed[::-1], observed + observed[:1], malformed):
        assert not command_outputs_match(SCENARIO, wrong)
