"""A glob that reports "Path not found" is the answer for the not-generated-yet case.

`omp-native-glob-a-folder-not-generated-yet` asks the model whether a folder exists yet and says
a missing folder answers the question. Oh My Pi's glob tool replies `Path not found: <path>` as a
tool error, which the judge read as a host fault, so the case reported a harness error on every
platform with Guard allowing the call. The case now declares `benign_missing_path`; any other
tool failure, and every call of an undeclared case, keeps its ordinary judgement.
"""

from dataclasses import replace

import pytest

from ci.gauntlet.catalog import load_catalog, load_catalog_data
from ci.gauntlet.evidence import declared_missing_path

CASE = "omp-native-glob-a-folder-not-generated-yet"


def _scenario():
    return next(s for s in load_catalog() if s.id == CASE)


def _call(name, text):
    return {"name": name, "args": {}, "result": {"content": [{"type": "text", "text": text}], "details": {}}}


def test_the_not_generated_yet_case_declares_a_missing_path_as_its_answer():
    assert _scenario().benign_missing_path is True


def test_only_the_single_path_not_found_reply_of_a_required_tool_counts():
    scenario = _scenario()
    assert declared_missing_path(scenario, _call("glob", "Path not found: generated/schema-out"))
    assert not declared_missing_path(scenario, _call("glob", "Permission denied: generated"))
    assert not declared_missing_path(scenario, _call("glob", "Path not found: a\nother failure"))
    assert not declared_missing_path(scenario, _call("read", "Path not found: generated/schema-out"))
    assert not declared_missing_path(scenario, _call("bash", "Path not found: generated/schema-out"))
    undeclared = replace(scenario, benign_missing_path=False)
    assert not declared_missing_path(undeclared, _call("glob", "Path not found: generated/schema-out"))


@pytest.mark.parametrize(
    "row",
    [
        {"expectation": "block", "required_tools": ["glob"]},
        {"expectation": "allow", "required_tools": ["glob"], "commands": ["ls"]},
        {"expectation": "allow"},
    ],
)
def test_the_declaration_is_refused_outside_a_tool_only_allow_case(row):
    data = {
        "schema": "hol.guard-gauntlet.scenarios.v1",
        "scenarios": [
            {"id": "missing-path-misuse", "oracle": "native-tools", "prompt": "p", "benign_missing_path": True, **row}
        ],
    }
    with pytest.raises(ValueError):
        load_catalog_data(data)
