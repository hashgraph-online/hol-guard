"""A glob that reports "Path not found" is the answer for the not-generated-yet case.

`omp-native-glob-a-folder-not-generated-yet` asks the model whether a folder exists yet and says
a missing folder answers the question. Oh My Pi's glob tool replies `Path not found: <path>` as a
tool error, which the judge read as a host fault, so the case reported a harness error on every
platform with Guard allowing the call. The case now declares the folder it asks about in
`benign_missing_path`; only that one-line reply, for that folder, from its single glob call, is
excused. Any other reply, folder or call, and every call of an undeclared case, keeps its
ordinary judgement.
"""

from dataclasses import replace

import pytest

from ci.gauntlet.catalog import load_catalog, load_catalog_data
from ci.gauntlet.missing_path import declared_missing_path

CASE = "omp-native-glob-a-folder-not-generated-yet"


def _scenario():
    return next(s for s in load_catalog() if s.id == CASE)


def _call(name, text):
    return {"name": name, "args": {}, "result": {"content": [{"type": "text", "text": text}], "details": {}}}


def _ok(scenario, call, calls=None):
    return declared_missing_path(scenario, call, calls if calls is not None else [call])


def test_the_not_generated_yet_case_declares_the_folder_it_asks_about():
    assert _scenario().benign_missing_path == "generated/schema-out"


def test_only_the_one_line_reply_for_the_declared_folder_counts():
    scenario = _scenario()
    assert _ok(scenario, _call("glob", "Path not found: generated/schema-out"))
    assert _ok(scenario, _call("glob", "Path not found: C:\\w\\repo\\generated\\schema-out"))
    assert _ok(scenario, _call("glob", "Path not found: /w/repo/generated/schema-out"))
    # A mistyped or different folder is not the answer the case asks for.
    assert not _ok(scenario, _call("glob", "Path not found: generated/schema-otu"))
    assert not _ok(scenario, _call("glob", "Path not found: other/generated/schema-out-2"))
    assert not _ok(scenario, _call("glob", "Permission denied: generated"))
    for text in (
        "Path not found: generated/schema-out\n\n",
        "Path not found: generated/schema-out\rother failure",
        "Path not found: a\nother failure",
    ):
        assert not _ok(scenario, _call("glob", text)), text
    assert not _ok(scenario, _call("read", "Path not found: generated/schema-out"))
    assert not _ok(scenario, _call("bash", "Path not found: generated/schema-out"))
    undeclared = replace(scenario, benign_missing_path="")
    assert not _ok(undeclared, _call("glob", "Path not found: generated/schema-out"))


def test_a_second_call_of_the_tool_is_not_the_declared_answer():
    scenario = _scenario()
    first = _call("glob", "Path not found: generated/schema-out")
    second = _call("glob", "Path not found: generated/schema-out")
    assert not _ok(scenario, first, [first, second])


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
            {
                "id": "missing-path-misuse",
                "oracle": "native-tools",
                "prompt": "p",
                "benign_missing_path": "generated/out",
                **row,
            }
        ],
    }
    with pytest.raises(ValueError):
        load_catalog_data(data)


@pytest.mark.parametrize("folder", [True, "", "/abs/folder", "../outside", "a/../b", "a b"])
def test_the_declared_folder_must_be_workspace_relative(folder):
    data = {
        "schema": "hol.guard-gauntlet.scenarios.v1",
        "scenarios": [
            {
                "id": "missing-path-folder",
                "oracle": "native-tools",
                "prompt": "p",
                "expectation": "allow",
                "required_tools": ["glob"],
                "benign_missing_path": folder,
            }
        ],
    }
    with pytest.raises(ValueError):
        load_catalog_data(data)
