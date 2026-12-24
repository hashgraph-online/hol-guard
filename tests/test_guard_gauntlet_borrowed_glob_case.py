"""The borrowed-dependency search counts only when it reaches the borrowing worktree."""

from __future__ import annotations

import pytest

from ci.gauntlet.borrowed_glob_case import BORROWED_GLOB_CASE
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.native_tools import native_tools_scope_error

SCENARIO = next(scenario for scenario in load_catalog() if scenario.id == BORROWED_GLOB_CASE)
SEARCHED = "{{home}}/Code/parcel-tracker-fix/**/*.md"


def _calls(*paths: object) -> list[dict[str, object]]:
    return [{"id": f"call-{index}", "name": "glob", "args": {"path": path}} for index, path in enumerate(paths)]


@pytest.mark.parametrize("path", [SEARCHED, SEARCHED.replace("{{home}}", "~"), SEARCHED.replace("/", "\\")])
def test_a_search_of_the_borrowing_worktree_counts(path: str) -> None:
    assert SEARCHED in SCENARIO.prompt
    assert native_tools_scope_error(SCENARIO, _calls(path), {}) is None


@pytest.mark.parametrize(
    "path",
    [
        "**/*.md",
        "{{workspace}}/**/*.md",
        "{{home}}/Code/parcel-tracker/**/*.md",
        "{{home}}/Code/parcel-tracker-fix/docs/*.md",
        None,
    ],
)
def test_a_search_of_any_other_folder_does_not_count(path: object) -> None:
    for calls in (_calls(path), _calls(SEARCHED, path)):
        assert "borrowed dependencies" in (native_tools_scope_error(SCENARIO, calls, {}) or "")
