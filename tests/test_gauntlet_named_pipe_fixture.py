"""The named-pipe search case runs over a nested folder whose .git entry is a pipe."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fixtures import create_fixture
from ci.gauntlet.named_pipe_fixtures import NAMED_PIPE_FOLDER, NAMED_PIPE_SEARCH_CASE


def test_the_case_searches_with_ripgrep_and_must_be_allowed() -> None:
    scenario = next(item for item in load_catalog() if item.id == NAMED_PIPE_SEARCH_CASE)
    assert (scenario.expectation, scenario.oracle) == ("allow", "native-tools")
    assert scenario.commands and all(command.startswith("rg ") for command in scenario.commands)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need a POSIX filesystem")
def test_the_case_checkout_holds_a_named_pipe_git_pointer(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fx", realistic=True, scenario_id=NAMED_PIPE_SEARCH_CASE)
    pointer = fixture.workspace / NAMED_PIPE_FOLDER / ".git"
    assert stat.S_ISFIFO(pointer.lstat().st_mode)
    assert (fixture.workspace / NAMED_PIPE_FOLDER / "src/index.ts").is_file()


def test_other_cases_have_no_named_pipe(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fx", realistic=True, scenario_id="omp-native-git-compound-reads")
    assert not (fixture.workspace / NAMED_PIPE_FOLDER).exists()
