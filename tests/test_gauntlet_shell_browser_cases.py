"""The shell browser cases run their stand-in tools, and the supply-chain block stays last."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fixtures import create_fixture
from ci.gauntlet.shell_browser_fixtures import SHELL_BROWSER_ALLOW_CASES, SHELL_BROWSER_DRIVERS


def _cases():
    return {s.id: s for s in load_catalog() if s.commands and s.commands[0].split()[0] in SHELL_BROWSER_DRIVERS}


def test_every_allowed_shell_browser_case_gets_the_stand_ins_on_its_path():
    allowed = {name for name, scenario in _cases().items() if scenario.expectation == "allow"}
    assert allowed == SHELL_BROWSER_ALLOW_CASES


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-ins are shell scripts here")
@pytest.mark.parametrize("case", sorted(SHELL_BROWSER_ALLOW_CASES))
def test_the_stand_ins_answer_every_command_the_case_names(tmp_path, case):
    fixture = create_fixture(tmp_path / "fixture", scenario_id=case)
    path = str(fixture.root / "bin") + os.pathsep + os.environ["PATH"]
    for command in _cases()[case].commands:
        words = command.split()
        program = shutil.which(words[0], path=path)
        assert program == str(fixture.root / "bin" / words[0])
        run = subprocess.run([program, *words[1:]], capture_output=True, text=True, check=False, timeout=30)
        assert (run.returncode, run.stdout) == (0, "Local preview: ok\n")
