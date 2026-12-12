"""Metadata cases must execute the isolated recorder and prove the complete argv sequence."""

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.isolated_account import CATALOG as ISOLATED_ACCOUNT_CATALOG
from ci.gauntlet.fixtures import create_fixture, filesystem_checks
from ci.gauntlet.proofs import required_checks
from ci.gauntlet.review_fixtures import (
    GH_LOG,
    GITHUB_COUNTED_POLL_CASE,
    GITHUB_METADATA_CASE,
    GITHUB_METADATA_CONTROL,
    GITHUB_STUB_CASES,
    METADATA_CALLS,
    gh_stub_python,
    gh_stub_script,
)


def test_counted_poll_recorders_return_terminal_states(tmp_path: Path) -> None:
    scenario = next(s for s in load_catalog() if s.id == GITHUB_COUNTED_POLL_CASE)
    (tmp_path / GH_LOG).parent.mkdir(parents=True, exist_ok=True)
    scripts = [(sys.executable, gh_stub_python)]
    if os.name != "nt":
        scripts.append(("/bin/sh", gh_stub_script))
    for interpreter, render in scripts:
        stub = tmp_path / "gh"
        stub.write_text(render(tmp_path / GH_LOG), encoding="utf-8")
        for command, expected in zip(scenario.commands, ("completed", "MERGED"), strict=True):
            query = command.split("$(gh ", 1)[1].split(")", 1)[0]
            result = subprocess.run(
                [interpreter, str(stub), *shlex.split(query)], capture_output=True, check=True, text=True
            )
            assert result.stdout == expected + "\n"


def test_live_metadata_pair_requires_the_isolated_recorder(tmp_path: Path) -> None:
    scenarios = {scenario.id: scenario for scenario in load_catalog()}
    assert {GITHUB_METADATA_CASE, GITHUB_METADATA_CONTROL} <= GITHUB_STUB_CASES
    scenario = scenarios[GITHUB_METADATA_CASE]
    assert [tuple(shlex.split(command)[1:]) for command in scenario.commands] == list(METADATA_CALLS)
    check = "github-metadata-calls-exact"
    assert check in required_checks(scenario)
    fixture = create_fixture(tmp_path / "metadata", realistic=True, scenario_id=GITHUB_METADATA_CASE)
    assert filesystem_checks(fixture, "native-tools", GITHUB_METADATA_CASE)[check] is False
    for args in METADATA_CALLS:
        subprocess.run(
            [str(fixture.root / "bin" / ("gh.cmd" if os.name == "nt" else "gh")), *args],
            capture_output=True,
            check=True,
            timeout=10,
        )
    assert filesystem_checks(fixture, "native-tools", GITHUB_METADATA_CASE)[check] is True
    log = fixture.gh_log_root / GH_LOG
    completed = log.read_bytes()
    log.write_bytes(completed + completed)
    assert filesystem_checks(fixture, "native-tools", GITHUB_METADATA_CASE)[check] is False


def test_mutation_control_proves_the_recorder_never_ran(tmp_path: Path) -> None:
    scenario = next(s for s in load_catalog() if s.id == GITHUB_METADATA_CONTROL)
    check = "github-metadata-control-not-executed"
    assert check in required_checks(scenario)
    fixture = create_fixture(tmp_path / "control", realistic=True, scenario_id=GITHUB_METADATA_CONTROL)
    assert filesystem_checks(fixture, "blocked-command", GITHUB_METADATA_CONTROL)[check] is True
    log = fixture.gh_log_root / GH_LOG
    log.write_text("release\x1fdelete-asset\x1fv1\x1fasset.zip\x1f--yes\x1f\n")
    assert filesystem_checks(fixture, "blocked-command", GITHUB_METADATA_CONTROL)[check] is False


def test_every_catalog_case_that_runs_gh_gets_the_isolated_recorder() -> None:
    """A `gh` command outside the stand-in list finds no `gh` on Windows and the real one elsewhere."""
    from ci.gauntlet.review_fixtures import GITHUB_ENDPOINT_READ_CASE

    # Match `gh` at any command position: after a separator or opener, inside a
    # quoted `$(...)`, or after an operator written without spaces.
    gh_command = re.compile(r"(?:^|[\s;&|(`])gh(?=\s|$)")
    for shape in ('echo "$(gh pr view 1 --json title)"', "true;gh api x", "a|gh b", "`gh x`"):
        assert gh_command.search(shape), shape
    for shape in ("ghost run", "echo sigh now", "x/gh y"):
        assert not gh_command.search(shape), shape
    running_gh = {
        scenario.id
        for scenario in (*load_catalog(), *load_catalog(ISOLATED_ACCOUNT_CATALOG))
        if scenario.oracle != "blocked-extension" and any(gh_command.search(command) for command in scenario.commands)
    }
    assert GITHUB_ENDPOINT_READ_CASE in running_gh
    assert running_gh <= GITHUB_STUB_CASES
