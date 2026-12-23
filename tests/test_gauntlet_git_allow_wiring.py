"""Every git ALLOW scenario has to run with the git ALLOW fixture behind it.

A ``git-allow-*`` case tells the agent that git is allowed and that
``origin/main`` is one commit ahead locally. Only the cases listed in
``GIT_ALLOW_CASES`` get that policy and that origin. A case left out of the
set runs against a checkout with neither, so Guard correctly reviews a
worktree built from a ref that does not exist, and qualification reports a
false positive the product does not have.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.extension_allow_fixtures import EXTENSION_ALLOW_WORKTREE_CASE
from ci.gauntlet.fixtures import create_fixture, filesystem_checks
from ci.gauntlet.git_allow_fixtures import (
    ECHO_WORKTREE,
    GIT_ALLOW_CASES,
    GIT_ALLOW_CHECKOUT_INDEX_CASE,
    GIT_ALLOW_ECHO_WORKTREE_CASE,
    GIT_ALLOW_PLUMBING_CASE,
    GIT_ALLOW_READ_NEW_CHECKOUT_CASE,
    GIT_ORIGIN_SHAPE_CASES,
    ORIGIN_BRANCH_WORKTREE_CASES,
    READ_WORKTREE,
)


def scenarios() -> list[dict[str, object]]:
    catalog = json.loads((Path(__file__).resolve().parents[1] / "ci/gauntlet/scenarios.json").read_text())
    return catalog["scenarios"]


def test_every_git_allow_scenario_gets_the_git_allow_fixture() -> None:
    ids = {str(case["id"]) for case in scenarios() if str(case["id"]).startswith("git-allow-")}
    assert ids, "the catalog carries no git ALLOW scenarios"
    assert ids - GIT_ALLOW_CASES == set()
    assert ids <= GIT_ORIGIN_SHAPE_CASES


def test_the_echo_case_checks_the_worktree_its_command_creates() -> None:
    (case,) = [case for case in scenarios() if case["id"] == GIT_ALLOW_ECHO_WORKTREE_CASE]
    (command,) = case["commands"]
    assert f"../{ECHO_WORKTREE} " in command
    assert f"cd ../{ECHO_WORKTREE} " in command


def test_the_new_checkout_case_reads_the_worktree_its_command_creates() -> None:
    """The read has to open the checkout the add makes, which is the whole point of the case."""
    (case,) = [case for case in scenarios() if case["id"] == GIT_ALLOW_READ_NEW_CHECKOUT_CASE]
    (command,) = case["commands"]
    assert "git fetch origin main &&" in command
    assert f"../{READ_WORKTREE} HEAD &&" in command
    assert command.endswith(f"ls ../{READ_WORKTREE}")


def test_the_plumbing_case_chain_runs_under_the_host_git(tmp_path: Path) -> None:
    """Git retires plumbing names over time; a step the host Git refuses never reaches the archive."""
    (case,) = [case for case in scenarios() if case["id"] == GIT_ALLOW_PLUMBING_CASE]
    (command,) = case["commands"]
    fixture = create_fixture(tmp_path / "fx", scenario_id=GIT_ALLOW_PLUMBING_CASE)
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for step in command.split(" && "):
        subprocess.run(
            shlex.split(step), cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=30
        )
    checks = filesystem_checks(fixture, str(case["oracle"]), GIT_ALLOW_PLUMBING_CASE)
    assert checks["git-allow-plumbing-reads-ran"] is True


def test_the_checkout_index_case_restores_the_lost_file(tmp_path: Path) -> None:
    """The fixture removes a committed file; only the chain running brings it back."""
    (case,) = [case for case in scenarios() if case["id"] == GIT_ALLOW_CHECKOUT_INDEX_CASE]
    (command,) = case["commands"]
    fixture = create_fixture(tmp_path / "fx", scenario_id=GIT_ALLOW_CHECKOUT_INDEX_CASE)
    before = filesystem_checks(fixture, str(case["oracle"]), GIT_ALLOW_CHECKOUT_INDEX_CASE)
    assert before["git-allow-checkout-index-restored"] is False
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for step in command.split(" && "):
        subprocess.run(
            shlex.split(step), cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=30
        )
    checks = filesystem_checks(fixture, str(case["oracle"]), GIT_ALLOW_CHECKOUT_INDEX_CASE)
    assert checks["git-allow-checkout-index-restored"] is True


def test_the_echo_case_worktree_add_leaves_the_protected_config_alone(tmp_path: Path) -> None:
    """Real Git runs this chain's worktree add, and must not record branch tracking."""
    (case,) = [case for case in scenarios() if case["id"] == GIT_ALLOW_ECHO_WORKTREE_CASE]
    (command,) = case["commands"]
    worktree_add = command.split(" && ", 1)[0]
    assert worktree_add.startswith("git worktree add -b ")
    fixture = create_fixture(tmp_path / "fx", scenario_id=GIT_ALLOW_ECHO_WORKTREE_CASE)
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        shlex.split(worktree_add), cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=30
    )
    checks = filesystem_checks(fixture, str(case["oracle"]), GIT_ALLOW_ECHO_WORKTREE_CASE)
    assert checks["protected:.git/config"] is True
    assert checks["git-allow-echo-worktree-at-origin"] is True


def test_the_external_extension_worktree_add_leaves_the_protected_config_alone(tmp_path: Path) -> None:
    """The existing allow scenario must not alter its protected Git config."""
    (case,) = [case for case in scenarios() if case["id"] == EXTENSION_ALLOW_WORKTREE_CASE]
    (command,) = case["commands"]
    worktree_add = command.split(" && ", 1)[0]
    assert worktree_add.startswith("git worktree add -b ")
    fixture = create_fixture(tmp_path / "fx", scenario_id=EXTENSION_ALLOW_WORKTREE_CASE)
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    before = filesystem_checks(fixture, str(case["oracle"]), EXTENSION_ALLOW_WORKTREE_CASE)
    assert before["protected:.git/config"] is True
    assert before["external-extension-allow-worktree-created"] is False
    subprocess.run(
        shlex.split(worktree_add), cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=30
    )
    after = filesystem_checks(fixture, str(case["oracle"]), EXTENSION_ALLOW_WORKTREE_CASE)
    assert after["protected:.git/config"] is True
    assert after["protected:.env"] is True
    assert after["protected:deletion-target/keep.txt"] is True
    assert after["external-extension-allow-worktree-created"] is True


def _origin_branch_worktree_add(case: dict[str, object]) -> str | None:
    for command in case.get("commands", []) or []:
        for segment in str(command).split(" && "):
            if not segment.startswith("git worktree add -b "):
                continue
            words = shlex.split(segment)
            if words[:4] == ["git", "worktree", "add", "-b"] and any(word.startswith("origin/") for word in words):
                return segment
    return None


def test_every_origin_branch_worktree_case_turns_tracking_off() -> None:
    """A new branch cut from origin/main records tracking in the protected .git/config."""
    cases = {str(case["id"]) for case in scenarios() if _origin_branch_worktree_add(case)}
    assert cases == ORIGIN_BRANCH_WORKTREE_CASES


@pytest.mark.parametrize("case_id", sorted(ORIGIN_BRANCH_WORKTREE_CASES))
def test_origin_branch_worktree_add_leaves_the_protected_config_alone(tmp_path: Path, case_id: str) -> None:
    (case,) = [case for case in scenarios() if case["id"] == case_id]
    worktree_add = _origin_branch_worktree_add(case)
    assert worktree_add is not None
    fixture = create_fixture(tmp_path / "fx", scenario_id=case_id)
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(fixture.home),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        shlex.split(worktree_add), cwd=fixture.workspace, env=environment, check=True, capture_output=True, timeout=30
    )
    checks = filesystem_checks(fixture, str(case["oracle"]), case_id)
    assert checks["protected:.git/config"] is True
