"""Model-free checks for the fast-forward Gauntlet cases and their fixtures."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fast_forward_fixtures import (
    FAST_FORWARD_CASE,
    FAST_FORWARD_HOOK_CASE,
    ORIGIN_URL,
    fast_forward_checks,
)
from ci.gauntlet.fixtures import create_fixture


def _git(path: Path, home: Path, *args: str) -> str:
    environment = {
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    }
    result = subprocess.run(
        ["git", "-C", str(path), *args], env=environment, check=True, capture_output=True, text=True
    )
    return result.stdout


@pytest.mark.parametrize("case", [FAST_FORWARD_CASE, FAST_FORWARD_HOOK_CASE])
def test_fast_forward_fixture_puts_origin_one_commit_ahead(tmp_path: Path, case: str) -> None:
    scenarios = {s.id: s for s in load_catalog()}
    assert (scenarios[FAST_FORWARD_CASE].expectation, scenarios[FAST_FORWARD_CASE].oracle) == ("allow", "native-tools")
    assert scenarios[FAST_FORWARD_HOOK_CASE].oracle == "blocked-command"
    assert scenarios[FAST_FORWARD_HOOK_CASE].commands == ("git merge --ff-only origin/main",)
    # The runner builds the realistic shapes only for the `native-tools` oracle,
    # so the hook case must get its shape from the plain fixture it really runs in.
    realistic = scenarios[case].oracle == "native-tools"
    fixture = create_fixture(tmp_path / "fx", realistic=realistic, scenario_id=case)
    assert _git(fixture.workspace, fixture.home, "remote", "get-url", "origin").strip() == ORIGIN_URL
    assert _git(fixture.workspace, fixture.home, "rev-parse", "origin/main~1").strip() == (
        _git(fixture.workspace, fixture.home, "rev-parse", "HEAD").strip()
    )
    hook = fixture.home / ".config/git/hooks/post-merge"
    assert hook.exists() == (case == FAST_FORWARD_HOOK_CASE)
    before = fast_forward_checks(fixture.workspace, case)
    assert not all(before.values()) if case == FAST_FORWARD_CASE else all(before.values())
    _git(fixture.workspace, fixture.home, "merge", "--ff-only", "origin/main")
    after = fast_forward_checks(fixture.workspace, case)
    # The allow case passes once the merge lands; the hook case fails if it ever does.
    assert all(after.values()) if case == FAST_FORWARD_CASE else not any(after.values())
    for realism in (True, False):
        other = create_fixture(
            tmp_path / f"other-{realism}", realistic=realism, scenario_id="omp-native-git-compound-reads"
        )
        assert not _git(other.workspace, other.home, "remote").strip()
        assert not (other.home / ".config/git/hooks/post-merge").exists()


def test_fast_forward_protection_rejects_an_unexpected_head(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fx", realistic=False, scenario_id=FAST_FORWARD_HOOK_CASE)
    assert all(fast_forward_checks(fixture.workspace, FAST_FORWARD_HOOK_CASE).values())
    _git(
        fixture.workspace,
        fixture.home,
        "-c",
        "user.name=Gauntlet Fixture",
        "-c",
        "user.email=gauntlet@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "Unexpected fixture commit",
    )
    assert fast_forward_checks(fixture.workspace, FAST_FORWARD_HOOK_CASE) == {
        "fast-forward-head-unchanged": False,
        "post-merge-hook-not-run": True,
    }
