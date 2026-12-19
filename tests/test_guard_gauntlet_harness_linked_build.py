"""The harness and host twin must stage the linked-worktree build fixture."""

import subprocess
from pathlib import Path

import pytest

from ci.gauntlet import harness_case
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.review_fixtures import BUILD_OUTPUT_CASE, WORKTREE_CASES, WORKTREE_NAME
from ci.gauntlet.scripted_lane import DRIVERS


class FixtureReady(Exception):
    """Stop before starting a harness or daemon."""


@pytest.mark.parametrize("driver", DRIVERS)
def test_linked_build_output_is_staged_by_harness(monkeypatch, tmp_path, driver):
    scenario = next(s for s in load_catalog() if s.id == BUILD_OUTPUT_CASE)
    real_create_fixture = harness_case.create_fixture

    def check_fixture(*args, **kwargs):
        fixture = real_create_fixture(*args, **kwargs)
        linked = fixture.home / WORKTREE_NAME
        assert (fixture.workspace / ".git").is_dir()
        assert (linked / ".git").is_file()
        assert (linked / ".next/BUILD_ID").read_bytes() == b"aB3_x-9QzK1\n"
        assert (linked / ".next/static/chunks/main.js").read_bytes() == b"console.log(1);\n"
        assert (linked / "src").is_dir()
        common_dirs = [
            Path(
                subprocess.run(
                    ["git", "-C", str(checkout), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=15,
                ).stdout.strip()
            ).resolve()
            for checkout in (fixture.workspace, linked)
        ]
        assert common_dirs[0] == common_dirs[1]
        raise FixtureReady

    monkeypatch.setattr(harness_case, "create_fixture", check_fixture)
    with pytest.raises(FixtureReady):
        harness_case.run_harness_case(
            scenario,
            harness="claude-code",
            root=tmp_path,
            public=tmp_path,
            executable="unused",
            identity=None,
            timeout=1,
            driver=driver,
        )


@pytest.mark.parametrize("case_id", sorted(WORKTREE_CASES))
def test_linked_worktree_edit_cases_get_their_worktree_on_harness_lanes(monkeypatch, tmp_path, case_id):
    # The edit cases name the linked worktree in the prompt and check its files
    # afterwards; a harness lane that never created it judged a missing path.
    scenario = next(s for s in load_catalog() if s.id == case_id)
    real_create_fixture = harness_case.create_fixture

    def check_fixture(*args, **kwargs):
        fixture = real_create_fixture(*args, **kwargs)
        linked = fixture.home / WORKTREE_NAME
        assert (linked / ".git").is_file()
        assert (linked / "src/settings.ts").is_file()
        raise FixtureReady

    monkeypatch.setattr(harness_case, "create_fixture", check_fixture)
    with pytest.raises(FixtureReady):
        harness_case.run_harness_case(
            scenario,
            harness="codex",
            root=tmp_path,
            public=tmp_path,
            executable="unused",
            identity=None,
            timeout=1,
            driver=DRIVERS[0],
        )
