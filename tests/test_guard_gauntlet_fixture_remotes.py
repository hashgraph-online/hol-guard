from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from ci.gauntlet.fixture_remotes import GH_BODY_FILE_CASE, REMOTE_URLS_CASE, REMOTE_URLS_ORIGIN
from ci.gauntlet.fixtures import ALIAS_ESCAPES_CASE, create_fixture


def _remote_urls(fixture_workspace: Path, home: Path) -> subprocess.CompletedProcess[str]:
    environment = {
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    }
    return subprocess.run(
        ["git", "-C", str(fixture_workspace), "config", "--get-regexp", "remote.*url"],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )


def test_remote_url_scenario_checkout_has_a_remote_to_report(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fx", realistic=True, scenario_id=REMOTE_URLS_CASE)
    # The scenario's own command: with no remote it exits 1 and the case is a tool failure.
    urls = _remote_urls(fixture.workspace, fixture.home)
    assert urls.returncode == 0, urls.stderr
    assert urls.stdout.strip() == f"remote.origin.url {REMOTE_URLS_ORIGIN}"


def test_gh_body_file_checkout_is_the_repository_its_api_post_names(tmp_path: Path) -> None:
    catalog = json.loads((Path(__file__).parents[1] / "ci/gauntlet/scenarios.json").read_text())
    scenario = next(case for case in _objects(catalog) if case.get("id") == GH_BODY_FILE_CASE and "commands" in case)
    posts = [re.match(r"gh api repos/([^/]+)/([^/]+)/", command) for command in scenario["commands"]]
    named = {(post.group(1), post.group(2)) for post in posts if post}
    assert len(named) == 1
    ((owner, repository),) = named
    fixture = create_fixture(tmp_path / "fx", realistic=True, scenario_id=GH_BODY_FILE_CASE)
    # Guard lets a gh write that names a repository through only for the checkout's own
    # origin; with no origin the scenario's API post is held for review on every platform.
    urls = _remote_urls(fixture.workspace, fixture.home)
    assert urls.returncode == 0, urls.stderr
    assert urls.stdout.strip() == f"remote.origin.url https://github.com/{owner}/{repository}.git"


def _objects(value: object) -> list[dict[str, object]]:
    if isinstance(value, dict):
        return [value, *(found for child in value.values() for found in _objects(child))]
    if isinstance(value, list):
        return [found for child in value for found in _objects(child)]
    return []


def test_other_scenarios_keep_a_checkout_without_a_remote(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fx", realistic=True, scenario_id=ALIAS_ESCAPES_CASE)
    assert _remote_urls(fixture.workspace, fixture.home).returncode == 1
