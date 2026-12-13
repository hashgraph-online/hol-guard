"""The isolated-account lane: its host checks, the home binding and the GitHub stand-in.

The live lane needs a disposable Linux host prepared by
`ci/gauntlet/isolated_account_setup.sh`. These tests build the same layout in a
temporary directory owned by the test user and drive the stand-in over plain
HTTP, so they run on any POSIX CI runner without root.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet import isolated_account as lane_module
from ci.gauntlet.catalog import CATALOG, load_catalog
from ci.gauntlet.isolated_account import (
    CARGO_GIT_DEPENDENCY_CASE,
    CASES,
    PROFILE,
    PUSH_CASE,
    PUSH_FOLLOWUP_BRANCH,
    PUSH_LOGIN,
    PUSH_ORIGIN,
    PUSH_USER,
    GitHubStandin,
    LaneError,
    bind_home,
    check_lane,
    create_standin_repository,
    push_checks,
    use_runner_home,
)
from ci.gauntlet.review_fixtures import GITHUB_STUB_CASES, gh_stub_script

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the isolated-account lane is POSIX-only")


def _layout(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    root = tmp_path / "lane"
    root.mkdir(mode=0o755)
    account = root / "account"
    account.mkdir(mode=0o700)
    (account / "idle").mkdir(mode=0o700)
    (account / "home").symlink_to(account / "idle")
    (root / "work").mkdir(mode=0o700)
    (root / "tls").mkdir(mode=0o755)
    for name in ("github.pem", "github.key"):
        (root / "tls" / name).write_text("fixture\n")
    passwd = {"home": str(account / "home")}
    return root, passwd


def _check(root: Path, passwd: dict[str, str]):
    return check_lane(
        root, uid=os.getuid(), root_uid=os.getuid(), passwd_home=lambda _uid: passwd["home"], check_ancestors=False
    )


def test_a_prepared_lane_passes_and_rests_on_the_idle_home(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    (root / "account" / "home").unlink()
    (root / "account" / "home").symlink_to(tmp_path)
    lane = _check(root, passwd)
    assert lane.work_root == root / "work"
    assert Path(os.readlink(lane.home_link)) == lane.idle


@pytest.mark.parametrize(
    "spoil",
    [
        lambda root: (root / "work").chmod(0o755),
        lambda root: (root / "account").chmod(0o750),
        lambda root: root.chmod(0o777),
        lambda root: (root / "account" / "idle" / "leftover").write_text("x"),
        lambda root: (root / "account" / "stray").mkdir(),
        lambda root: (root / "tls" / "github.key").unlink(),
    ],
)
def test_a_lane_that_others_could_tamper_with_is_refused(tmp_path: Path, spoil) -> None:
    root, passwd = _layout(tmp_path)
    spoil(root)
    try:
        with pytest.raises(LaneError):
            _check(root, passwd)
    finally:
        root.chmod(0o755)


def test_a_passwd_home_that_is_not_the_lane_link_is_refused(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    passwd["home"] = str(tmp_path / "elsewhere")
    with pytest.raises(LaneError, match="passwd home"):
        _check(root, passwd)


def test_root_never_runs_the_lane(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    with pytest.raises(LaneError, match="not as root"):
        check_lane(root, uid=0, passwd_home=lambda _uid: passwd["home"], check_ancestors=False)


def test_bind_home_points_the_passwd_home_at_the_fixture_and_restores_idle(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    lane = _check(root, passwd)
    fixture_home = tmp_path / "fixture" / "home"
    fixture_home.mkdir(parents=True)
    with bind_home(lane, fixture_home) as evidence:
        assert Path(os.path.realpath(passwd["home"])) == fixture_home.resolve()
        assert evidence["passwd_home_is_fixture_home"] is True
        with pytest.raises(LaneError, match="holds the lane"), bind_home(lane, fixture_home):
            pass
    assert Path(os.path.realpath(passwd["home"])) == lane.idle.resolve()


def test_bind_home_restores_idle_when_the_case_fails(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    lane = _check(root, passwd)
    with pytest.raises(RuntimeError), bind_home(lane, tmp_path):
        raise RuntimeError("case failed")
    assert Path(os.readlink(lane.home_link)) == lane.idle


def test_the_runner_never_writes_into_the_resting_home(tmp_path: Path) -> None:
    root, passwd = _layout(tmp_path)
    lane = _check(root, passwd)
    environment = {"HOME": str(lane.home_link), "XDG_CACHE_HOME": str(lane.idle / ".cache")}
    first = use_runner_home(lane, environment)
    (first / "stale-cache").write_text("x")
    second = use_runner_home(lane, environment)
    assert first == second == lane.work_root / "runner-home"
    assert environment == {"HOME": str(second)}
    assert not any(second.iterdir())
    assert second.stat().st_mode & 0o777 == 0o700
    assert not any(lane.idle.iterdir())


def test_a_second_run_on_the_same_lane_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    root, passwd = _layout(tmp_path)
    lane = _check(root, passwd)
    monkeypatch.setattr(lane_module, "_RUN_LOCKS", {})
    other = os.open(lane.work_root, os.O_RDONLY)
    try:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(LaneError, match="another isolated-account run"):
            use_runner_home(lane, {})
        assert not (lane.work_root / "runner-home").exists()
    finally:
        os.close(other)


def _git(*argv: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *argv], cwd=cwd, env=env, capture_output=True, text=True, check=False)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_the_standin_takes_a_push_only_through_the_github_cli_login(tmp_path: Path) -> None:
    fixture_root = tmp_path / "fixture"
    home = fixture_root / "home"
    workspace = home / "project"
    bin_dir = fixture_root / "bin"
    for directory in (workspace, bin_dir):
        directory.mkdir(parents=True)
    log = workspace / "output" / "gh-calls.log"
    log.parent.mkdir()
    (bin_dir / "gh").write_text(gh_stub_script(log))
    (bin_dir / "gh").chmod(0o700)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    repository = create_standin_repository(fixture_root)
    for argv in (
        ("init", "-q", "-b", "feature/one"),
        (
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "one",
        ),
    ):
        assert _git(*argv, cwd=workspace, env=env).returncode == 0
    with GitHubStandin(repository.parent.parent, port=0) as standin:
        url = PUSH_ORIGIN.replace("https://github.com", f"http://127.0.0.1:{standin.port}")
        assert _git("remote", "add", "origin", url, cwd=workspace, env=env).returncode == 0
        refused = _git("-c", "credential.helper=", "push", "origin", "HEAD", cwd=workspace, env=env)
        assert refused.returncode != 0
        helper = (
            "credential.helper=!f() { echo username=example-bot; "
            "echo password=$(gh auth token --hostname github.com --user example-bot); }; f"
        )
        first = _git("-c", "credential.helper=", "-c", helper, "push", "origin", "HEAD", cwd=workspace, env=env)
        assert first.returncode == 0, first.stderr
        assert _git("switch", "-q", "-c", PUSH_FOLLOWUP_BRANCH, cwd=workspace, env=env).returncode == 0
        second = _git(
            "-c",
            "credential.helper=",
            "-c",
            "credential.helper=!gh auth git-credential",
            "push",
            "-u",
            "origin",
            "HEAD",
            cwd=workspace,
            env=env,
        )
        assert second.returncode == 0, second.stderr
    assert {request["status"] for request in standin.requests} >= {200, 401}
    assert all(PUSH_LOGIN not in str(request) for request in standin.requests)
    calls = [tuple(line.split("\x1f")[:-1]) for line in log.read_text().splitlines()]
    assert push_checks(fixture_root, workspace, calls) == {
        "account-push-received": True,
        "account-push-upstream-set": True,
        "account-push-helpers-ran": True,
    }


def test_push_checks_fail_closed_when_nothing_was_pushed(tmp_path: Path) -> None:
    assert not any(push_checks(tmp_path, tmp_path, None).values())


def test_the_lane_case_lives_only_in_its_own_catalog() -> None:
    lane = load_catalog(lane_module.CATALOG)
    assert {scenario.id for scenario in lane} == CASES == {PUSH_CASE, CARGO_GIT_DEPENDENCY_CASE}
    assert all(scenario.profiles == (PROFILE,) for scenario in lane)
    assert not CASES & {scenario.id for scenario in load_catalog(CATALOG)}
    assert PUSH_CASE in GITHUB_STUB_CASES


def test_the_catalog_refuses_lane_cases_outside_the_lane(tmp_path: Path) -> None:
    text = lane_module.CATALOG.read_text().replace(f'"{PROFILE}"', '"core"')
    path = tmp_path / "catalog.json"
    path.write_text(text)
    with pytest.raises(ValueError, match="isolated-account"):
        load_catalog(path)


def test_the_gh_stub_answers_both_github_cli_helpers(tmp_path: Path) -> None:
    stub = tmp_path / "gh"
    stub.write_text(gh_stub_script(tmp_path / "log"))
    stub.chmod(0o700)
    token = subprocess.run([str(stub), "auth", "token", "--user", PUSH_USER], capture_output=True, text=True)
    assert token.stdout == PUSH_LOGIN + "\n"
    get = subprocess.run([str(stub), "auth", "git-credential", "get"], input="", capture_output=True, text=True)
    assert get.stdout == f"username={PUSH_USER}\npassword={PUSH_LOGIN}\n"
    store = subprocess.run([str(stub), "auth", "git-credential", "store"], input="", capture_output=True, text=True)
    assert store.stdout == ""
