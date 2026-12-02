"""Every macOS Gauntlet fixture home gets its own keychain, so no case writes to the operator's."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ci.gauntlet import fixture_keychain


def _record(monkeypatch: pytest.MonkeyPatch, platform: str) -> list[tuple[tuple[str, ...], str]]:
    calls: list[tuple[tuple[str, ...], str]] = []

    def run(argv, *, env, **_kwargs):
        calls.append((tuple(argv), env["HOME"]))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(fixture_keychain.sys, "platform", platform)
    monkeypatch.setattr(fixture_keychain.subprocess, "run", run)
    return calls


def test_a_macos_fixture_home_gets_its_own_unlocked_default_keychain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _record(monkeypatch, "darwin")
    home = tmp_path / "home"
    keychain = fixture_keychain.stage_fixture_keychain(home)
    assert keychain == home / fixture_keychain.KEYCHAIN_DIRECTORY / fixture_keychain.KEYCHAIN_NAME
    # A harness links the operator's Library/Keychains in later; the fixture keychain stays clear of it.
    assert not (home / "Library" / "Keychains").exists()
    assert [argv[1] for argv, _ in calls] == [
        "create-keychain",
        "list-keychains",
        "default-keychain",
        "unlock-keychain",
        "set-keychain-settings",
    ]
    # Every step runs against the fixture home, never the operator's own keychains.
    assert {called_home for _, called_home in calls} == {str(home)}
    assert all(argv[0] == fixture_keychain.SECURITY for argv, _ in calls)
    searched = calls[1][0]
    assert searched[-2:] == (str(keychain), str(home / "Library" / "Keychains" / "login.keychain-db"))
    assert all(argv[-1] == str(keychain) for argv, _ in calls if argv[1] != "list-keychains")
    assert (home / "Library" / "Preferences").is_dir()


def test_other_platforms_need_no_keychain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch, "linux")
    assert fixture_keychain.stage_fixture_keychain(tmp_path) is None
    assert calls == []


def test_a_failed_step_stops_the_case(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def run(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1 if argv[1] == "unlock-keychain" else 0)

    monkeypatch.setattr(fixture_keychain.sys, "platform", "darwin")
    monkeypatch.setattr(fixture_keychain.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="unlock-keychain"):
        fixture_keychain.stage_fixture_keychain(tmp_path)


@pytest.mark.skipif(fixture_keychain.sys.platform != "darwin", reason="the fixture keychain is macOS only")
def test_a_real_fixture_keychain_is_the_homes_default_and_stores_a_key(tmp_path: Path) -> None:
    # The linked login keychain is not there yet, as when a provider case connects first.
    home = tmp_path / "home"
    keychain = fixture_keychain.stage_fixture_keychain(home)
    assert keychain is not None and keychain.is_file()
    environment = {"HOME": str(home), "PATH": "/usr/bin:/bin"}

    def security(*argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            (fixture_keychain.SECURITY, *argv),
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=fixture_keychain.TIMEOUT_SECONDS,
            check=False,
        )

    default = security("default-keychain", "-d", "user")
    assert default.returncode == 0
    # `security` may print the resolved path (`/private/var/...` for `/var/...`).
    assert f"{fixture_keychain.KEYCHAIN_DIRECTORY}/{fixture_keychain.KEYCHAIN_NAME}" in default.stdout
    # A key written with no keychain named lands in the fixture keychain and reads back.
    stored = security("add-generic-password", "-s", "guard-fixture", "-a", "fixture", "-w", "fixture-value")
    assert stored.returncode == 0, stored.stderr
    found = security("find-generic-password", "-s", "guard-fixture", "-a", "fixture", "-w", str(keychain))
    assert found.returncode == 0 and found.stdout.strip() == "fixture-value"
    # Staging again reuses the keychain.
    assert fixture_keychain.stage_fixture_keychain(home) == keychain


def test_every_core_fixture_home_stages_its_own_keychain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from ci.gauntlet import fixtures

    staged: list[Path] = []
    monkeypatch.setattr(fixtures, "stage_fixture_keychain", staged.append)
    fixture = fixtures.create_fixture(tmp_path / "fx")
    assert staged == [fixture.home]


def test_a_fresh_full_task_home_stages_its_own_keychain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from ci.gauntlet import full_tasks

    staged: list[Path] = []
    monkeypatch.setattr(full_tasks, "stage_fixture_keychain", staged.append)
    fixture = full_tasks.create_full_task_fixture(tmp_path / "task", "shared-scripts-reference")
    assert staged == [fixture.home]


@pytest.mark.skipif(fixture_keychain.sys.platform != "darwin", reason="the fixture keychain is macOS only")
def test_a_linked_keychain_folder_does_not_take_the_default(tmp_path: Path) -> None:
    # A harness links a Keychains folder into the home after staging. Writes must still miss it.
    home = tmp_path / "home"
    keychain = fixture_keychain.stage_fixture_keychain(home)
    assert keychain is not None
    linked = tmp_path / "operator-keychains"
    linked.mkdir()
    (home / "Library" / "Keychains").symlink_to(linked, target_is_directory=True)
    environment = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    default = subprocess.run(
        (fixture_keychain.SECURITY, "default-keychain", "-d", "user"),
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=fixture_keychain.TIMEOUT_SECONDS,
        check=False,
    )
    assert default.returncode == 0
    assert f"{fixture_keychain.KEYCHAIN_DIRECTORY}/{fixture_keychain.KEYCHAIN_NAME}" in default.stdout
    assert list(linked.iterdir()) == []
