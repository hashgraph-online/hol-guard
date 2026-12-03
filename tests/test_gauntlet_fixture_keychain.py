"""Every macOS Gauntlet fixture home gets its own keychain, so no case writes to the operator's."""

from __future__ import annotations

import plistlib
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet import fixture_keychain


def _record(
    monkeypatch: pytest.MonkeyPatch, platform: str, cache: Path | None = None
) -> list[tuple[tuple[str, ...], str]]:
    calls: list[tuple[tuple[str, ...], str]] = []

    def run(argv, *, env, **_kwargs):
        calls.append((tuple(argv), env["HOME"]))
        if argv[1] == "create-keychain":
            Path(argv[-1]).write_bytes(b"empty keychain")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(fixture_keychain.sys, "platform", platform)
    monkeypatch.setattr(fixture_keychain.subprocess, "run", run)
    # Each test builds its own first keychain, as a fresh process with an empty cache does.
    monkeypatch.setattr(fixture_keychain, "_template", None)
    if cache is not None:
        monkeypatch.setattr(fixture_keychain, "_cache_directory", lambda: cache)
    return calls


def test_a_macos_fixture_home_gets_its_own_unlocked_default_keychain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _record(monkeypatch, "darwin", tmp_path / "cache")
    home = tmp_path / "home"
    keychain = fixture_keychain.stage_fixture_keychain(home)
    assert keychain == home / fixture_keychain.KEYCHAIN_DIRECTORY / fixture_keychain.KEYCHAIN_NAME
    assert keychain.read_bytes() == b"empty keychain"
    # A harness links the operator's Library/Keychains in later; the fixture keychain stays clear of it.
    assert not (home / "Library" / "Keychains").exists()
    assert [argv[1] for argv, _ in calls] == ["create-keychain", "set-keychain-settings", "unlock-keychain"]
    assert all(argv[0] == fixture_keychain.SECURITY for argv, _ in calls)
    # The first keychain is built in a directory of its own, and the home's copy is unlocked from the
    # home: no step runs against the operator's own keychains.
    built_in = {called_home for argv, called_home in calls if argv[1] != "unlock-keychain"}
    assert len(built_in) == 1 and built_in.isdisjoint({str(home), str(Path.home())})
    assert calls[0][0][-1] == calls[1][0][-1] and Path(calls[0][0][-1]).parent == Path(built_in.pop())
    assert calls[2] == (
        (fixture_keychain.SECURITY, "unlock-keychain", "-p", fixture_keychain.KEYCHAIN_PASSWORD, str(keychain)),
        str(home),
    )
    with (home / "Library" / "Preferences" / fixture_keychain.PREFERENCES).open("rb") as handle:
        preferences = plistlib.load(handle)
    resolved = home.resolve()
    fixture = str(resolved / fixture_keychain.KEYCHAIN_DIRECTORY / fixture_keychain.KEYCHAIN_NAME)
    assert [entry["DbName"] for entry in preferences["DefaultKeychain"]] == [fixture]
    # The home's login keychain stays in the search list, after the fixture keychain.
    assert [entry["DbName"] for entry in preferences["DLDBSearchList"]] == [
        fixture,
        str(resolved / "Library" / "Keychains" / "login.keychain-db"),
    ]


def test_a_run_of_many_homes_starts_security_once_per_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Each start is a round trip to the keychain service the whole machine shares.
    calls = _record(monkeypatch, "darwin", tmp_path / "cache")
    homes = [tmp_path / f"home-{index}" for index in range(6)]
    keychains = []
    for index, home in enumerate(homes):
        if index % 2:
            # Parallel cases run in separate processes: a fresh one finds the shared template.
            monkeypatch.setattr(fixture_keychain, "_template", None)
        keychains.append(fixture_keychain.stage_fixture_keychain(home))
    assert len({str(keychain) for keychain in keychains}) == len(homes)
    steps = [argv[1] for argv, _ in calls]
    assert steps.count("create-keychain") == 1 and steps.count("set-keychain-settings") == 1
    assert steps.count("unlock-keychain") == len(homes)
    assert len(calls) == len(homes) + 2
    assert [called_home for argv, called_home in calls if argv[1] == "unlock-keychain"] == [str(home) for home in homes]


def test_other_platforms_need_no_keychain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch, "linux")
    assert fixture_keychain.stage_fixture_keychain(tmp_path) is None
    assert calls == []


def test_a_failed_step_stops_the_case(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def run(argv, **_kwargs):
        if argv[1] == "create-keychain":
            Path(argv[-1]).write_bytes(b"empty keychain")
        return subprocess.CompletedProcess(argv, 1 if argv[1] == "unlock-keychain" else 0)

    monkeypatch.setattr(fixture_keychain.sys, "platform", "darwin")
    monkeypatch.setattr(fixture_keychain.subprocess, "run", run)
    monkeypatch.setattr(fixture_keychain, "_template", None)
    monkeypatch.setattr(fixture_keychain, "_cache_directory", lambda: tmp_path / "cache")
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
    # The copy keeps the no-timeout setting, and the login keychain is still searched after it.
    assert "no-timeout" in security("show-keychain-info", str(keychain)).stderr
    searched = security("list-keychains", "-d", "user").stdout.split()
    assert len(searched) == 2 and "Library/Keychains/login.keychain" in searched[1]
    # A second home's keychain is a usable file of its own: its own item reads back, and the
    # first home's item is missing from it (exit 44 is "item not found", not "cannot read").
    other = tmp_path / "other"
    second = fixture_keychain.stage_fixture_keychain(other)
    assert second is not None and second != keychain
    other_environment = {"HOME": str(other), "PATH": "/usr/bin:/bin"}

    def other_security(*argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            (fixture_keychain.SECURITY, *argv),
            env=other_environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=fixture_keychain.TIMEOUT_SECONDS,
            check=False,
        )

    assert (
        other_security("add-generic-password", "-s", "guard-other", "-a", "fixture", "-w", "other-value").returncode
        == 0
    )
    own = other_security("find-generic-password", "-s", "guard-other", "-a", "fixture", "-w", str(second))
    assert own.returncode == 0 and own.stdout.strip() == "other-value"
    assert other_security("find-generic-password", "-s", "guard-fixture", str(second)).returncode == 44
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
