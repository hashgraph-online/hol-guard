"""The browser lane gives a provider case's fixture home its own keychain on macOS."""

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
