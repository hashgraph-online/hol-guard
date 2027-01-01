"""What the browser release checks do on Windows, read on any system."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_lane_windows as lane
    from browser_lane_drivers import relay_cause
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


@pytest.fixture(autouse=True)
def _same_import_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "path", list(sys.path))


def test_every_folder_of_the_person_moves_into_the_home(tmp_path: Path) -> None:
    env = {"USERPROFILE": "real", "APPDATA": "real", "LOCALAPPDATA": "real", "TEMP": "real", "PATH": "kept"}
    lane.own_folders(env, tmp_path, windows=True)
    assert env.pop("PATH") == "kept"
    assert set(env) == {"USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR"}
    assert all(Path(folder).is_relative_to(tmp_path) and Path(folder).is_dir() for folder in env.values())


def test_other_systems_keep_their_environment(tmp_path: Path) -> None:
    env = {"PATH": "kept"}
    lane.own_folders(env, tmp_path, windows=False)
    assert env == {"PATH": "kept"}
    assert lane.program(["npx", "-y"], env, windows=False) == ["npx", "-y"]


def test_a_windows_hook_command_keeps_its_backslashes() -> None:
    command = r'"C:\Program Files\guard\hol-guard.exe" hook --home C:\lane\home'
    assert lane.split(command, windows=True) == [
        r"C:\Program Files\guard\hol-guard.exe",
        "hook",
        "--home",
        r"C:\lane\home",
    ]
    powershell = r"& 'C:\Program Files\guard\hol-guard.exe' hook"
    assert lane.split(powershell, windows=True) == [r"C:\Program Files\guard\hol-guard.exe", "hook"]


def test_the_stand_in_browser_keeps_the_whole_address(tmp_path: Path) -> None:
    opened = tmp_path / "opened"
    address = "http://127.0.0.1:5474/requests#sign-in=abc1"
    subprocess.run([str(lane.opener(tmp_path, opened)), address], check=True, timeout=30)
    assert opened.read_text(encoding="utf-8").split() == [address]


def test_a_missed_decision_names_the_relays_last_cause_and_nothing_else(tmp_path: Path) -> None:
    log = tmp_path / "session.stderr"
    assert relay_cause(log) == "not written"
    log.write_text("a page said something\n", encoding="utf-8")
    assert relay_cause(log) == "not named"
    line = "hol-guard mcp-relay: no native decision: "
    log.write_text(f"{line}first_cause\nother text\n{line}second_cause\n{line}Not a code\n", encoding="utf-8")
    assert relay_cause(log) == "second_cause"
