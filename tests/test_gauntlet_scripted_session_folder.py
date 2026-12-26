"""The scripted stand-in tells Guard's hooks the folder in the spelling its launcher used."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ci.gauntlet.scripted_session_folder import session_folder
from tests.test_gauntlet_scripted_agent import _hook_log, _install, _run

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the scripted lane runs on Linux and macOS only")

HOOK = """import json, os, sys
payload = json.load(sys.stdin)
with open(os.environ["HOOK_LOG"], "a") as log:
    log.write(json.dumps({"event": payload["hook_event_name"], "cwd": payload["cwd"],
                          "project": os.environ["CLAUDE_PROJECT_DIR"]}) + "\\n")
"""


@pytest.fixture
def folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    root = tmp_path.resolve()
    (root / "checkout").mkdir()
    (root / "linked").symlink_to(root / "checkout", target_is_directory=True)
    monkeypatch.chdir(root / "linked")
    return root / "checkout", root / "linked"


def test_an_absolute_pwd_that_names_the_current_folder_keeps_its_spelling(folders: tuple[Path, Path]) -> None:
    real, linked = folders
    assert session_folder({"PWD": str(linked)}) == linked
    assert session_folder({"PWD": str(real)}) == real


def test_any_other_pwd_gives_the_resolved_folder(folders: tuple[Path, Path]) -> None:
    real, linked = folders
    others = ["", ".", "../linked", str(real.parent), str(real.parent / "missing"), f"{linked}\0"]
    assert [session_folder({"PWD": value}) for value in others] == [real] * len(others)
    assert session_folder({}) == real


@pytest.mark.parametrize("named", [True, False])
def test_every_hook_receives_the_folder_the_lane_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    root = tmp_path.resolve()
    _install(root, monkeypatch, ["echo plain"])
    (root / "hook.py").write_text(HOOK, encoding="utf-8")
    workspace = root / "fixture" / "home" / "project"
    linked = workspace.with_name("linked-project")
    linked.symlink_to(workspace, target_is_directory=True)
    monkeypatch.chdir(linked)
    monkeypatch.delenv("PWD", raising=False)
    if named:
        monkeypatch.setenv("PWD", str(linked))
    _run()
    seen = _hook_log(root)
    assert {"SessionStart", "PreToolUse", "PostToolUse"} <= {row["event"] for row in seen}
    expected = str(linked if named else workspace)
    assert {(row["cwd"], row["project"]) for row in seen} == {(expected, expected)}
