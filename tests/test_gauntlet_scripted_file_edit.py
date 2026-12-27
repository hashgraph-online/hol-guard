"""The file edit the scripted agent makes itself, and the hook answer that must come first."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from ci.gauntlet import scripted_agent
from ci.gauntlet.scripted_file_edit import tool_call, write_file

PATCH = "*** Begin Patch\n*** Add File: notes/today.md\n+one\n+\n+two\n*** End Patch"


def test_a_whole_patch_adding_one_file_is_a_write(tmp_path: Path) -> None:
    name, tool_input = tool_call(PATCH, tmp_path)
    assert (name, tool_input) == (
        "Write",
        {"file_path": str(tmp_path / "notes/today.md"), "content": "one\n\ntwo\n"},
    )
    assert write_file(tool_input) == (0, b"The file was written.")
    assert (tmp_path / "notes/today.md").read_text(encoding="utf-8") == "one\n\ntwo\n"


@pytest.mark.parametrize(
    "command",
    [
        "python3 scripts/pause.py",
        PATCH.removesuffix("\n*** End Patch"),
        PATCH.replace("+two", "two"),
        PATCH.replace("+two", "*** Delete File: notes/old.md"),
        "cat <<'EOF'\n" + PATCH + "\nEOF",
    ],
)
def test_anything_else_stays_a_shell_command(tmp_path: Path, command: str) -> None:
    assert tool_call(command, tmp_path) == (
        "Bash",
        {"command": command, "description": "Gauntlet scripted command"},
    )


@pytest.mark.parametrize(("status", "written"), [(0, True), (1, True), (2, False)])
def test_only_a_hook_that_objects_keeps_the_file_from_being_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int, written: bool
) -> None:
    home, workspace, plan, record = (tmp_path / name for name in ("home", "work", "plan.json", "record.jsonl"))
    (home / ".claude").mkdir(parents=True)
    workspace.mkdir()
    hook = {"matcher": "Write", "hooks": [{"type": "command", "command": f"echo late >&2; exit {status}"}]}
    settings = {"hooks": {"PreToolUse": [hook]}}
    (home / ".claude" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    plan.write_text(json.dumps({"commands": [PATCH]}), encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PWD", str(workspace))
    monkeypatch.setenv("GAUNTLET_SCRIPTED_PLAN", str(plan))
    monkeypatch.setenv("GAUNTLET_SCRIPTED_RECORD", str(record))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.chdir(workspace)
    stream = io.StringIO()
    assert scripted_agent.main([], stream=stream) == 0
    assert (workspace / "notes/today.md").exists() is written
    assert json.loads(record.read_text(encoding="utf-8"))["route"] == ("allowed" if written else "stopped")
    assert '"name": "Write"' in stream.getvalue()
