"""The Claude Code hook command as Guard installs it for each event."""

from __future__ import annotations

import json
import os
from pathlib import Path

_FIXTURE = Path(__file__).parent / "fixtures" / "claude_session_start" / "settings-current.v1.json"


def _script() -> str:
    """The guard script, from the handler the native installer is held to."""

    groups = json.loads(_FIXTURE.read_text(encoding="utf-8"))["settings"]["hooks"]["PreToolUse"]
    [script] = [handler["args"][1] for group in groups for handler in group["hooks"] if handler["command"] == "/bin/sh"]
    assert isinstance(script, str)
    return script


def installed_argv(event: str, argv: tuple[str, ...], guard_home: Path) -> tuple[str, ...]:
    """``argv`` as installed for ``event``: only a tool hook gets the shell guard, and none on Windows."""

    if event != "PreToolUse" or os.name == "nt":
        return argv
    return ("/bin/sh", "-c", _script(), "hol-guard-hook", str(guard_home / "daemon-state.json"), *argv)
