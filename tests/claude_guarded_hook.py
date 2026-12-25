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
    """``argv`` as installed for ``event`` on macOS and Linux: only a tool hook gets the shell guard."""

    if event != "PreToolUse":
        return argv
    return ("/bin/sh", "-c", _script(), "hol-guard-hook", str(guard_home / "daemon-state.json"), *argv)


def assert_installed(event: str, installed: tuple[str, ...], argv: tuple[str, ...], guard_home: Path) -> None:
    """Check that ``installed`` runs ``argv`` under the guard ``event`` gets on this platform.

    ``cmd.exe`` runs the guard on Windows, with the settings spelled so that it cannot act on them.
    """

    if os.name != "nt" or event != "PreToolUse":
        assert installed == installed_argv(event, argv, guard_home)
        return
    assert Path(installed[0]).name.lower() == "cmd.exe"
    at = installed.index(argv[1])
    assert installed[at - 1 : at + 2] == argv[:3]
    assert json.loads(installed[at + 2]) == json.loads(argv[3])
    assert installed[-4:] == ("&", "exit", "2", ")")
