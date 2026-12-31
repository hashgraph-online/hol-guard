"""What the browser release checks do differently on Windows. Nothing here runs on another system.

Windows keeps a person's folders in variables of its own, starts ``npx`` through a ``.cmd`` file,
and splits a command line by its own rules. ``browser_lane_home`` asks this module for each of them.
"""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from pathlib import Path

WINDOWS = os.name == "nt"
_CI = Path(__file__).resolve().parents[1] / "ci"


def own_folders(env: dict[str, str], home: Path, windows: bool = WINDOWS) -> None:
    """Point every per-person folder of ``env`` into ``home``. ``HOME`` alone moves nothing on Windows."""

    if not windows:
        return
    roaming, local = home / "AppData" / "Roaming", home / "AppData" / "Local"
    temporary = local / "Temp"
    for folder in (roaming, temporary):
        folder.mkdir(parents=True, exist_ok=True)
    env |= {"USERPROFILE": str(home), "APPDATA": str(roaming), "LOCALAPPDATA": str(local)}
    env |= dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(temporary))


def program(argv: list[str], env: dict[str, str], windows: bool = WINDOWS) -> list[str]:
    """``argv`` with its program spelled out, because Windows starts a bare ``npx`` only from a shell."""

    if not windows or not argv:
        return argv
    return [shutil.which(argv[0], path=env.get("PATH")) or argv[0], *argv[1:]]


def split(command: str, windows: bool = WINDOWS) -> list[str]:
    """The words of one registered hook command, by the rules of this system."""

    if not windows:
        return shlex.split(command)
    # Not `ci.gauntlet`: `ci` also names the folder beside this file.
    if str(_CI) not in sys.path:
        sys.path.append(str(_CI))
    from gauntlet.installed_registration import split_command_line

    return split_command_line(command, windows=True)


def opener(folder: Path, opened: Path, windows: bool = WINDOWS) -> Path:
    """A stand-in for the person's browser that writes each address it is given to ``opened``."""

    if windows:
        path = folder / "opener.cmd"
        # All of the line, since an address holds `=`, which would end the first argument here.
        path.write_text(f'@>>"{opened}" echo %*\n', encoding="utf-8")
        return path
    path = folder / "xdg-open"
    path.write_text(f'#!/bin/sh\nprintf "%s\\n" "$1" >> {shlex.quote(str(opened))}\n', encoding="utf-8")
    path.chmod(0o755)
    return path
