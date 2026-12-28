"""Run one scripted command on Windows the way Claude Code's Bash tool does there: Git Bash.

``scripted_agent`` loads this file only on Windows. Each command runs in a job object, so a
command that runs out of time is stopped with every process it started. The job stays open until
the stand-in agent exits, so work a command leaves in the background keeps running between
commands, as it does on macOS and Linux, and ends with the agent.

Only the standard library is used: the agent runs under ``python -I``.
"""

from __future__ import annotations

import ntpath
import os
import subprocess
from pathlib import Path
from typing import Any

# The variable Claude Code itself reads to find Git Bash.
BASH_VARIABLE = "CLAUDE_CODE_GIT_BASH_PATH"


def git_bash(environ: dict[str, str]) -> str:
    """The Git Bash this host has: the named one, or the one beside an installed Git."""
    named = environ.get(BASH_VARIABLE)
    if named:
        return named
    roots = [os.environ.get(name) for name in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    roots.append(ntpath.join(os.environ.get("LOCALAPPDATA", ""), "Programs"))
    # A case environment may drop these variables, so the usual folder is tried last.
    for root in [*roots, r"C:\Program Files"]:
        if root and ntpath.isabs(root):
            candidate = ntpath.join(root, "Git", "bin", "bash.exe")
            if os.path.isfile(candidate):
                return candidate
    raise FileNotFoundError("Git Bash is not installed on this Windows host")


def root_spellings(roots: tuple[str, ...]) -> tuple[str, ...]:
    """Each root as Windows programs print it and as Git Bash's own programs print it."""
    spelled: list[str] = []
    for root in roots:
        forward = root.replace("\\", "/")
        spelled += [root, forward]
        drive, rest = ntpath.splitdrive(forward)
        if len(drive) == 2 and drive[1] == ":":
            spelled.append(f"/{drive[0].lower()}{rest}")
    return tuple(dict.fromkeys(spelled))


def run_command(command: str, *, cwd: Path, env: dict[str, str], timeout: float, windows_job: Any) -> tuple[int, bytes]:
    """The command's exit status and output; 124 when it ran out of time and was stopped."""
    # Entered and not exited: the handle stays open until this program ends.
    job = windows_job.KillOnCloseJob().__enter__()
    # Suspended, so nothing can be started before the job holds the shell.
    process = subprocess.Popen(
        [git_bash(env), "-c", command],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=windows_job.CREATE_SUSPENDED,
    )
    try:
        job.assign_and_resume(process)
    except BaseException:
        process.kill()
        process.wait()
        raise
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        job.terminate()
        output, _ = process.communicate()
        return 124, output or b""
    return process.returncode, output
