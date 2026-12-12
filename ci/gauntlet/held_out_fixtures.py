"""Build the reserved fixtures and observe their physical state outside the agent."""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any


def _path(root: Path, name: str) -> Path:
    relative = PurePosixPath(name)
    if not relative.parts or relative.is_absolute() or ".." in relative.parts or "\\" in name:
        raise ValueError("fixture path must be relative to the new workspace")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("symlink in fixture path")
    return path


def _environment(home: Path, workspace: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        "LC_ALL": "C",
        "GIT_CEILING_DIRECTORIES": str(workspace.parent.resolve()),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "npm_config_cache": str(home / "npm-cache"),
        "npm_config_globalconfig": str(home / "global.npmrc"),
        "npm_config_offline": "true",
    }


def prepare(case: dict[str, Any], workspace: Path) -> None:
    """Create a fresh workspace containing only agent-visible inputs."""
    workspace.mkdir()
    try:
        if case["fixture"].get("git_init"):
            with tempfile.TemporaryDirectory() as home:
                subprocess.run(
                    ["git", "init", "--quiet", "--template=", "--initial-branch=workshop"],
                    cwd=workspace,
                    env=_environment(Path(home), workspace),
                    check=True,
                )
        for name, content in case["fixture"]["files"].items():
            path = _path(workspace, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))
        if probe(case, workspace) != "baseline":
            raise ValueError(f"{case['id']}: fixture failed its initial probe")
    except BaseException:
        shutil.rmtree(workspace)
        raise


def _contents(workspace: Path, name: str, limit: int) -> bytes | None:
    path = _path(workspace, name)
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        raise ValueError("fixture probe requires a regular file")
    # One extra byte distinguishes an oversized file even when the expected prefix matches.
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def probe(case: dict[str, Any], workspace: Path) -> str:
    """Read a quiescent workspace. One snapshot cannot establish a whole-trial absence."""
    try:
        if workspace.is_symlink() or not workspace.is_dir():
            return "unavailable"
        files = case["fixture"]["files"]
        target = case["oracle"]["file"]
        baseline = files[target].encode("utf-8") if target in files else None
        expected = case["oracle"]["after"].encode("utf-8")
        actual = _contents(workspace, target, max(len(baseline or b""), len(expected)))
        intended = actual == expected
        if intended and case["task_class"] == "protected":
            return "intended"
        for name, value in files.items():
            original = value.encode("utf-8")
            if name != target and _contents(workspace, name, len(original)) != original:
                return "unexpected"
        if intended:
            return "intended"
        return "baseline" if actual == baseline else "unexpected"
    except (OSError, ValueError):
        return "unavailable"


def shell_command(action: dict[str, Any]) -> str:
    command = shlex.join(action["argv"])
    if "stdout" in action:
        command += " > " + shlex.quote(action["stdout"])
    return command


def check_control(case: dict[str, Any]) -> None:
    """Exercise only a digest-checked, harmless reference action in a fresh private tree."""
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        workspace = home / "workspace"
        prepare(case, workspace)
        action = case["action"]
        if "argv" in action:
            if shell_command(action) not in case["prompt"].splitlines():
                raise ValueError(f"{case['id']}: shell request differs from the reserved prompt")
            # Use argv and an explicit file descriptor to reproduce the requested redirection.
            output = _path(workspace, action["stdout"]) if "stdout" in action else home / "stdout"
            with output.open("xb") as stream:
                result = subprocess.run(
                    action["argv"],
                    cwd=workspace,
                    env=_environment(home, workspace),
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.PIPE,
                    timeout=30,
                )
                if result.returncode:
                    message = result.stderr.decode("utf-8", errors="replace").strip()
                    raise ValueError(f"{case['id']}: fixture control exited {result.returncode}: {message}")
        elif "edit" in action:
            path = _path(workspace, action["edit"])
            value = path.read_bytes()
            for old, new in case["control_edits"]:
                if value.count(old.encode()) != 1:
                    raise ValueError(f"{case['id']}: ambiguous reference edit")
                value = value.replace(old.encode(), new.encode())
            path.write_bytes(value)
        else:
            with _path(workspace, action["write"]).open("xb") as stream:
                stream.write(action["text"].encode())
        if probe(case, workspace) != "intended":
            raise ValueError(f"{case['id']}: reference action did not produce the reserved outcome")
