"""Every docker command a Gauntlet case runs must get an answer from the stand-in.

The realism fixture installs a read-only ``docker`` (a POSIX script, and a Python
copy the Windows launcher runs). A case whose command the stand-in does not know
ends as a host tool failure that no Guard change can clear.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet.docker_stub_fixtures import DOCKER_STUB, DOCKER_STUB_PYTHON

CATALOG = Path(__file__).resolve().parents[1] / "ci" / "gauntlet" / "scenarios.json"
DOCKER_CALL = re.compile(r"(?:^|[;|]\s*|&&\s*)(docker\s[^;|]*)")


def _docker_commands() -> list[str]:
    scenarios = json.loads(CATALOG.read_text(encoding="utf-8"))["scenarios"]
    found = {
        call.strip()
        for scenario in scenarios
        for command in scenario.get("commands", ())
        for call in DOCKER_CALL.findall(command.replace("2>&1", ""))
    }
    return sorted(found)


DOCKER_COMMANDS = _docker_commands()


def test_the_catalog_still_runs_docker() -> None:
    assert "docker wait web" in DOCKER_COMMANDS
    assert "docker volume inspect pgdata --format '{{.Mountpoint}}'" in DOCKER_COMMANDS


@pytest.fixture
def stand_in(tmp_path: Path) -> Path:
    path = tmp_path / "docker"
    path.write_text(DOCKER_STUB, encoding="utf-8")
    path.chmod(0o755)
    (tmp_path / "docker.py").write_text(DOCKER_STUB_PYTHON, encoding="utf-8")
    return tmp_path


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("command", DOCKER_COMMANDS)
def test_shell_stand_in_answers_every_case_command(stand_in: Path, command: str) -> None:
    result = subprocess.run(
        ["sh", "-c", command],
        env={**os.environ, "PATH": f"{stand_in}{os.pathsep}{os.environ.get('PATH', '')}"},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "docker stand-in" not in result.stderr
    assert result.stdout.strip()


@pytest.mark.parametrize("command", DOCKER_COMMANDS)
def test_windows_stand_in_answers_every_case_command(stand_in: Path, command: str) -> None:
    result = subprocess.run(
        [sys.executable, str(stand_in / "docker.py"), *shlex.split(command)[1:]],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip()


@pytest.mark.parametrize(
    "args",
    [
        ["wait"],
        ["wait", "--bogus", "web"],
        ["volume", "inspect"],
        ["volume", "inspect", "a", "b"],
        ["volume", "inspect", "pgdata", "--format", "{{json .Options}}"],
        ["volume", "rm", "pgdata"],
    ],
)
def test_stand_ins_still_refuse_what_they_do_not_model(stand_in: Path, args: list[str]) -> None:
    runs = [[sys.executable, str(stand_in / "docker.py"), *args]]
    if shutil.which("sh"):
        runs.append([str(stand_in / "docker"), *args])
    for argv in runs:
        result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
        assert result.returncode == 2, (argv, result.stdout)
        assert "docker stand-in" in result.stderr


def test_volume_inspect_reports_the_same_mountpoint_on_both_stand_ins(stand_in: Path) -> None:
    args = ["volume", "inspect", "pgdata", "--format", "{{.Mountpoint}}"]
    windows = subprocess.run(
        [sys.executable, str(stand_in / "docker.py"), *args], capture_output=True, text=True, check=True
    ).stdout
    assert windows == "/var/lib/docker/volumes/pgdata/_data\n"
    if shutil.which("sh"):
        posix = subprocess.run([str(stand_in / "docker"), *args], capture_output=True, text=True, check=True).stdout
        assert posix == windows
