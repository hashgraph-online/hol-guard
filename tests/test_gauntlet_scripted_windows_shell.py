"""The stand-in agent's Windows shell: finding Git Bash, and folding the fixture's path spellings."""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import scripted_agent, scripted_windows_shell


def test_a_named_git_bash_is_used_as_given() -> None:
    named = {scripted_windows_shell.BASH_VARIABLE: r"D:\tools\bash.exe"}
    assert scripted_windows_shell.git_bash(named) == r"D:\tools\bash.exe"


def test_a_host_without_git_bash_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scripted_windows_shell.os.path, "isfile", lambda _path: False)
    with pytest.raises(FileNotFoundError, match="Git Bash"):
        scripted_windows_shell.git_bash({})


def test_a_root_is_folded_in_each_spelling_a_command_can_print() -> None:
    roots = scripted_windows_shell.root_spellings((r"C:\work\case-1",))
    assert roots == (r"C:\work\case-1", "C:/work/case-1", "/c/work/case-1")
    digests = {
        scripted_agent.output_digest(f"{spelling} ok".encode(), roots)
        for spelling in (r"C:\work\case-1", "C:/work/case-1", "/c/work/case-1")
    }
    assert len(digests) == 1


def test_a_hook_written_as_a_shell_line_goes_to_git_bash_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    env = {scripted_windows_shell.BASH_VARIABLE: r"D:\tools\bash.exe"}
    line = 'echo "$?" > note.txt'
    direct = ["guard.exe", "hook"]
    monkeypatch.setattr(scripted_agent, "os", SimpleNamespace(name="posix"))
    assert scripted_agent._hook_argv(line, env) == line
    monkeypatch.setattr(scripted_agent, "os", SimpleNamespace(name="nt"))
    assert scripted_agent._hook_argv(line, env) == [r"D:\tools\bash.exe", "-c", line]
    assert scripted_agent._hook_argv(direct, env) == direct


@pytest.mark.skipif(os.name != "nt", reason="needs Git Bash and a Windows job object")
def test_a_command_out_of_time_is_stopped_with_what_it_started(tmp_path: Path) -> None:
    env = dict(os.environ)
    status, output = scripted_agent.run_command("echo done; exit 3", cwd=tmp_path, env=env)
    assert (status, output) == (3, b"done\n")
    status, _ = scripted_agent.run_command(
        "(sleep 4; echo late > late.txt) & sleep 30", cwd=tmp_path, env=env, timeout=2
    )
    assert status == 124
    time.sleep(4)
    assert not (tmp_path / "late.txt").exists()
