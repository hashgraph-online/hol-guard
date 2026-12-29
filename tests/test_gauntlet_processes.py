"""The lane finds, holds, resumes and ends a real process on whatever platform this runs."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from ci.gauntlet import processes, windows_processes
from ci.gauntlet.windows_processes import plain

BEATS = """
import sys, time
while True:
    with open(sys.argv[2] + "/beats", "a") as beats:
        beats.write(".")
    time.sleep(0.02)
"""


def _until(check: Callable[[], bool], seconds: float = 20) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return check()


def _home(folder: Path) -> Path:
    return folder / "home"


@pytest.fixture
def child(tmp_path: Path) -> Iterator[subprocess.Popen[bytes]]:
    # A virtual environment's Python on Windows only starts the real one, which would leave two processes to hold.
    python = getattr(sys, "_base_executable", None) or sys.executable
    home = _home(tmp_path)
    home.mkdir()
    started = subprocess.Popen([python, "-I", "-c", BEATS, "--state-dir", str(home)])
    try:
        assert _until((home / "beats").exists)
        yield started
    finally:
        processes.send(started.pid, processes.END)
        started.wait(20)


def _size(folder: Path) -> int:
    return (_home(folder) / "beats").stat().st_size


def test_a_held_process_stands_still_until_it_goes_on(child: subprocess.Popen[bytes], tmp_path: Path) -> None:
    processes.send(child.pid, processes.HOLD)
    time.sleep(0.3)
    stopped = _size(tmp_path)
    time.sleep(0.5)
    assert _size(tmp_path) == stopped
    assert processes.exists(child.pid)
    assert processes.going({child.pid}) == set()
    processes.send(child.pid, processes.GO_ON)
    assert _until(lambda: _size(tmp_path) > stopped)
    assert processes.going({child.pid}) == {child.pid}


def test_a_held_process_can_be_ended(child: subprocess.Popen[bytes]) -> None:
    processes.send(child.pid, processes.HOLD)
    processes.send(child.pid, processes.END)
    child.wait(20)
    assert not processes.exists(child.pid)
    assert processes.going({child.pid}) == set()
    # Again, on one that is gone: nothing to do and nothing to raise.
    processes.send(child.pid, processes.END)


def test_a_process_is_found_by_the_folder_it_was_given(child: subprocess.Popen[bytes], tmp_path: Path) -> None:
    # The folder above is named too, with the rest of the path after it.
    assert processes.naming("--state-dir ", str(tmp_path), "/") == {child.pid}
    assert processes.naming("--state-dir ", str(tmp_path / "other"), "/ ") == set()


def test_the_parent_of_a_running_process_is_known(child: subprocess.Popen[bytes]) -> None:
    assert processes.parents([child.pid]).get(child.pid) == os.getpid()


def test_every_spelling_of_a_windows_path_reads_the_same() -> None:
    assert plain(r"C:\\Users\\dev/state") == plain(r"C:\Users\dev\state") == "C:/Users/dev/state"
    assert re.search(re.escape(plain(r"C:\a\b")) + '["]', plain(r'--state-dir "C:\a\b"'))


def test_two_watchers_can_look_at_the_same_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """One watcher forgets processes that ended while another is still reading command lines."""

    first = {71: 1, 72: 1}
    listed = threading.local()
    others: list[threading.Thread] = []

    elsewhere: list[set[int]] = []

    def look_elsewhere() -> None:
        listed.table = {}
        elsewhere.append(windows_processes.naming("--state-dir ", "/case", "/"))

    def command_line(pid: int) -> str:
        if windows_processes._lines and not others:
            others.append(threading.Thread(target=look_elsewhere))
            others[0].start()
            others[0].join(0.5)
        return f"python --state-dir /case/{pid}"

    monkeypatch.setattr(windows_processes, "_lines", {})
    monkeypatch.setattr(windows_processes, "table", lambda: listed.table)
    monkeypatch.setattr(windows_processes, "_command_line", command_line)
    monkeypatch.setattr(windows_processes, "exists", lambda pid: True)
    monkeypatch.setattr(windows_processes, "_started", lambda pid: 5)
    listed.table = first
    found = windows_processes.naming("--state-dir ", "/case", "/")
    others[0].join(5)
    assert found == {71, 72}
    # Read here: an assertion that fails on the other thread fails no test.
    assert elsewhere == [set()]


@pytest.mark.parametrize("started", [(5, 9), (0, 0)])
def test_a_process_number_given_out_again_is_read_again(
    monkeypatch: pytest.MonkeyPatch, started: tuple[int, int]
) -> None:
    now = {"started": started[0], "line": "python --state-dir /case/one"}
    monkeypatch.setattr(windows_processes, "_lines", {})
    monkeypatch.setattr(windows_processes, "table", lambda: {71: 1})
    monkeypatch.setattr(windows_processes, "exists", lambda pid: True)
    monkeypatch.setattr(windows_processes, "_started", lambda pid: now["started"])
    monkeypatch.setattr(windows_processes, "_command_line", lambda pid: now["line"])
    assert windows_processes.naming("--state-dir ", "/case", "/") == {71}
    now.update(started=started[1], line="notepad")
    assert windows_processes.naming("--state-dir ", "/case", "/") == set()
