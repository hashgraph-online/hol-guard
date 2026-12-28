"""Finding and ending the lane's own processes on Linux, macOS and Windows."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import lane_processes
    import warm_path_services as services
finally:
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]

Process = lane_processes.Process


def test_a_live_child_is_listed_below_this_process_and_ends_on_request(tmp_path: Path) -> None:
    mark = str(tmp_path / "lane-mark")
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", mark])
    try:
        deadline = time.monotonic() + 20
        listed = lane_processes.processes()
        while mark not in listed.get(child.pid, Process(0, 0, "")).command and time.monotonic() < deadline:
            time.sleep(0.1)
            listed = lane_processes.processes()
        assert mark in listed[child.pid].command
        assert child.pid in lane_processes.alive_pids()
        assert os.getpid() in lane_processes.ancestors(listed, child.pid)
        lane_processes.end(child.pid, force=True)
        assert child.wait(timeout=20) != 0
    finally:
        child.kill()
        child.wait(timeout=20)


def test_ps_rows_keep_the_whole_command() -> None:
    rows = ["  1     0 /sbin/launchd", " 42     1 /a b/hol-guard daemon --home /x y", " 43 1", "bad", ""]
    listed = lane_processes.from_ps("\n".join(rows))
    assert listed == {
        1: Process(1, 0, "/sbin/launchd"),
        42: Process(42, 1, "/a b/hol-guard daemon --home /x y"),
        43: Process(43, 1, ""),
    }


def test_windows_rows_are_read_as_a_list_or_as_one_object() -> None:
    row = {"ProcessId": 8, "ParentProcessId": 4, "CommandLine": None}
    assert lane_processes.from_windows(json.dumps(row)) == {8: Process(8, 4, "")}
    assert lane_processes.from_windows(json.dumps([row])) == {8: Process(8, 4, "")}


def test_a_canary_server_below_a_path_with_spaces_is_not_a_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = tmp_path / "lane with spaces"
    argv = (f"{root}/bin/python", f"{root}/mcp-canary-server.py", "hol-guard")
    guard = (f"{root}/bin/hol-guard", "daemon")
    rows = {9: Process(9, 1, " ".join(argv), argv), 10: Process(10, 1, " ".join(guard), guard)}
    monkeypatch.setattr(services.lane_processes, "processes", lambda: rows)
    monkeypatch.setattr(services.sys, "platform", "linux")
    assert services.guard_pids(set(), root) == {10}


@pytest.mark.skipif(sys.platform != "linux", reason="reads the Linux process list")
def test_linux_keeps_each_argument_apart(tmp_path: Path) -> None:
    mark = str(tmp_path / "lane mark")
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", mark])
    try:
        deadline = time.monotonic() + 20
        while (listed := lane_processes.processes().get(child.pid)) is None or mark not in listed.argv:
            assert time.monotonic() < deadline
            time.sleep(0.1)
    finally:
        child.kill()
        child.wait(timeout=20)


def test_ancestors_stop_at_a_loop() -> None:
    listed = {5: Process(5, 6, ""), 6: Process(6, 5, "")}
    assert lane_processes.ancestors(listed, 5) == {5, 6}


@pytest.mark.parametrize(("platform", "found"), [("linux", {10, 11}), ("darwin", {11}), ("win32", {11})])
def test_only_linux_matches_a_guard_outside_the_lane(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str, found: set[int]
) -> None:
    rows = {
        9: Process(9, 1, f"python {tmp_path}/mcp-canary-server.py"),
        10: Process(10, 1, "/elsewhere/hol-guard daemon"),
        11: Process(11, 1, f"/elsewhere/hol-guard daemon --home {tmp_path}"),
        12: Process(12, 1, f"/elsewhere/hol-guard daemon --home {tmp_path}"),
    }
    monkeypatch.setattr(services.lane_processes, "processes", lambda: rows)
    monkeypatch.setattr(services.sys, "platform", platform)
    assert services.guard_pids({12}, tmp_path) == found
