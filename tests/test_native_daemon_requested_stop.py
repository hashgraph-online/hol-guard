"""Distinguish a requested daemon stop from cleanup after an abnormal exit."""

from __future__ import annotations

import json
import os
import signal
import subprocess
from pathlib import Path
from typing import cast
from unittest.mock import Mock

import pytest

from ci.native_daemon_harness import NativeGuardDaemon
from ci.native_runtime.probe_installed_evidence_lifecycle import _requested_stop_record
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.parametrize(
    ("was_running", "first_result", "forced", "completed"),
    [
        (True, "expected", False, True),
        (False, "expected", False, False),
        (True, "unexpected", False, False),
        (True, "expected", True, False),
    ],
)
def test_requested_stop_proof_does_not_confuse_cleanup(
    tmp_path: Path, was_running: bool, first_result: str, forced: bool, completed: bool
) -> None:
    expected = 0 if os.name == "nt" else -signal.SIGTERM
    code = expected if first_result == "expected" else 17
    calls: list[str] = []

    def wait(*, timeout: int) -> int:
        assert timeout == 5
        calls.append("wait")
        if forced and calls.count("wait") == 1:
            raise subprocess.TimeoutExpired("synthetic", timeout)
        return code

    process = Mock(
        spec=subprocess.Popen,
        stdin=None,
        stdout=None,
        poll=lambda: None if was_running else code,
        terminate=lambda: calls.append("terminate"),
        kill=lambda: calls.append("kill"),
        wait=wait,
    )
    daemon = NativeGuardDaemon(cast(GuardStore, Mock(spec=GuardStore, guard_home=tmp_path)))
    # This is the real stop method with an inert process double; no signal or
    # daemon launch takes place in this unit test.
    daemon._process = cast("subprocess.Popen[bytes]", process)
    daemon.stop()
    assert daemon._process is None
    assert daemon.requested_stop_completed is completed
    assert ("terminate" in calls) is (os.name != "nt")
    assert ("kill" in calls) is forced
    assert calls.count("wait") == (2 if forced else 1)


def test_requested_stop_record_needs_a_fresh_exact_pid_and_reason(tmp_path: Path) -> None:
    directory = tmp_path / "daemon-lifecycle"
    directory.mkdir()
    pid = 123
    path = directory / f"1-{pid:010d}-first.json"
    path.write_text(json.dumps({"pid": pid, "event": "exiting", "reason": "signal_term"}))
    previous = frozenset({path})
    assert not _requested_stop_record(tmp_path, pid, previous)
    for suffix, record in (
        ("wrong-pid", {"pid": 456, "event": "exiting", "reason": "signal_term"}),
        ("wrong-reason", {"pid": pid, "event": "exiting", "reason": "panic"}),
        ("wrong-event", {"pid": pid, "event": "ready", "reason": "signal_term"}),
    ):
        (directory / f"2-{pid:010d}-{suffix}.json").write_text(json.dumps(record))
    (directory / f"3-{pid:010d}-malformed.json").write_text("not-json")
    assert not _requested_stop_record(tmp_path, pid, previous)
    (directory / f"4-{pid:010d}-new.json").write_text(
        json.dumps({"pid": pid, "event": "exiting", "reason": "signal_term"})
    )
    assert _requested_stop_record(tmp_path, pid, previous)
