"""The native daemon test launcher cannot hang waiting for an announcement."""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from ci import native_daemon_harness as harness
from codex_plugin_scanner.guard.cli import daemon_serve
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.parametrize("behavior", ["silent", "partial", "invalid", "ready"])
def test_daemon_start_announcement_is_bounded_and_child_is_reaped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str
) -> None:
    # Actual inert child process. It reads the launcher config, announces
    # nothing/partial/malformed/valid readiness, then waits for its stdin EOF.
    scripts = {
        "silent": "",
        "partial": "sys.stdout.write('{\"port\":'); sys.stdout.flush()",
        "invalid": "print('not-json', flush=True)",
        "ready": "print(json.dumps({'port': 12345, 'pid': os.getpid()}), flush=True)",
    }
    code = (
        f"import json, os, sys, threading\nsys.stdin.readline()\n{scripts[behavior]}\n"
        "timer = threading.Timer(4.0, lambda: os._exit(0)); timer.daemon = True; timer.start()\n"
        "sys.stdin.read()"
    )
    real_popen = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []

    def child(_argv: list[str], **kwargs) -> subprocess.Popen[bytes]:
        process = real_popen([sys.executable, "-c", code], **kwargs)
        children.append(process)
        return process

    monkeypatch.setattr(harness, "_START_TIMEOUT_SECONDS", 5.0 if behavior == "ready" else 0.5)
    monkeypatch.setattr(harness, "_runtime_binary", lambda _home: Path(sys.executable))
    monkeypatch.setattr(daemon_serve, "launch_configuration", lambda home, port, **_kw: {"guard_home": str(home)})
    monkeypatch.setattr(harness.subprocess, "Popen", child)
    daemon = harness.NativeGuardDaemon(cast(GuardStore, SimpleNamespace(guard_home=tmp_path)))
    previous_threads = set(threading.enumerate())
    started = time.monotonic()
    try:
        if behavior == "ready":
            daemon.start()
            assert daemon.port == 12345 and daemon.pid == children[0].pid
        else:
            with pytest.raises(RuntimeError, match="did not start"):
                daemon.start()
            assert daemon._process is None and daemon._log is None
        assert time.monotonic() - started < (5.0 if behavior == "ready" else 3.0)
    finally:
        daemon.stop()
        for process in children:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdin is not None and children[0].stdin.closed
    assert children[0].stdout is not None and children[0].stdout.closed
    for thread in set(threading.enumerate()) - previous_threads:
        if thread.name == "native-daemon-announcement":
            thread.join(timeout=1.0)
            assert not thread.is_alive()
