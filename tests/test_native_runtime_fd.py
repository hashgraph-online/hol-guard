"""Cancellation interrupts both phases of native descriptor transport."""

import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_runtime, native_runtime_fd
from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_scope


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor transfer")
@pytest.mark.parametrize("stage", ["receive", "wait", "return"])
def test_cancellation_releases_inflight_descriptor(monkeypatch, stage: str) -> None:
    stop = threading.Event()
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/fixture")),
        capabilities=SimpleNamespace(features={"fixture"}),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    process = Mock()
    process.poll.return_value = None

    def wait(timeout):
        if process.kill.called:
            return 0
        stop.set()
        if stage == "wait":
            raise subprocess.TimeoutExpired("fixture", timeout)
        return 0

    process.wait.side_effect = wait
    receiver, sender = socket.socketpair()
    child = sender.dup()
    monkeypatch.setattr(socket, "socketpair", lambda: (receiver, sender))
    monkeypatch.setattr(subprocess, "Popen", Mock(return_value=process))
    reader, writer = os.pipe()
    try:

        def receive(*args):
            stop.set()
            raise TimeoutError

        if stage == "receive":
            monkeypatch.setattr(socket.socket, "recvmsg", receive)
        else:

            def transfer(_receiver, descriptors, _deadline):
                descriptors.append(reader)
                return {}

            monkeypatch.setattr(native_runtime_fd, "_receive_descriptor", transfer)

        with native_process_stop_scope(stop), pytest.raises(OSError, match=r"cancelled|ownership"):
            native_runtime_fd.native_runtime_fd("fixture", "fixture", {}, deadline=time.monotonic() + 2)
        process.kill.assert_called_once()
        if stage != "receive":
            with pytest.raises(OSError):
                os.fstat(reader)
    finally:
        child.close()
        os.close(writer)
        if stage == "receive":
            os.close(reader)
