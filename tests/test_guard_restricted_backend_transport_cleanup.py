"""Request cleanup order using stand-ins, without subprocesses or real pipes."""

from __future__ import annotations

import io
import json
import subprocess
import threading
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_restricted_pytest


def _run_transport(*, writer_pending: bool, supervisor_exited: bool) -> list[str]:
    events: list[str] = []

    class RequestStream(io.BytesIO):
        def close(self) -> None:
            if not self.closed:
                events.append("close")
            super().close()

    class Supervisor:
        returncode = 0 if supervisor_exited else None

        def __init__(self) -> None:
            self.stdin = RequestStream()
            stream = {"base64": "", "text": "", "truncated": False}
            self.stdout = io.BytesIO(
                json.dumps(
                    {
                        "schema": "guard-restricted-backend-result.v1",
                        "exit_code": 0,
                        "timed_out": False,
                        "stdout": stream,
                        "stderr": stream,
                        "write_denied": False,
                    }
                ).encode()
            )

        def __enter__(self) -> Supervisor:
            return self

        def __exit__(self, *_details: object) -> None:
            self.stdin.close()
            self.stdout.close()

        def wait(self, timeout: float | None = None) -> int:
            events.append("wait")
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

        def poll(self) -> int | None:
            return self.returncode

        def kill(self) -> None:
            events.append("kill")
            self.returncode = 1

    process = Supervisor()

    class TransportThread:
        def __init__(self, *, target, daemon):
            self.target = target
            self.pending = writer_pending and target.__name__ == "write_request"

        def start(self) -> None:
            if not self.pending:
                self.target()

        def join(self, timeout: float | None = None) -> None:
            pass

        def is_alive(self) -> bool:
            return self.pending

    transport_process = SimpleNamespace(
        Popen=lambda *_args, **_kwargs: process,
        PIPE=subprocess.PIPE,
        DEVNULL=subprocess.DEVNULL,
        TimeoutExpired=subprocess.TimeoutExpired,
        SubprocessError=subprocess.SubprocessError,
    )
    transport_threads = SimpleNamespace(
        Thread=TransportThread, current_thread=threading.current_thread, main_thread=threading.main_thread
    )
    with (
        patch.object(codex_hook_launch_runtime, "native_launcher_path", return_value="example-native"),
        patch.object(native_restricted_pytest, "subprocess", transport_process),
        patch.object(native_restricted_pytest, "threading", transport_threads),
    ):
        try:
            result = native_restricted_pytest.run_restricted_backend({"timeout_seconds": 1})
        except native_restricted_pytest.RestrictedPytestError as error:
            assert writer_pending
            assert error.reason_code == native_restricted_pytest.PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE
        else:
            assert not writer_pending
            assert result["exit_code"] == 0
    return events


def test_cleanup_reaps_live_supervisor_before_closing_pending_writer() -> None:
    calls = _run_transport(writer_pending=True, supervisor_exited=False)
    assert calls[:3] == ["kill", "wait", "close"]


def test_cleanup_does_not_kill_a_supervisor_that_already_exited() -> None:
    calls = _run_transport(writer_pending=True, supervisor_exited=True)
    assert calls[:2] == ["close", "wait"]
    assert "kill" not in calls


def test_cleanup_closes_finished_writer_without_killing_supervisor() -> None:
    calls = _run_transport(writer_pending=False, supervisor_exited=False)
    assert calls == ["wait", "close", "wait"]
