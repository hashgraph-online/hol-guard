"""Relay ACK retirement requests from the bundled driver to an earlier resident."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from contextlib import suppress

from .native_policy_snapshot_windows_resident import resident_private_state_answer
from .native_process_stop_scope import scoped_native_stop_event
from .native_runtime import _isolated_environment_with, native_bundled_helper_status

_FEATURE = "native-windows-evidence-ack-legacy-driver-v1"
_COMMAND = "windows-evidence-ack-retirement"
_REQUEST_LIMIT = 512 * 1024
_ANSWER_LIMIT = 4096


def relay_ack_retirement(request: dict[str, object], *, deadline: float) -> dict[str, object] | None:
    stop = scoped_native_stop_event()
    status = native_bundled_helper_status(deadline_monotonic=deadline)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _FEATURE not in status.capabilities.features
        or time.monotonic() >= deadline
        or (stop is not None and stop.is_set())
    ):
        return None
    executable = status.identity.path
    try:
        process = subprocess.Popen(
            (str(executable), _COMMAND, "--stdio"),
            cwd=executable.parent,
            env=_isolated_environment_with(()),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        return None
    assert process.stdin is not None and process.stdout is not None
    done = threading.Event()

    def stop_at_deadline() -> None:
        while not done.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (stop is not None and stop.is_set()):
                with suppress(OSError):
                    process.kill()
                return
            done.wait(min(0.05, remaining))

    def send(value: dict[str, object], limit: int) -> None:
        frame = json.dumps(value, separators=(",", ":")).encode() + b"\n"
        if len(frame) > limit:
            raise ValueError("ACK retirement frame exceeds the wire limit")
        assert process.stdin is not None
        process.stdin.write(frame)
        process.stdin.flush()

    try:
        threading.Thread(target=stop_at_deadline, name="hol-guard-ack-retirement", daemon=True).start()
        send(request, _REQUEST_LIMIT)
        while time.monotonic() < deadline:
            line = process.stdout.readline(_REQUEST_LIMIT + 1)
            if len(line) > _REQUEST_LIMIT or not line.endswith(b"\n"):
                return None
            message = json.loads(line)
            if not isinstance(message, dict):
                return None
            answer = message.get("answer")
            if isinstance(answer, dict):
                return answer if process.wait(timeout=max(0.0, deadline - time.monotonic())) == 0 else None
            state = message.get("request")
            if not isinstance(state, dict) or time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return None
            # The selected resident must answer each exact request. An
            # unanswered write might have committed, so stop without replay.
            reply = resident_private_state_answer(state, output_limit=_ANSWER_LIMIT, deadline_monotonic=deadline)
            if reply is None:
                return None
            send(reply, _ANSWER_LIMIT)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    finally:
        done.set()
        if process.poll() is None:
            with suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=0.1)
        with suppress(OSError):
            process.stdin.close()
        process.stdout.close()
    return None
