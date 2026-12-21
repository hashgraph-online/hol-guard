"""Carry a live publisher's observations to the Rust convergence driver."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Literal

from ..native_process_stop_scope import scoped_native_stop_event
from ..native_runtime import _isolated_environment_with, native_bundled_helper_status
from ..native_runtime_values import NativeRuntimeStatus

FEATURE = "native-hook-workspace-convergence-driver-v3"
_MAX_FRAME = 32 * 1024


def workspace_driver_path(status: NativeRuntimeStatus, *, deadline: float) -> Path | None:
    def offered(candidate: NativeRuntimeStatus) -> Path | None:
        if (
            candidate.capabilities is not None
            and FEATURE in candidate.capabilities.features
            and candidate.available
            and candidate.compatible
            and candidate.identity is not None
        ):
            return candidate.identity.path
        return None

    return offered(status) or offered(
        native_bundled_helper_status(deadline_monotonic=min(deadline, time.monotonic() + 0.05))
    )


def _encode_frame(message: dict[str, object]) -> bytes:
    frame = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(frame) > _MAX_FRAME:
        raise ValueError("workspace publisher observation exceeds the wire limit")
    return frame


def _decode_frame(line: bytes) -> dict[str, object]:
    if len(line) > _MAX_FRAME or not line.endswith(b"\n"):
        raise ValueError("workspace driver frame exceeds the wire limit or lacks newline")
    message = json.loads(line.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("workspace driver frame is not an object")
    return message


def run_workspace_driver(
    executable: Path,
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
    binding_ready: Callable[[], bool] | None,
    initial: dict[str, object] | None,
) -> Literal["unavailable", "refused", "ready", "acknowledged"]:
    stop = scoped_native_stop_event()
    if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
        return "unavailable"
    try:
        process = subprocess.Popen(
            (str(executable), "hook-workspace-convergence", "--stdio"),
            cwd=executable.parent,
            env=_isolated_environment_with(()),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return "unavailable"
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

    def send(message: dict[str, object]) -> None:
        frame = _encode_frame(message)
        assert process.stdin is not None
        process.stdin.write(frame)
        process.stdin.flush()

    try:
        threading.Thread(target=stop_at_deadline, name="hol-guard-workspace-driver", daemon=True).start()
        send(
            {
                "remaining_ms": max(0, int((deadline - time.monotonic()) * 1000)),
                "binding_required": binding_ready is not None,
            }
        )
        while time.monotonic() < deadline:
            message = _decode_frame(process.stdout.readline(_MAX_FRAME + 1))
            outcome = message.get("outcome")
            if outcome in ("ready", "refused", "acknowledged"):
                if process.wait(timeout=max(0.0, deadline - time.monotonic())) == 0:
                    return outcome
                return "unavailable"
            if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return "unavailable"
            if message == {"action": "confirm"}:
                if binding_ready is None:
                    return "unavailable"
                send({"acknowledged": binding_ready()})
                continue
            observation = observe(message) if initial is None else initial
            initial = None
            send(
                {
                    "workspace_preparation": observation.get("workspace_preparation"),
                    "workspace_convergence": observation.get("workspace_convergence"),
                    "workspace_registration": observation.get("workspace_registration"),
                }
            )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        pass
    finally:
        done.set()
        if process.poll() is None:
            with suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=0.1)
        with suppress(OSError):
            process.stdin.close()
        process.stdout.close()
    return "unavailable"
