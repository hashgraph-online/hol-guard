"""Exchange bounded JSON frames with a native process under one deadline."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any

from .native_process_stop_scope import scoped_native_stop_event
from .native_runtime import _isolated_environment_with, native_bundled_helper_status
from .native_runtime_values import NativeRuntimeStatus


def driver_path(plan: Mapping[str, Any], deadline: float, status: NativeRuntimeStatus | None = None) -> Path | None:
    def offered(candidate: NativeRuntimeStatus) -> Path | None:
        if (
            candidate.capabilities is not None
            and plan["feature"] in candidate.capabilities.features
            and candidate.available
            and candidate.compatible
            and candidate.identity is not None
        ):
            return candidate.identity.path
        return None

    if status is not None and (path := offered(status)) is not None:
        return path
    if "helper_probe_ms" in plan:
        deadline = min(deadline, time.monotonic() + plan["helper_probe_ms"] / 1000)
    return offered(native_bundled_helper_status(deadline_monotonic=deadline))


def encode_frame(message: dict[str, object], limit: int) -> bytes:
    frame = json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(frame) > limit:
        raise ValueError("native frame exceeds the wire limit")
    return frame


def decode_frame(line: bytes, limit: int) -> dict[str, object]:
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("invalid native frame length or terminator")
    message = json.loads(line.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("native frame is not an object")
    return message


def exchange(
    executable: Path,
    deadline: float,
    plan: Mapping[str, Any],
    request: dict[str, object] | Callable[[], dict[str, object]],
    respond: Callable[[dict[str, object]], dict[str, object] | None],
) -> str | dict[str, object] | None:
    """Never replay a callback after a missing response or an ambiguous write."""
    limit: int = plan["max_frame"]
    stop = scoped_native_stop_event()
    if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
        return None
    try:
        process = subprocess.Popen(
            (str(executable), *plan["command"]),
            cwd=executable.parent,
            env=_isolated_environment_with(()),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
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

    def send(message: dict[str, object], size: int) -> None:
        frame = encode_frame(message, size)
        assert process.stdin is not None
        process.stdin.write(frame)
        process.stdin.flush()

    try:
        threading.Thread(target=stop_at_deadline, name="hol-guard-native-driver", daemon=True).start()
        if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
            return None
        send(request() if callable(request) else request, limit)
        while time.monotonic() < deadline:
            message = decode_frame(process.stdout.readline(limit + 1), limit)
            if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return None
            if plan["result"] in message:
                result = message[plan["result"]]
                if "terminal" in plan:
                    if not isinstance(result, str) or result not in plan["terminal"]:
                        return None
                elif not isinstance(result, dict):
                    return None
                return result if process.wait(timeout=max(0.0, deadline - time.monotonic())) == 0 else None
            data = message.get(plan["request"]) if "request" in plan else message
            if not isinstance(data, dict):
                return None
            reply = respond(data)
            if reply is None or time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return None
            send(reply, plan["reply_limit"])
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
    return None
