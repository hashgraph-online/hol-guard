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


class DriverUnavailableError(RuntimeError):
    """No resident request was dispatched."""


class FrameTooLargeError(ValueError):
    """The frame was rejected before any bytes were sent."""


def encode_frame(message: dict[str, object], limit: int) -> bytes:
    frame = json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(frame) > limit:
        raise FrameTooLargeError("native frame exceeds the wire limit")
    return frame


def decode_frame(line: bytes, limit: int) -> dict[str, object]:
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("invalid native frame length or terminator")
    message = json.loads(line.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("native frame is not an object")
    return message


Responder = Callable[[dict[str, object]], dict[str, object] | None]
NestedExchange = Callable[[dict[str, object], Responder], dict[str, Any]]


def driver_exchange(
    plan: Mapping[str, Any],
    deadline: float,
    request: dict[str, object],
    respond: Responder,
    *,
    status: NativeRuntimeStatus | None = None,
    nested: NestedExchange | None = None,
    propagate: bool = False,
    nested_responder: Callable[[dict[str, object], NestedExchange], dict[str, object] | None] | None = None,
) -> dict[str, Any] | None:
    """Use the active channel or open one verified driver for this dialogue."""
    if nested is not None:
        return nested(request, respond)
    if time.monotonic() >= deadline:
        return None
    if status is None:
        from .native_runtime import native_runtime_status

        status = native_runtime_status(deadline_monotonic=deadline)
    path = driver_path(plan, deadline, status)
    if path is None:
        return None
    result = exchange(
        path, deadline, plan, request, respond, propagate_callback_errors=propagate, nested_responder=nested_responder
    )
    return result if isinstance(result, dict) else None


def session(
    command: str,
    deadline: float,
    request: dict[str, object],
    respond: Responder,
    *,
    limit: int,
    probe: float | None = None,
    feature: str | None = None,
) -> dict[str, Any] | None:
    """Run a single v1 request/result dialogue with a verified executable."""
    from .native_runtime import native_runtime_status

    plan = {
        "command": [command, "--stdio"],
        "feature": feature or f"{command}-v1",
        "max_frame": limit,
        "reply_limit": limit,
        "request": "request",
        "result": "result",
    }
    until = deadline if probe is None else min(probe, deadline)
    path = driver_path(plan, until, native_runtime_status(deadline_monotonic=until))
    if path is None:
        return None
    result = exchange(path, deadline, plan, request, respond, propagate_callback_errors=True)
    return result if isinstance(result, dict) else None


def exchange(
    executable: Path,
    deadline: float,
    plan: Mapping[str, Any],
    request: dict[str, object] | Callable[[], dict[str, object]],
    respond: Callable[[dict[str, object]], dict[str, object] | None],
    *,
    propagate_callback_errors: bool = False,
    nested_responder: Callable[[dict[str, object], NestedExchange], dict[str, object] | None] | None = None,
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

    completing = threading.Lock()

    def callback(step: dict[str, object], handler: Responder) -> dict[str, object] | None:
        nonlocal deadline
        if step.get("op") != "effect" or step.get("attach") != "complete":
            return handler(step)
        # The store enforces spend_before_ms. Once sent, let it confirm the
        # spend, then give Rust time to validate and deliver that one reply.
        completing.acquire()
        try:
            if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return None
            return handler(step)
        finally:
            deadline = max(deadline, time.monotonic() + 1)
            completing.release()

    def stop_at_deadline() -> None:
        while not done.is_set():
            if stop is not None and stop.is_set():
                break
            if not completing.acquire(timeout=0.05):
                continue
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
            finally:
                completing.release()
            done.wait(min(0.05, remaining))
        if not done.is_set():
            with suppress(OSError):
                process.kill()

    def send(message: dict[str, object], size: int) -> None:
        frame = encode_frame(message, size)
        assert process.stdin is not None
        process.stdin.write(frame)
        process.stdin.flush()

    def nested(initial: dict[str, object], respond_nested: Responder) -> dict[str, Any]:
        if not in_callback or process.stdout is None:
            raise RuntimeError("No active callback")
        frame: dict[str, object] | None = initial
        while frame is not None and time.monotonic() < deadline:
            if stop is not None and stop.is_set():
                break
            send(frame, plan["reply_limit"])
            message = decode_frame(process.stdout.readline(limit + 1), limit)
            if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                break
            result = message.get(plan["nested_result"])
            if isinstance(result, dict):
                return result
            data = message.get(plan["request"])
            if not isinstance(data, dict):
                break
            frame = callback(data, respond_nested)
        raise RuntimeError("Native callback interrupted")

    in_callback = False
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
            in_callback = True
            reply = (
                nested_responder(data, nested)
                if nested_responder is not None and data.get("op") in plan["nested_ops"]
                else callback(data, respond)
            )
            in_callback = False
            if reply is None or time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                return None
            send(reply, plan["reply_limit"])
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        if in_callback and propagate_callback_errors:
            raise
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


def resident_exchange(
    plan: Mapping[str, Any],
    facts: dict[str, object],
    guard_home: Path,
    deadline: float,
    send: Callable[..., dict[str, object] | None],
) -> dict[str, Any] | None:
    """Forward at most one request under the caller's resident selection."""
    from .native_runtime import native_runtime_status

    status = native_runtime_status(deadline_monotonic=deadline)
    path = driver_path(plan, deadline, status)
    if path is None:
        raise DriverUnavailableError("Native driver unavailable")
    dispatched = False
    answered = False

    def forward(options: dict[str, object]) -> dict[str, object] | None:
        nonlocal dispatched, answered
        remaining = deadline - time.monotonic()
        if dispatched or remaining <= 0:
            return None
        dispatched = True
        response = send(status=status, guard_home=guard_home, timeout_seconds=remaining, **options)
        answered = response is not None
        return {"response": response}

    result = exchange(path, deadline, plan, facts, forward)
    if isinstance(result, dict) and not dispatched and set(result) == {"error"} and isinstance(result["error"], str):
        return result
    if not dispatched:
        raise DriverUnavailableError("Native driver did not start a request")
    if not isinstance(result, dict):
        raise RuntimeError("Native driver did not complete")
    return result if answered else None
