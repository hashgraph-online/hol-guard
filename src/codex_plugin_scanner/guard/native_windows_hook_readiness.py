"""Keep the Rust Windows readiness lease alive through its private pipe."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

from .native_process_stop_scope import native_process_stop_requested
from .native_runtime import _isolated_environment_with, native_bundled_helper_status, native_runtime_status
from .native_runtime_values import NativeRuntimeStatus

_FEATURE = "native-windows-hook-readiness-lease-v1"
_MAX_RESPONSE_BYTES = 256


def _executable(status: NativeRuntimeStatus) -> Path | None:
    if (
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and _FEATURE in status.capabilities.features
    ):
        return status.identity.path
    return None


def open_windows_hook_readiness(
    guard_home: Path, *, deadline: float
) -> tuple[dict[str, object], Callable[[float | None], None]] | None:
    executable = _executable(native_runtime_status(deadline_monotonic=deadline)) or _executable(
        native_bundled_helper_status(deadline_monotonic=deadline)
    )
    if executable is None or native_process_stop_requested() or time.monotonic() >= deadline:
        return None
    process = subprocess.Popen(
        (str(executable), "windows-hook-readiness-lease", "--guard-home", str(guard_home.absolute())),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=executable.parent,
        env=_isolated_environment_with(()),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert process.stdin is not None and process.stdout is not None
    reader = process.stdout
    response: queue.Queue[bytes] = queue.Queue(maxsize=1)

    def receive() -> None:
        try:
            with reader:
                response.put_nowait(reader.readline(_MAX_RESPONSE_BYTES + 1))
        except (OSError, ValueError):
            response.put_nowait(b"")

    def close(until: float | None = None) -> None:
        def remaining(limit: float) -> float:
            return limit if until is None else min(limit, max(0.0, until - time.monotonic()))

        assert process.stdin is not None
        with suppress(OSError):
            process.stdin.close()
        try:
            process.wait(timeout=remaining(0.2))
        except subprocess.TimeoutExpired:
            with suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=remaining(0.1))

    try:
        threading.Thread(target=receive, name="hol-guard-windows-hook-readiness", daemon=True).start()
    except RuntimeError:
        reader.close()
        close()
        return None
    try:
        while not native_process_stop_requested() and (remaining := deadline - time.monotonic()) > 0:
            try:
                line = response.get(timeout=min(0.05, remaining))
            except queue.Empty:
                continue
            if len(line) > _MAX_RESPONSE_BYTES or not line.endswith(b"\n") or process.poll() is not None:
                break
            answer = json.loads(line)
            if (
                isinstance(answer, dict)
                and set(answer) == {"publication", "file_id"}
                and isinstance(answer["publication"], str)
                and isinstance(answer["file_id"], str)
            ):
                return answer, close
            break
    except (OSError, RuntimeError, ValueError):
        pass
    close()
    return None
