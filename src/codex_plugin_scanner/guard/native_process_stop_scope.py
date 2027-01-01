"""Thread-scoped cancellation for native helper processes.

A long-lived owner, such as the policy snapshot publisher thread, runs many
native helper processes per pass. On Windows each one costs a binary hash and
a process start, so a pass can take seconds. Binding the owner's close event
here lets its shutdown stop the helper in flight and refuse new ones instead
of waiting out the pass. A refused helper answers like a failed one, so
callers keep their existing fail-closed handling.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from pathlib import Path
from queue import Empty, Queue
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeIdentity

_T = TypeVar("_T")
_STOP_POLL_SECONDS = 0.05

_STOP_EVENT: ContextVar[threading.Event | None] = ContextVar("guard_native_process_stop_event", default=None)


@contextmanager
def native_process_stop_scope(event: threading.Event) -> Iterator[None]:
    """Cancel native helper processes started in this context once ``event`` is set."""

    token = _STOP_EVENT.set(event)
    try:
        yield
    finally:
        _STOP_EVENT.reset(token)


def scoped_native_stop_event() -> threading.Event | None:
    return _STOP_EVENT.get()


def native_process_stop_requested() -> bool:
    event = _STOP_EVENT.get()
    return event is not None and event.is_set()


def get_unless_stopped(queue: Queue[_T], timeout: float) -> _T:
    """Wait for a queue item, raising ``Empty`` early once the scoped stop event is set.

    A resident-stream response wait otherwise outlives the owner's shutdown by
    the full request deadline.
    """

    event = _STOP_EVENT.get()
    if event is None:
        return queue.get(timeout=timeout)
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        if event.is_set():
            raise Empty
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Empty
        try:
            return queue.get(timeout=min(remaining, _STOP_POLL_SECONDS))
        except Empty:
            continue


def _lease_executable(feature: str, deadline: float, probe: float | None) -> Path | None:
    from .native_runtime import native_bundled_helper_status, native_runtime_status
    from .native_runtime_values import NativeRuntimeStatus

    def offered(status: NativeRuntimeStatus) -> Path | None:
        if (
            status.available
            and status.compatible
            and status.identity is not None
            and status.capabilities is not None
            and feature in status.capabilities.features
        ):
            return status.identity.path
        return None

    if probe is None:
        return offered(native_runtime_status(deadline_monotonic=deadline)) or offered(
            native_bundled_helper_status(deadline_monotonic=deadline)
        )
    probe_deadline = min(deadline, time.monotonic() + probe)
    return offered(native_runtime_status(deadline_monotonic=probe_deadline, backoff_on_probe_failure=False)) or offered(
        native_bundled_helper_status(deadline_monotonic=min(deadline, time.monotonic() + probe))
    )


def _close_lease_streams(process: subprocess.Popen[bytes]) -> None:
    for stream in (process.stdin, process.stdout):
        if stream is not None:
            with suppress(OSError, ValueError):
                stream.close()


def _abandon_lease(
    process: subprocess.Popen[bytes],
    worker: threading.Thread | None,
    gate: threading.Event,
    transferred: bool,
    close_on_caller: bool,
    settled: threading.Event,
    deadline: float,
) -> None:
    """Stop only the owned helper before waiting on its exchange thread."""
    try:
        with suppress(OSError):
            process.kill()
    finally:
        settled.set()
        gate.set()
    if not transferred or close_on_caller:
        _close_lease_streams(process)
    # A worker still reading or writing owns its streams until it stops.
    # Never block here on a buffered stream lock or extend the request wait.
    with suppress(OSError, subprocess.TimeoutExpired):
        process.wait(timeout=min(0.2, max(0.0, deadline - time.monotonic())))
    if worker is not None and worker.ident is not None:
        with suppress(RuntimeError):
            worker.join(timeout=min(0.1, max(0.0, deadline - time.monotonic())))


def _start_lease(
    executable: Path, args: tuple[str, ...], deadline: float, limit: int, request: bytes = b""
) -> tuple[subprocess.Popen[bytes], bytes] | None:
    """Read a single bounded acknowledgement while keeping the private input pipe open."""
    from .native_runtime import _isolated_environment_with

    if native_process_stop_requested() or time.monotonic() >= deadline:
        return None
    response: Queue[bytes] = Queue(maxsize=1)
    gate = threading.Event()
    transferred = False
    completed = threading.Event()
    close_on_caller = False
    settled = threading.Event()
    accepted = False
    interrupted = False
    worker: threading.Thread | None = None
    process: subprocess.Popen[bytes] | None = None
    try:
        try:
            process = subprocess.Popen(
                (str(executable), *args),
                cwd=executable.parent,
                env=_isolated_environment_with(()),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            return None
        owned = process

        def exchange() -> None:
            gate.wait()
            if not transferred:
                return
            try:
                if settled.is_set():
                    return
                assert owned.stdin is not None and owned.stdout is not None
                try:
                    with owned.stdout as reader:
                        if request:
                            owned.stdin.write(request)
                            owned.stdin.flush()
                        line = reader.readline(limit + 1)
                    completed.set()
                except (OSError, ValueError):
                    line = b""
                response.put_nowait(line)
            finally:
                # A completed read is not a handed-off lease. The caller decides
                # whether the acknowledgement arrived in time, or was abandoned.
                settled.wait()
                if not accepted:
                    if not close_on_caller:
                        _close_lease_streams(owned)
                    with suppress(OSError, subprocess.TimeoutExpired):
                        owned.wait(timeout=0.1)

        worker = threading.Thread(target=exchange, name="hol-guard-stdio-lease", daemon=True)
        worker.start()
        transferred = True
        gate.set()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Empty
        line = get_unless_stopped(response, remaining)
        if (
            len(line) <= limit
            and line.endswith(b"\n")
            and time.monotonic() < deadline
            and not native_process_stop_requested()
            and process.poll() is None
        ):
            accepted = True
            settled.set()
            return process, line
    except (RuntimeError, Empty, OSError):
        if process is None:
            raise
        accepted = False
    except BaseException:
        accepted = False
        interrupted = True
        raise
    finally:
        if process is not None and not accepted:
            try:
                # Successful exchange means the writer flushed and stdout is
                # closed; no buffered I/O remains. Even an interrupt at the
                # handoff can now close the empty input on the caller thread.
                close_on_caller = completed.is_set()
                _abandon_lease(process, worker, gate, transferred, close_on_caller, settled, deadline)
            except BaseException:
                if not interrupted:
                    raise
    return None


def _ready_lease(
    executable: Path, args: tuple[str, ...], deadline: float, ready: bytes, request: bytes
) -> subprocess.Popen[bytes] | None:
    result = _start_lease(executable, args, deadline, len(ready), request)
    if result is None:
        return None
    process, line = result
    if line != ready:
        _close_pipe(process, deadline)
        return None
    return process


def windows_process_lease(
    *, allow_breakaway: bool = False, verified_runtime: NativeRuntimeIdentity | None = None
) -> subprocess.Popen[bytes]:
    """Keep the native job alive over a private pipe for the lifetime of this process."""
    if os.name != "nt":
        raise OSError("Windows Job Objects are unavailable")
    from .native_hook_availability import offline_availability

    # Upgrade recovery must enter the job before its first capability probe.
    if verified_runtime is None:
        from .codex_hook_launch_runtime import native_launcher_path

        launcher = native_launcher_path()
        if launcher is None:
            raise OSError("the native runtime is unavailable to contain this process")
        executable = Path(launcher)
    else:
        executable = verified_runtime.path
    plan = offline_availability()["job_lease"]
    deadline = time.monotonic() + plan["startup_ms"] / 1000
    fields = {**plan["request"], plan["pid"]: os.getpid(), plan["option"]: allow_breakaway}
    request = json.dumps(fields).encode() + b"\n"
    process = _ready_lease(executable, tuple(plan["argv"]), deadline, plan["ready"].encode("ascii"), request)
    if process is None:
        raise OSError("the native runtime could not contain this process")
    return process


def _close_pipe(process: subprocess.Popen[bytes], deadline: float | None) -> None:
    def remaining(limit: float) -> float:
        return limit if deadline is None else min(limit, max(0.0, deadline - time.monotonic()))

    assert process.stdin is not None
    with suppress(OSError):
        process.stdin.close()
    try:
        process.wait(timeout=remaining(0.2))
    except subprocess.TimeoutExpired:
        with suppress(OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait(timeout=remaining(0.1))


def native_binding_lease(
    plan: Mapping[str, Any], root: Path
) -> tuple[dict[str, object], Callable[[float | None], None]] | None:
    """Keep a verified helper alive for a caller-owned binding."""
    deadline = time.monotonic() + plan["startup_ms"] / 1000
    if native_process_stop_requested():
        return None
    executable = _lease_executable(plan["feature"], deadline, None)
    if executable is None:
        return None
    result = _start_lease(executable, (*plan["argv"], str(root.absolute())), deadline, plan["limit"])
    if result is None:
        return None
    process, line = result
    try:
        pairs = json.loads(line, object_pairs_hook=tuple)
        if isinstance(pairs, tuple):
            binding = dict(pairs)
            if (
                len(binding) == len(pairs)
                and sorted(binding) == plan["fields"]
                and all(isinstance(value, str) and value for value in binding.values())
                and not native_process_stop_requested()
                and time.monotonic() < deadline
                and process.poll() is None
            ):
                return binding, lambda until: _close_pipe(process, until)
    except (OSError, ValueError, RecursionError):
        pass
    _close_pipe(process, deadline)
    return None


@contextmanager
def native_stdio_lease(
    plan: Mapping[str, Any], fields: Mapping[str, object], *, deadline: float | None
) -> Iterator[bool | None]:
    """Hold a verified helper's stdin open until its caller leaves the scope."""
    wait_seconds = plan["wait_ms"] / 1000
    ready = plan["ready"].encode("ascii")
    stop = scoped_native_stop_event()
    startup_deadline = time.monotonic() + plan["startup_ms"] / 1000
    if deadline is not None:
        startup_deadline = min(startup_deadline, deadline)
    executable = (
        _lease_executable(plan["feature"], startup_deadline, plan["probe_ms"] / 1000)
        if startup_deadline > time.monotonic()
        else None
    )
    if executable is None or (stop is not None and stop.is_set()):
        yield None
        return
    wait = 0.0 if deadline is None else min(wait_seconds, max(0.0, deadline - time.monotonic()))
    request = json.dumps({**fields, "wait_ms": int(wait * 1_000)}).encode() + b"\n"
    if len(request) > plan["limit"]:
        yield None
        return
    process = _ready_lease(executable, (plan["command"], "--stdio"), startup_deadline, ready, request)
    if process is None:
        yield None
        return
    assert process.stdin is not None and process.stdout is not None
    try:
        yield True
        if process.poll() is not None:
            raise TimeoutError(plan["error"])
        try:
            process.stdin.close()
            return_code = process.wait(timeout=wait_seconds)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise TimeoutError(plan["error"]) from error
        if return_code != 0:
            raise TimeoutError(plan["error"])
    finally:
        with suppress(OSError):
            process.stdin.close()
        try:
            process.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            with suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=0.1)
        process.stdout.close()
