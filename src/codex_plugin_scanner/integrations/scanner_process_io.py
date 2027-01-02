"""Pipe exchange and process I/O for bounded scanner subprocesses."""

from __future__ import annotations

import contextlib
import os
import select
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, cast

MAX_SCANNER_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_SCANNER_MEMORY_BYTES = 4 * 1024 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ScannerProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    stdout_bytes: bytes | None = None
    stderr_bytes: bytes | None = None


def _validated_scanner_argv(argv: Sequence[str]) -> list[str]:
    """Return argv with an absolute executable and intact data arguments."""

    command = list(argv)
    if not command or not all(isinstance(value, str) for value in command):
        raise ValueError("scanner command must be a non-empty string argv")
    if any("\x00" in value for value in command):
        raise ValueError("scanner command arguments cannot contain NUL bytes")
    executable = Path(command[0])
    if not executable.is_absolute():
        raise ValueError("scanner executable must use an absolute path")
    try:
        resolved_executable = executable.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("scanner executable could not be resolved") from exc
    if not resolved_executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError("scanner executable must be an executable file")
    # Preserve an absolute venv launcher path instead of replacing it with its
    # base-interpreter symlink target; Python uses that path to discover pyvenv.cfg.
    command[0] = str(executable)
    return command


def _decode_scanner_output(value: bytes) -> str:
    """Decode diagnostics without turning invalid bytes into invisible replacement glyphs."""

    return value.decode("utf-8", errors="backslashreplace")


class _Kqueue(Protocol):
    def control(self, changelist: list[object], max_events: int, timeout: float) -> list[object]: ...

    def close(self) -> None: ...


def _run_stdin_exchange(
    input_fd: int,
    pending: bytes,
    stdout_buffer: bytearray,
    stdout_thread: threading.Thread,
    deadline: float,
    exchange: Callable[[bytes], tuple[bytes, bool]],
) -> bool:
    """Alternate writes and replies, returning whether the deadline expired."""
    os.set_blocking(input_fd, False)
    captured_size = 0
    done = False
    with selectors.DefaultSelector() as writable:
        writable.register(input_fd, selectors.EVENT_WRITE)
        while time.monotonic() < deadline:
            if pending:
                if not writable.select(_remaining_deadline(deadline)):
                    return True
                try:
                    pending = pending[os.write(input_fd, pending) :]
                except BlockingIOError:
                    continue
            elif done:
                return False
            elif len(stdout_buffer) != captured_size:
                captured = bytes(stdout_buffer)
                captured_size = len(captured)
                pending, done = exchange(captured)
            elif not stdout_thread.is_alive():
                return False
            else:
                time.sleep(min(0.01, _remaining_deadline(deadline)))
    return True


def _run_windows_scanner_through_native(
    command: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_seconds: float,
    working_directory: Path,
    input_text: str | None,
    deny_network: bool,
    stdin_close_markers: Sequence[str],
) -> ScannerProcessResult:
    """Run the scanner in a native-owned Job Object with the memory and process limits."""
    if deny_network:
        raise RuntimeError("network-denied subprocess containment is unavailable on Windows")
    from ..guard.codex_hook_launch_runtime import run_isolated_hook_process

    result = run_isolated_hook_process(
        command,
        input_text=input_text or "",
        cwd=working_directory,
        environment=env,
        timeout_seconds=timeout_seconds,
        output_limit=MAX_SCANNER_OUTPUT_BYTES,
        raw_output=True,
        windows_job_memory_limit_bytes=_MAX_SCANNER_MEMORY_BYTES,
        windows_active_process_limit=64,
    )
    if result.containment_failed or (result.returncode is None and not result.timed_out):
        raise RuntimeError("scanner subprocess was not reaped")
    stdout_bytes = result.stdout_bytes or result.stdout.encode("utf-8")
    stderr_bytes = result.stderr_bytes or result.stderr.encode("utf-8")
    return ScannerProcessResult(
        -1 if result.returncode is None else result.returncode,
        _decode_scanner_output(stdout_bytes),
        _decode_scanner_output(stderr_bytes),
        result.timed_out,
        stdout_bytes,
        stderr_bytes,
    )


def _remaining_deadline(deadline: float) -> float:
    return max(deadline - time.monotonic(), 0.001)


def _wait_for_posix_leader_without_reaping(process: subprocess.Popen[bytes], deadline: float) -> bool:
    waitid = getattr(os, "waitid", None)
    if callable(waitid) and all(hasattr(os, name) for name in ("P_PID", "WEXITED", "WNOHANG", "WNOWAIT")):
        flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
        waitid_fn = cast(Callable[[int, int, int], object | None], waitid)
        return _wait_for_posix_leader_with_waitid(process, deadline, waitid_fn, flags)
    return _wait_for_posix_leader_with_kqueue(process, deadline)


def _wait_for_posix_leader_with_waitid(
    process: subprocess.Popen[bytes],
    deadline: float,
    waitid: Callable[[int, int, int], object | None],
    flags: int,
) -> bool:
    while True:
        try:
            if waitid(os.P_PID, process.pid, flags) is not None:
                return True
        except ChildProcessError:
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(remaining, 0.01))


def _wait_for_posix_leader_with_kqueue(process: subprocess.Popen[bytes], deadline: float) -> bool:
    kqueue_factory = getattr(select, "kqueue", None)
    kevent_factory = getattr(select, "kevent", None)
    constants = (
        getattr(select, "KQ_FILTER_PROC", None),
        getattr(select, "KQ_EV_ADD", None),
        getattr(select, "KQ_EV_ONESHOT", None),
        getattr(select, "KQ_NOTE_EXIT", None),
    )
    if (
        not callable(kqueue_factory)
        or not callable(kevent_factory)
        or not all(isinstance(value, int) for value in constants)
    ):
        return False
    filter_proc, event_add, event_oneshot, note_exit = cast(tuple[int, int, int, int], constants)
    event_queue = cast(_Kqueue, kqueue_factory())
    exit_event = kevent_factory(
        process.pid,
        filter=filter_proc,
        flags=event_add | event_oneshot,
        fflags=note_exit,
    )
    try:
        return bool(event_queue.control([exit_event], 1, _remaining_deadline(deadline)))
    except (OSError, ValueError):
        return False
    finally:
        event_queue.close()


def _start_bounded_drain(stream: BinaryIO | None, output: bytearray) -> threading.Thread:
    if stream is None:
        raise RuntimeError("scanner subprocess stream was not captured")

    def drain() -> None:
        try:
            read_chunk = getattr(stream, "read1", stream.read)
            while chunk := read_chunk(65_536):
                remaining = MAX_SCANNER_OUTPUT_BYTES - len(output)
                if remaining > 0:
                    output.extend(chunk[:remaining])
        except (OSError, ValueError):
            pass
        finally:
            stream.close()

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    return thread


def _finish_bounded_drain(thread: threading.Thread, stream: BinaryIO | None, deadline: float) -> None:
    thread.join(timeout=_remaining_deadline(deadline))
    if thread.is_alive() and stream is not None:
        with contextlib.suppress(OSError, ValueError):
            stream.close()
        thread.join(timeout=0.1)


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
        return
    with contextlib.suppress(OSError):
        process.kill()
