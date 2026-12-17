"""Client for the native hook launcher.

The native runtime owns isolated hook process launch: the process group or
Windows Job Object, resource limits, the output bound, the deadline, the
quarantine retry, the command contracts and the environment allowlist. This
module only starts the native ``hook-launch`` op, holds its stdin open for the
run (closing it is the stop signal), and renders the one JSON answer.

Python is the only process that exists before the launcher does, so starting
the launcher, pumping its stdin and stdout, and bounding the wait on it are the
one thing that cannot move into Rust.
"""

from __future__ import annotations

import functools
import json
import math
import os
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from .launcher_input_pipe import open_pipe_writer, write_to_pipe
from .native_process_stop_scope import scoped_native_stop_event

_HOOK_SUBPROCESS_OUTPUT_LIMIT = 1_000_000
LAUNCHER_ARGS = ("hook-launch", "--stdin")
# The launcher enforces the deadline itself and needs a moment to reap and
# settle; past this the launcher is the thing that is stuck.
_ANSWER_GRACE_SECONDS = 5.0
_SHORT_OP_TIMEOUT_SECONDS = 10.0
_SURVIVOR_CHECK_TIMEOUT_SECONDS = 0.25
_STOP_POLL_SECONDS = 0.02
_CREATE_NO_WINDOW = 0x08000000

# Survivors a launch reported that the launcher could not settle, by pid. A
# later launch that contained its own child says nothing about them, so an entry
# leaves only once its process is confirmed gone (the old quarantine kept the
# handle and cleared only when the retry reaped it). ``_UNKNOWN_SURVIVOR`` is a
# survivor the launcher could not name: nothing can confirm it stopped.
_UNKNOWN_SURVIVOR = -1
_HOOK_PROCESS_SURVIVORS: set[int] = set()
_HOOK_PROCESS_SURVIVORS_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class BoundedHookProcessResult:
    """One bounded child result without inherited process context."""

    returncode: int | None
    stdout: str
    output_limit_exceeded: bool
    timed_out: bool
    containment_failed: bool = False
    stderr: str = ""
    capture_incomplete: bool = False
    stdout_bytes: bytes = b""
    stderr_bytes: bytes = b""


def hook_processes_contained(*, deadline_monotonic: float | None = None) -> bool:
    """Whether no launch left a survivor the native launcher could not settle."""
    return not _containment_failed(deadline=deadline_monotonic)


def _containment_failed(*, deadline: float | None = None, launcher: str | os.PathLike[str] | None = None) -> bool:
    """Whether an unsettled survivor is still tracked; confirmed-stopped ones are dropped."""
    check_deadline = time.monotonic() + _SURVIVOR_CHECK_TIMEOUT_SECONDS
    if deadline is not None:
        check_deadline = min(check_deadline, deadline)
    if not _HOOK_PROCESS_SURVIVORS_LOCK.acquire(timeout=max(0.0, check_deadline - time.monotonic())):
        return True
    try:
        if not _HOOK_PROCESS_SURVIVORS:
            return False
        if _UNKNOWN_SURVIVOR in _HOOK_PROCESS_SURVIVORS or os.name == "nt":
            return True
        answer = native_launcher_call(
            {"op": "check_survivors", "pids": sorted(_HOOK_PROCESS_SURVIVORS)},
            launcher=launcher,
            deadline=check_deadline,
        )
        stopped = answer.get("stopped") if answer is not None else None
        if isinstance(stopped, list) and all(type(pid) is int and pid in _HOOK_PROCESS_SURVIVORS for pid in stopped):
            _HOOK_PROCESS_SURVIVORS.difference_update(stopped)
        return bool(_HOOK_PROCESS_SURVIVORS)
    finally:
        _HOOK_PROCESS_SURVIVORS_LOCK.release()


def _track_survivors(answer: Mapping[str, object] | None) -> None:
    named = answer.get("survivors") if answer is not None else None
    pids = (
        [pid for pid in named if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0]
        if isinstance(named, list)
        else []
    )
    with _HOOK_PROCESS_SURVIVORS_LOCK:
        _HOOK_PROCESS_SURVIVORS.update(pids or [_UNKNOWN_SURVIVOR])


def native_launcher_path(
    launcher: str | os.PathLike[str] | None = None, *, deadline: float | None = None
) -> str | None:
    """The validated native runtime that serves ``hook-launch``, or ``None``."""
    if launcher is not None:
        return os.fspath(launcher)
    from .native_runtime import native_runtime_status

    status = native_runtime_status(deadline_monotonic=deadline) if deadline is not None else native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        return None
    return os.fspath(status.identity.path)


class _ExchangeOptions(TypedDict, total=False):
    bounded_input: bool


class PopenOptions(TypedDict, total=False):
    """The process-creation options a launcher takes."""

    creationflags: int
    start_new_session: bool


def launcher_popen_options() -> PopenOptions:
    """Process-creation options of a launcher: detached from our console and session."""
    if os.name == "nt":
        return {"creationflags": _CREATE_NO_WINDOW}
    return {"start_new_session": True}


def _launcher_environment() -> dict[str, str]:
    from .native_runtime import _isolated_environment

    return _isolated_environment()


def native_launcher_call(
    operation: Mapping[str, object], *, launcher: str | os.PathLike[str] | None = None, deadline: float | None = None
) -> dict[str, object] | None:
    """Run one short launcher op on the validated native runtime and return its answer object, or ``None``."""
    if deadline is not None and time.monotonic() >= deadline:
        return None
    path = (
        native_launcher_path(launcher, deadline=deadline)
        if launcher is not None or deadline is not None
        else native_launcher_path()
    )
    if path is None:
        return None
    timeout = _SHORT_OP_TIMEOUT_SECONDS if deadline is None else deadline - time.monotonic()
    if timeout <= 0:
        return None
    try:
        completed = subprocess.run(
            [path, *LAUNCHER_ARGS],
            input=json.dumps(operation).encode("utf-8") + b"\n",
            capture_output=True,
            timeout=timeout,
            env=_launcher_environment(),
            check=False,
            **launcher_popen_options(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return _decode_answer(completed.stdout)


def _decode_answer(payload: bytes) -> dict[str, object] | None:
    try:
        answer = json.loads(payload)
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


def _command_answer(operation: Mapping[str, object]) -> tuple[str, ...]:
    answer = native_launcher_call(operation)
    command = None if answer is None else answer.get("command")
    if not isinstance(command, list) or not all(isinstance(part, str) for part in command):
        raise RuntimeError("the native runtime is unavailable to build the isolated command")
    return tuple(command)


@functools.lru_cache(maxsize=64)
def _guard_cli_command(python_executable: str, package_root: str, guard_args: tuple[str, ...]) -> tuple[str, ...]:
    return _command_answer(
        {
            "op": "guard_cli_command",
            "python": python_executable,
            "package_root": package_root,
            "guard_args": list(guard_args),
        }
    )


def isolated_guard_cli_command(
    python_executable: str,
    package_root: Path,
    guard_args: Sequence[str],
) -> tuple[str, ...]:
    """Build the exact isolated fallback contract pinned to one package root."""
    return _guard_cli_command(python_executable, str(package_root), tuple(guard_args))


@functools.lru_cache(maxsize=64)
def _daemon_start_command(
    python_executable: str,
    package_root: str,
    guard_home: str,
    home_dir: str,
) -> tuple[str, ...]:
    return _command_answer(
        {
            "op": "daemon_start_command",
            "python": python_executable,
            "package_root": package_root,
            "guard_home": guard_home,
            "home_dir": home_dir,
        }
    )


def isolated_daemon_start_command(
    python_executable: str,
    package_root: Path,
    guard_home: Path,
    home_dir: Path | None = None,
) -> tuple[str, ...]:
    """Build the exact isolated daemon-start contract.

    ``home_dir`` remains optional for callers using the pre-2.1 signature.
    Managed manifests always bind the authenticated canonical home explicitly.
    """
    resolved_home_dir = Path.home() if home_dir is None else home_dir
    return _daemon_start_command(python_executable, str(package_root), str(guard_home), str(resolved_home_dir))


@functools.lru_cache(maxsize=16)
def _hook_environment(source: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    answer = native_launcher_call({"op": "hook_environment", "source": dict(source)})
    environment = None if answer is None else answer.get("environment")
    if not isinstance(environment, dict):
        return ()
    return tuple((str(name), str(value)) for name, value in environment.items())


def isolated_hook_environment(environment: Mapping[str, str] | None = None) -> dict[str, str]:
    """Keep OS, user-home, locale, temp, PATH, Codex, native, and signed proxy state."""
    source = os.environ if environment is None else environment
    return dict(_hook_environment(tuple(sorted(source.items()))))


def private_hook_runtime_cwd(manifest_path: Path) -> Path:
    """Return the authenticated manifest's private Guard-owned directory."""
    answer = native_launcher_call({"op": "private_runtime_cwd", "manifest_path": str(manifest_path)})
    if answer is None:
        raise ValueError("managed Codex hook runtime directory is unavailable")
    message = answer.get("error")
    if isinstance(message, str):
        raise ValueError(message)
    path = answer.get("path")
    if not isinstance(path, str):
        raise ValueError("managed Codex hook runtime directory is unavailable")
    return Path(path)


def windows_system_executable_path(filename: str) -> str:
    """Resolve a system executable without trusting PATH or environment variables."""
    if os.name != "nt":
        raise OSError("Windows system APIs are unavailable")
    answer = native_launcher_call({"op": "system_executable", "filename": filename})
    if answer is None:
        raise OSError("Windows system APIs are unavailable")
    message = answer.get("error")
    if isinstance(message, str):
        if "filename" in message:
            raise ValueError(message)
        raise OSError(message)
    path = answer.get("path")
    if not isinstance(path, str):
        raise OSError("Windows system APIs are unavailable")
    return path


def _close_stdin(process: subprocess.Popen[bytes]) -> None:
    if process.stdin is not None:
        with suppress(OSError, ValueError):
            process.stdin.close()


def _reap_launcher(process: subprocess.Popen[bytes], *, graceful_seconds: float, close_stdout: bool = True) -> None:
    """End the launcher after its stdin closed; kill it only once it will not leave."""
    _close_stdin(process)
    try:
        _ = process.wait(timeout=graceful_seconds)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            process.kill()
        with suppress(subprocess.TimeoutExpired):
            _ = process.wait(timeout=1.0)
    if close_stdout and process.stdout is not None:
        with suppress(OSError, ValueError):
            process.stdout.close()


def _raw_bytes(text: object) -> bytes:
    """The exact bytes of a hex stream a ``raw_output`` launch carries."""
    try:
        return bytes.fromhex(text) if isinstance(text, str) else b""
    except ValueError:
        return b""


def _result_from_answer(answer: Mapping[str, object] | None) -> tuple[BoundedHookProcessResult, bool]:
    """The launch result and whether the launcher settled its quarantine."""
    # An answer the launcher gave but this cannot read: nothing vouches for the child.
    failed = BoundedHookProcessResult(None, "", False, False, containment_failed=True)
    if answer is None:
        return failed, False
    returncode = answer.get("returncode")
    stdout = answer.get("stdout")
    stderr = answer.get("stderr")
    raw = [_raw_bytes(answer.get(name)) for name in ("stdout_hex", "stderr_hex")]
    flags = [answer.get(name) for name in ("output_limit_exceeded", "timed_out", "containment_failed")]
    if (
        (returncode is not None and (not isinstance(returncode, int) or isinstance(returncode, bool)))
        or not isinstance(stdout, str)
        or not isinstance(stderr, str)
        or not all(isinstance(flag, bool) for flag in flags)
    ):
        return failed, False
    return (
        BoundedHookProcessResult(
            returncode=returncode,
            stdout=stdout,
            output_limit_exceeded=bool(flags[0]),
            timed_out=bool(flags[1]),
            containment_failed=bool(flags[2]),
            stderr=stderr,
            capture_incomplete=answer.get("capture_incomplete") is True,
            stdout_bytes=raw[0],
            stderr_bytes=raw[1],
        ),
        answer.get("quarantine_settled") is not False,
    )


def _exchange(
    launcher: str,
    launch: Mapping[str, object],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    deadline: float,
    stop_event: threading.Event | None,
    bounded_input: bool = False,
) -> tuple[dict[str, object] | None, bool]:
    """Run one ``launch`` request: the answer (``None`` when none came) and whether the launcher started."""
    # For bounded writes, an incomplete JSON object is harmless even if
    # stdin closes: the launcher treats EOF as an end-of-frame marker.
    prefix = (json.dumps(dict(launch))[:-1]).encode("utf-8") if bounded_input else b""
    if bounded_input and (time.monotonic() >= deadline or (stop_event is not None and stop_event.is_set())):
        return None, False
    try:
        process = subprocess.Popen(
            [launcher, *LAUNCHER_ARGS],
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            **launcher_popen_options(),
        )
    except OSError:
        return None, False
    chunks: list[bytes] = []
    answered = threading.Event()

    def read_answer() -> None:
        try:
            if process.stdout is not None:
                chunks.append(process.stdout.read())
        except (OSError, ValueError):
            pass
        finally:
            if bounded_input and process.stdout is not None:
                # The reader owns its buffered stream in bounded mode. Closing
                # it from the supervisor could wait on an unresolved read.
                with suppress(OSError, ValueError):
                    process.stdout.close()
            answered.set()

    reader = threading.Thread(target=read_answer, daemon=True)
    reader.start()
    may_have_launched = not bounded_input
    interrupted = False
    try:
        if process.stdin is None:
            raise OSError("hook launcher stdin is unavailable")
        hard_deadline = deadline + _ANSWER_GRACE_SECONDS
        if bounded_input:
            descriptor = process.stdin.fileno()
            write = open_pipe_writer(descriptor)
            if write_to_pipe(write, prefix, deadline=deadline, stop_event=stop_event, descriptor=descriptor):
                timeout = max(0, math.ceil((deadline - time.monotonic()) * 1000))
                tail = f', "timeout_millis": {timeout}'.encode("ascii")
                if write_to_pipe(write, tail, deadline=deadline, stop_event=stop_event, descriptor=descriptor):
                    # Only this byte can make the object parseable.
                    may_have_launched = True
                    may_have_launched = write_to_pipe(
                        write, b"}", deadline=deadline, stop_event=stop_event, descriptor=descriptor
                    )
            if not may_have_launched or not write_to_pipe(
                write, b"\n", deadline=deadline, stop_event=stop_event, descriptor=descriptor
            ):
                interrupted = True
                _close_stdin(process)
                hard_deadline = min(hard_deadline, time.monotonic() + _ANSWER_GRACE_SECONDS)
        else:
            body = dict(launch)
            body["timeout_millis"] = max(0, math.ceil((deadline - time.monotonic()) * 1000))
            process.stdin.write(json.dumps(body).encode("utf-8") + b"\n")
            process.stdin.flush()
        while not answered.wait(max(0.0, min(_STOP_POLL_SECONDS, hard_deadline - time.monotonic()))):
            if (stop_event is not None and stop_event.is_set()) or (bounded_input and time.monotonic() >= deadline):
                # EOF is the stop signal; the launcher still owes the answer.
                if not interrupted:
                    _close_stdin(process)
                    interrupted = True
                    if bounded_input:
                        hard_deadline = min(hard_deadline, time.monotonic() + _ANSWER_GRACE_SECONDS)
                stop_event = None
            if time.monotonic() >= hard_deadline:
                break
    except OSError:
        if bounded_input and may_have_launched:
            interrupted = True
            _close_stdin(process)
            answered.wait(_ANSWER_GRACE_SECONDS)
    except BaseException:
        # Do not infer containment from a missing launcher answer after the
        # request could have committed. Allow the native stop path to settle.
        _close_stdin(process)
        if bounded_input and may_have_launched and not answered.wait(_ANSWER_GRACE_SECONDS):
            _track_survivors(None)
        if bounded_input:
            _reap_launcher(process, graceful_seconds=2.0, close_stdout=False)
        else:
            _reap_launcher(process, graceful_seconds=2.0)
        raise
    got_answer = answered.is_set()
    graceful = 1.0 if got_answer else 0.0
    if bounded_input:
        _reap_launcher(process, graceful_seconds=graceful, close_stdout=False)
    else:
        _reap_launcher(process, graceful_seconds=graceful)
    reader.join(timeout=1.0)
    if not may_have_launched:
        return None, False
    if not got_answer or process.returncode != 0 or not chunks:
        return None, True
    answer = _decode_answer(chunks[0])
    if answer is not None and bounded_input and (interrupted or time.monotonic() >= deadline):
        answer["timed_out"] = True
    return answer, True


def run_isolated_hook_process(
    command: Sequence[str],
    *,
    input_text: str,
    cwd: Path,
    environment: Mapping[str, str],
    timeout_seconds: float | None = None,
    output_limit: int = _HOOK_SUBPROCESS_OUTPUT_LIMIT,
    raw_output: bool = False,
    allow_windows_breakaway: bool = False,
    windows_kill_on_job_close: bool = True,
    windows_job_memory_limit_bytes: int | None = None,
    windows_active_process_limit: int | None = None,
    stop_event: threading.Event | None = None,
    parent_liveness: bool = False,
    deadline_monotonic: float | None = None,
    launcher: str | os.PathLike[str] | None = None,
    bounded_input: bool = False,
) -> BoundedHookProcessResult:
    """Run one child through the native launcher with bounded input lifetime and output bytes.

    ``stop_event`` lets a long-lived reviewed helper terminate through the same
    process-group / Windows Job containment path used for deadlines. Without
    one, the stop event bound by ``native_process_stop_scope`` applies, and
    once it is set no child starts.

    When ``deadline_monotonic`` is supplied it is authoritative: startup and
    stream cleanup consume the caller's existing budget instead of receiving a
    new minimum timeout. ``raw_output`` also returns the exact bytes each stream
    wrote. ``launcher`` names the native runtime when the caller
    already holds its validated path; otherwise the current runtime serves.
    """
    if stop_event is None:
        stop_event = scoped_native_stop_event()
    if stop_event is not None and stop_event.is_set():
        return BoundedHookProcessResult(None, "", False, False)
    if deadline_monotonic is None:
        if timeout_seconds is None:
            return BoundedHookProcessResult(None, "", False, False)
        deadline = time.monotonic() + max(0.0, timeout_seconds)
    else:
        deadline = deadline_monotonic
    if time.monotonic() >= deadline:
        return BoundedHookProcessResult(
            None, "", False, True, containment_failed=_containment_failed(deadline=deadline)
        )
    if _containment_failed(deadline=deadline, launcher=launcher):
        # An earlier survivor is not confirmed stopped: refuse the launch, as the in-process quarantine did.
        return BoundedHookProcessResult(None, "", False, False, containment_failed=True)
    path = native_launcher_path(launcher)
    if path is None:
        return BoundedHookProcessResult(None, "", False, False)
    exchange_options: _ExchangeOptions = {"bounded_input": True} if bounded_input else {}
    answer, started = _exchange(
        path,
        {
            "op": "launch",
            "command": list(command),
            "input_text": input_text,
            "cwd": str(cwd),
            "environment": dict(environment),
            "output_limit": output_limit,
            "raw_output": raw_output,
            "parent_liveness": parent_liveness,
            "allow_breakaway": allow_windows_breakaway,
            "kill_on_close": windows_kill_on_job_close,
            "job_memory_limit_bytes": windows_job_memory_limit_bytes,
            "active_process_limit": windows_active_process_limit,
        },
        cwd=cwd,
        environment=environment,
        deadline=deadline,
        stop_event=stop_event,
        **exchange_options,
    )
    if answer is None and not started:
        # The launcher never ran: the child never started, the same "could not
        # start" result a failed spawn always was.
        return BoundedHookProcessResult(None, "", False, bounded_input and time.monotonic() >= deadline)
    if answer is None and time.monotonic() >= deadline + _ANSWER_GRACE_SECONDS:
        # The launcher itself stopped answering: nothing vouches for its child.
        _track_survivors(None)
        return BoundedHookProcessResult(None, "", False, True, containment_failed=True)
    result, settled = _result_from_answer(answer)
    if result.containment_failed and not settled:
        _track_survivors(answer)
    return result


__all__ = [
    "LAUNCHER_ARGS",
    "BoundedHookProcessResult",
    "hook_processes_contained",
    "isolated_daemon_start_command",
    "isolated_guard_cli_command",
    "isolated_hook_environment",
    "launcher_popen_options",
    "native_launcher_call",
    "native_launcher_path",
    "private_hook_runtime_cwd",
    "run_isolated_hook_process",
    "windows_system_executable_path",
]
