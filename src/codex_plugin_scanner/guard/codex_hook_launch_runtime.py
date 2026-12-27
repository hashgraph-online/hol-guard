"""Client for the native hook launcher.

The native runtime owns isolated hook process launch: the process group or
Windows Job Object, resource limits, the output bound, the deadline, the
quarantine retry, the command contracts and the environment allowlist. This
module only starts the native ``hook-launch`` op, holds its stdin open for the
run (closing it is the stop signal), and renders the one JSON answer.

The client retains the process handles and survivor IDs between launches.
Rust supplies the probe order and the disposition for earlier launchers.
"""

from __future__ import annotations

import functools
import json
import os
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TypedDict

from .hook_launch_trace import LaunchTrace, launcher_identity
from .hook_launcher_transport import ANSWER_GRACE_SECONDS, LAUNCHER_ARGS, decode_answer, launcher_popen_options
from .hook_launcher_transport import exchange_launch as _exchange
from .native_hook_availability import offline_availability, projected_route
from .native_process_stop_scope import scoped_native_stop_event

_HOOK_SUBPROCESS_OUTPUT_LIMIT: int = offline_availability()["launcher"]["output_limit"]
_SHORT_OP_TIMEOUT_SECONDS: float = offline_availability()["launcher"]["short_op_ms"] / 1000

# Survivors a launch reported that the launcher could not settle, by pid. A
# later launch that contained its own child says nothing about them, so an entry
# leaves only once its process is confirmed gone (the old quarantine kept the
# handle and cleared only when the retry reaped it). ``_UNKNOWN_SURVIVOR`` is a
# survivor the launcher could not name: nothing can confirm it stopped.
# ``_LOST_LAUNCHES`` holds launches whose launcher had to be killed: what it
# wrote, read again later, can settle one instead of latching for good.
_UNKNOWN_SURVIVOR = -1
_LOST_LAUNCHES: list[LaunchTrace] = []
_HOOK_PROCESS_SURVIVORS: set[int] = set()
_HOOK_PROCESS_SURVIVORS_LOCK = threading.Lock()
_REFUSAL = offline_availability()["quarantine"]["refusal"]
_refusal_lock = threading.Lock()
_refusing_since: float | None = None
_replaced_by_daemon = False


def bind_launcher_supervisor(command: str) -> None:
    global _replaced_by_daemon
    _replaced_by_daemon = command in _REFUSAL["children"]


def note_allowed() -> None:
    global _refusing_since
    with _refusal_lock:
        _refusing_since = None


def note_refused(*, now: Callable[[], float] = time.monotonic, end: Callable[[int], object] = os._exit) -> None:
    """Apply the packaged Rust plan without starting another quarantined helper."""
    global _refusing_since
    with _refusal_lock:
        moment = now()
        if _refusing_since is None:
            _refusing_since = moment
        facts = {
            "$supervised": _replaced_by_daemon,
            "$elapsed": moment - _refusing_since >= _REFUSAL["after_ms"] / 1000,
        }
        if projected_route(_REFUSAL["route"], {}, facts) != "replace":
            return
        from .runtime_health.background_diagnostics import finish_background_events
        from .runtime_health.reason_codes import record_reason

        record_reason(_REFUSAL["reason"], _REFUSAL["detail"])
        finish_background_events()
        end(_REFUSAL["exit"])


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
    # Set only when this launch was refused before anything started.
    never_started: bool = False


def hook_processes_contained(*, deadline_monotonic: float | None = None) -> bool:
    """Whether no launch left a survivor the native launcher could not settle."""
    return not _containment_failed(deadline=deadline_monotonic)


def _containment_failed(*, deadline: float | None = None, launcher: str | os.PathLike[str] | None = None) -> bool:
    """Whether an unsettled survivor is still tracked; confirmed-stopped ones are dropped."""
    plan = offline_availability()["quarantine"]
    check_deadline = time.monotonic() + plan["probe_ms"] / 1000
    if deadline is not None:
        check_deadline = min(check_deadline, deadline)
    lookup_done = launcher is not None
    while _HOOK_PROCESS_SURVIVORS_LOCK.acquire(timeout=max(0.0, check_deadline - time.monotonic())):
        try:
            _LOST_LAUNCHES[:] = [lost for lost in _LOST_LAUNCHES if not lost.child_ended()]
            action = projected_route(
                plan["probe"],
                {},
                {
                    "$empty": not _HOOK_PROCESS_SURVIVORS and not _LOST_LAUNCHES,
                    "$unknown": _UNKNOWN_SURVIVOR in _HOOK_PROCESS_SURVIVORS,
                    "$windows": os.name == "nt" and bool(_HOOK_PROCESS_SURVIVORS),
                    "$launcher": launcher is not None,
                    "$attempted": lookup_done,
                },
            )
            if action == "clear":
                return False
            if action == "check_survivors" and launcher is not None:
                return _check_survivors(launcher, check_deadline)
            if action != "cached_launcher" or time.monotonic() >= check_deadline:
                return True
        finally:
            _HOOK_PROCESS_SURVIVORS_LOCK.release()
        # Capability discovery can spend its launcher cleanup grace after the
        # caller's deadline. Reuse a validated status here and recheck the
        # live latch even if there was no cache entry.
        launcher = native_launcher_path(deadline=check_deadline, cached_only=True)
        lookup_done = True
    return True


def _check_survivors(launcher: str | os.PathLike[str], deadline: float) -> bool:
    """Probe and update the current latch while the caller holds its lock."""
    operation: dict[str, object] = {"op": "check_survivors", "pids": sorted(_HOOK_PROCESS_SURVIVORS)}
    groups = [group for lost in _LOST_LAUNCHES if (group := lost.lost_group()) is not None]
    if groups:
        operation["groups"] = groups
    # A launcher killed between its launch lines never named its child, and a
    # group whose leader is gone names nobody. Its session still leads to both.
    sessions = [session for lost in _LOST_LAUNCHES if (session := lost.lost_session()) is not None]
    if sessions:
        operation["sessions"] = sessions
    answer = native_launcher_call(operation, launcher=launcher, deadline=deadline)
    if sessions and (answer is None or "stopped" not in answer):
        # A runtime from before sessions refuses the whole request over them,
        # and can still settle the rest.
        known = {key: value for key, value in operation.items() if key != "sessions"}
        answer = native_launcher_call(known, launcher=launcher, deadline=deadline)
    stopped = answer.get("stopped") if answer is not None else None
    if isinstance(stopped, list) and all(type(pid) is int and pid in _HOOK_PROCESS_SURVIVORS for pid in stopped):
        _HOOK_PROCESS_SURVIVORS.difference_update(stopped)
    ended = answer.get("stopped_groups") if answer is not None else None
    asked = {group["pid"] for group in groups}
    if isinstance(ended, list) and all(type(pid) is int and pid in asked for pid in ended):
        _LOST_LAUNCHES[:] = [lost for lost in _LOST_LAUNCHES if lost.child_pid not in ended]
    emptied = answer.get("ended_sessions") if answer is not None else None
    asked = {session["id"] for session in sessions}
    if isinstance(emptied, list) and all(type(pid) is int and pid in asked for pid in emptied):
        _LOST_LAUNCHES[:] = [
            lost for lost in _LOST_LAUNCHES if (session := lost.lost_session()) is None or session["id"] not in emptied
        ]
    if answer is not None and answer.get("announces") is True:
        answered_by = launcher_identity(launcher)
        for lost in _LOST_LAUNCHES:
            lost.announces = lost.announces or (answered_by is not None and lost.launcher == answered_by)
        _LOST_LAUNCHES[:] = [lost for lost in _LOST_LAUNCHES if not lost.child_ended()]
    return bool(_HOOK_PROCESS_SURVIVORS or _LOST_LAUNCHES)


def _track_lost_launch(trace: LaunchTrace, answer: Mapping[str, object] | None = None) -> bool:
    """Track what an unsettled launch may have left running; ``False`` when that is nothing."""
    if trace.child_ended():
        return False
    # When the answer names nobody only the launch lines and the session tell, and
    # the last line, or the launcher's exit, may not have been read yet.
    if trace.child_pid is not None or (trace.process is not None and not _named_survivors(answer)):
        with _HOOK_PROCESS_SURVIVORS_LOCK:
            _LOST_LAUNCHES.append(trace)
    else:
        _track_survivors(answer)
    return True


def _note_lost_launch(trace: LaunchTrace) -> None:
    _ = _track_lost_launch(trace)


def _named_survivors(answer: Mapping[str, object] | None) -> list[int]:
    named = answer.get("survivors") if answer is not None else None
    maximum = offline_availability()["quarantine"]["pid_max"]
    if isinstance(named, list) and all(type(pid) is int and 0 < pid <= maximum for pid in named):
        return named
    return []


def _track_survivors(answer: Mapping[str, object] | None) -> None:
    with _HOOK_PROCESS_SURVIVORS_LOCK:
        _HOOK_PROCESS_SURVIVORS.update(_named_survivors(answer) or [_UNKNOWN_SURVIVOR])


def native_launcher_path(
    launcher: str | os.PathLike[str] | None = None, *, deadline: float | None = None, cached_only: bool = False
) -> str | None:
    """The validated native runtime that serves ``hook-launch``, or ``None``."""
    if launcher is not None:
        return os.fspath(launcher)
    from .native_runtime import native_runtime_status

    if cached_only:
        status = native_runtime_status(deadline_monotonic=deadline, cached_only=True)
    else:
        status = native_runtime_status(deadline_monotonic=deadline) if deadline is not None else native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        return None
    return os.fspath(status.identity.path)


class _ExchangeOptions(TypedDict, total=False):
    bounded_input: bool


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
    return decode_answer(completed.stdout)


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


def _raw_bytes(text: object) -> bytes:
    """The exact bytes of a hex stream a ``raw_output`` launch carries."""
    try:
        return bytes.fromhex(text) if isinstance(text, str) else b""
    except ValueError:
        return b""


def _result_from_answer(answer: Mapping[str, object] | None) -> tuple[BoundedHookProcessResult, str]:
    """Bind a launch answer to its Rust quarantine action, including for older launchers."""
    # An answer the launcher gave but this cannot read: nothing vouches for the child.
    failed = BoundedHookProcessResult(None, "", False, False, containment_failed=True)
    if answer is None:
        return failed, "track"
    returncode = answer.get("returncode")
    stdout = answer.get("stdout")
    stderr = answer.get("stderr")
    raw = [_raw_bytes(answer.get(name)) for name in ("stdout_hex", "stderr_hex")]
    flags = [answer.get(name) for name in ("output_limit_exceeded", "timed_out", "containment_failed")]
    settled = answer.get("quarantine_settled")
    survivors = answer.get("survivors")
    if (
        (returncode is not None and (not isinstance(returncode, int) or isinstance(returncode, bool)))
        or not isinstance(stdout, str)
        or not isinstance(stderr, str)
        or not all(isinstance(flag, bool) for flag in flags)
        or not isinstance(settled, bool)
        or not isinstance(survivors, list)
    ):
        return failed, "unknown"
    actions = offline_availability()["quarantine"]["actions"]
    action = actions[int(bool(flags[2]))][int(settled)][int(bool(survivors))]
    if action not in ("track", "settled") or answer.get("quarantine_action", action) != action:
        return failed, "unknown"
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
        action,
    )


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
    path = native_launcher_path(launcher)
    if _containment_failed(deadline=deadline, launcher=path):
        # An earlier survivor is not confirmed stopped: refuse the launch, as the in-process quarantine did.
        note_refused()
        return BoundedHookProcessResult(None, "", False, False, containment_failed=True, never_started=True)
    note_allowed()
    if path is None:
        return BoundedHookProcessResult(None, "", False, False)
    trace = LaunchTrace(
        # A child allowed to leave the job outlives the launcher that owned it.
        windows_job=os.name == "nt" and windows_kill_on_job_close and not allow_windows_breakaway,
        launcher=launcher_identity(path),
    )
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
        popen_options=launcher_popen_options,
        note_unknown_survivor=lambda: _note_lost_launch(trace),
        trace=trace,
        **exchange_options,
    )
    if answer is None and not started:
        # The launcher never ran: the child never started, the same "could not
        # start" result a failed spawn always was.
        return BoundedHookProcessResult(None, "", False, time.monotonic() >= deadline)
    if answer is None and time.monotonic() >= deadline + ANSWER_GRACE_SECONDS:
        # The launcher itself stopped answering: only its launch lines vouch for its child.
        return BoundedHookProcessResult(None, "", False, True, containment_failed=_track_lost_launch(trace))
    result, action = _result_from_answer(answer)
    if action == "unknown":
        _track_survivors(None)
    elif action == "track":
        return replace(result, containment_failed=_track_lost_launch(trace, answer))
    return result


__all__ = [
    "LAUNCHER_ARGS",
    "BoundedHookProcessResult",
    "hook_processes_contained",
    "isolated_guard_cli_command",
    "isolated_hook_environment",
    "launcher_popen_options",
    "native_launcher_call",
    "native_launcher_path",
    "run_isolated_hook_process",
    "windows_system_executable_path",
]
