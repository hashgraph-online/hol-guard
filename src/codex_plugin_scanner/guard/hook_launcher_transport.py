"""Mechanical pipe exchange for the native hook launcher."""

from __future__ import annotations

import json
import math
import os
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import TypedDict

from .hook_launch_trace import ANNOUNCE_VARIABLE, LAUNCH_LINE_LIMIT, LaunchTrace
from .launcher_input_pipe import open_pipe_writer, write_to_pipe

LAUNCHER_ARGS = ("hook-launch", "--stdin")
# The launcher enforces the deadline itself and needs a moment to reap and
# settle; past this the launcher is the thing that is stuck.
ANSWER_GRACE_SECONDS = 5.0
_STOP_POLL_SECONDS = 0.02
_CREATE_NO_WINDOW = 0x08000000


class PopenOptions(TypedDict, total=False):
    """The process-creation options a launcher takes."""

    creationflags: int
    start_new_session: bool


def launcher_popen_options() -> PopenOptions:
    """Process-creation options of a launcher: detached from our console and session."""
    if os.name == "nt":
        return {"creationflags": _CREATE_NO_WINDOW}
    return {"start_new_session": True}


def decode_answer(payload: bytes) -> dict[str, object] | None:
    try:
        answer = json.loads(payload)
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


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


def exchange_launch(
    launcher: str,
    launch: Mapping[str, object],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    deadline: float,
    stop_event: threading.Event | None,
    popen_options: Callable[[], PopenOptions],
    note_unknown_survivor: Callable[[], None],
    bounded_input: bool = False,
    trace: LaunchTrace | None = None,
) -> tuple[dict[str, object] | None, bool]:
    """Run one ``launch`` request: the answer (``None`` when none came) and whether the launcher started."""
    # For bounded writes, an incomplete JSON object is harmless even if
    # stdin closes: the launcher treats EOF as an end-of-frame marker.
    prefix = (json.dumps(dict(launch))[:-1]).encode("utf-8") if bounded_input else b""
    if (stop_event is not None and stop_event.is_set()) or (bounded_input and time.monotonic() >= deadline):
        return None, False
    options = popen_options()
    try:
        process = subprocess.Popen(
            [launcher, *LAUNCHER_ARGS],
            cwd=cwd,
            env={**environment, ANNOUNCE_VARIABLE: "1"} if trace is not None else dict(environment),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            **options,
        )
    except OSError:
        return None, False
    if trace is not None:
        trace.process = process
        trace.leads_session = os.name != "nt" and options.get("start_new_session") is True
    chunks: list[bytes] = []
    reader_closes = bounded_input or trace is not None
    answered = threading.Event()

    def read_answer() -> None:
        try:
            if process.stdout is not None:
                line = process.stdout.readline(LAUNCH_LINE_LIMIT) if trace is not None else b""
                while trace is not None and trace.take_line(line):
                    line = process.stdout.readline(LAUNCH_LINE_LIMIT)
                chunks.append(line + process.stdout.read())
                if trace is not None:
                    trace.output_ended = True
        except (OSError, ValueError):
            if trace is not None:
                # A launch line may be lost, so its absence proves nothing now.
                trace.starting = trace.output_ended = True
        finally:
            if reader_closes and process.stdout is not None:
                # Closing the stream from the supervisor could wait on an
                # unresolved read, or cut off the launch lines still in it.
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
        hard_deadline = deadline + ANSWER_GRACE_SECONDS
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
                hard_deadline = min(hard_deadline, time.monotonic() + ANSWER_GRACE_SECONDS)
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
                        hard_deadline = min(hard_deadline, time.monotonic() + ANSWER_GRACE_SECONDS)
                stop_event = None
            if time.monotonic() >= hard_deadline:
                break
    except OSError:
        if bounded_input and may_have_launched:
            interrupted = True
            _close_stdin(process)
            answered.wait(ANSWER_GRACE_SECONDS)
    except BaseException:
        # Do not infer containment from a missing launcher answer after the
        # request could have committed. Allow the native stop path to settle.
        _close_stdin(process)
        if bounded_input and may_have_launched and not answered.wait(ANSWER_GRACE_SECONDS):
            note_unknown_survivor()
        _reap_launcher(process, graceful_seconds=2.0, close_stdout=not reader_closes)
        raise
    got_answer = answered.is_set()
    graceful = 1.0 if got_answer else 0.0
    _reap_launcher(process, graceful_seconds=graceful, close_stdout=not reader_closes)
    reader.join(timeout=1.0)
    if not may_have_launched:
        return None, False
    if not got_answer or process.returncode != 0 or not chunks:
        return None, True
    answer = decode_answer(chunks[0])
    if answer is not None and bounded_input and (interrupted or time.monotonic() >= deadline):
        answer["timed_out"] = True
    return answer, True
