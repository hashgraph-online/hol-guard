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
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from .launcher_input_pipe import open_pipe_writer, write_to_pipe
from .native_hook_availability import offline_availability, projected_route
from .strict_json_pairs import unique_json_object

_TRANSPORT = offline_availability()["launcher"]
_TRACE = _TRANSPORT["trace"]
ANNOUNCE_VARIABLE: str = _TRACE["variable"]
LAUNCH_LINE_LIMIT: int = _TRACE["line_limit"]
LAUNCHER_ARGS: tuple[str, ...] = tuple(_TRANSPORT["argv"])
# The launcher enforces the deadline itself and needs a moment to reap and
# settle; past this the launcher is the thing that is stuck.
ANSWER_GRACE_SECONDS: float = _TRANSPORT["answer_grace_ms"] / 1000
_STOP_POLL_SECONDS: float = _TRANSPORT["poll_ms"] / 1000
_CREATE_NO_WINDOW = 0x08000000


@dataclass(eq=False, slots=True)
class LaunchTrace:
    """One launch as its client saw it; read again until its child is accounted for."""

    windows_job: bool = False
    launcher: tuple[int, int, int, int] | None = None
    # An earlier runtime writes no launch lines, so its silence proves nothing.
    announces: bool = False
    process: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    # The launcher leads a session of its own, which its child joined.
    leads_session: bool = False
    output_ended: bool = False
    starting: bool = False
    child_pid: int | None = None
    child_marker: str | None = None

    def take_line(self, line: bytes) -> bool:
        """Record ``line`` when it is a launch line; ``False`` for the answer itself."""
        if len(line) >= LAUNCH_LINE_LIMIT or not line.endswith(b"\n"):
            return False
        value = decode_answer(line)
        if value is None or value.get("launch") not in (_TRACE["starting"], _TRACE["started"]):
            return False
        self.starting = True
        if value["launch"] == _TRACE["starting"]:
            return True
        pid, marker = value.get("pid"), value.get("marker")
        if type(pid) is int and pid > 1:
            # A concurrent poll must never see the child before its marker.
            self.child_marker = marker if isinstance(marker, str) else None
            self.child_pid = pid
        return True

    def _route(self, key: str, *, survivors: bool = False) -> str | None:
        process = self.process
        return projected_route(
            _TRACE[key],
            {},
            {
                "$process": process is not None,
                "$exited": process is not None and process.poll() is not None,
                "$eof": self.output_ended,
                "$starting": self.starting,
                "$job": self.windows_job,
                "$named": self.child_pid is not None,
                "$announces": self.announces,
                "$survivors": survivors,
            },
        )

    def child_ended(self) -> bool:
        return self._route("settled") == "yes"

    def observation(self) -> dict[str, object]:
        process = self.process
        return {
            "process": process.pid if process is not None else None,
            "exited": process is not None and process.poll() is not None,
            "eof": self.output_ended,
            "leader": self.leads_session,
            "job": self.windows_job,
            "child": self.child_pid,
            "marker": self.child_marker,
        }

    def track_trace(self, survivors: bool) -> bool:
        return self._route("track", survivors=survivors) == "trace"


def held_job(kill: bool, breakaway: bool) -> bool:
    facts = {"$windows": os.name == "nt", "$kill": kill, "$breakaway": breakaway}
    return projected_route(_TRACE["job"], {}, facts) == "held"


class PopenOptions(TypedDict, total=False):
    """The process-creation options a launcher takes."""

    creationflags: int
    start_new_session: bool


def launcher_popen_options() -> PopenOptions:
    """Process-creation options of a launcher: detached from our console and session."""
    if os.name == "nt":
        return {"creationflags": _CREATE_NO_WINDOW}
    return {"start_new_session": True}


def raw_stream(text: object) -> bytes:
    """The exact bytes of a hex stream a ``raw_output`` launch carries."""
    try:
        return bytes.fromhex(text) if isinstance(text, str) else b""
    except ValueError:
        return b""


def named_survivors(answer: Mapping[str, object] | None) -> list[int]:
    named = answer.get("survivors") if answer is not None else None
    maximum = offline_availability()["quarantine"]["pid_max"]
    if isinstance(named, list) and all(type(pid) is int and 0 < pid <= maximum for pid in named):
        return named
    return []


def decode_answer(payload: bytes) -> dict[str, object] | None:
    try:
        answer = json.loads(payload, object_pairs_hook=unique_json_object)
    except (ValueError, RecursionError):
        return None
    return answer if isinstance(answer, dict) else None


def recovery_driver(deadline: float) -> Path | None:
    """Never start a capability probe while waiting for a launch to settle."""
    from .native_hook_direct import _DRIVER
    from .native_runtime import native_runtime_status
    from .native_runtime_selection import _verified_selection, verified_bundle

    status = native_runtime_status(cached_only=True, deadline_monotonic=deadline)
    selected = _verified_selection(status, str(_DRIVER["feature"])) or verified_bundle()
    return selected[0].path if selected else None


def inspect_reaped_sessions(reaped_leaders: list[int], deadline: float) -> dict[str, object] | None:
    """Read session membership without launching a capability probe through the held latch."""
    from .codex_hook_launch_runtime import native_launcher_call
    from .native_runtime_selection import verified_bundle

    if os.name == "nt" or time.monotonic() >= deadline:
        return None
    bundle = verified_bundle()
    if bundle is None:
        return None
    identity, manifest = bundle
    return native_launcher_call(
        {
            "op": "inspect_sessions",
            "reaped_leaders": reaped_leaders,
            "source_sha": manifest.source_sha,
            "package_version": manifest.package_version,
        },
        launcher=identity.path,
        deadline=deadline,
    )


def _close_stdin(process: subprocess.Popen[bytes]) -> None:
    if process.stdin is not None:
        with suppress(OSError, ValueError):
            process.stdin.close()


def _reap_launcher(process: subprocess.Popen[bytes], *, graceful_seconds: float) -> None:
    """End the launcher after its stdin closed; kill it only once it will not leave."""
    _close_stdin(process)
    try:
        _ = process.wait(timeout=graceful_seconds)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            process.kill()
        with suppress(subprocess.TimeoutExpired):
            _ = process.wait(timeout=1.0)


def exchange_launch(
    launcher: str,
    launch: Mapping[str, object],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    deadline: float,
    stop_event: threading.Event | None,
    popen_options: Callable[[], PopenOptions],
    on_interruption: Callable[[dict[str, object] | None], object],
    bounded_input: bool = False,
    trace: LaunchTrace | None = None,
) -> tuple[dict[str, object] | None, bool]:
    """Run one ``launch`` request: the answer (``None`` when none came) and whether the launcher started."""
    # EOF ends a frame. Keep the object incomplete until the last write.
    # bounded_input also enforces the caller's deadline on the reply.
    if (stop_event is not None and stop_event.is_set()) or time.monotonic() >= deadline:
        return None, False
    frame = dict(launch)
    scanner_bytes = b""
    command = frame.get("command")
    if isinstance(command, list) and len(command) == 3 and command[1:] == ["scanner-security-file", "--stdin"]:
        source = frame.get("input_text")
        if not isinstance(source, str) or not source.isascii() or not 0 < len(source) <= 32 * 1024 * 1024:
            return None, False
        # The source travels as the second, exact-length frame, not as an
        # unbounded enlargement of the general launcher control object.
        scanner_bytes = source.encode("ascii")
        frame["input_text"] = ""
        # A fresh message-authentication key binds this one local pipe frame
        # without emitting a stable digest of potentially sensitive source bytes.
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            binding_key = os.urandom(32)
            binding_nonce = os.urandom(12)
            # GMAC: empty plaintext, exact source bytes as associated data.
            # Fresh 256-bit key and nonce for every pipe.
            binding_tag = AESGCM(binding_key).encrypt(binding_nonce, b"", scanner_bytes)
        except (OSError, ValueError, ImportError):
            return None, False
        frame["scanner_input"] = {
            "bytes": len(scanner_bytes),
            "binding_key": binding_key.hex(),
            "binding_nonce": binding_nonce.hex(),
            "binding_tag": binding_tag.hex(),
        }
    prefix = (json.dumps(frame)[:-1]).encode("utf-8")
    if (stop_event is not None and stop_event.is_set()) or time.monotonic() >= deadline:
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
            if process.stdout is not None:
                # The reader owns its buffered stream. Closing
                # it from the supervisor could wait on an unresolved read.
                with suppress(OSError, ValueError):
                    process.stdout.close()
            answered.set()

    reader = threading.Thread(target=read_answer, daemon=True)
    reader.start()
    may_have_launched = False
    interrupted = False
    try:
        if process.stdin is None:
            raise OSError("hook launcher stdin is unavailable")
        hard_deadline = deadline + ANSWER_GRACE_SECONDS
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
        if not may_have_launched:
            _reap_launcher(process, graceful_seconds=0.0)
            reader.join(timeout=1.0)
            return None, False
        header_written = write_to_pipe(write, b"\n", deadline=deadline, stop_event=stop_event, descriptor=descriptor)
        payload_written = not scanner_bytes or (
            header_written
            and write_to_pipe(write, scanner_bytes, deadline=deadline, stop_event=stop_event, descriptor=descriptor)
        )
        if not header_written or not payload_written:
            interrupted = True
            _close_stdin(process)
            hard_deadline = min(hard_deadline, time.monotonic() + ANSWER_GRACE_SECONDS)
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
        if may_have_launched:
            interrupted = True
            _close_stdin(process)
            answered.wait(ANSWER_GRACE_SECONDS)
    except BaseException:
        # Do not infer containment from a missing launcher answer after the
        # request could have committed. Allow the native stop path to settle.
        _close_stdin(process)
        try:
            if may_have_launched:
                answered.wait(ANSWER_GRACE_SECONDS)
            _reap_launcher(process, graceful_seconds=2.0)
        finally:
            # EOF alone says nothing about containment. Apply the launcher's
            # quarantine disposition even when the caller cannot take a result.
            if may_have_launched:
                complete = answered.is_set() and process.returncode == 0 and bool(chunks)
                on_interruption(decode_answer(chunks[0]) if complete else None)
        raise
    got_answer = answered.is_set()
    graceful = 1.0 if got_answer else 0.0
    _reap_launcher(process, graceful_seconds=graceful)
    reader.join(timeout=1.0)
    if not may_have_launched:
        return None, False
    if not got_answer or process.returncode != 0 or not chunks:
        return None, True
    answer = decode_answer(chunks[0])
    if answer is not None and bounded_input and (interrupted or time.monotonic() >= deadline):
        answer["timed_out"] = True
    return answer, True
