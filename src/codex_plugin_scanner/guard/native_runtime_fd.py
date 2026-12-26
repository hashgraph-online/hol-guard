"""Receive one descriptor from a verified POSIX runtime command."""

from __future__ import annotations

import array
import contextlib
import json
import os
import socket
import subprocess
import time
from collections.abc import Mapping

from .native_process_stop_scope import native_process_stop_requested

_OUTPUT_LIMIT = 256
_INPUT_LIMIT = 16_384


def native_runtime_fd(
    feature: str, command: str, request: Mapping[str, object], *, deadline: float
) -> tuple[int, dict[str, object]] | None:
    """Return the received descriptor, or None when this runtime lacks the command."""

    from .native_runtime import _isolated_environment_with, native_bundled_helper_status, native_runtime_status

    if native_process_stop_requested():
        raise OSError("native descriptor request was cancelled")
    status = native_runtime_status(deadline_monotonic=deadline)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or feature not in status.capabilities.features
    ):
        status = native_bundled_helper_status(deadline_monotonic=deadline)
    if native_process_stop_requested() or time.monotonic() >= deadline:
        raise OSError("native descriptor request was cancelled or expired")
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or feature not in status.capabilities.features
    ):
        return None
    payload = json.dumps(request, separators=(",", ":")).encode("utf-8")
    if len(payload) > _INPUT_LIMIT or time.monotonic() >= deadline or native_process_stop_requested():
        raise OSError("native descriptor request exceeded its bounds")
    executable = status.identity.path
    receiver, sender = socket.socketpair()
    descriptors = array.array("i")
    process = None
    try:
        with receiver, sender:
            sender_fd = sender.fileno()
            process = subprocess.Popen(
                (str(executable), command, "--stdio-socket"),
                cwd=executable.parent,
                env=_isolated_environment_with(()),
                stdin=sender_fd,
                stdout=sender_fd,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            sender.close()
            receiver.settimeout(max(0.0, deadline - time.monotonic()))
            receiver.sendall(payload)
            receiver.shutdown(socket.SHUT_WR)
            answer = _receive_descriptor(receiver, descriptors, deadline)
            while True:
                try:
                    status_code = process.wait(timeout=_poll_timeout(deadline))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if status_code or len(descriptors) != 1 or native_process_stop_requested():
                raise OSError("native descriptor command did not confirm ownership")
            return descriptors.pop(), answer
    except (ValueError, subprocess.TimeoutExpired) as error:
        raise OSError("native descriptor response was unavailable") from error
    finally:
        for descriptor in descriptors:
            with contextlib.suppress(OSError):
                os.close(descriptor)
        if process is not None and process.poll() is None:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=0.1)


def _poll_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0 or native_process_stop_requested():
        raise OSError("native descriptor request was cancelled or expired")
    return min(0.05, remaining)


def _receive_descriptor(receiver: socket.socket, descriptors: array.array[int], deadline: float) -> dict[str, object]:
    answer = bytearray()
    while len(answer) <= _OUTPUT_LIMIT and time.monotonic() < deadline:
        receiver.settimeout(_poll_timeout(deadline))
        try:
            data, control, flags, _ = receiver.recvmsg(
                _OUTPUT_LIMIT + 1 - len(answer),
                socket.CMSG_SPACE(descriptors.itemsize),
                getattr(socket, "MSG_CMSG_CLOEXEC", 0),
            )
        except TimeoutError:
            continue
        for level, kind, message in control:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                first = len(descriptors)
                descriptors.frombytes(message[: len(message) - len(message) % descriptors.itemsize])
                for index in range(first, len(descriptors)):
                    os.set_inheritable(descriptors[index], False)
        if flags & socket.MSG_CTRUNC:
            break
        if not data:
            decoded = json.loads(answer)
            if isinstance(decoded, dict):
                return decoded
            break
        answer.extend(data)
    raise OSError("native descriptor response exceeded its bounds")
