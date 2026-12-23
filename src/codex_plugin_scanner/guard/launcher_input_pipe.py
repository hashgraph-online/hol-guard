"""Deadline-aware writes for the isolated native launcher input pipe."""

from __future__ import annotations

import os
import selectors
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack

_POLL_SECONDS = 0.001
_CHUNK_BYTES = 65_536


def _windows_pipe_writer(fd: int) -> Callable[[memoryview], int]:
    # Use the Win32 byte-mode pipe's immediate-return mode on supported Python
    # 3.10/3.11 as well as on newer interpreters. Popen owns the handle.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_mode = kernel32.SetNamedPipeHandleState
    set_mode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
    set_mode.restype = wintypes.BOOL
    write_file = kernel32.WriteFile
    write_file.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    write_file.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(fd)
    mode = wintypes.DWORD(1)  # PIPE_NOWAIT; leave the default byte read mode.
    if not set_mode(handle, ctypes.byref(mode), None, None):
        raise ctypes.WinError(ctypes.get_last_error())

    def write(data: memoryview) -> int:
        payload = bytes(data)
        sent = wintypes.DWORD()
        if write_file(handle, payload, len(payload), ctypes.byref(sent), None):
            return sent.value
        raise ctypes.WinError(ctypes.get_last_error())

    return write


def open_pipe_writer(fd: int) -> Callable[[memoryview], int]:
    """Prepare a nonblocking writer; it never owns or closes the pipe."""
    if os.name == "nt":
        return _windows_pipe_writer(fd)
    os.set_blocking(fd, False)
    return lambda data: os.write(fd, data)


def write_to_pipe(
    write: Callable[[memoryview], int],
    payload: bytes,
    *,
    deadline: float,
    stop_event: threading.Event | None,
    descriptor: int | None = None,
) -> bool:
    """Write the complete message before the deadline, without a background writer."""
    with ExitStack() as cleanup:
        selector: selectors.BaseSelector | None = None
        if descriptor is not None and os.name != "nt":
            selector = cleanup.enter_context(selectors.DefaultSelector())
            selector.register(descriptor, selectors.EVENT_WRITE)
        remaining = memoryview(payload)
        while remaining:
            left = deadline - time.monotonic()
            if left <= 0 or (stop_event is not None and stop_event.is_set()):
                return False
            try:
                count = write(remaining[:_CHUNK_BYTES])
            except BlockingIOError:
                count = 0
            if count:
                remaining = remaining[count:]
                continue
            pause = min(left, _POLL_SECONDS)
            if selector is not None:
                selector.select(pause)
            elif stop_event is None:
                time.sleep(pause)
            elif stop_event.wait(pause):
                return False
        return True
