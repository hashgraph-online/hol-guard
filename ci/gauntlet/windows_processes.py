"""The Windows half of ``processes``: the process table, command lines, and hold, resume and end.

Only processes this account may open are touched. A handle is closed as soon as its one call is done.
"""

from __future__ import annotations

import ctypes
import re
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from functools import lru_cache
from typing import Any

_TERMINATE = 0x0001
_SUSPEND_RESUME = 0x0800
_QUERY_LIMITED = 0x1000
_SYNCHRONIZE = 0x00100000
_SNAPSHOT_PROCESSES = 0x2
_STILL_RUNNING = 0x102
_COMMAND_LINE = 60
_LENGTH_MISMATCH = 0xC0000004
_LONGEST = 1 << 17
# A process keeps the command line it began with, so each is read once.
_lines: dict[tuple[int, int], str] = {}


class _Entry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("usage", wintypes.DWORD),
        ("pid", wintypes.DWORD),
        ("heap", ctypes.c_size_t),
        ("module", wintypes.DWORD),
        ("threads", wintypes.DWORD),
        ("parent", wintypes.DWORD),
        ("priority", wintypes.LONG),
        ("flags", wintypes.DWORD),
        ("name", wintypes.WCHAR * 260),
    ]


class _Text(ctypes.Structure):
    _fields_ = [("length", wintypes.USHORT), ("room", wintypes.USHORT), ("buffer", ctypes.c_void_p)]


@lru_cache(maxsize=1)
def _libraries() -> tuple[Any, Any]:
    kernel, native = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Entry)]
    native.NtSuspendProcess.argtypes = native.NtResumeProcess.argtypes = [wintypes.HANDLE]
    native.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    native.NtQueryInformationProcess.restype = ctypes.c_ulong
    return kernel, native


@contextmanager
def _opened(pid: int, access: int) -> Iterator[tuple[Any, Any, Any]]:
    """The two libraries and a handle to the process, or ``None`` for one that is gone or not ours."""
    kernel, native = _libraries()
    handle = kernel.OpenProcess(access, False, pid)
    try:
        yield kernel, native, handle
    finally:
        if handle:
            kernel.CloseHandle(handle)


def hold(pid: int) -> None:
    """Stop every thread of the process where it stands."""
    with _opened(pid, _SUSPEND_RESUME) as (_, native, handle):
        if handle:
            native.NtSuspendProcess(handle)


def go_on(pid: int) -> None:
    """Undo one ``hold``."""
    with _opened(pid, _SUSPEND_RESUME) as (_, native, handle):
        if handle:
            native.NtResumeProcess(handle)


def end(pid: int) -> None:
    """End the process at once, held or not."""
    with _opened(pid, _TERMINATE) as (kernel, _, handle):
        if handle:
            kernel.TerminateProcess(handle, 137)


def exists(pid: int) -> bool:
    """Whether the process still runs. An ended one can stay listed while somebody holds a handle to it."""
    with _opened(pid, _SYNCHRONIZE) as (kernel, _, handle):
        return bool(handle) and kernel.WaitForSingleObject(handle, 0) == _STILL_RUNNING


def table() -> dict[int, int]:
    """Every process and its parent, from one snapshot."""
    kernel, _ = _libraries()
    snapshot = kernel.CreateToolhelp32Snapshot(_SNAPSHOT_PROCESSES, 0)
    if snapshot in (None, wintypes.HANDLE(-1).value):
        raise OSError("the process table could not be read")
    try:
        entry = _Entry(size=ctypes.sizeof(_Entry))
        found: dict[int, int] = {}
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            found[int(entry.pid)] = int(entry.parent)
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
        return found
    finally:
        kernel.CloseHandle(snapshot)


def _command_line(pid: int) -> str:
    with _opened(pid, _QUERY_LIMITED) as (_, native, handle):
        needed = wintypes.ULONG(4096)
        while handle and needed.value <= _LONGEST:
            room = ctypes.create_string_buffer(needed.value)
            status = native.NtQueryInformationProcess(handle, _COMMAND_LINE, room, needed.value, ctypes.byref(needed))
            if status == _LENGTH_MISMATCH and needed.value > len(room):
                continue
            if status:
                return ""
            text = _Text.from_buffer(room)
            return ctypes.wstring_at(text.buffer, text.length // 2) if text.buffer else ""
    return ""


def naming(pattern: str, folder: str, after: str) -> set[int] | None:
    """The running processes whose command line names ``folder`` after ``pattern``, however it is spelled."""
    try:
        listed = table()
    except OSError:
        return None
    for gone in _lines.keys() - listed.items():
        del _lines[gone]
    for item in listed.items() - _lines.keys():
        _lines[item] = _command_line(item[0])
    # Here a path with a space in it stands in quotes, and one at the end has nothing after it.
    expression = re.compile(f'{pattern}"?{re.escape(plain(folder))}(?:[{after}"]|$)', re.IGNORECASE)
    return {pid for pid, parent in listed.items() if expression.search(plain(_lines[pid, parent])) and exists(pid)}


def plain(text: str) -> str:
    """One spelling for a path in a command line: any run of either slash is one forward slash."""
    return re.sub(r"[\\/]+", "/", text)
