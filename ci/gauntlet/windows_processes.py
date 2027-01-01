"""The Windows half of ``processes``: the process table, command lines, and hold, resume and end.

Only processes this account may open are touched. A handle is closed as soon as its one call is done.
"""

from __future__ import annotations

import ctypes
import re
import threading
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
_SNAPSHOT_THREADS = 0x4
_QUERY_THREAD = 0x40
_HOLD_COUNT = 35
_STILL_RUNNING = 0x102
_COMMAND_LINE = 60
_LENGTH_MISMATCH = 0xC0000004
_LONGEST = 1 << 17
# A process keeps the command line it began with, so each is read once.
_lines: dict[tuple[int, int, int], str] = {}
# Two watchers of one case look at the same time.
_lines_lock = threading.Lock()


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


class _Thread(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("usage", wintypes.DWORD),
        ("thread", wintypes.DWORD),
        ("pid", wintypes.DWORD),
        ("priority", wintypes.LONG),
        ("change", wintypes.LONG),
        ("flags", wintypes.DWORD),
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
    kernel.Thread32First.argtypes = kernel.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Thread)]
    kernel.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenThread.restype = wintypes.HANDLE
    native.NtQueryInformationThread.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_void_p,
    ]
    native.NtQueryInformationThread.restype = ctypes.c_ulong
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4]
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


@contextmanager
def _snapshot(kind: int) -> Iterator[Any]:
    kernel, _ = _libraries()
    snapshot = kernel.CreateToolhelp32Snapshot(kind, 0)
    if snapshot in (None, wintypes.HANDLE(-1).value):
        raise OSError("the process table could not be read")
    try:
        yield snapshot
    finally:
        kernel.CloseHandle(snapshot)


def table() -> dict[int, int]:
    """Every process and its parent, from one snapshot."""
    kernel, _ = _libraries()
    with _snapshot(_SNAPSHOT_PROCESSES) as snapshot:
        entry = _Entry(size=ctypes.sizeof(_Entry))
        found: dict[int, int] = {}
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            found[int(entry.pid)] = int(entry.parent)
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
        return found


def going(pids: set[int]) -> set[int] | None:
    """Those of these processes with a thread that may run, or ``None`` when the threads could not be listed.

    A thread whose hold count cannot be read counts as one that may run.
    """
    kernel, _ = _libraries()
    found: set[int] = set()
    try:
        with _snapshot(_SNAPSHOT_THREADS) as snapshot:
            entry = _Thread(size=ctypes.sizeof(_Thread))
            more = kernel.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.pid in pids and entry.pid not in found and not _held(entry.thread):
                    found.add(int(entry.pid))
                more = kernel.Thread32Next(snapshot, ctypes.byref(entry))
    except OSError:
        return None
    return {pid for pid in found if exists(pid)}


def _held(thread: int) -> bool:
    kernel, native = _libraries()
    handle = kernel.OpenThread(_QUERY_THREAD, False, thread)
    if not handle:
        return False
    try:
        count = wintypes.ULONG(0)
        status = native.NtQueryInformationThread(handle, _HOLD_COUNT, ctypes.byref(count), 4, None)
        return not status and count.value > 0
    finally:
        kernel.CloseHandle(handle)


def _started(pid: int) -> int:
    """When the process started, or 0 when that cannot be read. A number is given out again; this is not."""
    with _opened(pid, _QUERY_LIMITED) as (kernel, _, handle):
        times = [wintypes.FILETIME() for _ in range(4)]
        if not handle or not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
            return 0
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime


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
    keys = {pid: (pid, parent, _started(pid)) for pid, parent in listed.items()}
    with _lines_lock:
        for gone in _lines.keys() - set(keys.values()):
            del _lines[gone]
        lines: dict[int, str] = {}
        for pid, key in keys.items():
            line = _lines.get(key)
            if line is None:
                line = _command_line(pid)
                # Without a start time the next process under this number would look the same.
                if key[2]:
                    _lines[key] = line
            lines[pid] = line
    # Here a path with a space in it stands in quotes, and one at the end has nothing after it.
    expression = re.compile(f'{pattern}"?{re.escape(plain(folder))}(?:[{after}"]|$)', re.IGNORECASE)
    return {pid for pid, line in lines.items() if expression.search(plain(line)) and exists(pid)}


def plain(text: str) -> str:
    """One spelling for a path in a command line: any run of either slash is one forward slash."""
    return re.sub(r"[\\/]+", "/", text)
