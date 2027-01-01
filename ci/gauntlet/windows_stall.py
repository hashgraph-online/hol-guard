"""Make every reader of one file wait, on Windows, where a folder cannot hold a named pipe.

A batch opportunistic lock tells its holder when somebody else opens the file, and Windows keeps
that opener waiting until the holder answers or closes the file. This holder never answers, so a
reader waits for as long as the file is held, as it does on a pipe nobody writes to.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from pathlib import Path

_FSCTL_REQUEST_BATCH_OPLOCK = 0x00090008
_GENERIC_READ = 0x80000000
_SHARE_ALL = 0x1 | 0x2 | 0x4
_OPEN_EXISTING = 3
_FILE_FLAG_OVERLAPPED = 0x40000000
_ERROR_IO_PENDING = 997


class _Overlapped(ctypes.Structure):
    _fields_ = (
        ("internal", ctypes.c_size_t),
        ("internal_high", ctypes.c_size_t),
        ("offset", wintypes.DWORD),
        ("offset_high", wintypes.DWORD),
        ("event", wintypes.HANDLE),
    )


class StalledFile:
    """Holds one file so that whoever opens it waits, until ``release``."""

    def __init__(self, path: Path) -> None:
        if os.name != "nt":
            raise RuntimeError("only Windows has this lock")
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel.CreateFileW.restype = wintypes.HANDLE
        self._kernel.CreateFileW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        )
        self._kernel.CreateEventW.restype = wintypes.HANDLE
        self._kernel.CreateEventW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
        self._kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        self._kernel.DeviceIoControl.argtypes = (
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPVOID,
            ctypes.POINTER(_Overlapped),
        )
        self._file: int | None = self._kernel.CreateFileW(
            str(path), _GENERIC_READ, _SHARE_ALL, None, _OPEN_EXISTING, _FILE_FLAG_OVERLAPPED, None
        )
        if self._file in (None, ctypes.c_void_p(-1).value):
            self._file = None
            raise ctypes.WinError(ctypes.get_last_error())
        # The system writes to this while the lock is held, so it lives as long as the file does.
        self._request = _Overlapped(event=self._kernel.CreateEventW(None, True, False, None))
        granted = self._kernel.DeviceIoControl(
            self._file, _FSCTL_REQUEST_BATCH_OPLOCK, None, 0, None, 0, None, ctypes.byref(self._request)
        )
        error = ctypes.get_last_error()
        # A request that is still pending is a lock that is held.
        if granted or error != _ERROR_IO_PENDING:
            self.release()
            raise ctypes.WinError(error)

    def release(self) -> None:
        """Let every waiting reader go on."""
        if self._file is None:
            return
        self._kernel.CloseHandle(self._file)
        self._file = None
        # Closing the file ends the pending request; wait for that before its memory can go.
        self._kernel.WaitForSingleObject(wintypes.HANDLE(self._request.event), 5000)
        self._kernel.CloseHandle(self._request.event)
