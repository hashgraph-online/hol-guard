"""Set a source file's date through an open handle, so a replaced path cannot receive it."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def descriptor_walk_supported() -> bool:
    return os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


def dating_supported() -> bool:
    return sys.platform == "win32" or (descriptor_walk_supported() and os.utime in os.supports_fd)


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _READ_ATTRIBUTES, _WRITE_ATTRIBUTES = 0x80, 0x100
    _SHARE_ALL = 0x7
    _OPEN_EXISTING = 3
    # Open directories too, and a link itself instead of what it points at.
    _BACKUP_SEMANTICS, _OPEN_REPARSE_POINT = 0x02000000, 0x00200000
    _TICKS = 10_000_000
    _SECONDS_FROM_1601_TO_1970 = 11_644_473_600

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_file = _kernel32.CreateFileW
    _create_file.argtypes = [wintypes.LPCWSTR, *[wintypes.DWORD] * 2, wintypes.LPVOID, *[wintypes.DWORD] * 2]
    _create_file.argtypes += [wintypes.HANDLE]
    _create_file.restype = wintypes.HANDLE
    _set_file_time = _kernel32.SetFileTime
    _set_file_time.argtypes = [wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 3]
    _set_file_time.restype = wintypes.BOOL
    _close_handle = _kernel32.CloseHandle
    _close_handle.argtypes = [wintypes.HANDLE]

    def open_for_date(path: Path) -> int:
        """Open one file or directory with only the right to read and change its attributes."""
        access = _READ_ATTRIBUTES | _WRITE_ATTRIBUTES
        flags = _BACKUP_SEMANTICS | _OPEN_REPARSE_POINT
        handle = _create_file(str(path), access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY)
        except BaseException:
            _close_handle(handle)
            raise

    def set_date(fd: int, date: float) -> None:
        ticks = round((date + _SECONDS_FROM_1601_TO_1970) * _TICKS)
        stamp = wintypes.FILETIME(ticks & 0xFFFFFFFF, ticks >> 32)
        if not _set_file_time(msvcrt.get_osfhandle(fd), None, ctypes.byref(stamp), ctypes.byref(stamp)):
            raise ctypes.WinError(ctypes.get_last_error())

else:

    def open_for_date(path: Path) -> int:
        raise OSError("dating a source needs its directories opened first")

    def set_date(fd: int, date: float) -> None:
        os.utime(fd, (date, date))
