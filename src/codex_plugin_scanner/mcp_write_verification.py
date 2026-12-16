"""Opt-in write_file contract check for trusted local MCP test servers."""

from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import stat
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from mcp import ClientSession

WriteOutcome = Literal["verified", "false-success", "tool-error", "unavailable", "observed-no-op", "unexpected-write"]
_FILE = "probe.txt"
_TIMEOUT_SECONDS = 5.0


def _acknowledgement(result: object) -> Literal["tool-error", "unavailable"] | None:
    from mcp.types import CallToolResult

    if not isinstance(result, CallToolResult) or type(result.isError) is not bool:
        return "unavailable"
    return "tool-error" if result.isError else None


def _read_back(directory: int, expected: bytes) -> WriteOutcome:
    try:
        entry = os.stat(_FILE, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return "false-success"
    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
        return "unavailable"
    fd = os.open(_FILE, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        opened = os.fstat(fd)
        if not os.path.samestat(entry, opened) or opened.st_nlink != 1:
            return "unavailable"
        if opened.st_size != len(expected):
            return "false-success"
        data = os.read(fd, len(expected) + 1)
        if len(data) != len(expected):
            return "unavailable"
        return "verified" if data == expected else "false-success"
    finally:
        os.close(fd)


def _unchanged(directory: int, before: os.stat_result) -> bool:
    with os.scandir(directory) as entries:
        if next(entries, None) is not None:
            return False
    after = os.fstat(directory)
    return (before.st_ctime_ns, before.st_mtime_ns) == (after.st_ctime_ns, after.st_mtime_ns)


async def verify_disposable_write(
    open_local_session: Callable[[Path], AbstractAsyncContextManager[ClientSession]],
    *,
    allow_disposable_write: bool = False,
    dry_run: bool = False,
) -> WriteOutcome:
    """Call write_file once in a private test root and verify the bytes after shutdown.

    Supply a trusted fixture that starts and stops an initialized local session,
    confines the server to the supplied root and bounds its own startup and teardown.
    This check does not sandbox a server or grant a runtime permission.
    """
    if allow_disposable_write is not True:
        raise ValueError("Explicit permission for a disposable write is required")
    if type(dry_run) is not bool:
        raise ValueError("dry_run must be a boolean")
    if os.name != "posix" or not shutil.rmtree.avoids_symlink_attacks:
        return "unavailable"

    try:
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                challenge = secrets.token_hex(32)
                acknowledged = False
                changed = False
                failure = None
                before = None
                async with open_local_session(root) as session:
                    before = os.fstat(directory)
                    if not os.path.samestat(before, root.lstat()):
                        return "unavailable"
                    with os.scandir(directory) as entries:
                        if next(entries, None) is not None:
                            return "unavailable"
                    arguments: dict[str, object] = {"path": str(root / _FILE), "content": challenge}
                    if dry_run:
                        arguments["dry_run"] = True
                    result = await asyncio.wait_for(
                        session.call_tool("write_file", arguments),
                        timeout=_TIMEOUT_SECONDS,
                    )
                    failure = _acknowledgement(result)
                    changed = dry_run and not _unchanged(directory, before)
                    acknowledged = True
                if not acknowledged or before is None or not os.path.samestat(before, root.lstat()):
                    return "unavailable"
                if dry_run and (changed or not _unchanged(directory, before)):
                    return "unexpected-write"
                if failure:
                    return failure
                if dry_run:
                    return "observed-no-op"
                return _read_back(directory, challenge.encode("ascii"))
            finally:
                os.close(directory)
    except Exception:
        # Transport, teardown and filesystem errors can include private data.
        return "unavailable"
