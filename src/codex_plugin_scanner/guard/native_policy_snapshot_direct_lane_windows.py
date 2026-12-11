"""Windows direct-lane ACK file I/O through verified private handles."""

from __future__ import annotations

import json
import secrets
from collections.abc import Collection
from pathlib import Path

# Mirrors DIRECT_LANE_ACK_MAX_BYTES, the most the resident reads.
ACK_MAX_BYTES = 1024


class WindowsAckPublication:
    """Remember the ACKs that a successful or uncertain write could leave."""

    def __init__(self) -> None:
        self._written: bytes | None = None
        self._attempted: bytes | None = None

    def write(
        self, guard_home: Path, path: Path, ack: dict[str, int | str], *, runtime_features: Collection[str]
    ) -> None:
        from .native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE

        # A rename can commit before the runtime reports a failure. Resolve
        # an uncertain write before it can be displaced by another attempt.
        if self._attempted is not None:
            unlink_windows_ack(guard_home, path, expected=self._attempted)
            self._attempted = None
        compare_delete = PRIVATE_STATE_COMPARE_DELETE_FEATURE in runtime_features
        if compare_delete:
            ack = {**ack, "windows_publication": secrets.token_hex(16)}
        body = json.dumps(ack, separators=(",", ":")).encode("ascii")
        self._attempted = body if compare_delete else None
        write_windows_ack(guard_home, path, body)
        self._written, self._attempted = self._attempted, None

    def withdraw(self, guard_home: Path, path: Path, target: tuple[int, str] | None) -> None:
        if self._attempted is None and self._written is None:
            if target is not None:
                unlink_windows_ack(guard_home, path, target=target)
            return
        try:
            if self._attempted is not None:
                unlink_windows_ack(guard_home, path, expected=self._attempted)
        finally:
            if self._written is not None:
                unlink_windows_ack(guard_home, path, expected=self._written)


def write_windows_ack(guard_home: Path, path: Path, body: bytes) -> None:
    """Commit the ACK through the runtime's private, DACL-checked Windows writer."""

    from .native_policy_snapshot_windows_atomic import _windows_write_private_file_atomic

    _windows_write_private_file_atomic(
        directory=path.parent,
        name=path.name,
        payload=body,
        maximum_bytes=ACK_MAX_BYTES,
        private_root=guard_home,
    )


def unlink_windows_ack(
    guard_home: Path, path: Path, *, expected: bytes | None = None, target: tuple[int, str] | None = None
) -> None:
    """Withdraw the ACK through its verified, owner-checked file handle.

    A pathname unlink could follow a directory swapped after publication;
    the runtime deletes through the held parent and verified file handles.
    """

    from .native_policy_snapshot_direct_lane_owner import names_target
    from .native_policy_snapshot_windows_atomic import _windows_delete_private_child

    if expected is None and target is not None and not names_target(path, target):
        return
    _windows_delete_private_child(directory=path.parent, name=path.name, private_root=guard_home, expected=expected)
