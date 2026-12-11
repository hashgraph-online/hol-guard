"""Windows direct-lane ACK file I/O through verified private handles."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

# Mirrors DIRECT_LANE_ACK_MAX_BYTES, the most the resident reads.
ACK_MAX_BYTES = 1024


def write_owned_windows_ack(guard_home: Path, path: Path, ack: dict[str, int | str]) -> bytes | None:
    """Publish the ACK and return the exact bytes needed for its withdrawal."""

    from .mdm.runtime_request import runtime_offers
    from .native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE

    compare_delete = runtime_offers(PRIVATE_STATE_COMPARE_DELETE_FEATURE)
    if compare_delete:
        ack = {**ack, "windows_publication": secrets.token_hex(16)}
    body = json.dumps(ack, separators=(",", ":")).encode("ascii")
    write_windows_ack(guard_home, path, body)
    return body if compare_delete else None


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
