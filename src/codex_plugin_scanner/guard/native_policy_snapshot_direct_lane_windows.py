"""Windows direct-lane ACK file I/O through verified private handles."""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import time
from collections.abc import Collection
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .native_policy_snapshot_direct_lane_owner import AckTarget

# Mirrors DIRECT_LANE_ACK_MAX_BYTES, the most the resident reads.
ACK_MAX_BYTES = 1024
_ACK_OWNER_FEATURE = "native-windows-direct-lane-ack-owner-v1"
_STOPPED_ACK_PRUNE_FEATURE = "native-windows-stopped-direct-lane-ack-prune-v1"
_ACK_PREPARE_FEATURE = "native-windows-prepare-direct-lane-ack-v1"


class WindowsAckPublication:
    """Remember the ACKs that a successful or uncertain write could leave."""

    def __init__(self) -> None:
        self._written: tuple[bytes, str | None] | None = None
        self._attempted: tuple[bytes, str | None] | None = None
        self._owner: dict[str, object] | None = None

    def write(
        self, guard_home: Path, path: Path, ack: dict[str, int | str], *, runtime_features: Collection[str]
    ) -> None:
        from .live_process_identity import current_process_identity
        from .native_policy_snapshot_constants import NativePolicySnapshotError
        from .native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE

        compare_delete = PRIVATE_STATE_COMPARE_DELETE_FEATURE in runtime_features
        record: dict[str, object] = dict(ack)
        if compare_delete:
            record["windows_publication"] = secrets.token_hex(16)
            if _ACK_OWNER_FEATURE in runtime_features:
                if self._owner is None:
                    self._owner = current_process_identity()
                if self._owner is None:
                    raise NativePolicySnapshotError("native_windows_ack_owner_unavailable")
                record["windows_owner"] = self._owner
        body = json.dumps(record, separators=(",", ":")).encode("ascii")
        consumer = ack.get("evidence_consumer")
        publication = consumer if isinstance(consumer, str) else None
        self.commit(guard_home, path, body, publication, compare_delete=compare_delete)

    def commit(
        self, guard_home: Path, path: Path, body: bytes, publication: str | None, *, compare_delete: bool
    ) -> None:
        # A rename can commit before the runtime reports a failure. Resolve
        # an uncertain write before it can be displaced by another attempt.
        if self._attempted is not None:
            previous, owner = self._attempted
            unlink_windows_ack(guard_home, path, expected=previous, resident_only=owner is not None)
            self._attempted = None
        self._attempted = (body, publication) if compare_delete else None
        if publication is not None:
            write_windows_ack(guard_home, path, body, resident_only=True)
        else:
            write_windows_ack(guard_home, path, body)
        self._written, self._attempted = self._attempted, None

    def issue_natively(
        self,
        guard_home: Path,
        path: Path,
        target: AckTarget,
        *,
        renew: bool,
        runtime_features: Collection[str],
    ) -> int | None:
        """Return the lease expiry, zero for a superseded ACK, or no offered helper."""

        from .mdm.runtime_request import runtime_answer
        from .native_policy_snapshot_constants import NativePolicySnapshotError
        from .native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE

        consumer = target[2] if len(target) == 3 else None
        compare_delete = PRIVATE_STATE_COMPARE_DELETE_FEATURE in runtime_features
        dispatched = False

        def note_dispatch() -> None:
            nonlocal dispatched
            dispatched = True

        answer = runtime_answer(
            _ACK_PREPARE_FEATURE,
            "windows-prepare-direct-lane-ack",
            {
                "guard_home": str(guard_home.absolute()),
                "generation": target[0],
                "policy_digest": target[1],
                "evidence_consumer": consumer,
                "renew": renew,
                "compare_delete": compare_delete,
                "owner_required": _ACK_OWNER_FEATURE in runtime_features,
                "publisher_pid": os.getpid(),
            },
            output_limit=2 * ACK_MAX_BYTES,
            deadline=time.monotonic() + 2,
            allow_bundled_helper=True,
            on_dispatch=note_dispatch,
        )
        if answer is None and not dispatched:
            return None
        if answer is not None and answer.get("outcome") == "superseded":
            return 0
        if answer is not None and answer.get("outcome") == "prepared":
            expiry = answer.get("lease_expires_at_ms")
            content = answer.get("content_b64")
            if type(expiry) is int and expiry > time.time_ns() // 1_000_000 and isinstance(content, str):
                try:
                    body = base64.b64decode(content, validate=True)
                except (ValueError, binascii.Error):
                    body = b""
                if 0 < len(body) <= ACK_MAX_BYTES:
                    self.commit(guard_home, path, body, consumer, compare_delete=compare_delete)
                    return expiry
        raise NativePolicySnapshotError("native_windows_ack_preparation_unavailable")

    def withdraw(
        self,
        guard_home: Path,
        path: Path,
        target: tuple[int, str] | None,
        *,
        publication: str | None = None,
        previous_publication: str | None = None,
        deadline_monotonic: float | None = None,
    ) -> None:
        if publication is not None:
            from .native_policy_snapshot_constants import NativePolicySnapshotError

            try:
                self._withdraw_evidence(guard_home, path, publication, deadline_monotonic=deadline_monotonic)
            except NativePolicySnapshotError as error:
                if previous_publication is None or str(error) != "direct_hook_evidence_consumer_stale":
                    raise
                self._withdraw_evidence(guard_home, path, previous_publication, deadline_monotonic=deadline_monotonic)
            return
        if self._attempted is None and self._written is None:
            if target is not None:
                unlink_windows_ack(guard_home, path, target=target, deadline_monotonic=deadline_monotonic)
            return
        try:
            if self._attempted is not None:
                unlink_windows_ack(guard_home, path, expected=self._attempted[0], deadline_monotonic=deadline_monotonic)
        finally:
            if self._written is not None:
                unlink_windows_ack(guard_home, path, expected=self._written[0], deadline_monotonic=deadline_monotonic)

    def _withdraw_evidence(
        self, guard_home: Path, path: Path, publication: str, *, deadline_monotonic: float | None
    ) -> None:
        from .native_policy_snapshot_constants import NativePolicySnapshotError
        from .native_policy_snapshot_windows_atomic import withdraw_windows_evidence_ack

        for entry in (self._attempted, self._written):
            if entry is None:
                continue
            expected, owner = entry
            if owner != publication:
                unlink_windows_ack(
                    guard_home, path, expected=expected, resident_only=True, deadline_monotonic=deadline_monotonic
                )
            elif withdraw_windows_evidence_ack(
                guard_home, path, publication, expected, deadline_monotonic=deadline_monotonic
            ):
                return
        if not withdraw_windows_evidence_ack(
            guard_home, path, publication, None, deadline_monotonic=deadline_monotonic
        ):
            raise NativePolicySnapshotError("native_windows_evidence_ack_not_withdrawn")


def write_windows_ack(guard_home: Path, path: Path, body: bytes, *, resident_only: bool = False) -> None:
    """Commit the ACK through the runtime's private, DACL-checked Windows writer."""

    from .native_policy_snapshot_windows_atomic import _windows_write_private_file_atomic

    _windows_write_private_file_atomic(
        directory=path.parent,
        name=path.name,
        payload=body,
        maximum_bytes=ACK_MAX_BYTES,
        private_root=guard_home,
        resident_only=resident_only,
    )


def unlink_windows_ack(
    guard_home: Path,
    path: Path,
    *,
    expected: bytes | None = None,
    target: tuple[int, str] | None = None,
    resident_only: bool = False,
    deadline_monotonic: float | None = None,
) -> None:
    """Withdraw the ACK through its verified, owner-checked file handle.

    A pathname unlink could follow a directory swapped after publication;
    the runtime deletes through the held parent and verified file handles.
    """

    from .native_policy_snapshot_direct_lane_owner import names_target
    from .native_policy_snapshot_windows_atomic import _windows_delete_private_child

    if expected is None and target is not None and not names_target(path, target):
        return
    _windows_delete_private_child(
        directory=path.parent,
        name=path.name,
        private_root=guard_home,
        expected=expected,
        resident_only=resident_only,
        deadline_monotonic=deadline_monotonic,
    )


def prune_windows_ack(guard_home: Path, path: Path) -> None:
    """Ask the runtime to withdraw an ACK whose publisher has exited."""

    from .native_policy_snapshot_windows_atomic import _private_state
    from .native_runtime import native_runtime_status

    status = native_runtime_status()
    if (
        not status.available
        or not status.compatible
        or status.capabilities is None
        or _ACK_OWNER_FEATURE not in status.capabilities.features
    ):
        # An older peer's live lease can expire or be renewed by its owner.
        return
    _private_state(
        "prune_direct_lane_ack",
        "deleted",
        directory=path.parent,
        name=path.name,
        private_root=guard_home,
        feature=_ACK_OWNER_FEATURE,
    )


def prune_stopped_windows_ack(guard_home: Path) -> None:
    """Let the standalone runtime wait for and prune the stopped worker's ACK."""

    from .mdm.runtime_request import runtime_answer
    from .native_policy_snapshot_constants import NATIVE_RUNTIME_STATE_DIRECTORY
    from .native_policy_snapshot_direct_lane import DIRECT_LANE_ACK_DIRECTORY, DIRECT_LANE_ACK_FILE_NAME
    from .native_policy_snapshot_windows_atomic import (
        _PRIVATE_STATE_ANSWER_OVERHEAD,
        _PRIVATE_STATE_COMMAND,
        _PRIVATE_STATE_SCHEMA,
        _PRIVATE_STATE_TIMEOUT_SECONDS,
    )

    guard_home = guard_home.absolute()
    directory = guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / DIRECT_LANE_ACK_DIRECTORY
    # The retiring worker can still need the resident to withdraw its ACK.
    runtime_answer(
        _STOPPED_ACK_PRUNE_FEATURE,
        _PRIVATE_STATE_COMMAND,
        {
            "schema": _PRIVATE_STATE_SCHEMA,
            "op": "prune_stopped_direct_lane_ack",
            "directory": str(directory),
            "name": DIRECT_LANE_ACK_FILE_NAME,
            "private_root": str(guard_home),
        },
        output_limit=_PRIVATE_STATE_ANSWER_OVERHEAD,
        deadline=time.monotonic() + _PRIVATE_STATE_TIMEOUT_SECONDS,
    )
