"""Windows direct-lane ACK file I/O through verified private handles."""

from __future__ import annotations

import base64
import binascii
import json
import os
import time
from collections.abc import Callable, Collection
from pathlib import Path
from typing import TYPE_CHECKING

from .windows_paths import windows_process_liveness

if TYPE_CHECKING:
    from .native_policy_snapshot_direct_lane_owner import AckTarget

# Mirrors DIRECT_LANE_ACK_MAX_BYTES, the most the resident reads.
ACK_MAX_BYTES = 1024
_ACK_OWNER_FEATURE = "native-windows-direct-lane-ack-owner-v1"
_STOPPED_ACK_PRUNE_FEATURE = "native-windows-stopped-direct-lane-ack-prune-v1"
_ACK_PREPARE_FEATURE = "native-windows-prepare-direct-lane-ack-v1"
_CONSUMER_STALE = "direct_hook_evidence_consumer_stale"
_RECLAIM_SPACING_SECONDS = 1.0
# Mirrors DIRECT_LANE_ACK_LEASE_MS, the longest lease a publisher writes.
_MAX_LEASE_MS = 45_000
# A publication on a loaded Windows machine was measured at up to 28 seconds.
_PEER_PUBLISH_SECONDS = 30.0
# Asking whether a process still runs starts a native command, so it is not asked on every poll.
_PEER_LIVENESS_SECONDS = 2.0


class WindowsAckReclaim:
    """Say when a publisher must publish again because its binding was displaced.

    A contained command authorizes itself through a publisher of its own, which
    binds its own evidence consumer and withdraws when it exits. The Windows
    resident keeps no record of the binding it displaced, so it refuses every
    later write of the daemon's ACK until the daemon publishes again. The
    refusal itself stays: a new publication binds a new evidence consumer.

    The daemon also runs two lasting publishers, one per worker process. If
    each claimed the lane back at once, they would displace each other without
    end and hooks would wait on a lane that never stays open. So the displaced
    one waits while the other serves the lane or may still be publishing, and
    claims it back when that process has exited or has been silent too long.
    """

    def __init__(self) -> None:
        self._displaced = False
        self._not_before = 0.0
        self._peer: int | None = None
        self._quiet_until = 0.0
        self._ask_peer_at = 0.0

    def note(self, error: Exception) -> None:
        """Record a refused write.

        A stale refusal means that another publisher bound the lane in the
        meantime, and its ACK may still be on the way.
        """

        if str(error) == _CONSUMER_STALE:
            self._displaced = True
            self._quiet_until = time.monotonic() + _PEER_PUBLISH_SECONDS

    def saw_peer(self, pid: int) -> None:
        """Another live publisher serves the lane now."""

        self._displaced = True
        self._peer = pid
        self._quiet_until = time.monotonic() + _PEER_PUBLISH_SECONDS

    def settled(self) -> None:
        """This publisher's own ACK is on disk again."""

        self._displaced = False
        self._quiet_until = 0.0

    @property
    def waiting(self) -> bool:
        """Whether a displaced binding has not been published again yet."""

        return self._displaced

    def held(self, now: float, publishing: Callable[[], bool]) -> bool:
        """Whether the publisher that took the lane may still open it.

        A publisher that was never seen serving the lane is known only by the
        turn it holds while it publishes. Once `publishing` says that nobody
        holds it, no ACK is on the way and waiting longer opens nothing.
        """

        if not self._displaced or now >= self._quiet_until:
            return False
        if self._peer is None and not publishing():
            self._quiet_until = 0.0
            return False
        if self._peer is not None and now >= self._ask_peer_at:
            self._ask_peer_at = now + _PEER_LIVENESS_SECONDS
            if windows_process_liveness(self._peer) is False:
                self._peer = None
                self._quiet_until = 0.0
                return False
        return True

    def due(self, now: float) -> bool:
        """Whether to publish again now, at most once per spacing interval."""

        if not self._displaced or now < self._not_before:
            return False
        self._displaced = False
        self._not_before = now + _RECLAIM_SPACING_SECONDS
        return True


def windows_lane_peer(path: Path) -> int | None:
    """The other process whose unexpired ACK is on disk, if there is one.

    This only decides when to publish again. The resident still checks the
    ACK, its owner and its binding before it answers a hook, so a wrong
    answer here leaves hooks on the slower checked route for a while.
    """

    try:
        with path.open("rb") as handle:
            body = handle.read(ACK_MAX_BYTES + 1)
        ack = json.loads(body) if len(body) <= ACK_MAX_BYTES else None
    except (OSError, ValueError, RecursionError):
        return None
    owner = ack.get("windows_owner") if isinstance(ack, dict) else None
    pid = owner.get("pid") if isinstance(owner, dict) else None
    expiry = ack.get("lease_expires_at_ms") if isinstance(ack, dict) else None
    now = time.time_ns() // 1_000_000
    if type(pid) is not int or pid <= 0 or pid == os.getpid():
        return None
    return pid if type(expiry) is int and now < expiry <= now + _MAX_LEASE_MS else None


class WindowsAckPublication:
    """Remember the ACKs that a successful or uncertain write could leave."""

    def __init__(self) -> None:
        self._written: tuple[bytes, str | None] | None = None
        self._attempted: tuple[bytes, str | None] | None = None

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
    ) -> int:
        """Return the lease expiry, or zero for a superseded ACK."""

        from .mdm.runtime_request import runtime_answer
        from .native_policy_snapshot_constants import NativePolicySnapshotError
        from .native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE

        consumer = target[2] if len(target) == 3 else None
        compare_delete = PRIVATE_STATE_COMPARE_DELETE_FEATURE in runtime_features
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
        )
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
            from .native_policy_snapshot_windows_atomic import retire_windows_evidence_ack

            retire_windows_evidence_ack(
                guard_home,
                path,
                publication,
                previous_publication,
                attempted=self._attempted,
                written=self._written,
                deadline_monotonic=deadline_monotonic,
            )
            return
        if self._attempted is None and self._written is None:
            if target is not None:
                from .native_policy_snapshot_windows_atomic import retire_legacy_windows_ack

                retire_legacy_windows_ack(guard_home, path, target, deadline_monotonic=deadline_monotonic)
            return
        try:
            if self._attempted is not None:
                unlink_windows_ack(guard_home, path, expected=self._attempted[0], deadline_monotonic=deadline_monotonic)
        finally:
            if self._written is not None:
                unlink_windows_ack(guard_home, path, expected=self._written[0], deadline_monotonic=deadline_monotonic)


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
    expected: bytes,
    resident_only: bool = False,
    deadline_monotonic: float | None = None,
) -> None:
    """Withdraw the ACK through its verified, owner-checked file handle.

    A pathname unlink could follow a directory swapped after publication;
    the runtime deletes through the held parent and verified file handles.
    """

    from .native_policy_snapshot_windows_atomic import _windows_delete_private_child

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
