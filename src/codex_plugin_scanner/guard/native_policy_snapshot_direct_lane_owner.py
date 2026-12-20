"""Keep the direct-lane ACK with the newest acknowledged publication.

More than one daemon process can hold a policy publisher for the same Guard
home, and they share one ACK file. The resident binds the newest generation
pushed to it and defers every direct hook whose ACK names another, so a
publisher that keeps renewing an older generation shuts the lane for every
harness each time its renewal lands. A publisher writes the ACK only after the
resident acknowledged its generation, so once the file names a newer one, the
older publisher stops renewing and leaves the file to the newer one.

Request and hook processes run publishers of their own beside the daemon's,
so each publisher withdraws only the ACK it wrote. While a POSIX publisher
keeps an ACK it holds a shared lock on a file named for that ACK's generation;
the kernel drops it when the process exits, which lets a new publisher tell an
ACK its writer left behind from a live one.

This only decides whether to keep a lease alive. The resident still checks the
ACK's generation and digest against its own binding before any direct use.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import time
from collections.abc import Callable
from pathlib import Path

_MAX_ACK_BYTES = 4096
AckTarget = tuple[int, str] | tuple[int, str, str]


def renewable(ack_path: Path, target: AckTarget | None) -> bool:
    """Whether the lease for `target` may be renewed.

    A missing or unreadable ACK keeps the lease renewing as before.
    """

    if target is None:
        return False
    try:
        descriptor = os.open(ack_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as handle:
            text = handle.read(_MAX_ACK_BYTES + 1)
        ack = json.loads(text) if len(text) <= _MAX_ACK_BYTES else None
    except (OSError, ValueError):
        return True
    written = ack.get("generation") if isinstance(ack, dict) else None
    if isinstance(written, bool) or not isinstance(written, int):
        return True
    if written == target[0] and isinstance(ack, dict):
        consumer = ack.get("evidence_consumer")
        if consumer is not None or len(target) == 3:
            return (written, ack.get("policy_digest"), consumer) == target
    return written <= target[0]


def names_target(ack_path: Path, target: AckTarget) -> bool:
    """Whether the ACK on disk is the one written for `target`.

    A missing or malformed file names nothing. A read failure for a consumer
    ACK leaves its ownership pending. Legacy ACKs retain their existing fallback.
    """

    try:
        descriptor = os.open(ack_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as handle:
            text = handle.read(_MAX_ACK_BYTES + 1)
    except FileNotFoundError:
        return False
    except OSError:
        if len(target) == 3:
            raise
        return True
    try:
        ack = json.loads(text) if len(text) <= _MAX_ACK_BYTES else None
    except ValueError:
        return False
    if not isinstance(ack, dict):
        return False
    generation = ack.get("generation")
    if isinstance(generation, bool) or not isinstance(generation, int):
        return False
    consumer = ack.get("evidence_consumer")
    if consumer is not None or len(target) == 3:
        return (generation, ack.get("policy_digest"), consumer) == target
    return (generation, ack.get("policy_digest")) == target


_LIVENESS_SUFFIX = ".live"
_READINESS_PREFIX = ".workspace-readiness-"
WORKSPACE_READINESS_LEASE_FEATURE = "hook-workspace-publication-lease-v1"
WINDOWS_WORKSPACE_READINESS_LEASE_FEATURE = "hook-workspace-publication-lease-windows-v1"


class WorkspaceReadinessLease:
    """The private open file owned by one exact publication attempt."""

    def __init__(self, publication: str, binding: dict[str, object], close: Callable[[], None]) -> None:
        self.publication = publication
        self.binding = binding
        self._close: Callable[[], None] | None = close
        self.confirmed = False
        self.consumer_confirmed = False

    def confirm(self, receipt: object) -> None:
        self.confirmed = receipt == self.publication

    def confirm_consumer(self, receipt: object) -> None:
        self.consumer_confirmed = receipt == self.publication

    def close(self) -> None:
        close, self._close = self._close, None
        if close is not None:
            close()


def stage_workspace_readiness(ack_path: Path) -> WorkspaceReadinessLease | None:
    """Hold a private lease while the resident considers the publication."""

    if os.name == "nt":
        from .native_policy_snapshot_windows_io import open_windows_workspace_readiness

        publication = secrets.token_hex(16)
        try:
            file_id, close = open_windows_workspace_readiness(
                ack_path.parent, _READINESS_PREFIX + publication + _LIVENESS_SUFFIX
            )
        except (OSError, RuntimeError):
            return None
        return WorkspaceReadinessLease(publication, {"publication": publication, "file_id": file_id}, close)
    if os.name != "posix":
        return None
    try:
        guard_home = ack_path.parent.parent.parent
        native = _open_native_lease(guard_home, kind="readiness")
        if native is not None:
            descriptor, binding = native
            return _native_workspace_readiness(guard_home, descriptor, binding)
    except (OSError, RuntimeError):
        pass
    return None


def _native_workspace_readiness(
    guard_home: Path, descriptor: int, binding: dict[str, object]
) -> WorkspaceReadinessLease:
    publication = binding.get("publication")
    if not isinstance(publication, str):
        os.close(descriptor)
        raise OSError("native workspace lease is missing its publication identifier")
    owner = os.getpid()

    def close() -> None:
        import fcntl

        try:
            if os.getpid() == owner:
                with contextlib.suppress(OSError):
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                with contextlib.suppress(OSError, RuntimeError):
                    _posix_ack_request(guard_home, "release_readiness", None, readiness=binding)
        finally:
            with contextlib.suppress(OSError):
                os.close(descriptor)

    return WorkspaceReadinessLease(publication, binding, close)


def hold_native_liveness(guard_home: Path, generation: int) -> int | None:
    native = _open_native_lease(guard_home, kind="generation", generation=generation)
    if native is None:
        return None
    descriptor, binding = native
    if binding.get("generation") != generation:
        os.close(descriptor)
        raise OSError("native generation lease returned a different generation")
    return descriptor


def _open_native_lease(
    guard_home: Path, *, kind: str, generation: int | None = None
) -> tuple[int, dict[str, object]] | None:
    from .native_runtime_fd import native_runtime_fd

    request: dict[str, object] = {
        "schema": "posix-hook-lease.v1",
        "guard_home": str(guard_home.resolve()),
        "kind": kind,
    }
    if generation is not None:
        request["generation"] = generation
    return native_runtime_fd("native-posix-hook-lease-v1", "posix-hook-lease", request, deadline=time.monotonic() + 2)


def retire_posix_ack_natively(
    guard_home: Path, *, target: AckTarget | None = None, deadline: float | None = None
) -> bool | None:
    """Return the native result, or None when no native request was sent."""

    answer = _posix_ack_request(guard_home, "retire", target, deadline=deadline)
    return None if answer is None else answer.get("outcome") == "ok"


def write_posix_ack_natively(
    guard_home: Path, target: AckTarget, *, renew: bool, prepare: Callable[[], None]
) -> dict[str, object] | None:
    return _posix_ack_request(guard_home, "renew" if renew else "publish", target, prepare=prepare)


def _posix_ack_request(
    guard_home: Path,
    action: str,
    target: AckTarget | None,
    *,
    prepare: Callable[[], None] | None = None,
    deadline: float | None = None,
    readiness: dict[str, object] | None = None,
) -> dict[str, object] | None:
    from .mdm.runtime_request import runtime_answer

    dispatched = False

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    payload: dict[str, object] = {
        "schema": "posix-hook-ack.v1",
        "guard_home": str(guard_home.resolve()),
        "action": action,
    }
    if target is not None:
        payload["target"] = {
            "generation": target[0],
            "policy_digest": target[1],
            "evidence_consumer": target[2] if len(target) == 3 else None,
        }
    if readiness is not None:
        payload["readiness"] = readiness

    def prepared_payload() -> dict[str, object]:
        if prepare is not None:
            prepare()
        return payload

    limit = time.monotonic() + 2
    answer = runtime_answer(
        "native-posix-hook-ack-v1",
        "posix-hook-ack",
        prepared_payload if prepare is not None else payload,
        deadline=limit if deadline is None else min(limit, deadline),
        output_limit=256,
        on_dispatch=mark_dispatched,
        allow_bundled_helper=True,
    )
    return (answer or {}) if dispatched else None
