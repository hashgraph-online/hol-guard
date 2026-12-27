"""Bounded proof helpers for recovering an unusable Guard SQLite store."""

from __future__ import annotations

import logging
import os
import sqlite3
import time
from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack, closing, suppress
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Literal

from .sqlite_deadline_connection import connect_sqlite_with_deadline
from .sqlite_errors import sqlite_error_is_io
from .sqlite_tuning import (
    sqlite_connect_timeout_seconds,
    sqlite_operation_deadline,
    sqlite_operation_deadline_monotonic,
)

if TYPE_CHECKING:
    from .store_connection_schema import GuardStore

_LOGGER = logging.getLogger(__name__)
_FATAL_STORE_CODES = frozenset({"native_guard_store_sqlite_corrupt", "native_guard_store_sqlite_io"})

SQLiteStoreProbe = Literal["fatal", "healthy", "io", "unknown"]
_PROBE_FEATURE = "native-sqlite-store-probe-v1"
_RECOVERY_FEATURE = "native-sqlite-store-recovery-v1"
_RECOVERY_SCHEMA_FEATURE = "native-sqlite-store-recovery-schema-v1"
_EVIDENCE_RECOVERY_FEATURE = "native-sqlite-evidence-recovery-v1"
_EVIDENCE_RECOVERY_SCRATCH_FEATURE = "native-sqlite-evidence-recovery-scratch-v1"
_PROBE_TIMEOUT_SECONDS = 10.0
_PROBE_STATES: dict[object, SQLiteStoreProbe] = {state: state for state in ("fatal", "healthy", "io", "unknown")}


@dataclass(frozen=True, slots=True)
class SQLiteStoreProbeDetail:
    """Proof states observed while revalidating a failed store."""

    proven_unusable: bool
    first_state: SQLiteStoreProbe | None
    second_state: SQLiteStoreProbe | None
    guard_home_accepts_write: bool | None
    identity_stable: bool


_UNPROVEN = SQLiteStoreProbeDetail(
    proven_unusable=False,
    first_state=None,
    second_state=None,
    guard_home_accepts_write=None,
    identity_stable=True,
)


def sqlite_store_probe_detail(
    *,
    path: Path,
    guard_home: Path,
    error: BaseException,
    fatal_error: bool,
) -> SQLiteStoreProbeDetail:
    """Revalidate the current path before permitting destructive recovery.

    ``sqlite_store_probe.rs`` proves the store unusable only after two stable
    corrupt probes around a successful write to the Guard home. Without its
    answer nothing is proven, so the store stays in place.
    """

    if not fatal_error and not sqlite_error_is_io(error):
        return _UNPROVEN
    answer = _probe_answer({"op": "detail", "path": str(path.absolute()), "guard_home": str(guard_home.absolute())})
    if answer is None:
        # A helper stopped at its deadline never removed its write probe.
        for leftover in guard_home.glob("storage-probe-*.db*"):
            with suppress(OSError):
                leftover.unlink()
        return _UNPROVEN
    accepts_write = answer.get("guard_home_accepts_write")
    return SQLiteStoreProbeDetail(
        proven_unusable=answer.get("proven_unusable") is True,
        first_state=_PROBE_STATES.get(answer.get("first_state")),
        second_state=_PROBE_STATES.get(answer.get("second_state")),
        guard_home_accepts_write=accepts_write if isinstance(accepts_write, bool) else None,
        identity_stable=answer.get("identity_stable") is not False,
    )


def restore_readable_sqlite_store(*, destination: Path, quarantined: Path) -> bool:
    """Move a quarantined store back when it still opens and passes integrity.

    The native helper moves the store last. When its answer is lost, a store
    already back in place is restored, and sidecars it moved ahead of a store
    still in quarantine go back beside it.
    """

    answer = _probe_answer(
        {"op": "restore", "path": str(destination.absolute()), "quarantined": str(quarantined.absolute())}
    )
    if answer is not None:
        return answer.get("restored") is True
    if destination.is_file() and not destination.is_symlink() and not os.path.lexists(quarantined):
        return True
    for suffix in ("-wal", "-shm"):
        moved, source = Path(f"{destination}{suffix}"), Path(f"{quarantined}{suffix}")
        if moved.is_file() and not moved.is_symlink() and not os.path.lexists(source):
            with suppress(OSError):
                moved.rename(source)
    return False


def resume_interrupted_sqlite_recovery(guard_home: Path) -> dict[str, object] | None:
    """Let the native owner finish or roll back an interrupted store move."""
    home = guard_home.absolute()
    return _probe_answer({"op": "resume_recovery", "path": str(home / "guard.db"), "guard_home": str(home)})


def recover_sqlite_store_natively(
    guard_home: Path,
    quarantine_id: str,
    facts: dict[str, object],
    expected_stamp: tuple[int, int, int, int],
    stage_replacement: Callable[[], AbstractContextManager[Path]],
) -> tuple[bool, dict[str, object] | None]:
    """Dispatch the recovery transaction when the selected runtime owns it."""
    from .mdm.runtime_request import RequestWithFeatures, runtime_answer

    home = guard_home.absolute()
    selected = False
    deadline = time.monotonic() + _SALVAGE_TIMEOUT_SECONDS
    operation_deadline = sqlite_operation_deadline_monotonic()
    if operation_deadline is not None:
        deadline = min(deadline, operation_deadline)
    with ExitStack() as stack:

        def build(features: tuple[str, ...]) -> dict[str, object] | None:
            nonlocal selected
            if _RECOVERY_FEATURE not in features:
                return None
            selected = True
            if _RECOVERY_SCHEMA_FEATURE in features:
                # The caller owns this scratch directory even if the helper is killed.
                directory = stack.enter_context(TemporaryDirectory(prefix="sqlite-recovery-", dir=home))
                staged = Path(directory) / "guard.db"
                operation = "quarantine_fresh"
            else:
                staged = stack.enter_context(stage_replacement())
                operation = "quarantine"
            wait = min(sqlite_connect_timeout_seconds(), deadline - time.monotonic())
            if wait <= 0:
                return None
            return {
                "schema": "sqlite-store-probe.v1",
                "path": str(home / "guard.db"),
                "guard_home": str(home),
                "quarantine_id": quarantine_id,
                "recovery_facts": facts,
                "expected_stamp": expected_stamp,
                "wait_seconds": wait,
                "op": operation,
                "staged": str(staged.absolute()),
            }

        answer = runtime_answer(
            _PROBE_FEATURE, "sqlite-store-probe", RequestWithFeatures(build), output_limit=4096, deadline=deadline
        )
    return selected, answer


def apply_sqlite_evidence_recovery(
    store: GuardStore, guard_home: Path, code: str, store_key: str | None, *, accept_healthy: bool | None = None
) -> bool:
    """Apply an evidence recovery reply, with compatibility for older runtimes."""
    if code in _FATAL_STORE_CODES:
        from .native_guard_store import _raise_for_code

        try:
            selected, answer = recover_sqlite_evidence_notice(
                guard_home, code, store_key, accept_healthy=accept_healthy is not False
            )
            if selected:
                if answer is None:
                    from .review_event_wake import review_event_wake_signal

                    # The helper may have committed before losing its reply.
                    # Wake the outbox reader to check durable state, but keep
                    # the writer notice unacknowledged without recovery proof.
                    review_event_wake_signal(store.path).notify()
                    return False
                return store._apply_native_sqlite_recovery(answer, accept_healthy=accept_healthy is not False)
            try:
                _raise_for_code(code, None)
            except sqlite3.DatabaseError as error:
                return store._recover_fatal_sqlite_store(error, accept_healthy=accept_healthy is not False)
        except Exception:
            _LOGGER.exception("Guard store recovery failed for %s.", code)
            return False
    return accept_healthy is None


def recover_sqlite_evidence_notice(
    guard_home: Path, code: str, store_key: str | None, *, accept_healthy: bool
) -> tuple[bool, dict[str, object] | None]:
    """Hand a writer notice to the native storage transaction."""
    from .mdm.runtime_request import RequestWithFeatures, runtime_answer
    from .sqlite_connection_cache import close_idle_store_connections
    from .store_storage_gate import StorageQuarantinePendingError, hold_storage_gate

    home = guard_home.absolute()
    path = home / "guard.db"
    selected = False
    pending_journal = False
    deadline = time.monotonic() + _SALVAGE_TIMEOUT_SECONDS
    operation_deadline = sqlite_operation_deadline_monotonic()
    if operation_deadline is not None:
        deadline = min(deadline, operation_deadline)

    with ExitStack() as stack:

        def build(features: tuple[str, ...]) -> dict[str, object] | None:
            nonlocal selected, pending_journal
            if _EVIDENCE_RECOVERY_FEATURE not in features:
                return None
            selected = True
            native_staging = _EVIDENCE_RECOVERY_SCRATCH_FEATURE in features
            staged = None
            with sqlite_operation_deadline(deadline):
                if sqlite_connect_timeout_seconds() <= 0:
                    return None
                try:
                    with hold_storage_gate(home, exclusive=False):
                        close_idle_store_connections(path)
                except StorageQuarantinePendingError:
                    # An existing journal can resume without spare space for a new stage.
                    pending_journal = not native_staging
                    close_idle_store_connections(path)
                if not pending_journal:
                    # The caller cleans up the scratch directory even if it kills the helper.
                    with suppress(OSError):
                        directory = stack.enter_context(TemporaryDirectory(prefix="sqlite-recovery-", dir=home))
                        staged = directory if native_staging else str(Path(directory) / "guard.db")
                wait = sqlite_connect_timeout_seconds()
            if wait <= 0:
                return None
            return {
                "schema": "sqlite-store-probe.v1",
                "op": "recover_evidence_with_scratch" if native_staging else "recover_evidence",
                "path": str(path),
                "guard_home": str(home),
                "staged": staged,
                "wait_seconds": wait,
                "evidence_recovery": {"code": code, "store_key": store_key, "accept_healthy": accept_healthy},
            }

        def send() -> dict[str, object] | None:
            return runtime_answer(
                _PROBE_FEATURE, "sqlite-store-probe", RequestWithFeatures(build), output_limit=4096, deadline=deadline
            )

        answer = send()
        if pending_journal and answer is not None and answer.get("status") == "staging_required":
            # Rollback left the proved store in place. Bind one retry to it and
            # keep the original deadline for both commands.
            retry_key = answer.get("store_key")
            if isinstance(retry_key, str) and retry_key and time.monotonic() < deadline:
                store_key = retry_key
                pending_journal = False
                answer = send()
    return selected, answer


def _probe_answer(request: dict[str, object]) -> dict[str, object] | None:
    wait = sqlite_connect_timeout_seconds()
    if wait <= 0:
        raise TimeoutError("Guard storage operation deadline expired.")
    from .mdm.runtime_request import runtime_answer

    deadline = time.monotonic() + _PROBE_TIMEOUT_SECONDS
    operation_deadline = sqlite_operation_deadline_monotonic()
    return runtime_answer(
        _PROBE_FEATURE,
        "sqlite-store-probe",
        {"schema": "sqlite-store-probe.v1", **request, "wait_seconds": wait},
        output_limit=4096,
        deadline=deadline if operation_deadline is None else min(deadline, operation_deadline),
    )


_SALVAGE_TIMEOUT_SECONDS = 15.0


def salvage_quarantined_state(*, source: Path, destination: Path) -> tuple[bool, bool]:
    """Carry Cloud Review and custom-extension state into the new store.

    ``sqlite_store_salvage.rs`` restores each atomically within its own
    authority boundary and answers ``(cloud_review, local_cli)``. When the
    answer is lost, each half is read back from the destination: the fresh
    store holds no credentials or custom-extension grants until a restore
    commits them. Normal OAuth, DPoP, capability-signature, revocation and
    request-binding checks still apply afterwards.
    """

    if source.is_symlink() or destination.is_symlink() or not destination.is_file():
        return False, False
    from .mdm.runtime_request import runtime_answer
    from .review_event_wake import review_event_wake_signal
    from .store_local_cli_schema import ensure_local_cli_schema

    # The native copy fills tables this store owns the schema of; a store
    # that cannot take them leaves the local CLI copy to fail on its own.
    restorable = True
    cli_restorable = True
    with suppress(sqlite3.Error), closing(connect_sqlite_with_deadline(destination, timeout_seconds=1.0)) as dst, dst:
        with suppress(sqlite3.Error):
            restorable = not _holds_cloud_credentials(dst)
        ensure_local_cli_schema(dst)
        with suppress(sqlite3.Error):
            cli_restorable = not _holds_local_cli_grants(dst)
    deadline = time.monotonic() + _SALVAGE_TIMEOUT_SECONDS
    operation_deadline = sqlite_operation_deadline_monotonic()
    answer = runtime_answer(
        "native-sqlite-store-salvage-v1",
        "sqlite-store-salvage",
        {
            "schema": "sqlite-store-salvage.v1",
            "source": str(source.absolute()),
            "destination": str(destination.absolute()),
        },
        output_limit=4096,
        deadline=deadline if operation_deadline is None else min(deadline, operation_deadline),
    )
    if answer is None:
        # The native command commits Cloud Review, then custom-extension
        # state, before it answers, so a lost answer can follow a completed
        # restore of either. The fresh store holds their rows only then.
        cloud_review = restorable and _restored(destination, _holds_cloud_credentials)
        local_cli = cli_restorable and _restored(destination, _holds_local_cli_grants)
    else:
        cloud_review = answer.get("cloud_review") is True
        local_cli = answer.get("local_cli") is True
    if cloud_review:
        review_event_wake_signal(destination).notify()
    return cloud_review, local_cli


def _restored(destination: Path, holds: Callable[[sqlite3.Connection], bool]) -> bool:
    with suppress(sqlite3.Error), closing(connect_sqlite_with_deadline(destination, timeout_seconds=1.0)) as dst:
        return holds(dst)
    return False


def _holds_local_cli_grants(connection: sqlite3.Connection) -> bool:
    return connection.execute("select 1 from local_cli_grant limit 1").fetchone() is not None


def _holds_cloud_credentials(connection: sqlite3.Connection) -> bool:
    found = connection.execute("select 1 from sync_state where state_key = 'oauth_local_credentials'").fetchone()
    return found is not None
