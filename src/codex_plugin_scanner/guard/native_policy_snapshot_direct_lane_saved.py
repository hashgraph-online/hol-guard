"""Daemon state the resident reads a saved exact-action decision with.

The daemon asks the resident for an exact-action proof with its own process
environment and extension-control digest, and verifies the saved decision
against the policy-integrity state it stored. A resident that answers a
reviewed ``PreToolUse`` from a saved decision needs all three, as the daemon
had them when it published. Any value the resident cannot accept is left out,
so such a hook defers to this daemon.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping
from contextlib import AbstractContextManager
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .native_policy_publisher_transitions import LANE_REFRESH, view_transition
from .native_policy_snapshot_codec import _canonical_json_bytes_v3, _validate_json_limits_v3
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .runtime.extension_control_runtime import current_extension_control_binding_digest
from .store_base import _now

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher


def _integrity_state(store: object) -> dict[str, object] | None:
    connect = getattr(store, "_connect", None)
    load = getattr(store, "_load_policy_integrity_state", None)
    if not callable(connect) or not callable(load):
        return None
    try:
        with cast("AbstractContextManager[object]", connect()) as connection:
            state = load(connection)
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        return None
    return dict(state) if isinstance(state, Mapping) else None


def refresh_integrity_state(store: object) -> bool:
    """Bring the stored policy-integrity state current with the store's own writer.

    The resident accepts a saved decision only while the published state equals
    the stored row. Readers refresh that row lazily: a fresh home has none, and
    a saved decision advances the generation after its write refreshed it. So
    the publisher refreshes it before observing its inputs, without minting a
    key, so a fresh home binds a real state. A saved decision leaves the
    effective policy unchanged and so republishes nothing; the reconcile
    recheck below refreshes after it and rebinds the state it left. Returns
    whether the stored row moved, which a key the publisher just minted does.
    """

    return _refresh_integrity_state(store) is True


def _refresh_integrity_state(store: object) -> bool | None:
    """Return whether the row moved, or None when refresh did not complete."""

    connect = getattr(store, "_connect", None)
    refresh = getattr(store, "_refresh_policy_integrity_state", None)
    load = getattr(store, "_load_policy_integrity_state", None)
    if not callable(connect) or not callable(refresh) or not callable(load):
        return None
    try:
        with cast("AbstractContextManager[object]", connect()) as connection:
            before = load(connection)
            refresh(connection, now=_now(), create_key=False)
            return load(connection) != before
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        # The row stays as it was; a stale or missing one fails closed.
        return None


def saved_observations(store: object) -> dict[str, object]:
    """Collect transportable inputs. Rust selects which fields can bind together."""

    try:
        environment = {name: value for name, value in os.environ.items() if isinstance(value, str)}
        _validate_json_limits_v3(environment)
    except (KeyError, NativePolicySnapshotError):
        # A variable disappeared during enumeration or cannot travel on the wire.
        return {}
    observed: dict[str, object] = {"exact_action_environment": environment}
    state = _integrity_state(store)
    if state is not None:
        fields = {
            "exact_action_control_digest": current_extension_control_binding_digest(),
            "policy_integrity_state": state,
        }
        try:
            _canonical_json_bytes_v3(fields)
        except NativePolicySnapshotError:
            return observed
        observed.update(fields)
    return observed


def saved_metadata(observed: Mapping[str, object]) -> dict[str, object]:
    """Describe the environment for the older publisher without disclosing it."""

    metadata = dict(observed)
    environment = metadata.pop("exact_action_environment", None)
    if isinstance(environment, dict):
        metadata["entries"] = [
            (len(name.encode()), len(value.encode()), "=" in name, "\0" in name, "\0" in value)
            for name, value in environment.items()
        ]
    return metadata


def _database_stamp(guard_home: Path) -> tuple[tuple[int, int] | None, ...]:
    stamps: list[tuple[int, int] | None] = []
    for name in ("guard.db", "guard.db-wal"):
        try:
            metadata = (guard_home / name).stat()
        except OSError:
            stamps.append(None)
            continue
        stamps.append((metadata.st_mtime_ns, metadata.st_size))
    return tuple(stamps)


class NativePolicySnapshotSavedStateMixin:
    """Rebind the lane once the stored policy-integrity state moves past the bound one."""

    # The state the open lane bound, and the database stamp it was last checked at.
    _direct_lane_integrity_state: dict[str, object] | None = None
    _integrity_checked_stamp: tuple[tuple[int, int] | None, ...] | None = None

    def _bind_relay_and_saved_state(self, binding: object) -> None:
        """Record the relay view and the integrity state an ACKed binding carries."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        publisher._bind_mcp_relay_view(binding)
        state = binding.get("policy_integrity_state") if isinstance(binding, Mapping) else None
        self._direct_lane_integrity_state = (
            dict(cast(Mapping[str, object], state)) if isinstance(state, Mapping) else None
        )

    def _recheck_direct_lane_saved_state(self) -> None:
        """Refresh after a database write and rebind once the state moved.

        On POSIX an unchanged database costs two stats. Windows can retain the
        same last-write time and size while an open SQLite connection reuses
        WAL pages, so its background reconcile must read the state every time.
        The stamp is taken before the refresh, so a later write is refreshed
        on the next reconcile. An unchanged state never queues another rebind.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        bound = self._direct_lane_integrity_state
        if bound is None or publisher._direct_lane_ack_target is None:
            return
        stamp = _database_stamp(publisher.guard_home)
        if LANE_REFRESH[os.name == "nt", stamp == self._integrity_checked_stamp] != "refresh":
            return
        if _refresh_integrity_state(publisher.store) is None:
            return
        self._integrity_checked_stamp = stamp
        if view_transition(bound, publisher._direct_lane_ack_target, _integrity_state(publisher.store)) == "rebind":
            publisher._rebind_direct_lane()
