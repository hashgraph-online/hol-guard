"""Serialize reconciliation of a pending local-policy generation."""

from __future__ import annotations

from contextlib import ExitStack
from typing import TYPE_CHECKING

from . import store_connection_scope
from .native_policy_integrity_rows import native_reconcile_policy_integrity_generation
from .store_base import _row_mapping

if TYPE_CHECKING:
    import sqlite3

    from .store import GuardStore


def reconcile_pending_generation(
    store: GuardStore,
    connection: sqlite3.Connection,
    *,
    key: bytes,
    key_id: str,
    trusted_state: dict[str, object],
    generation_lock_held: bool,
) -> dict[str, object] | None:
    """Return None while a writer owns the generation or recovery must wait."""

    if trusted_state.get("pending_generation") is None:
        return trusted_state
    with ExitStack() as recovery:
        if not generation_lock_held:
            if store_connection_scope.owns_scope(store):
                return None
            try:
                recovery.enter_context(store.hold_policy_integrity_generation_lock(timeout_seconds=0))
            except OSError:
                return None
        current = store._read_policy_integrity_control_state_uncached()
        if current is None:
            raise RuntimeError("Guard policy integrity control state is invalid.")
        if current["pending_generation"] is None:
            return current
        # Use the caller's transaction so the rows and its writes are visible.
        next_state = native_reconcile_policy_integrity_generation(
            guard_home=store.guard_home,
            key=key,
            key_id=key_id,
            trusted_state=current,
            rows=[_row_mapping(row) for row in store._load_local_policy_rows(connection)],
        )
        if next_state != current and not store._store_policy_integrity_control_state(next_state):
            raise RuntimeError("Guard could not persist the policy integrity control state.")
        return next_state
