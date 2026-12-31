"""Deliver notifications for a verified store operation."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..store import GuardStore


def apply_store_effects(
    store: GuardStore, generation: int | None, failure: str | None, *, permissions_repaired: bool = False
) -> None:
    import sqlite3

    from ..native_guard_store import _raise_for_code
    from ..store_review_event_outbox_schema import notify_review_event_wake

    if not permissions_repaired:
        store._repair_store_permissions()
    if failure is not None:
        try:
            _raise_for_code(failure, None)
        except sqlite3.DatabaseError as error:
            store._recover_fatal_sqlite_store(error)
            raise
    notify_review_event_wake(store.path, generation)
