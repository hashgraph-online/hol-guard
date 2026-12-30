"""Authenticate a Rust Codex continuation and deliver its store notifications."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..store import GuardStore


def decode_prepared(store: GuardStore, args: Mapping[str, Any]) -> dict[str, Any]:
    from ..library_call_deadline import LIBRARY_CALL_DEADLINE
    from ..library_calls import LibraryCallError
    from ..mdm.runtime_request import runtime_answer

    now = time.monotonic()
    deadline = now + 1.45
    caller = LIBRARY_CALL_DEADLINE.get()
    if caller is not None:
        deadline = min(deadline, caller)
    if now >= deadline:
        raise LibraryCallError("invalid_arguments")
    try:
        decoded = runtime_answer(
            "codex-live-verify-v1",
            "codex-live-verify",
            {"guard_home": str(store.guard_home), "message": args.get("message"), "signature": args.get("signature")},
            output_limit=6 * 1024 * 1024,
            deadline=deadline,
            bounded_input=True,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise LibraryCallError("invalid_arguments") from exc
    if decoded is None or time.monotonic() >= deadline:
        raise LibraryCallError("invalid_arguments")
    return decoded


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
