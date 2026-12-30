"""Authenticate a Rust Codex continuation and deliver its store notifications."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..store import GuardStore


def decode_prepared(store: GuardStore, args: Mapping[str, Any]) -> dict[str, Any]:
    from ..library_calls import LibraryCallError
    from ..mdm.runtime_request import runtime_answer

    try:
        decoded = runtime_answer(
            "codex-live-verify-v1",
            "codex-live-verify",
            {"guard_home": str(store.guard_home), "message": args.get("message"), "signature": args.get("signature")},
            output_limit=6 * 1024 * 1024,
            timeout_seconds=1.45,
            bounded_input=True,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise LibraryCallError("invalid_arguments") from exc
    if decoded is None:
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
