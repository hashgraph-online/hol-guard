"""Authenticate a Rust Codex continuation and deliver its store notifications."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..store import GuardStore


def decode_prepared(store: GuardStore, args: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    from ..codex_hook_authority_record import AuthorityRecordRefusedError, _call
    from ..library_call_deadline import LIBRARY_CALL_DEADLINE
    from ..library_calls import LibraryCallError

    try:
        result = _call(
            {
                "op": "open_live_prepared",
                "guard_home": str(store.guard_home),
                "payload": {"message": args.get("message"), "signature": args.get("signature")},
            },
            deadline=LIBRARY_CALL_DEADLINE.get(),
            helper_feature="codex-live-prepared-open-v1",
        )
    except AuthorityRecordRefusedError as error:
        raise LibraryCallError("invalid_arguments") from error
    route, decoded = result.get("route"), result.get("args")
    if route not in ("notify", "probe", "raw", "projected") or not isinstance(decoded, dict):
        raise LibraryCallError("invalid_arguments")
    return route, decoded


def apply_store_effects(
    store: GuardStore, generation: int | None, failure: object, *, permissions_repaired: bool = False
) -> None:
    import sqlite3

    from ..native_guard_store import _raise_for_code
    from ..store_review_event_outbox_schema import notify_review_event_wake

    if not permissions_repaired:
        store._repair_store_permissions()
    if isinstance(failure, str):
        try:
            _raise_for_code(failure, None)
        except sqlite3.DatabaseError as error:
            store._recover_fatal_sqlite_store(error)
            raise
    notify_review_event_wake(store.path, generation)
