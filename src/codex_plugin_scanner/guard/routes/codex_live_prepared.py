"""Authenticate a Rust Codex continuation and deliver its store notifications."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..store import GuardStore


def decode_prepared(store: GuardStore, args: Mapping[str, Any]) -> dict[str, Any]:
    import hmac
    import json

    from ..library_calls import LibraryCallError
    from ..native_daemon_manage import load_guard_daemon_auth_token

    message = args.get("message")
    signature = args.get("signature")
    token = load_guard_daemon_auth_token(store.guard_home)
    if not token or not isinstance(message, str) or not isinstance(signature, str) or not signature.isascii():
        raise LibraryCallError("invalid_arguments")
    expected = hmac.digest(token.encode(), b"hol-guard:codex-live-prepared:v1\0" + message.encode(), "sha256")
    if not hmac.compare_digest(expected.hex(), signature):
        raise LibraryCallError("invalid_arguments")
    decoded = json.loads(message)
    if not isinstance(decoded, dict):
        raise LibraryCallError("invalid_arguments")
    return decoded


def apply_store_effects(
    store: GuardStore, generation: object, failure: object, *, permissions_repaired: bool = False
) -> None:
    import sqlite3

    from ..library_calls import LibraryCallError
    from ..native_guard_store import _raise_for_code
    from ..store_review_event_outbox_schema import notify_review_event_wake

    if generation is not None and (type(generation) is not int or generation < 0):
        raise LibraryCallError("invalid_arguments")
    if not permissions_repaired:
        store._repair_store_permissions()
    if failure is not None:
        if failure not in ("native_guard_store_sqlite_corrupt", "native_guard_store_sqlite_io"):
            raise LibraryCallError("invalid_arguments")
        try:
            _raise_for_code(failure, None)
        except sqlite3.DatabaseError as error:
            store._recover_fatal_sqlite_store(error)
            raise
    notify_review_event_wake(store.path, generation)
