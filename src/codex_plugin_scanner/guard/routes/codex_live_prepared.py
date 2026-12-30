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
    from ..native_hook_availability import offline_availability

    message = args.get("message")
    signature = args.get("signature")
    daemon_auth = load_guard_daemon_auth_token(store.guard_home)
    if not daemon_auth or not isinstance(message, str) or not isinstance(signature, str) or not signature.isascii():
        raise LibraryCallError("invalid_arguments")
    expected = hmac.digest(daemon_auth.encode(), b"hol-guard:codex-live-prepared:v1\0" + message.encode(), "sha256")
    if not hmac.compare_digest(expected.hex(), signature):
        raise LibraryCallError("invalid_arguments")
    try:
        decoded = json.loads(message)
    except (ValueError, RecursionError) as exc:
        raise LibraryCallError("invalid_arguments") from exc
    if not isinstance(decoded, dict):
        raise LibraryCallError("invalid_arguments")
    review = decoded.get("projected_review")
    if isinstance(review, dict):
        claim = review.get("claimed_saved_allow_hash")
        request = review.get("claimed_approval_request_id")
        workspace = review.get("workspace")
        if (
            (workspace is not None and not isinstance(workspace, str))
            or (request is not None and request != decoded.get("request_id"))
            or (claim is not None and (not isinstance(claim, str) or not claim or not request))
        ):
            raise LibraryCallError("invalid_arguments")
    # The key is shared. Check the signed step before dispatch. Earlier
    # producers omitted it. Even a null verdict ends the review attempt.
    if "projected_review" in decoded:
        steps = offline_availability()["workspace_steps"]["protocol"]["live"]["steps"]
        expected_step = steps[int(isinstance(review, dict))][int("fresh_review" in decoded)]
        if decoded.setdefault("worker_step", expected_step) != expected_step:
            raise LibraryCallError("invalid_arguments")
    elif "worker_step" in decoded:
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
    if failure is not None and failure not in ("native_guard_store_sqlite_corrupt", "native_guard_store_sqlite_io"):
        raise LibraryCallError("invalid_arguments")
    if not permissions_repaired:
        store._repair_store_permissions()
    if failure is not None:
        try:
            _raise_for_code(failure, None)
        except sqlite3.DatabaseError as error:
            store._recover_fatal_sqlite_store(error)
            raise
    notify_review_event_wake(store.path, generation)
