"""Follow policy on paired devices without a command lease."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

from ..cli.oauth_client import guard_api_base_path
from .cloud_policy_revision import cloud_policy_store_key, note_unleased_policy_handoff, sync_policy_receipts
from .command_queue import command_queue_should_poll
from .command_queue_authority import command_queue_oauth_target
from .command_queue_http import request_json
from .runner import GuardSyncNotConfiguredError, _resolve_guard_sync_auth_context

if TYPE_CHECKING:
    from ..store import GuardStore


def watch_unleased_policy(store: GuardStore, stop: threading.Event, record: Callable[[str], None]) -> None:
    """The native transport only reads a hint. Signed sync owns all policy changes."""
    target = None
    cursor: dict[str, object] = {}
    delay = 3
    reported = False
    while not stop.wait(delay):
        try:
            if command_queue_should_poll(store):
                # The active lease already carries revision hints.
                cursor.clear()
                reported = False
                delay = 5
                continue
            binding = command_queue_oauth_target(store)
            if binding != target:
                cursor.clear()
                target = binding
            device, workspace = binding
            auth = _resolve_guard_sync_auth_context(store)
            if stop.is_set():
                return
            response = request_json(
                auth,
                method="POST",
                base_path=f"{guard_api_base_path(str(auth['sync_url']))}/api/guard/policy/sync",
                path="/watch",
                payload={"workspaceId": workspace, "deviceId": device, **cursor},
            )
            if stop.is_set():
                return
            revision = response["policyRevision"]
            if revision is not None and (not isinstance(revision, str) or not 0 < len(revision) <= 128):
                raise ValueError("Invalid policy revision")
            if binding != command_queue_oauth_target(store) or command_queue_should_poll(store):
                cursor.clear()
                delay = 3
                continue
            # The unleased cursor is independent of the lease channel. Only
            # a completed, non-blocked signed refresh consumes this hint.
            if "previous" not in cursor or revision != cursor["previous"]:
                note_unleased_policy_handoff(cloud_policy_store_key(store))
                summary = sync_policy_receipts(store)
                if stop.is_set():
                    return
                if binding != command_queue_oauth_target(store) or command_queue_should_poll(store):
                    cursor.clear()
                    delay = 3
                    continue
                if (
                    summary.get("remote_policy_sync_blocked") is True
                    or summary.get("remote_policy_sync_retryable") is True
                ):
                    raise RuntimeError("Signed policy sync needs another attempt")
                cursor["previous"] = revision
            reported = False
            delay = 2
        except GuardSyncNotConfiguredError:
            # A local-only device has no revision to follow.
            cursor.clear()
            reported = False
            delay = 5
        except Exception:
            # Report once per outage. Never include the exception or response body.
            if not reported and not stop.is_set():
                record("policy_watch_failed")
                reported = True
            delay = min(60, max(5, delay * 2))
