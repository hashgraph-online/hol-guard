"""Wake the cloud sync loop when Guard Cloud publishes a new policy.

Guard Cloud names the workspace's live policy revision on every command lease
response. The daemon's cloud sync loop otherwise fetches policy on its periodic
interval, so a version published in the dashboard would wait out that interval
before it reached this machine. Watching the revision on the lease channel the
daemon already holds open lets the loop sync as soon as the revision moves.

The revision is an opaque hint, never policy authority: it only decides when
to sync. What the sync fetches is still verified exactly as before.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..store import GuardStore

_LOCK = threading.Lock()
_LAST_REVISION: dict[str, str | None] = {}
_UNLEASED_HANDOFF: set[str] = set()
_WAKE_LISTENERS: dict[str, list[Callable[[], None]]] = {}
_MAX_REVISION_LENGTH = 128


def sync_policy_receipts(store: GuardStore) -> dict[str, object]:
    """Fetch signed policy without waiting for a session and catalog exchange.

    Periodic sync still publishes the full runtime proof. Preserve that summary
    while recording receipt delivery and the device's current connection state.
    """
    from . import runner

    with store.hold_cloud_sync_lock():
        runner.reconcile_connect_state_with_oauth_entitlement(store, now=runner._now())
        return runner.sync_receipts(store, persist_sync_summary=False)


def start_policy_watcher(
    store: GuardStore, wake: threading.Event, stop: threading.Event, record: Callable[[str], None]
) -> threading.Thread:
    """Run the existing locked, signed receipt sync off the lease thread."""

    unregister = register_cloud_policy_wake(cloud_policy_store_key(store), wake.set)

    def run() -> None:
        try:
            while wake.wait():
                if stop.is_set():
                    return
                # Coalesce hints, retaining any change during the fetch.
                wake.clear()
                try:
                    sync_policy_receipts(store)
                except Exception:
                    # Periodic sync remains responsible for retries.
                    record("policy_refresh_failed")
                if stop.wait(1.0):
                    return
        finally:
            unregister()

    thread = threading.Thread(target=run, daemon=True, name="guard-worker-policy-wake")
    try:
        thread.start()
    except RuntimeError:
        unregister()
        raise
    return thread


def cloud_policy_store_key(store: GuardStore) -> str:
    """One key per Guard home, shared by the lease poller and the sync loop."""

    return str(store.guard_home.expanduser().resolve())


def register_cloud_policy_wake(store_key: str, listener: Callable[[], None]) -> Callable[[], None]:
    """Call ``listener`` whenever the policy revision for ``store_key`` moves."""

    with _LOCK:
        _WAKE_LISTENERS.setdefault(store_key, []).append(listener)

    def unregister() -> None:
        with _LOCK:
            listeners = _WAKE_LISTENERS.get(store_key)
            if listeners is None:
                return
            if listener in listeners:
                listeners.remove(listener)
            if not listeners:
                _WAKE_LISTENERS.pop(store_key, None)
                _UNLEASED_HANDOFF.discard(store_key)

    return unregister


def note_unleased_policy_handoff(store_key: str) -> None:
    """Require a fresh signed sync on the next valid lease hint."""
    with _LOCK:
        _UNLEASED_HANDOFF.add(store_key)


def observe_cloud_policy_revision(store_key: str, response: object) -> bool:
    """Record the revision a lease response named; wake the sync loop if it moved.

    The first revision seen in a process only sets the baseline, because the
    sync loop already syncs when the daemon starts, unless an unleased watcher
    needs a fresh signed sync at handoff. A response from a Guard
    Cloud that does not send the field changes nothing.
    """

    if not isinstance(response, dict) or "policyRevision" not in response:
        return False
    raw = response.get("policyRevision")
    if raw is not None and (not isinstance(raw, str) or not raw or len(raw) > _MAX_REVISION_LENGTH):
        return False
    with _LOCK:
        seen = store_key in _LAST_REVISION
        previous = _LAST_REVISION.get(store_key)
        _LAST_REVISION[store_key] = raw
        handoff = store_key in _UNLEASED_HANDOFF
        _UNLEASED_HANDOFF.discard(store_key)
        moved = handoff or (seen and previous != raw)
        listeners = list(_WAKE_LISTENERS.get(store_key, ())) if moved else []
    for listener in listeners:
        listener()
    return moved


def reset_cloud_policy_revisions() -> None:
    """Forget every recorded revision. Tests use this between cases."""

    with _LOCK:
        _LAST_REVISION.clear()
        _UNLEASED_HANDOFF.clear()
