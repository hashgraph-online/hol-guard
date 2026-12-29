"""Store API for append-only Guard Cloud Review event delivery.

Every method runs in the native resident (``guard_store`` op). This mixin keeps
only the process-local concerns: the storage-access gate, fatal-store recovery,
outbox wake notification, wall-clock timestamps, and DTO shaping.
"""

from __future__ import annotations

# pyright: reportAny=false, reportAttributeAccessIssue=false, reportUnknownArgumentType=false
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnusedCallResult=false
import json
import sqlite3
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from . import store_review_event_outbox_schema
from .native_guard_store import native_guard_store_call
from .sqlite_errors import sqlite_error_is_busy_locked
from .sqlite_tuning import sqlite_operation_deadline_monotonic
from .store_base import sqlite_connect_timeout_seconds

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus

_SENTINEL = "\u0000requeued\u0000"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _positive_sequences(sequences: Sequence[int]) -> list[int]:
    return sorted({int(sequence) for sequence in sequences if int(sequence) > 0})


def _identity(
    oauth_subject_hash: object, workspace_id: object, machine_id: object, machine_installation_id: object
) -> dict[str, object]:
    return {
        "oauth_subject_hash": oauth_subject_hash,
        "workspace_id": workspace_id,
        "machine_id": machine_id,
        "machine_installation_id": machine_installation_id,
    }


def _marker_parts(marker_payload: Mapping[str, object]) -> list[str]:
    rendered = json.dumps({**marker_payload, "requeued": _SENTINEL})
    token = json.dumps(_SENTINEL)
    before, separator, after = rendered.partition(token)
    if not separator or token in after:
        raise ValueError("Review requeue marker payload is not representable.")
    return [before, after]


class StoreReviewEventOutboxMixin:
    def _native_store_call(
        self, method: str, args: Mapping[str, object], *, busy_timeout_seconds: float | None = None
    ) -> Any:
        return self._native_store_call_selected(method, args, busy_timeout_seconds=busy_timeout_seconds)

    def _native_store_call_selected(
        self,
        method: str,
        args: Mapping[str, object],
        *,
        busy_timeout_seconds: float | None = None,
        selected_runtime_status: NativeRuntimeStatus | None = None,
    ) -> Any:
        timeout_seconds = sqlite_connect_timeout_seconds()
        if timeout_seconds <= 0:
            raise TimeoutError("Guard storage operation deadline expired.")
        # One deadline for the whole call: startup, the SQLite busy wait and the
        # transport all draw from it, so none can outlast the caller.
        operation_deadline = sqlite_operation_deadline_monotonic()
        failure: sqlite3.DatabaseError | None = None
        generation: int | None = None
        payload: Any = None
        profiler = self._sqlite_profiler()
        with self._hold_storage_gate(exclusive=False):
            # A caller operation clock covers the wait for the gate too: it is
            # the caller's own budget and nothing may outlast it. With no caller
            # clock the budget is this process's lock-wait cap, which bounds
            # waiting for the database rather than waiting to be admitted to it,
            # so it starts once the gate is held. Spending it queueing behind
            # another holder would fail a review that still had time.
            deadline = time.monotonic() + timeout_seconds if operation_deadline is None else operation_deadline
            started = time.monotonic()
            try:
                selection: dict[str, Any] = {}
                if selected_runtime_status is not None:
                    selection["selected_runtime_status"] = selected_runtime_status
                payload, generation = native_guard_store_call(
                    store_path=self.path,
                    guard_home=self.guard_home,
                    source=self._guard_source,
                    method=method,
                    args=args,
                    deadline_monotonic=deadline,
                    prerequisite_store=self,
                    busy_timeout_seconds=timeout_seconds
                    if busy_timeout_seconds is None
                    else min(timeout_seconds, busy_timeout_seconds),
                    **selection,
                )
            except sqlite3.DatabaseError as error:
                failure = error
                if sqlite_error_is_busy_locked(error):
                    profiler.record_busy_locked()
            finally:
                profiler.record_transaction((time.monotonic() - started) * 1000)
        self._repair_store_permissions()
        if failure is not None:
            # The operation already ran against the failed store: recover it for
            # the next call, then surface this failure.
            try:
                self._recover_fatal_sqlite_store(failure)
            except Exception as recovery_error:
                raise recovery_error from failure
            raise failure
        store_review_event_outbox_schema.notify_review_event_wake(self.path, generation)
        return payload

    def repair_rejected_review_correlation(
        self, *, event_sequence: int, binding: Mapping[str, str], changed_at: str
    ) -> int:
        return int(
            self._native_store_call(
                "repair_rejected_review_correlation",
                {"event_sequence": event_sequence, "binding": dict(binding), "changed_at": changed_at},
            )
        )

    def requeue_pending_review_events(
        self,
        *,
        changed_at: str,
        require_binding: bool = False,
        snapshot_repair_sequences: dict[str, int] | None = None,
        request_ids: set[str] | None = None,
        request_snapshots: Mapping[str, Mapping[str, object]] | None = None,
    ) -> int:
        return int(
            self._native_store_call(
                "requeue_pending_review_events",
                {
                    "changed_at": changed_at,
                    "require_binding": require_binding,
                    "snapshot_repair_sequences": snapshot_repair_sequences,
                    "request_ids": None if request_ids is None else sorted(request_ids),
                    "request_snapshots": None if request_snapshots is None else dict(request_snapshots),
                },
            )
        )

    def requeue_pending_review_events_with_marker(
        self,
        *,
        changed_at: str,
        marker_key: str,
        marker_payload: Mapping[str, object],
        require_binding: bool = False,
        only_retry_identity_drift: bool = False,
        request_ids: set[str] | None = None,
        request_snapshots: Mapping[str, Mapping[str, object]] | None = None,
    ) -> int:
        return int(
            self._native_store_call(
                "requeue_pending_review_events_with_marker",
                {
                    "changed_at": changed_at,
                    "marker_key": marker_key,
                    "marker_json_parts": _marker_parts(marker_payload),
                    "require_binding": require_binding,
                    "only_retry_identity_drift": only_retry_identity_drift,
                    "request_ids": None if request_ids is None else sorted(request_ids),
                    "request_snapshots": None if request_snapshots is None else dict(request_snapshots),
                    "native_replay": marker_payload.get("native_replay") is True
                    or marker_payload.get("schema") == "guard-cloud-review-native-workspace-review-request.v1",
                },
            )
        )

    def receipt_redaction_bookkeeping(
        self,
        action: str,
        *,
        now: str,
        level: str | None = None,
        local_level: str | None = None,
    ) -> int | None:
        """Run one receipt-redaction bookkeeping action in a native write transaction."""
        result = self._native_store_call(
            "receipt_redaction_bookkeeping",
            {"action": action, "now": now, "level": level, "local_level": local_level},
        )
        return int(result) if isinstance(result, int) else None

    def record_policy_bundle_activation(
        self,
        policy_bundle: Mapping[str, object],
        *,
        now: str,
        local_level: str,
        rollback_reason: str | None = None,
    ) -> None:
        """Store the activated bundle's last-good copy, rollback event and redaction level in one write."""
        self._native_store_call(
            "record_policy_bundle_activation",
            {
                "bundle": dict(policy_bundle),
                "now": now,
                "local_level": local_level,
                "rollback_reason": rollback_reason,
            },
        )

    def record_policy_bundle_rejection(
        self,
        payload: Mapping[str, object],
        *,
        now: str,
        persist_last_error: bool = False,
        gate_blocked: Mapping[str, object] | None = None,
    ) -> None:
        """Record a rejected policy bundle, and optionally its last error and approval-gate block, in one write."""
        self._native_store_call(
            "record_policy_bundle_rejection",
            {
                "payload_json": json.dumps(dict(payload)),
                "now": now,
                "persist_last_error": persist_last_error,
                "gate_blocked_payload_json": None if gate_blocked is None else json.dumps(dict(gate_blocked)),
            },
        )

    def record_sync_summary(
        self,
        summary: dict[str, object],
        *,
        now: str,
        persist_summary: bool = True,
        record_connect: bool = True,
    ) -> dict[str, object] | None:
        """Store a successful sync's summary and mark the latest connect state synced, in one write.

        Returns the connect state when ``record_connect`` found one to update.
        """

        state = self._native_store_call(
            "record_sync_summary",
            {
                "summary_json": json.dumps(summary),
                "now": now,
                "persist_summary": persist_summary,
                "record_connect": record_connect,
            },
        )
        return state if isinstance(state, dict) else None

    def list_pending_review_request_ids(
        self,
        *,
        binding: Mapping[str, str],
        limit: int,
        after_request_id: str | None = None,
        through_request_id: str | None = None,
        descending: bool = False,
    ) -> list[str]:
        ids = self._native_store_call(
            "list_pending_review_request_ids",
            {
                "binding": dict(binding),
                "limit": limit,
                "after_request_id": after_request_id,
                "through_request_id": through_request_id,
                "descending": descending,
            },
        )
        return [str(request_id) for request_id in ids]

    def list_review_event_snapshots(self, request_id: str) -> list[dict[str, object]]:
        """Newest-first snapshot history, read in resident-bounded pages.

        The resident caps each reply, so it returns a byte-bounded page plus a
        cursor; this method follows the cursor until the history is exhausted.
        """

        snapshots: list[dict[str, object]] = []
        cursor: dict[str, object] | None = None
        while True:
            page = self._native_store_call(
                "list_review_event_snapshots",
                {"request_id": request_id, **({"after": cursor} if cursor is not None else {})},
            )
            snapshots.extend(dict(snapshot) for snapshot in page["snapshots"])
            following = page.get("next")
            if following is None:
                return snapshots
            if following == cursor:
                raise ValueError("Review snapshot paging made no progress.")
            cursor = dict(following)

    def get_review_event_oauth_binding(self) -> dict[str, str] | None:
        binding = self._native_store_call("get_review_event_oauth_binding", {})
        return dict(binding) if binding is not None else None

    def refresh_review_event_outbox_binding_for_identity(
        self,
        workspace_id: str,
        *,
        oauth_subject_hash: str,
        machine_id: str,
        machine_installation_id: str,
    ) -> int:
        return int(
            self._native_store_call(
                "refresh_review_event_outbox_binding_for_identity",
                _identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id),
            )
        )

    def reassign_quarantined_review_events(
        self,
        *,
        approved_source: str,
        approved_workspace_id: str,
        only_unbound: bool = False,
    ) -> int:
        return int(
            self._native_store_call(
                "reassign_quarantined_review_events",
                {
                    "approved_source": approved_source,
                    "approved_workspace_id": approved_workspace_id,
                    "only_unbound": only_unbound,
                },
            )
        )

    def count_recoverable_unbound_review_events(self) -> int:
        return int(self._native_store_call("count_recoverable_unbound_review_events", {}))

    def list_ready_review_events(
        self,
        *,
        now: str,
        limit: int,
        workspace_id: str | None = None,
        oauth_subject_hash: str | None = None,
        machine_id: str | None = None,
        machine_installation_id: str | None = None,
        newest_first: bool = False,
    ) -> list[dict[str, object]]:
        del newest_first
        arguments = {
            "now": now,
            "limit": int(limit),
            **_identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id),
        }
        while True:
            # The resident returns a byte-bounded prefix of the ready rows. A row
            # too large to cross the resident reply cap by itself arrives alone,
            # flagged, without its payload: it can never be uploaded, so it is
            # dead-lettered exactly like an event over the upload byte limit.
            events = [dict(event) for event in self._native_store_call("list_ready_review_events", arguments)]
            if not (events and events[0].get("payload_oversized") is True):
                return events
            oversized = events[0]
            changed = self.quarantine_review_event(
                int(oversized["sequence"]),
                reason="event_exceeds_upload_limit",
                error="A Cloud Review event exceeds the negotiated upload byte limit.",
                oauth_subject_hash=str(oversized["oauth_subject_hash"]),
                workspace_id=str(oversized["workspace_id"]),
                machine_id=str(oversized["machine_id"]),
                machine_installation_id=str(oversized["machine_installation_id"]),
            )
            if changed < 1:
                raise ValueError("An oversized Review event could not be quarantined.")

    def acknowledge_review_events(
        self,
        sequences: Sequence[int],
        *,
        oauth_subject_hash: str,
        workspace_id: str,
        machine_id: str,
        machine_installation_id: str,
    ) -> int:
        """Compact the acknowledged deliverable prefix; retain quarantined evidence."""

        acknowledged = _positive_sequences(sequences)
        if not acknowledged:
            return 0
        return int(
            self._native_store_call(
                "acknowledge_review_events",
                {
                    "sequences": acknowledged,
                    "acknowledged_at": _now(),
                    **_identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id),
                },
            )
        )

    def retry_review_events(
        self,
        sequences: Sequence[int],
        *,
        now: str,
        error: str,
        oauth_subject_hash: str,
        workspace_id: str,
        machine_id: str,
        machine_installation_id: str,
    ) -> int:
        normalized = _positive_sequences(sequences)
        if not normalized:
            return 0
        return int(
            self._native_store_call(
                "retry_review_events",
                {
                    "sequences": normalized,
                    "now": now,
                    "fallback_now": _now(),
                    "error": error,
                    **_identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id),
                },
            )
        )

    def quarantine_review_event(
        self,
        sequence: int,
        *,
        reason: str,
        error: str,
        oauth_subject_hash: str,
        workspace_id: str,
        machine_id: str,
        machine_installation_id: str,
    ) -> int:
        """Dead-letter one invalid event without acknowledging or deleting it."""

        return int(
            self._native_store_call(
                "quarantine_review_event",
                {
                    "sequence": int(sequence),
                    "reason": reason,
                    "error": error,
                    **_identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id),
                },
            )
        )

    def review_event_outbox_status(
        self,
        *,
        now: str,
        workspace_id: str | None = None,
        oauth_subject_hash: str | None = None,
        machine_id: str | None = None,
        machine_installation_id: str | None = None,
    ) -> dict[str, object]:
        status = self._native_store_call(
            "review_event_outbox_status",
            {"now": now, **_identity(oauth_subject_hash, workspace_id, machine_id, machine_installation_id)},
        )
        return dict(status)
