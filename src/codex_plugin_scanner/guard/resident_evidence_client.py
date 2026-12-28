"""The hook evidence writer owned by the native resident.

``RuntimeHookEvidenceWriter`` keeps a
queue, a journal and a draining thread per Guard home. All of that now lives in
the resident, which builds one writer per Guard home from its own store,
correlation, receipt, Composio and journal seams. This module is the client:
it shapes the same calls Python made on the writer object and sends them to the
resident.

The resident owns live keyed recovery. A failure that needs a client
acknowledgement is forwarded to the native storage command and retried on
later replies until recovery verifies the database. Older runtimes use
the store's compatibility recovery path.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, Final
from uuid import uuid4

from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
from .native_context import _canonical_request_sha256, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_guard_store import _raise_for_code
from .native_hook_availability import projected_route
from .native_resident_prerequisite_reason import prerequisite_unavailable_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .resident_evidence_edge import post_tool_edge_request_too_large
from .sqlite_recovery import apply_sqlite_evidence_recovery

if TYPE_CHECKING:
    from .native_runtime import NativeRuntimeStatus
    from .store_connection_schema import GuardStore

_FEATURES: Final = EVIDENCE_DELIVERY["writer"]["features"]
_TRANSPORT: Final = EVIDENCE_DELIVERY["writer"]["transport"]
HOOK_EVIDENCE_WRITER_FEATURE: Final[str] = _FEATURES["receipt"]
_MAX_REQUEST_BYTES: Final[int] = 4 * 1024 * 1024 + 4096
if _TRANSPORT["max_bytes"] != _MAX_REQUEST_BYTES:
    raise ValueError("Unexpected resident evidence frame limit")
# One round trip queues a record onto an in-process queue. A wait longer than
# this means the resident is not answering, not that the writer is busy.
_TIMEOUT_SECONDS: Final[float] = _TRANSPORT["timeout_ms"] / 1000
# `RuntimeHookEvidenceWriter.stop` waited for its own thread; the resident
# waits for the writer it owns and this bounds the transport around that wait.
_STOP_TRANSPORT_SLACK_SECONDS: Final[float] = _TRANSPORT["stop_slack_ms"] / 1000

# The store client owns every `native_guard_store_*` code and maps it to the
# exception the caller expects; the writer op's own codes are not store codes.
_STORE_CODE_PREFIX: Final = "native_guard_store_"
_CODE: Final = re.compile(r"[a-z0-9_]{1,64}")


class ResidentEvidenceUnavailableError(RuntimeError):
    """The resident gave no authoritative answer; the evidence was not queued."""

    reason: str = "resident_evidence_client_unavailable"


class _BoundWriterRefusalError(ResidentEvidenceUnavailableError):
    """A verified writer reply is terminal even if its code resembles a local refusal."""


class _PostToolEdgeRequestTooLargeError(ResidentEvidenceUnavailableError):
    reason = "resident_evidence_client_post_tool_edge_request_too_large"


def _unavailable(reason: str) -> ResidentEvidenceUnavailableError:
    error = ResidentEvidenceUnavailableError(f"Resident evidence client unavailable ({reason}).")
    error.reason = reason
    return error


def unreachable_writer_stats() -> dict[str, Any]:
    """Expose the native health fault even when the resident cannot answer."""
    return dict(_TRANSPORT["unreachable"])


class ResidentEvidenceClient:
    """The resident's writer for one Guard home, shaped like the Python one.

    Holds the ``GuardStore`` only to recover it: no evidence is written through
    it, and no verdict is recalculated here.
    """

    supports_final_pre_tool_activity = True

    def __init__(self, *, store: GuardStore) -> None:
        self._store = store
        self._guard_home = Path(store.guard_home)
        self._source = store.guard_source
        # The failure this client still owes a recovery for, and the identifier
        # of the one it has finished with. Both outlive a single call: recovery
        # that fails is retried on the next reply, and the resident keeps the
        # failure until a request carries the acknowledgement.
        self._signal_lock = Lock()
        self._pending_fatal: dict[str, object] | None = None
        self._recovering = False
        self._fatal_ack: str | None = None

    @property
    def guard_home(self) -> Path:
        return self._guard_home

    def _call(
        self,
        action: Mapping[str, object],
        *,
        timeout_seconds: float,
        required_feature: str = HOOK_EVIDENCE_WRITER_FEATURE,
        runtime_status: NativeRuntimeStatus | None = None,
    ) -> dict[str, object]:
        if not ensure_resident_prerequisite(self._guard_home):
            raise _unavailable(
                prerequisite_unavailable_code("resident_evidence_client_prerequisite_unavailable", self._guard_home)
            )
        runtime = runtime_status if runtime_status is not None else native_runtime_status()
        capabilities = runtime.capabilities
        operation, bounded, missing = _TRANSPORT["routes"][required_feature]
        if missing is not None and capabilities is not None and required_feature not in capabilities.features:
            raise _unavailable(missing)
        request: dict[str, object] = {
            "schema": _TRANSPORT["request"],
            "request_id": f"hook-evidence-writer-{uuid4().hex}",
            "guard_home": str(self._guard_home),
            "source": self._source,
            # Always on the wire, including as ``None``: the resident digests
            # the request it decoded, so a key sent only sometimes would make
            # the two digests disagree and every call read as unbound.
            "store_fatal_ack": self._fatal_ack,
            **dict(action),
        }
        try:
            digest = "sha256:" + _canonical_request_sha256(request)
            if bounded and post_tool_edge_request_too_large(operation, request, timeout_seconds, _MAX_REQUEST_BYTES):
                raise _PostToolEdgeRequestTooLargeError("Resident evidence request exceeds the transport limit.")
        except (TypeError, ValueError):
            raise _unavailable("resident_evidence_client_request_invalid") from None
        response = _resident_request(
            operation=operation,
            request=request,
            guard_home=self._guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=required_feature,
            response_schema=_TRANSPORT["result"],
            max_request_bytes=_MAX_REQUEST_BYTES,
            record_success=False,
            status=runtime,
        )
        identity = runtime.identity
        if (
            response is None
            or response.get("request_id") != request["request_id"]
            or response.get("request_sha256") != digest
        ):
            if response is not None and identity is not None:
                native_record_resident_failure(
                    identity.sha256, self._guard_home, reason="resident_evidence_client_binding"
                )
            raise _unavailable("resident_evidence_client_unavailable")
        if identity is not None:
            native_record_resident_success(identity.sha256, self._guard_home)
        # The resident answered, so the acknowledgement this request carried
        # has been applied and must not be repeated.
        with self._signal_lock:
            if request["store_fatal_ack"] == self._fatal_ack:
                self._fatal_ack = None
        status, code, payload = response.get("status"), response.get("code"), response.get("payload")
        if status == "error":
            self._raise_for_resident_error(code, payload)
        if status != "ok" or code != "ok" or not isinstance(payload, dict):
            raise _unavailable("resident_evidence_client_response_invalid")
        return payload

    @staticmethod
    def _raise_for_resident_error(code: object, payload: object) -> None:
        """Raise the exception the resident's code names.

        Only the store's own codes are the store client's to map. The writer
        op refuses a request with codes of its own, and routing those through
        the store mapper turned every refusal into a SQLite failure that the
        callers catching this module's error never saw.
        """

        if isinstance(code, str) and code.startswith(_STORE_CODE_PREFIX):
            _raise_for_code(code, payload)
        named = code if isinstance(code, str) and _CODE.fullmatch(code) else "unavailable"
        reason = f"resident_evidence_client_{named}"
        refusal = _BoundWriterRefusalError(f"Resident evidence client unavailable ({reason}).")
        refusal.reason = reason
        raise refusal

    def start(self) -> bool:
        """Build the resident's writer for this home before a hook needs it.

        Constructing the writer replays its journal. A caller that knows it
        is about to record evidence, and that can afford the replay now
        rather than on the submission that follows, warms the writer here.

        Warming is not the caller's to fail on. A resident that refuses here
        refuses the submission too, and that is where the caller learns it.
        """

        try:
            payload = self._call({"action": "start"}, timeout_seconds=_TIMEOUT_SECONDS)
        except Exception:
            return False
        self._consume_signals(payload)
        return payload.get("running") is True

    def _queued(
        self,
        action: Mapping[str, object],
        *,
        required_feature: str = HOOK_EVIDENCE_WRITER_FEATURE,
        runtime_status: NativeRuntimeStatus | None = None,
        one_shot: bool = False,
        timeout_seconds: float = _TIMEOUT_SECONDS,
    ) -> bool:
        payload = self._call(
            action, timeout_seconds=timeout_seconds, required_feature=required_feature, runtime_status=runtime_status
        )
        # Only a long-lived client can acknowledge recovery on its next call.
        if not one_shot:
            self._consume_signals(payload)
        queued = payload.get("queued")
        # Older writers returned only the aggregate acknowledgement.
        receipt_queued = payload.get("receipt_queued", True)
        if not isinstance(queued, bool) or not isinstance(receipt_queued, bool):
            raise _unavailable("resident_evidence_client_response_invalid")
        return queued and receipt_queued

    def submit_hook_edge_evidence(
        self,
        *,
        receipt: Mapping[str, object] | None,
        receipt_recorded: bool,
        activity: Mapping[str, object] | None,
        activity_recorded: bool,
    ) -> bool:
        """Queue one edge through the resident's Rust-first evidence router."""
        from .resident_evidence_edge import submit_hook_edge_evidence

        return submit_hook_edge_evidence(
            self,
            receipt=receipt,
            receipt_recorded=receipt_recorded,
            activity=activity,
            activity_recorded=activity_recorded,
        )

    def submit_contained_failure(self, **fields: object) -> bool:
        legacy = _TRANSPORT["contained"]["legacy"]
        if fields.keys() - set(legacy["fields"]):
            raise _unavailable("resident_evidence_client_request_invalid")
        return self._queued(
            {"action": legacy["action"], **fields}, one_shot=True, timeout_seconds=legacy["timeout_ms"] / 1000
        )

    def submit_post_tool_activity(self, *, harness: str, event: str, payload: Mapping[str, object]) -> bool:
        """Hand the event and its evidence to the same writer as direct hooks."""

        from .resident_evidence_edge import submit_writer_frames, writer_profile

        runtime = native_runtime_status()
        return submit_writer_frames(
            self,
            writer_profile(runtime)["activity"],
            {"activity": {"harness": harness, "event": event, "payload": dict(payload)}},
            runtime,
        )

    def submit_post_tool_edge_evidence(
        self,
        *,
        harness: str,
        payload: Mapping[str, object] | None,
        receipt: Mapping[str, object] | None,
        discovery_recorded: bool = False,
    ) -> bool:
        from .resident_evidence_edge import submit_post_tool_edge_evidence

        return submit_post_tool_edge_evidence(
            self, harness=harness, payload=payload, receipt=receipt, discovery_recorded=discovery_recorded
        )

    def stats(self) -> dict[str, Any]:
        """The writer's counters, with the two signals the resident hands back.

        ``policy_mutations`` is read and cleared in the resident and dropped
        here. ``store_fatal`` stays there until this client acknowledges it.
        Neither is reported as a counter.
        """

        payload = self._call({"action": "stats"}, timeout_seconds=_TIMEOUT_SECONDS)
        self._consume_signals(payload)
        return payload

    def recover_drain_store_fatal(
        self, fatal: Mapping[str, object], *, accept_healthy: bool | None = True
    ) -> str | None:
        """Return the identifier after the native storage operation confirms recovery."""
        identifier, code = fatal.get("id"), fatal.get("code")
        if not isinstance(identifier, str) or not isinstance(code, str):
            return None
        key = fatal.get("store_key")
        recovered = apply_sqlite_evidence_recovery(
            self._store, self._guard_home, code, key if isinstance(key, str) else None, accept_healthy=accept_healthy
        )
        return identifier if recovered else None

    def stop(self, *, timeout_seconds: float = 1.0) -> bool:
        """Drain the resident's writer for this home and drop it.

        The Python writer defaulted to one second of draining and the resident
        to two, so the value is always sent rather than left to either default.
        """

        # The resident re-serializes the request to check the digest it binds
        # its reply to, and it holds the budget as a float. An int sent here
        # would canonicalise as `2` on this side and `2.0` on that one, so the
        # reply would arrive unbound after the writer has already been drained.
        budget = float(max(0.0, timeout_seconds))
        payload = self._call(
            {"action": "stop", "timeout_seconds": budget},
            timeout_seconds=budget + _STOP_TRANSPORT_SLACK_SECONDS,
        )
        # Read the drain result before recovery runs: this writer has already
        # left the resident's registry, so a recovery that raises here would
        # otherwise lose the one answer the caller asked for.
        drained = payload.get("drained")
        self._consume_signals(payload)
        if not isinstance(drained, bool):
            raise _unavailable("resident_evidence_client_response_invalid")
        return drained

    def _consume_signals(self, payload: dict[str, object]) -> None:
        payload.pop("policy_mutations", None)
        notice = payload.pop("store_fatal", None)
        fatal = notice if isinstance(notice, dict) else {}
        route = projected_route(
            EVIDENCE_DELIVERY["writer"]["recovery"],
            fatal,
            {
                "$identified": isinstance(fatal.get("id"), str) and isinstance(fatal.get("code"), str),
                "$keyed": isinstance(fatal.get("store_key"), str),
            },
        )
        with self._signal_lock:
            if route == "delegate":
                self._pending_fatal = None
            elif route == "recover":
                self._pending_fatal = {key: fatal.get(key) for key in ("id", "code", "store_key")}
            pending = self._pending_fatal
            if pending is None or self._recovering:
                return
            self._recovering = True
        # Never hold the transport lock during storage I/O. A newer notice
        # or an ownership change invalidates the old result.
        ack = None
        try:
            ack = self.recover_drain_store_fatal(pending, accept_healthy=None)
        finally:
            with self._signal_lock:
                self._recovering = False
                if ack is not None and pending == self._pending_fatal:
                    self._pending_fatal, self._fatal_ack = None, ack


__all__ = [
    "HOOK_EVIDENCE_WRITER_FEATURE",
    "ResidentEvidenceClient",
    "ResidentEvidenceUnavailableError",
]
