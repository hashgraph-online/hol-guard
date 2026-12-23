"""Host lifecycle for the snapshot-bound resident policy display projection.

Before sending any request the old path remains eligible when the runtime
does not advertise the new method, the resident verifier is not provisioned,
a caller already holds a connection scope, or the generation lock cannot
be acquired without waiting, or the read-only frame budget probe fails. Once a native plan is sent
every failure is surfaced; there is no exception-based legacy fallback.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from contextlib import ExitStack
from typing import TYPE_CHECKING, Any

from . import store_connection_scope
from .native_context import ensure_resident_prerequisite
from .native_guard_store import GUARD_STORE_FEATURE, POLICY_PROJECTION_FEATURE, _unavailable
from .native_runtime import native_runtime_status
from .native_store_policy import encode_key
from .policy_integrity import is_remote_policy_source
from .store_policy_projection_budget import projection_fits

if TYPE_CHECKING:
    from .store import GuardStore

_LOGGER = logging.getLogger(__name__)
_PLAN = "policy_decision_projection_plan"
_PROJECT = "policy_decision_projection"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_BASE_TEXT = frozenset({"harness", "scope", "action", "source", "updated_at"})
_BASE_OPTIONAL = frozenset({"artifact_id", "artifact_hash", "workspace", "publisher", "reason", "owner", "expires_at"})
_BASE = _BASE_TEXT | _BASE_OPTIONAL | {"decision_id"}
_DOCUMENT = frozenset(
    {
        "policy_document_schema_version",
        "policy_document_id",
        "policy_document_digest",
        "policy_rule_id",
        "policy_provenance_json",
    }
)
_METADATA_INT = frozenset({"integrity_version", "integrity_generation"})
_METADATA_TEXT = frozenset({"integrity_key_id", "signed_at"})
_DIAGNOSTICS = frozenset({"integrity_status", "integrity_message", "integrity_mode", "integrity_enforcement"})
_CONTEXT = frozenset(
    {"source_receipt_id", "remembered_command", "remembered_context", "workspace_label", "source_scope_path"}
)
_STATUSES = frozenset({"valid", "missing_integrity", "tampered", "unknown_key", "rollback_detected", "degraded_mode"})


def projection_available(store: GuardStore) -> bool:
    """Select a lane before any RPC or integrity generation operation.

    The generic prerequisite provisioner can mint a signing key. Do not run
    it merely to discover whether a remote-only listing or a get needs a
    key: the old paths have intentionally different create_key semantics.
    A preexisting connection scope also cannot take the generation lock
    without inverting the store's lock order.
    """

    if store_connection_scope.owns_scope(store):
        return False
    status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
        return False
    features = set(status.capabilities.features)
    if not {GUARD_STORE_FEATURE, POLICY_PROJECTION_FEATURE, "resident-protocol-v2"} <= features:
        return False
    return ensure_resident_prerequisite(store.guard_home, store=store, provision=False)


def _plan(store: GuardStore, selection: Mapping[str, object]) -> tuple[str, bool]:
    reply = store._native_store_call(_PLAN, selection)
    if (
        not isinstance(reply, dict)
        or set(reply) != {"snapshot_sha256", "needs_integrity"}
        or not isinstance(reply["snapshot_sha256"], str)
        or _DIGEST.fullmatch(reply["snapshot_sha256"]) is None
        or type(reply["needs_integrity"]) is not bool
        or (selection["selection"] == "get" and reply["needs_integrity"] is not True)
    ):
        raise _unavailable("native_guard_store_policy_projection_invalid")
    return reply["snapshot_sha256"], reply["needs_integrity"]


def _refresh(store: GuardStore, *, now: str, create_key: bool) -> tuple[dict[str, object], bytes | None, str | None]:
    # The caller owns the generation lock BEFORE opening this local
    # connection. Finish the transaction before sending either native RPC:
    # the resident cannot read this connection's uncommitted refresh writes.
    with store._connect() as connection:
        state = store._refresh_policy_integrity_state(
            connection, now=now, create_key=create_key, generation_lock_held=True
        )
        key, key_id = store._policy_integrity_secret_material(create=create_key)
    if (
        not isinstance(state, dict)
        or not {"mode", "generation", "key_id", "enforcement"} <= set(state)
        or state["mode"] not in ("protected", "degraded")
        or not isinstance(state["enforcement"], str)
        or (state["generation"] is not None and (type(state["generation"]) is not int or state["generation"] < 0))
        or (state["key_id"] is not None and (not isinstance(state["key_id"], str) or not state["key_id"]))
    ):
        raise _unavailable("native_guard_store_policy_projection_invalid")
    if (key is None) != (key_id is None):
        raise _unavailable("native_guard_store_policy_projection_invalid")
    if key is not None and (not isinstance(key, bytes) or len(key) != 32 or key_id != state.get("key_id")):
        raise _unavailable("native_guard_store_policy_projection_stale")
    return state, key, key_id


def _valid_row(
    row: Any, *, selection: Mapping[str, object], state: Mapping[str, object] | None, contexts_available: bool
) -> bool:
    if not isinstance(row, dict) or not set(row) >= _BASE:
        return False
    allowed = _BASE | _METADATA_INT | _METADATA_TEXT
    if selection["selection"] == "list":
        allowed |= _DOCUMENT
    if contexts_available:
        allowed |= _CONTEXT
    if type(row["decision_id"]) is not int or not all(isinstance(row[field], str) for field in _BASE_TEXT):
        return False
    if not all(row[field] is None or isinstance(row[field], str) for field in _BASE_OPTIONAL):
        return False
    if selection["selection"] == "get" and row["decision_id"] != selection["decision_id"]:
        return False
    if (
        selection["selection"] == "list"
        and selection.get("harness") is not None
        and row["harness"] != selection["harness"]
    ):
        return False
    if any(type(row[name]) is not int for name in _METADATA_INT & set(row)):
        return False
    if any(not isinstance(row[name], str) for name in (_METADATA_TEXT | _DOCUMENT | _CONTEXT) & set(row)):
        return False
    if not is_remote_policy_source(row["source"]):
        if state is None or not set(row) >= _DIAGNOSTICS:
            return False
        allowed |= _DIAGNOSTICS
        status = row["integrity_status"]
        if not isinstance(status, str) or status not in _STATUSES:
            return False
        if row["integrity_message"] is not None and not isinstance(row["integrity_message"], str):
            return False
        if row["integrity_mode"] != state.get("mode") or row["integrity_enforcement"] != state.get("enforcement"):
            return False
    return set(row) <= allowed


def _rows(
    reply: object, *, selection: Mapping[str, object], digest: str, state: Mapping[str, object] | None
) -> list[dict[str, object]]:
    if (
        not isinstance(reply, dict)
        or set(reply) != {"snapshot_sha256", "rows", "contexts_available"}
        or reply["snapshot_sha256"] != digest
        or type(reply["contexts_available"]) is not bool
        or not isinstance(reply["rows"], list)
    ):
        raise _unavailable("native_guard_store_policy_projection_invalid")
    rows = reply["rows"]
    context_ok = reply["contexts_available"]
    if (
        (selection["selection"] == "get" and len(rows) > 1)
        or not all(_valid_row(row, selection=selection, state=state, contexts_available=context_ok) for row in rows)
        or len({row["decision_id"] for row in rows}) != len(rows)
    ):
        raise _unavailable("native_guard_store_policy_projection_invalid")
    if rows and not context_ok:
        # Context is display-only. The Rust snapshot retained all primary
        # fields; a missing context must not turn this into a failed listing.
        _LOGGER.warning("policy source context unavailable: native_policy_projection_context_unavailable")
    return rows


def project_policy_decisions(
    store: GuardStore, *, selection: Mapping[str, object], now: str
) -> list[dict[str, object]] | None:
    """Return None only if the generation lock's pre-dispatch acquisition fails.

    Legacy reads do not wait for a pending writer. If recovery is busy they
    return degraded display diagnostics without changing the state marker.
    Preserve that behaviour by attempting the same zero-wait lock BEFORE the
    first native plan. Never catch an error from the native lane itself.
    """

    with ExitStack() as lock:
        try:
            lock.enter_context(store.hold_policy_integrity_generation_lock(timeout_seconds=0))
        except OSError:
            return None
        # Existing Python listings are not limited by resident frame size.
        # Decide budget/type compatibility with bounded SQL aggregates before
        # the first native plan; never fall back on a native response error.
        with store._connect() as connection:
            fits = projection_fits(connection, selection)
        if not fits:
            return None
        digest, needs_integrity = _plan(store, selection)
        state: dict[str, object] | None = None
        key: bytes | None = None
        key_id: str | None = None
        if needs_integrity:
            state, key, key_id = _refresh(store, now=now, create_key=selection["selection"] == "list")
            # The refresh can reconcile a pending generation, change its
            # durable marker, or find the selected row has disappeared.
            # Always re-plan against committed rows, never the old digest.
            digest, needs_integrity = _plan(store, selection)
        args: dict[str, object] = {**selection, "snapshot_sha256": digest}
        if needs_integrity:
            if state is None:
                raise _unavailable("native_guard_store_policy_projection_invalid")
            args["integrity_state"] = state
            if key is not None:
                args["integrity_key_b64"] = encode_key(key)
                args["integrity_key_id"] = key_id
        else:
            # A list may have become entirely remote after refresh. Its
            # result must not carry local diagnostics or send key material.
            state = None
        reply = store._native_store_call(_PROJECT, args)
        return _rows(reply, selection=selection, digest=digest, state=state)
