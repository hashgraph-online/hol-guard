"""The benign gate's relay evidence drain, and what a failing relay row names: receipts, saved rows, filed intents."""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

from codex_plugin_scanner.guard.local_cli_trust import utc_now
from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
from tests.benign_fp_gate_mcp import _DRAIN_SECONDS, _GATE_DAEMON_SESSION

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
    from codex_plugin_scanner.guard.store import GuardStore


@contextmanager
def evidence_drained(worker: HookWorker) -> Iterator[None]:
    """Bind the gate's lane with its evidence drain, as a daemon host binds it.

    The relay decides only on a lane whose evidence a drain records. The gate's
    worker has no activity writer, so the lane it publishes names no drain and
    the relay defers every call; a daemon host always runs one. Run the cases
    with the resident's writer and its drain, then put the worker back.
    """
    publisher = worker.policy_snapshot_publisher
    started = worker.activity_writer is None
    if started:
        # A daemon host records where its approval center listens; the relay
        # links a setup block's inbox row there and defers without it.
        now = utc_now()
        worker.store.upsert_runtime_state(
            session_id=_GATE_DAEMON_SESSION,
            daemon_host="127.0.0.1",
            daemon_port=4781,
            started_at=now,
            last_heartbeat_at=now,
        )
        worker.activity_writer = ResidentEvidenceClient(store=worker.store)
        worker._start_direct_evidence_drain()  # pyright: ignore[reportPrivateUsage]
        publisher.request_publish()
    deadline = time.monotonic() + _DRAIN_SECONDS
    while not getattr(publisher, "_direct_lane_evidence_bound", False) and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        yield
    finally:
        if started:
            worker._stop_direct_evidence_drain()  # pyright: ignore[reportPrivateUsage]
            worker.activity_writer = None
            worker.store.clear_runtime_state(session_id=_GATE_DAEMON_SESSION)
            publisher.request_publish()


_RECEIPT_KEYS = (
    "artifact_name",
    "policy_decision",
    "approval_source",
    "harness",
    "capabilities_summary",
    "diff_summary",
    "provenance_summary",
)


def _token_fields(token: object) -> dict[str, str] | None:
    """Short prefixes of an approval context token's digests, so a failure names the one that changed."""
    prefix = "guard-approval-context:v1:"
    if not isinstance(token, str) or not token.startswith(prefix):
        return None
    encoded = token[len(prefix) :]
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    return {key: str(value)[:6] for key, value in payload.items() if key != "version"}


def drain_report(worker: HookWorker) -> dict[str, object]:
    """What the evidence drain did, named in a failing case's message."""
    publisher = worker.policy_snapshot_publisher
    drain = getattr(worker, "_direct_evidence_drain", None)
    transport = getattr(publisher, "direct_evidence_transport", None)
    return {
        "drain": None
        if drain is None
        else {name: getattr(drain, name, None) for name in ("pages", "records", "failures", "last_failure")},
        "transport": callable(transport) and transport() is not None,
        "bound": getattr(publisher, "_direct_lane_evidence_bound", None),
        # Which receipts the drain wrote, so a missing review row names its step.
        # The hash prefix and summaries show whether a saved row's hash still matched the call.
        "receipts": [
            {
                **{key: receipt.get(key) for key in _RECEIPT_KEYS},
                "artifact_hash": _token_fields(receipt.get("artifact_hash")),
            }
            for receipt in worker.store.list_receipts(limit=5)
        ],
        # Which saved rows and filed browser intents a saved-exact row's lookup could have matched.
        "saved": _saved_rows(worker.store),
        "filed": _filed_intents(worker.store),
        # The driver ledger: a changed tool schema hash bumps the epoch and ends site grants.
        "ledger": _driver_ledger(worker.store),
        # Every stored decision, newest last: a grant or exact allow the lookup may have read first.
        "decisions": _decision_rows(worker.store),
        # The lookups' audit trail: a stored row the resident refused to read says why here.
        "events": _recent_events(worker.store),
    }


_INTENT_KEYS = ("intent", "operation", "target_origin", "origin_source", "target_path_prefix", "profile_mode")
_HASH_KEYS = (
    "mcp_server_identity_hash",
    "mcp_tool_identity_hash",
    "mcp_schema_hash",
    "driver_identity_hash",
    "session_ref_digest",
)


def _saved_rows(store: GuardStore) -> list[dict[str, object]]:
    return [
        {
            "artifact_id": str(row.get("artifact_id") or "")[:48],
            **{key: row.get(key) for key in ("harness", "scope", "action", "source")},
            "workspace": row.get("workspace") is not None,
        }
        for row in store.list_policy_decisions()[-6:]
    ]


def _filed_intents(store: GuardStore) -> list[dict[str, object]]:
    filed: list[dict[str, object]] = []
    for row in store.list_approval_requests(status=None, limit=6):
        intent = row.get("browser_intent")
        if not isinstance(intent, dict):
            continue
        filed.append(
            {
                "artifact_id": row.get("artifact_id"),
                "status": row.get("status"),
                **{key: intent.get(key) for key in _INTENT_KEYS},
                **{key: str(intent.get(key) or "")[:8] for key in _HASH_KEYS},
                "flags": intent.get("sensitive_surface_flags"),
            }
        )
    return filed


def _driver_ledger(store: GuardStore) -> dict[str, object]:
    try:
        with store._connect() as connection:
            epochs = connection.execute("select driver_key, schema_epoch from guard_browser_driver_ledgers").fetchall()
            tools = connection.execute(
                "select driver_key, tool_name, schema_hash from guard_browser_driver_tools order by tool_name"
            ).fetchall()
    except sqlite3.Error as error:
        return {"error": type(error).__name__}
    return {
        "epochs": {str(key)[:8]: epoch for key, epoch in epochs},
        "tools": [f"{str(key)[:8]}:{name}:{str(schema)[:8]}" for key, name, schema in tools],
    }


_DECISION_KEYS = ("artifact_id", "action", "source", "scope", "harness", "expires_at", "updated_at", "reason")


def _decision_rows(store: GuardStore) -> list[dict[str, object]] | dict[str, str]:
    try:
        with store._connect() as connection:
            cursor = connection.execute("select * from policy_decisions order by rowid")
            columns = [column[0] for column in cursor.description]
            rows = cursor.fetchall()
    except sqlite3.Error as error:
        return {"error": type(error).__name__}
    keep = [(index, name) for index, name in enumerate(columns) if name in _DECISION_KEYS]
    return [{name: _short(str(row[index]))[:120] for index, name in keep} for row in rows[-12:]]


def _short(value: str) -> str:
    """``value`` with each digest cut to its first eight characters, so a selector shows its shape."""
    return re.sub(r"[0-9a-f]{24,}", lambda found: found.group(0)[:8], value)


_EVENT_KEYS = ("reason", "reason_code", "artifact_id", "selector", "harness", "source")


def _recent_events(store: GuardStore) -> list[dict[str, object]] | dict[str, str]:
    try:
        with store._connect() as connection:
            rows = connection.execute(
                "select event_name, payload_json from guard_events order by rowid desc limit 12"
            ).fetchall()
    except sqlite3.Error as error:
        return {"error": type(error).__name__}
    events: list[dict[str, object]] = []
    for name, payload in reversed(rows):
        try:
            fields = json.loads(payload) if payload else {}
        except ValueError:
            fields = {}
        kept = {key: _short(str(fields[key]))[:80] for key in _EVENT_KEYS if isinstance(fields, dict) and key in fields}
        events.append({"event": name, **kept})
    return events
