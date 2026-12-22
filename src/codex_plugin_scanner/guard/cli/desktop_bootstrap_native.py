"""Text-free wire adapter for the optional local Desktop display projector."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from ..codex_hook_launch_runtime import hook_processes_contained, native_launcher_call
from ..native_runtime import native_runtime_status
from ..native_runtime_request_scope import isolated_native_status_request_context

if TYPE_CHECKING:
    from .commands_dispatch_desktop import DesktopProjectionInputs

_SCHEMA = "guard.desktop-bootstrap-projection.v1"
_FEATURE = "desktop-bootstrap-projection-v1"
_OPERATION = "desktop_bootstrap_projection"
_LIMIT = 128 * 1024
_MAX_ROWS = 512
# Presentation has its own deadline; retain the single outstanding read-only
# helper until its short operation has reaped even if compatibility wins.
_BUDGET = 0.15
_PROJECTOR_SLOT = threading.Lock()
_DECISION = (("block", "deny"), ("allow", "approve"), ("review", "ask", "pending"))
_RISK = (("critical",), ("high", "deny", "block"), ("medium", "review", "ask"))


def _mask(text: str, groups: tuple[tuple[str, ...], ...]) -> int:
    return sum(1 << index for index, group in enumerate(groups) if any(term in text for term in group))


def _wire(values: DesktopProjectionInputs) -> tuple[dict[str, object], list[dict[str, object]]] | None:
    from .commands_dispatch_desktop import _bool, _harness_kind, _int, _text

    status = values["status_payload"]
    pending, receipts, history = values["pending_requests"], values["receipts"], values["approval_history"]
    harnesses = status.get("harnesses")
    apps = [row for row in harnesses if isinstance(row, dict)] if isinstance(harnesses, list) else []
    if max(map(len, (apps, pending, receipts, history))) > _MAX_ROWS:
        return None
    today = datetime.now(timezone.utc).date().isoformat()
    dates = [_text(row.get("created_at")) for row in pending]
    ranks = {value: index for index, value in enumerate(sorted({value for value in dates if value is not None}))}
    summary = values.get("receipt_summary")
    cloud = _text(status.get("cloud_state")) or "local_only"
    if cloud == "local_only":
        cloud_code = "local"
    elif cloud == "paired_waiting":
        cloud_code = "waiting"
    elif cloud in {"connected", "active", "synced", "paired_active"}:
        cloud_code = "connected"
    else:
        cloud_code = "error"
    resolved = values.get("resolved_today_count")

    def is_today(value: object) -> bool:
        return isinstance(value, str) and value.startswith(today)

    def receipt(row: dict[str, object]) -> dict[str, object]:
        decision = (
            _text(row.get("policy_decision")) or _text(row.get("decision")) or _text(row.get("action")) or "observed"
        ).lower()
        return {
            "id": bool(_text(row.get("receipt_id")) or _text(row.get("id"))),
            "decision": _mask(decision, _DECISION),
            "today": is_today(row.get("timestamp") or row.get("created_at")),
            "date": bool(_text(row.get("timestamp")) or _text(row.get("created_at"))),
        }

    def approval(row: dict[str, object], stamp: str | None) -> dict[str, object]:
        candidates = (row.get(key) for key in ("risk", "severity", "risk_level", "policy_action"))
        return {
            "id": bool(_text(row.get("request_id")) or _text(row.get("id"))),
            "risk": _mask(" ".join(text.lower() for text in candidates if isinstance(text, str)), _RISK),
            "date_rank": ranks[stamp] if stamp is not None else None,
        }

    managed = _int(status.get("managed_harnesses"))
    pending_count = _int(status.get("pending_approvals"), len(pending))
    receipt_count = _int(status.get("receipt_count"), len(receipts))
    app_counts = [(_int(row.get("artifact_count")), _int(row.get("warning_count"))) for row in apps]
    resolved_count = resolved if isinstance(resolved, int) and not isinstance(resolved, bool) else None
    receipt_counts = (
        [_int(summary.get("blocked")), _int(summary.get("approved"))] if isinstance(summary, dict) else None
    )
    integers = [managed, pending_count, receipt_count, resolved_count]
    integers.extend(value for pair in app_counts for value in pair)
    integers.extend(receipt_counts or [])
    if any(value is not None and not -(2**63) <= value < 2**63 for value in integers):
        return None
    payload: dict[str, object] = {
        "schema": _SCHEMA,
        "active": _text(status.get("runtime_status")) == "active",
        "managed": managed,
        "pending": pending_count,
        "total_receipts": receipt_count,
        "cloud": cloud_code,
        "apps": [
            {
                "installed": _bool(row.get("installed")),
                "command": _bool(row.get("command_available")),
                "managed": _bool(row.get("managed")),
                "artifacts": artifact_count,
                "warnings": warning_count,
                "kind": _harness_kind(_text(row.get("harness")) or "unknown"),
            }
            for row, (artifact_count, warning_count) in zip(apps, app_counts, strict=True)
        ],
        "approvals": [approval(row, stamp) for row, stamp in zip(pending, dates, strict=True)],
        "receipts": [receipt(row) for row in receipts],
        "resolved_count": resolved_count,
        "history_resolved_today": [
            is_today(row.get("resolved_at")) and row.get("status") != "pending" for row in history
        ],
        "has_oldest": bool(values.get("oldest_pending_at")),
        "receipt_summary": receipt_counts,
    }
    return payload, apps


def _indexed(rows: list[dict[str, object]], index: object, *, limit: int = _MAX_ROWS) -> dict[str, object]:
    if type(index) is not int or not 0 <= index < min(len(rows), limit):
        raise ValueError("invalid desktop projection index")
    return rows[index]


def _validate_reply(result: dict[str, Any], wire: dict[str, Any]) -> None:
    from .commands_dispatch_desktop import _MAX_PENDING_APPROVALS, _MAX_RECENT_RECEIPTS

    def object_fields(value: Any, fields: set[str]) -> dict[str, Any]:
        if not isinstance(value, dict) or value.keys() != fields:
            raise ValueError("invalid desktop projection object")
        return value

    def scalar(value: Any, kind: type, allowed: tuple[object, ...] | None = None) -> None:
        if type(value) is not kind or (allowed is not None and value not in allowed):
            raise ValueError("invalid desktop projection scalar")

    def rows(value: Any, indices: list[int], fields: set[str]) -> None:
        if not isinstance(value, list) or len(value) != len(indices):
            raise ValueError("invalid desktop projection row count")
        for row, index in zip(value, indices, strict=True):
            selected = object_fields(row, fields | {"index"})["index"]
            scalar(selected, int, (index,))

    def selected(index: Any, expected: int | None) -> None:
        if expected is None:
            if index is not None:
                raise ValueError("unexpected desktop projection selection")
        else:
            scalar(index, int, (expected,))

    scalar(result["status"], str, ("setup_required", "attention_required", "ready"))
    scalar(result["message"], str)
    scalar(result["runtimeSource"], str, ("adopted_running" if wire["active"] else "external",))
    daemon = object_fields(result["daemon"], {"running"})
    scalar(daemon["running"], bool, (wire["active"],))
    protection = object_fields(result["protection"], {"state", "detail"})
    scalar(protection["state"], str, ("not_configured", "degraded", "partial", "protected"))
    scalar(protection["detail"], str)
    rows(result["apps"], list(range(len(wire["apps"]))), {"detected", "protection", "detail", "kind"})
    for row, facts in zip(result["apps"], wire["apps"], strict=True):
        scalar(row["detected"], bool)
        scalar(row["protection"], str, ("needs_repair", "protected", "detected", "not_installed"))
        scalar(row["detail"], str)
        scalar(row["kind"], str, (facts["kind"],))
    for field, input_key, maximum, key, choices in (
        ("pendingApprovals", "approvals", _MAX_PENDING_APPROVALS, "risk", ("critical", "high", "medium", "low")),
        ("recentReceipts", "receipts", _MAX_RECENT_RECEIPTS, "decision", ("blocked", "allowed", "review", "observed")),
    ):
        indices = [i for i, row in enumerate(wire[input_key][:maximum]) if row["id"]]
        rows(result[field], indices, {key, "summary"})
        for row in result[field]:
            scalar(row[key], str, choices)
            scalar(row["summary"], str)
    approvals = object_fields(result["approvals"], {"pending", "resolvedToday", "oldestIndex"})
    scalar(approvals["pending"], int, (wire["pending"],))
    scalar(approvals["resolvedToday"], int)
    oldest = min(
        ((row["date_rank"], i) for i, row in enumerate(wire["approvals"]) if row["date_rank"] is not None), default=None
    )
    selected(approvals["oldestIndex"], oldest[1] if oldest is not None and not wire["has_oldest"] else None)
    receipts = object_fields(result["receipts"], {"total", "blockedToday", "approvedToday", "latestIndex"})
    scalar(receipts["total"], int, (wire["total_receipts"],))
    scalar(receipts["blockedToday"], int)
    scalar(receipts["approvedToday"], int)
    latest = next((i for i, row in enumerate(wire["receipts"]) if row["date"]), None)
    selected(receipts["latestIndex"], latest if wire["receipt_summary"] is None else None)
    cloud = object_fields(result["cloud"], {"status", "workspaceName", "detail"})
    scalar(cloud["status"], str, ("not_connected", "syncing", "connected", "error"))
    if cloud["workspaceName"] is not None:
        raise ValueError("unexpected desktop cloud name")
    scalar(cloud["detail"], str)


def _reply(
    output: str,
    values: DesktopProjectionInputs,
    apps: list[dict[str, object]],
    wire: dict[str, Any],
) -> dict[str, object]:
    from .commands_dispatch_desktop import _APP_NAMES, DESKTOP_BOOTSTRAP_SCHEMA, _text

    result: Any = json.loads(output)
    if (
        not isinstance(result, dict)
        or result.pop("schema", None) != _SCHEMA
        or result.keys()
        != {
            "status",
            "message",
            "runtimeSource",
            "daemon",
            "protection",
            "apps",
            "pendingApprovals",
            "recentReceipts",
            "approvals",
            "receipts",
            "cloud",
        }
    ):
        raise ValueError("invalid desktop projection envelope")
    _validate_reply(result, wire)

    def label(row: dict[str, object]) -> tuple[str, str]:
        harness = _text(row.get("harness")) or "unknown"
        return harness, _APP_NAMES.get(harness, harness.replace("-", " ").title())

    if len(result["apps"]) != len(apps):
        raise ValueError("desktop projection lost an app")
    for index, view in enumerate(result["apps"]):
        if view.keys() != {"index", "detected", "protection", "detail", "kind"} or view.pop("index") != index:
            raise ValueError("invalid app projection")
        harness, name = label(apps[index])
        view.update(id=harness, name=name, version=None, lastVerifiedAt=None)
    pending, receipts = values["pending_requests"], values["receipts"]
    for view in result["pendingApprovals"]:
        if view.keys() != {"index", "risk", "summary"}:
            raise ValueError("invalid approval projection")
        row = _indexed(pending, view.pop("index"), limit=20)
        harness, name = label(row)
        request_id = _text(row.get("request_id")) or _text(row.get("id"))
        if request_id is None:
            raise ValueError("invalid approval identity selector")
        view.update(
            id=request_id,
            harness=harness,
            title=f"{name} request",
            createdAt=_text(row.get("created_at")),
            scope=_text(row.get("recommended_scope")) or "request",
        )
    for view in result["recentReceipts"]:
        if view.keys() != {"index", "decision", "summary"}:
            raise ValueError("invalid receipt projection")
        row = _indexed(receipts, view.pop("index"), limit=20)
        harness, name = label(row)
        receipt_id = _text(row.get("receipt_id")) or _text(row.get("id"))
        if receipt_id is None:
            raise ValueError("invalid receipt identity selector")
        view.update(
            id=receipt_id,
            harness=harness,
            title=f"{name} {view['decision']} decision",
            verified=True,
            createdAt=_text(row.get("timestamp")) or _text(row.get("created_at")),
        )
    index = result["approvals"].pop("oldestIndex")
    result["approvals"]["oldestPendingAt"] = values.get("oldest_pending_at") or (
        _text(_indexed(pending, index).get("created_at")) if index is not None else None
    )
    index = result["receipts"].pop("latestIndex")
    summary = values.get("receipt_summary")
    row = _indexed(receipts, index) if index is not None else {}
    result["receipts"]["latestAt"] = (
        _text(summary.get("latest_at"))
        if isinstance(summary, dict)
        else _text(row.get("timestamp")) or _text(row.get("created_at"))
    )
    result["cloud"]["lastSyncAt"] = _text(values["status_payload"].get("last_sync_at"))
    result.update(
        schema=DESKTOP_BOOTSTRAP_SCHEMA,
        coreVersion=values["core_version"],
        dashboard={"available": True, "launchCommandSupported": True},
    )
    return result


def _project(values: DesktopProjectionInputs, deadline: float, cancelled: threading.Event) -> dict[str, object] | None:
    try:
        status = native_runtime_status(deadline_monotonic=deadline, cached_only=True)
        # Desktop's request scope carries any existing verified status even
        # on Windows. A miss stays on compatibility output: this display-only
        # path must never start a new capability probe or alter quarantine.
        if (
            not status.available
            or not status.compatible
            or status.identity is None
            or status.capabilities is None
            or _FEATURE not in status.capabilities.features
        ):
            return None
        facts = _wire(values)
        if facts is None:
            return None
        wire, apps = facts
        encoded = json.dumps(wire, separators=(",", ":"))
        timeout = deadline - time.monotonic()
        if len(encoded) > _LIMIT or timeout <= 0 or cancelled.is_set():
            return None
        if not hook_processes_contained(deadline_monotonic=deadline) or cancelled.is_set():
            return None
        # This trusted opcode computes the pure projection inside the launcher;
        # it never starts a child whose containment requires the answer grace.
        answer = native_launcher_call(
            {"op": _OPERATION, "payload": encoded},
            launcher=status.identity.path,
            deadline=deadline,
        )
        if answer is None or cancelled.is_set() or time.monotonic() >= deadline:
            return None
        output = json.dumps(answer, separators=(",", ":"))
        if len(output.encode("utf-8")) > _LIMIT:
            return None
        return _reply(output, values, apps, wire)
    except (AttributeError, KeyError, OSError, RecursionError, subprocess.TimeoutExpired, TypeError, ValueError):
        return None


def native_desktop_bootstrap(values: DesktopProjectionInputs) -> dict[str, object] | None:
    """Return a projected view, or keep the exact local compatibility report."""
    deadline = time.monotonic() + _BUDGET
    if not _PROJECTOR_SLOT.acquire(blocking=False):
        # Do not start additional helpers while an earlier one is still settling.
        return None
    cancelled = threading.Event()
    finished = threading.Event()
    results: list[dict[str, object] | None] = []
    context = isolated_native_status_request_context()

    def work() -> None:
        try:
            results.append(context.run(_project, values, deadline, cancelled))
        finally:
            # The existing trusted transport owns reaping and any quarantine
            # tracking. Do not release this slot until it actually returns.
            _PROJECTOR_SLOT.release()
            finished.set()

    try:
        threading.Thread(target=work, name="desktop-bootstrap-projector", daemon=True).start()
    except RuntimeError:
        _PROJECTOR_SLOT.release()
        return None
    if not finished.wait(max(0.0, deadline - time.monotonic())) or time.monotonic() >= deadline:
        cancelled.set()
        return None
    return results[0] if results else None
