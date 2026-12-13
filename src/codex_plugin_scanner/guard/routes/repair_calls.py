"""Guard library steps the native daemon's protection repair runs.

The native daemon owns ``POST /v1/protection/repair``: which checks run, in
what order, the confirmation retries, the reasons and the reply. Each call
here is one store step it cannot take natively yet, and reports its outcome
as data rather than raising for an expected failure.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from ..cloud_control.server_control_connect_flow import _repair_command_activity_persistence_health
from ..config import load_guard_config
from ..models import GuardRuntimeRegistration
from ..native_daemon_manage import current_guard_daemon_runtime_fingerprint
from ..runtime.containment_health import containment_health_signals, probe_containment_health
from ..runtime_artifact_reconciliation import repair_failing_managed_harness_hooks
from ..store import GuardStore

_EXPECTED_ERRORS = (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_STALE_FOREIGN_HEARTBEAT_SECONDS = 60.0


def _foreign_row_is_reclaimable(state: Mapping[str, object], *, port: int) -> bool:
    if state.get("daemon_port") == port:
        return True
    heartbeat = state.get("last_heartbeat_at")
    if not isinstance(heartbeat, str) or not heartbeat:
        return True
    try:
        parsed = datetime.fromisoformat(heartbeat.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - parsed).total_seconds()
        return age > _STALE_FOREIGN_HEARTBEAT_SECONDS
    except ValueError:
        return True


def daemon_registration(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Re-registers the serving daemon's runtime row.

    Returns the session the row names afterwards, or ``None`` when it could
    not be written or read. A row another live session owns on another port is
    left alone; a stale or same-port predecessor row is reclaimed.
    """

    from .request_host import load_runtime_identity

    port = args.get("port")
    if not isinstance(port, int):
        return {"session_id": None, "expected": None}
    identity = load_runtime_identity(store.guard_home)
    session_id = identity.get("session_id") or ""
    started_at = identity.get("started_at") or ""
    now = _now()
    try:
        written = store.try_touch_runtime_state(
            session_id=session_id,
            last_heartbeat_at=now,
            timeout_seconds=1.0,
            registration=GuardRuntimeRegistration(
                daemon_host="127.0.0.1",
                daemon_port=port,
                started_at=started_at,
            ),
        )
        state = store.get_runtime_state() if written else None
        if (
            session_id
            and isinstance(state, dict)
            and state.get("session_id") != session_id
            and _foreign_row_is_reclaimable(state, port=port)
        ):
            expected_foreign_session = state.get("session_id")
            expected_foreign_heartbeat = state.get("last_heartbeat_at")
            with store._try_hold_storage_gate(exclusive=False) as gate_held:  # pyright: ignore[reportPrivateUsage]
                if gate_held:
                    with sqlite3.connect(store.path, timeout=1.0) as conn:
                        conn.execute(
                            """
                            update guard_runtime_state
                            set session_id = ?, daemon_host = '127.0.0.1', daemon_port = ?,
                                started_at = ?, last_heartbeat_at = ?
                            where state_key = 'runtime'
                              and session_id = ?
                              and (daemon_port = ? or last_heartbeat_at = ?)
                            """,
                            (
                                session_id,
                                port,
                                started_at,
                                now,
                                expected_foreign_session,
                                port,
                                expected_foreign_heartbeat,
                            ),
                        )
                        conn.commit()
            state = store.get_runtime_state()
    except _EXPECTED_ERRORS:
        state = None
    current = state.get("session_id") if isinstance(state, dict) else None
    return {"session_id": current if isinstance(current, str) else None, "expected": session_id}


def policy_integrity(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Sets up integrity protection, repairing it when it is not protected."""

    del args
    try:
        status = store.setup_policy_integrity(now=_now(), include_items=False)
        if status.get("mode") != "protected":
            status = store.repair_policy_integrity(clear_invalid=False, now=_now(), include_items=False)
    except _EXPECTED_ERRORS:
        return {"failed": True}
    reasons = status.get("degraded_reasons")
    mode = status.get("mode")
    return {
        "failed": False,
        "mode": mode if isinstance(mode, str) else None,
        "reason_count": len(reasons) if isinstance(reasons, list) else 0,
    }


def harness_hooks(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Repairs failing managed harness hooks and reports what stays broken."""

    del args
    unknown = False
    failures: list[str] = []
    try:
        _, failed = repair_failing_managed_harness_hooks(store)
        failures = [str(harness) for harness in failed]
    except _EXPECTED_ERRORS:
        unknown = True
    active = any(
        isinstance(install.get("harness"), str) and install.get("active") is True
        for install in store.list_managed_installs()
    )
    return {"failures": failures, "unknown": unknown, "has_active_hooks": active}


def containment_signals(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Probes containment health now and returns its per-check signals."""

    del args
    try:
        health = probe_containment_health(
            daemon_fingerprint=current_guard_daemon_runtime_fingerprint(),
            guard_home=store.guard_home,
        ).to_dict()
        signals = containment_health_signals(health, now=datetime.now(timezone.utc), guard_home=store.guard_home)
    except _EXPECTED_ERRORS:
        return {"signals": None}
    return {
        "signals": {
            check_id: {
                "status": signal.status.value,
                "reason_code": signal.reason_code,
            }
            for check_id, signal in signals.items()
        }
    }


def decision_stream(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Proves the command-evidence write path, maintains it, and reads its health."""

    del args
    try:
        config = load_guard_config(store.guard_home)
        _repair_command_activity_persistence_health(store)
        store.maintain_command_activity(
            now=datetime.now(timezone.utc),
            detail_retain_days=config.evidence_retain_days,
        )
        health = store.get_command_activity_persistence_health()
    except _EXPECTED_ERRORS:
        return {"unavailable": True}
    return {"unavailable": False, "active_error_count": health.active_error_count}


REPAIR_CALLS = {
    "repair.daemon_registration": daemon_registration,
    "repair.policy_integrity": policy_integrity,
    "repair.harness_hooks": harness_hooks,
    "repair.containment_signals": containment_signals,
    "repair.decision_stream": decision_stream,
}
