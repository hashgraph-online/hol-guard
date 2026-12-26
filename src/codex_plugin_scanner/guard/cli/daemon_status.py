"""Report daemon status without starting, signaling, or repairing a daemon."""

from __future__ import annotations

import os
from pathlib import Path
from typing import cast

from ...version import __version__
from ..native_daemon_manage import _current_state, _daemon_manage  # pyright: ignore[reportPrivateUsage]
from ..native_runtime import native_runtime_status

_FEATURE = "daemon-status-report-v1"
_PID_MAX = (1 << (32 if os.name == "nt" else 31)) - 1


def _offline() -> dict[str, object]:
    return {
        "running": False,
        "version": __version__,
        "cli_version": __version__,
        "daemon_version": None,
    }


def _validated_report(answer: dict[str, object] | None) -> dict[str, object] | None:
    if answer is None or type(answer.get("running")) is not bool:
        return None
    running = cast(bool, answer["running"])
    port = answer.get("port")
    pid = answer.get("pid")
    valid_port = type(port) is int and 0 < port <= 65535
    valid_pid = type(pid) is int and 0 < pid <= _PID_MAX
    if running and not valid_pid:
        return None
    version = answer.get("version")
    daemon_version = answer.get("daemon_version")
    if (
        not isinstance(version, str)
        or answer.get("cli_version") != __version__
        or "daemon_version" not in answer
        or (
            daemon_version is not None
            and (not isinstance(daemon_version, str) or not daemon_version or not running or not valid_port)
        )
        or version != (daemon_version or ("unknown" if running else __version__))
    ):
        return None
    result: dict[str, object] = {
        "running": running,
        "version": version,
        "cli_version": __version__,
        "daemon_version": daemon_version,
    }
    if valid_port:
        result["port"] = port
    if valid_pid:
        result["pid"] = pid
    if running and "pid" in result and "port" in result and answer.get("url") == f"http://127.0.0.1:{port}":
        result["url"] = answer["url"]
    event = answer.get("last_lifecycle_event")
    if isinstance(event, dict):
        result["last_lifecycle_event"] = event
    return result


def _native_status_report(guard_home: Path) -> dict[str, object]:
    args: dict[str, object] = {"cli_version": __version__}
    result = _validated_report(_daemon_manage("status_report", guard_home, args=args, extra_features=(_FEATURE,)))
    if result is None:
        return _offline()
    # Native observation can report absent or stale daemons without the current
    # runtime fingerprint. Recheck only when a live port still needs verification.
    if result["running"] is not True or "port" not in result or "url" in result:
        return result
    try:
        current = _current_state()
    except RuntimeError:
        return result
    enriched = _validated_report(
        _daemon_manage("status_report", guard_home, args={**args, "current": current}, extra_features=(_FEATURE,))
    )
    return result if enriched is None else enriched


def daemon_status_payload(guard_home: Path) -> dict[str, object]:
    status = native_runtime_status()
    if (
        status.available
        and status.compatible
        and status.capabilities is not None
        and _FEATURE in status.capabilities.features
    ):
        result = _native_status_report(guard_home)
    else:
        from .daemon_status_legacy import legacy_daemon_status

        result = legacy_daemon_status(guard_home, __version__)
    # Keep existing JSON order and common CLI sanitization.
    return {"running": result.pop("running"), "guard_home": str(guard_home), **result}
