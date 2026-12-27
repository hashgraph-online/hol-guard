"""Scenario-only request encoders for the native daemon handler contract.

The production daemon owns these routes in Rust. Retain the Python vector
encoding here so the independent recorded oracle and strict resident transport
continue to exercise the same questions, without shipping unused wrappers.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard import native_daemon_handler as transport
from codex_plugin_scanner.guard.native_daemon_handler import HandlerDecision, NativeDaemonHandlerError


def native_requests_list(query_string: str, *, guard_home: Path | None = None) -> HandlerDecision:
    return transport._ask({"kind": "requests_list", "query": query_string}, guard_home)


def native_events_cursor(query_string: str, *, guard_home: Path | None = None) -> HandlerDecision:
    return transport._ask({"kind": "events_cursor", "query": query_string}, guard_home)


def _fact(mapping: object, key: str) -> object:
    return mapping.get(key) if isinstance(mapping, dict) else None


def native_headless_action_error(
    operation: str, error_code: str, *, guard_home: Path | None = None
) -> tuple[int, dict[str, Any]]:
    """The status and body of a failed headless app action."""

    decision = transport._ask({"kind": "headless_error", "operation": operation, "error_code": error_code}, guard_home)
    return decision.status, decision.body


def native_headless_cursor_surface_error(*, guard_home: Path | None = None) -> tuple[int, dict[str, Any]]:
    decision = transport._ask({"kind": "headless_cursor_surface"}, guard_home)
    return decision.status, decision.body


def native_headless_action_state(
    harness: str,
    operation: str,
    result: Mapping[str, object],
    *,
    guard_home: Path | None = None,
) -> dict[str, Any]:
    """The app status, message, outcome and proof status of a completed headless app action."""

    managed = result.get("managed_install")
    verification = result.get("verification")
    query: dict[str, object] = {
        "kind": "headless_state",
        "harness": harness,
        "operation": operation,
        "managed_install": {
            "present": isinstance(managed, dict),
            "active_truthy": bool(_fact(managed, "active")),
            "active_is_false": isinstance(managed, dict) and managed.get("active") is False,
        },
        "verification": (
            {
                "installed": bool(verification.get("installed")),
                "command_or_config": bool(verification.get("command_available"))
                or bool(verification.get("config_paths")),
            }
            if isinstance(verification, dict)
            else None
        ),
    }
    return transport._ask(query, guard_home).fields


def native_detection_app_statuses(values: list[object], *, guard_home: Path | None = None) -> list[str]:
    """The app status for each detected harness status."""

    statuses = transport._ask(
        {"kind": "detection_statuses", "values": [str(value) for value in values]}, guard_home
    ).fields["app_statuses"]
    if len(statuses) != len(values):
        raise NativeDaemonHandlerError(transport._OPERATION.invalid)
    return list(statuses)
