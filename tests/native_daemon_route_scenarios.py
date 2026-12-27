"""Test-only daemon-route scenario encoders and typed answers.

The native resident owns daemon route, origin, session and resolution policy.
These helpers keep the existing parity-vector and controller test queries
unchanged; production daemon handlers use the shared bound transport directly.
The test support must not be imported by shipped code.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard import native_daemon_route as _transport
from codex_plugin_scanner.guard.native_daemon_route import (
    DAEMON_ROUTE_FEATURE as DAEMON_ROUTE_FEATURE,
)
from codex_plugin_scanner.guard.native_daemon_route import (
    NativeDaemonRouteError as NativeDaemonRouteError,
)
from codex_plugin_scanner.guard.native_resident_decision import shape_fields

_INVALID = "native_daemon_route_payload_invalid"
_ROUTE_CLASSES = frozenset({"extension_control", "local_cli", "none"})
_RESOLVE_OUTCOMES = frozenset(
    {
        "not_matched",
        "missing_required_fields",
        "invalid_scope_contract_version",
        "invalid_scope_contract_digest",
        "resolved",
    }
)
_OPT_STR = (str, type(None))

_CLAIM_KEYS: dict[str, str] = {
    "surface": "surface",
    "action_path": "action_path",
    "harness": "harness",
    "nonce": "nonce",
    "workspace_id": "workspace_id",
    "workspace_id_camel": "workspaceId",
    "location_id": "location_id",
    "location_id_camel": "locationId",
    "daemon_origin": "daemon_origin",
    "daemon_origin_camel": "daemonOrigin",
    "request_id": "request_id",
    "driver": "driver",
    "driver_version": "driver_version",
}
_PAYLOAD_KEYS: dict[str, str] = {
    "harness": "harness",
    "workspace_id": "workspace_id",
    "workspace_id_camel": "workspaceId",
    "location_id": "location_id",
    "location_id_camel": "locationId",
    "daemon_origin": "daemon_origin",
    "daemon_origin_camel": "daemonOrigin",
    "dashboard_session_nonce": "dashboard_session_nonce",
    "driver": "driver",
    "version": "version",
}


@dataclass(frozen=True, slots=True)
class RouteFacts:
    requires_header_token: bool
    session_path: bool
    route_class: str


@dataclass(frozen=True, slots=True)
class OriginDecision:
    allowed: bool
    hosted_origin: bool


@dataclass(frozen=True, slots=True)
class SessionVerdict:
    allowed: bool
    consume_nonce: str | None


@dataclass(frozen=True, slots=True)
class ResolveOutcome:
    outcome: str
    request_id: str | None
    action: str | None
    scope: str | None
    scope_contract_version: str | None
    scope_contract_digest: str | None


def _text(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _text_field(value: object) -> dict[str, str]:
    if value is None:
        return {"state": "absent"}
    if isinstance(value, str):
        return {"state": "text", "value": value.strip()}
    return {"state": "invalid"}


def _list_field(value: object) -> dict[str, object]:
    if value is None:
        return {"state": "absent"}
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return {"state": "strings", "values": list(value)}
    return {"state": "invalid"}


def _strings(value: object) -> list[str] | None:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else None


def _shape(value: object, fields: Mapping[str, Any]) -> dict[str, Any]:
    return shape_fields(value, fields, lambda: NativeDaemonRouteError(_INVALID))


def _decide(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Keep the real shared transport/pin/slot owner; tests may capture just these queries."""
    return _transport._decide(*args, **kwargs)


def native_route_facts(method: str, path: str, *, guard_home: Path | None = None) -> RouteFacts:
    """Route facts for one method and URL path.

    Every call asks the resident: a verdict is never reused, so losing the
    native runtime fails the request closed instead of replaying an old answer.
    """

    def validate(payload: dict[str, Any]) -> None:
        if payload["route_class"] not in _ROUTE_CLASSES:
            raise NativeDaemonRouteError(_INVALID)

    payload = _decide(
        {"kind": "route", "method": method, "path": path},
        guard_home,
        {"requires_header_token": bool, "session_path": bool, "route_class": str},
        validate,
    )
    return RouteFacts(payload["requires_header_token"], payload["session_path"], payload["route_class"])


def native_origin_decision(origin: str, path: str, *, guard_home: Path | None = None) -> OriginDecision:
    """Whether a normalized ``Origin`` may call ``path``, and whether it is a hosted origin."""

    payload = _decide(
        {"kind": "origin", "origin": origin, "path": path},
        guard_home,
        {"allowed": bool, "hosted_origin": bool},
    )
    return OriginDecision(payload["allowed"], payload["hosted_origin"])


def native_strict_loopback_origin(
    raw: str,
    normalized: str | None,
    *,
    guard_home: Path | None = None,
) -> str | None:
    payload = _decide(
        {"kind": "strict_loopback", "raw": raw, "normalized": normalized},
        guard_home,
        {"origin": _OPT_STR},
    )
    return payload["origin"]


def native_session_authorize(
    *,
    method: str,
    path: str,
    claims: Mapping[str, object],
    payload: Mapping[str, object] | None,
    header_nonce: object,
    request_origin: str | None,
    guard_home: Path | None = None,
) -> SessionVerdict:
    """Whether verified session claims authorize a request.

    The claims are the signature-checked token payload; ``payload`` is the
    parsed request body (``None`` for a bodyless request).
    """

    claim_fields: dict[str, object] = {name: _text(claims.get(key)) for name, key in _CLAIM_KEYS.items()}
    claim_fields["allowed_read_paths"] = _strings(claims.get("allowed_read_paths"))
    claim_fields["allowed_action_paths"] = _strings(claims.get("allowed_action_paths"))
    claim_fields["managers"] = _strings(claims.get("managers"))
    body: dict[str, object] | None = None
    if payload is not None:
        body = {name: _text(payload.get(key)) for name, key in _PAYLOAD_KEYS.items()}
        body["managers"] = _list_field(payload.get("managers"))
    answer = _decide(
        {
            "kind": "session_authorize",
            "method": method,
            "path": path,
            "claims": claim_fields,
            "payload": body,
            "header_nonce": _text(header_nonce),
            "request_origin": request_origin,
        },
        guard_home,
        {"allowed": bool, "consume_nonce": _OPT_STR},
    )
    return SessionVerdict(answer["allowed"], answer["consume_nonce"])


def native_resolve_request(
    path: str,
    payload: Mapping[str, object],
    *,
    guard_home: Path | None = None,
) -> ResolveOutcome:
    """Match an approval-resolution route and validate its scope fields."""

    def validate(answer: dict[str, Any]) -> None:
        if answer["outcome"] not in _RESOLVE_OUTCOMES:
            raise NativeDaemonRouteError(_INVALID)

    answer = _decide(
        {
            "kind": "resolve_request",
            "path": path,
            "action": _text_field(payload.get("action")),
            "scope": _text_field(payload.get("scope")),
            "scope_contract_version": _text_field(payload.get("scope_contract_version")),
            "scope_contract_digest": _text_field(payload.get("scope_contract_digest")),
        },
        guard_home,
        {
            "outcome": str,
            "request_id": _OPT_STR,
            "action": _OPT_STR,
            "scope": _OPT_STR,
            "scope_contract_version": _OPT_STR,
            "scope_contract_digest": _OPT_STR,
        },
        validate,
    )
    return ResolveOutcome(
        answer["outcome"],
        answer["request_id"],
        answer["action"],
        answer["scope"],
        answer["scope_contract_version"],
        answer["scope_contract_digest"],
    )


__all__ = [
    "DAEMON_ROUTE_FEATURE",
    "NativeDaemonRouteError",
    "OriginDecision",
    "ResolveOutcome",
    "RouteFacts",
    "SessionVerdict",
    "native_origin_decision",
    "native_resolve_request",
    "native_route_facts",
    "native_session_authorize",
    "native_strict_loopback_origin",
]
