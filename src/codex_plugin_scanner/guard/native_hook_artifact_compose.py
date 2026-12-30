"""Hook artifact decision composition answered by the native runtime.

Python gathers evidence (policy config, store rows, scanner results); the
resident composes the action lattice, settles local grants, evaluates saved and
claimed approval reuse, decides the trusted-request override, and selects the
decision copy. There is no Python evaluator: ``native_hook_compose`` raises
``NativeHookComposeError`` for anything but a bound, strictly decoded ``ok``
answer, and the hook pipeline's fail-closed worker exception handling turns
that into an availability response.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from uuid import uuid4

from .native_context import _canonical_request_sha256, _resolve_digest_home, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_resident_wire import _TRANSPORT, _matches_variant

_WIRE = _TRANSPORT["artifact"]
_QUERIES = _WIRE["queries"]
HOOK_ARTIFACT_COMPOSE_FEATURE = _WIRE["feature"]
HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ENTITLEMENT_FEATURE = _QUERIES["package_firewall_entitlement"]["feature"]
HOOK_ARTIFACT_COMPOSE_PACKAGE_REUSE_FEATURE = _QUERIES["package_reuse_settle"]["feature"]
HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ACCESS_FEATURE = _QUERIES["package_firewall_access"]["feature"]
HOOK_ARTIFACT_COMPOSE_POLICY_LOOKUP_FEATURE = _QUERIES["policy_lookup_select"]["feature"]
HOOK_ARTIFACT_COMPOSE_SIGNAL_COMPOSITION_FEATURE = _QUERIES["signal_composition"]["feature"]
HOOK_ARTIFACT_COMPOSE_CODEX_LIVE_ALLOW_FEATURE = _QUERIES["codex_live_allow_precheck"]["feature"]
HOOK_ARTIFACT_COMPOSE_POLICY_TAIL_FEATURE = _WIRE["policy_tail"]
_REQUEST_SCHEMA = _WIRE["request_schema"]
_RESULT_SCHEMA = _WIRE["result_schema"]
_RESIDENT_CODE = re.compile(r"^native_hook_artifact_compose_[a-z_]{1,64}$")
_UNAVAILABLE = "native_hook_artifact_compose_unavailable"
_FIELDS = {kind: frozenset(query["fields"]) for kind, query in _QUERIES.items()}


def _answer_valid(kind: str, payload: dict[str, object]) -> bool:
    return _matches_variant(payload, _QUERIES[kind]["answer"])


class NativeHookComposeError(RuntimeError):
    """No authoritative composition answer; ``code`` says why, for diagnostics."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class NativeHookComposeValidationError(ValueError):
    """The bound healthy owner refused the facts sent with a query."""


def native_hook_compose(kind: str, fields: Mapping[str, object], *, guard_home: Path | None) -> dict[str, object]:
    """Return the resident's answer to one composition query, or raise."""

    expected = _FIELDS.get(kind)
    if expected is None or set(fields) != expected:
        raise NativeHookComposeError("native_hook_artifact_compose_request_invalid")
    try:
        home = _resolve_digest_home(guard_home)
    except (OSError, RuntimeError, ValueError):
        raise NativeHookComposeError("native_hook_artifact_compose_home_unbound") from None
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"hook-artifact-compose-{uuid4().hex}",
        "query": {"kind": kind, **fields},
    }
    try:
        digest = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError):
        raise NativeHookComposeError("native_hook_artifact_compose_request_invalid") from None
    if not ensure_resident_prerequisite(home):
        raise NativeHookComposeError(_UNAVAILABLE)
    response = _resident_request(
        operation="hook_artifact_compose",
        request=request,
        guard_home=home,
        timeout_seconds=_WIRE["timeout_seconds"],
        required_feature=_QUERIES[kind]["feature"],
        response_schema=_RESULT_SCHEMA,
        max_request_bytes=_QUERIES[kind].get("max_request_bytes", _WIRE["max_request_bytes"]),
    )
    if (
        response is None
        or response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        raise NativeHookComposeError(_UNAVAILABLE)
    status, code = response.get("status"), response.get("code")
    if status == "error":
        payload = response.get("payload")
        if (
            code == "native_hook_artifact_compose_validation_refused"
            and isinstance(payload, dict)
            and payload.get("error_type") == "ValueError"
            and isinstance(payload.get("message"), str)
            and len(payload["message"].encode("utf-8")) <= 4096
        ):
            raise NativeHookComposeValidationError(payload["message"])
        reason = code if isinstance(code, str) and _RESIDENT_CODE.fullmatch(code) else _UNAVAILABLE
        raise NativeHookComposeError(reason)
    payload = response.get("payload")
    if status != "ok" or code != "ok" or not isinstance(payload, dict):
        raise NativeHookComposeError("native_hook_artifact_compose_payload_invalid")
    if not _answer_valid(kind, payload):
        raise NativeHookComposeError("native_hook_artifact_compose_payload_invalid")
    return payload


def legacy_live_allow_authorized(fresh_review: Mapping[str, object], guard_home: Path | None) -> bool:
    """Settle a fresh review on a resident that cannot complete it in one call."""
    try:
        settled = native_hook_compose(
            "codex_live_allow_settle",
            {"fresh_review": dict(fresh_review)},
            guard_home=guard_home,
        )
    except NativeHookComposeError:
        return False
    return settled.get("fresh_allow_authorized") is True


__all__ = [
    "HOOK_ARTIFACT_COMPOSE_CODEX_LIVE_ALLOW_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ACCESS_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ENTITLEMENT_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_PACKAGE_REUSE_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_POLICY_LOOKUP_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_POLICY_TAIL_FEATURE",
    "HOOK_ARTIFACT_COMPOSE_SIGNAL_COMPOSITION_FEATURE",
    "NativeHookComposeError",
    "NativeHookComposeValidationError",
    "legacy_live_allow_authorized",
    "native_hook_compose",
]
