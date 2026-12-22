"""Bound native archive decision transport for local supply-chain protection.

The resident determines whether an archive binding is required and verifies
and binds approved local archive downloads. This adapter preserves the native
request/response identity, error and circuit behavior and applies only the
resident's returned edits. The old Python MCP proxy decision drivers live in
the regression checkout; installed MCP sessions use the Rust relay.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any
from uuid import uuid4

from .native_context import _canonical_request_sha256, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_resident_prerequisite_reason import prerequisite_unavailable_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

MCP_PROXY_ARCHIVE_VERIFY_FEATURE = "mcp-proxy-archive-verify-v1"
MCP_PROXY_ARCHIVE_BINDING_REQUIRED_FEATURE = "mcp-proxy-archive-binding-required-v1"
_REQUEST_SCHEMA = "guard-mcp-proxy-decision-request.v1"
_RESULT_SCHEMA = "guard-mcp-proxy-decision-result.v1"
_OPERATION = "mcp_proxy_decide"
_MAX_REQUEST_BYTES = 5 * 1024 * 1024
_TIMEOUT_SECONDS = 10.0


class NativeMcpProxyDecisionError(ValueError):
    """No authoritative native answer; callers must fail closed."""


def _fail(code: str) -> NativeMcpProxyDecisionError:
    return NativeMcpProxyDecisionError(code)


def _round_trip(
    query: Mapping[str, object], guard_home: Path, required_feature: str
) -> tuple[dict[str, Any], str, str]:
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"mcp-proxy-decision-{uuid4().hex}",
        "query": dict(query),
    }
    try:
        digest = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError) as error:
        raise _fail("native_mcp_proxy_decision_request_invalid") from error
    if not ensure_resident_prerequisite(guard_home):
        raise _fail(prerequisite_unavailable_code("native_mcp_proxy_decision_prerequisite_unavailable", guard_home))
    response = _resident_request(
        operation=_OPERATION,
        request=request,
        guard_home=guard_home,
        timeout_seconds=_TIMEOUT_SECONDS,
        required_feature=required_feature,
        response_schema=_RESULT_SCHEMA,
        max_request_bytes=_MAX_REQUEST_BYTES,
        record_success=False,
    )
    if response is None:
        # ``_resident_request`` already recorded the transport, malformed, status or
        # schema failure; recording it again would double-count one outage.
        raise _fail("native_mcp_proxy_decision_unavailable")
    if (
        response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        _record_failure(guard_home, "native_mcp_proxy_decision_binding_mismatch")
        raise _fail("native_mcp_proxy_decision_unavailable")
    if response.get("status") != "ok" or response.get("code") != "ok":
        # A bound refusal is the resident's answer for this exact request, not
        # an outage: it must not count toward the shared availability circuit.
        _record_success(guard_home)
        raise _fail("native_mcp_proxy_decision_refused")
    payload = response.get("payload")
    if not isinstance(payload, dict):
        _record_failure(guard_home, "native_mcp_proxy_decision_payload_invalid")
        raise _fail("native_mcp_proxy_decision_payload_invalid")
    return payload, digest, str(request["request_id"])


def _archive_decide(query: Mapping[str, object], *, guard_home: Path, required_feature: str) -> dict[str, Any]:
    """Return one fully decided archive answer; archive callers supply no lazy facts."""

    payload, _digest, _request_id = _round_trip(dict(query), guard_home, required_feature)
    if payload.get("need") is not None:
        # The previous no-supplier route rejected this without tripping the circuit.
        raise _fail("native_mcp_proxy_decision_need_unsupplied")
    _record_success(guard_home)
    return payload


def _record_success(guard_home: Path) -> None:
    status = native_runtime_status()
    if status.identity is not None:
        native_record_resident_success(status.identity.sha256, guard_home)


def _record_failure(guard_home: Path, reason: str) -> None:
    status = native_runtime_status()
    if status.identity is not None:
        native_record_resident_failure(status.identity.sha256, guard_home, reason=reason)


def native_external_archive_bind(
    params: Any,
    downloads: Sequence[Any],
    *,
    requires_binding: bool,
    guard_home: Path,
) -> Any | None:
    """``params`` (request params or a launch argv) bound to verified local archives.

    The resident re-verifies every download (single-link, read-only regular file
    with the recorded size and SHA-256) before binding. ``None`` means it refused
    (fail closed). Only the resident's edits are applied, so key order and number
    formatting of the forwarded request stay what the client sent.
    """

    payload = _archive_decide(
        {
            "check": "external_archive_bind",
            "params": params,
            "downloads": [
                {
                    "source_url": download.source_url,
                    "path": str(download.path),
                    "size": download.size,
                    "sha256": download.sha256,
                }
                for download in downloads
            ],
            "requires_binding": requires_binding,
        },
        guard_home=guard_home,
        required_feature=MCP_PROXY_ARCHIVE_VERIFY_FEATURE,
    )
    kind = payload.get("kind")
    if kind == "unchanged":
        return deepcopy(params)
    edits = payload.get("edits")
    if kind != "bound" or not isinstance(edits, list):
        return None
    bound = deepcopy(params)
    for edit in edits:
        slot: Any = bound
        *parents, last = edit["path"]
        for step in parents:
            slot = slot[step]
        slot[last] = edit["value"]
    return bound


def _evaluation_entries(evaluation: object, name: str) -> list[object]:
    """One list-valued field of an evaluation, as the resident reads it.

    Anything that is not a list or a tuple carries no entries, exactly as the
    callers that used to read these fields themselves treated it.
    """

    value = getattr(evaluation, name, ())
    return list(value) if isinstance(value, (list, tuple)) else []


def native_external_archive_binding_required(evaluation: object, *, guard_home: Path) -> bool:
    """Whether ``evaluation`` only permits a request bound to its verified archives.

    The evaluator owns what its own reasons mean, so the answer comes from the
    resident. An unreachable resident answers ``True``: demanding a binding the
    caller cannot produce blocks the install, which is the closed direction.
    """

    try:
        payload = _archive_decide(
            {
                "check": "external_archive_binding_required",
                "evaluation": {
                    name: _evaluation_entries(evaluation, name)
                    for name in ("external_archive_source_hashes", "reasons", "packages")
                },
            },
            guard_home=guard_home,
            required_feature=MCP_PROXY_ARCHIVE_BINDING_REQUIRED_FEATURE,
        )
    except (NativeMcpProxyDecisionError, TypeError, ValueError):
        return True
    required = payload.get("required")
    return required if isinstance(required, bool) else True
