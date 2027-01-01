"""Passive native discovery over the existing endpoint-bound HTTPS transport."""

from __future__ import annotations

import base64
import hashlib
import json
import time

from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object
from codex_plugin_scanner.mcp_tool_schema import SchemaAnalyzerUnavailableError
from codex_plugin_scanner.version import __version__

from .mcp_stdio_capabilities import SESSION_VERSIONS
from .mcp_stdio_protocol import _mcp_probe_input, _mcp_responses_by_id, _parse_mcp_messages
from .native_mcp_discovery_callbacks import analyzer_verdict
from .native_mcp_discovery_compat import PassiveHistory, deep_json
from .native_mcp_discovery_session import NativeDiscoveryExchange
from .native_mcp_discovery_transport import (
    DiscoveryUnavailableError,
    PinnedDiscoveryTransport,
)

SCHEMA = "guard.scanner-mcp-discovery-http.v1"
CAP = 256 * 1024
MAX_WIRE = 2 * 1024 * 1024
DISCOVERY_FIELDS = frozenset(("tools", "prompts", "resources", "tasks", "skills"))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _reject_constant(_):
    raise ValueError("Invalid numeric value")


def _digest(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _fields(value: object) -> set[str]:
    if not isinstance(value, list) or not all(isinstance(field, str) and field in DISCOVERY_FIELDS for field in value):
        raise DiscoveryUnavailableError("Native discovery fields invalid")
    if len(set(value)) != len(value):
        raise DiscoveryUnavailableError("Native discovery fields duplicated")
    return set(value)


def _request(call, operation, **data):
    wire = json.dumps(
        {"schema": SCHEMA, "operation": operation, **data},
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    if len(wire) > MAX_WIRE:
        raise DiscoveryUnavailableError("Native HTTP request exceeds bound")
    raw = call(wire)
    if not isinstance(raw, bytes) or len(raw) > MAX_WIRE:
        raise DiscoveryUnavailableError("Native HTTP response exceeds bound")
    response = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json_object, parse_constant=_reject_constant)
    if (
        not isinstance(response, dict)
        or set(response) != {"schema", "request_sha256", "body"}
        or response["schema"] != SCHEMA
        or response["request_sha256"] != hashlib.sha256(wire).hexdigest()
        or not isinstance(response["body"], dict)
        or response["body"].get("operation") != operation
    ):
        raise DiscoveryUnavailableError("Native HTTP response binding invalid")
    return response["body"]


def discover_native(client, version: str, transport: PinnedDiscoveryTransport) -> set[str]:
    """Only the existing prevalidated client can exchange endpoint bytes."""

    def call(wire: bytes) -> bytes:
        if time.monotonic() >= client.deadline:
            raise TimeoutError
        return transport.call(wire, deadline=client.deadline)

    from .mcp_http_discovery import accept_observed_http_reply, complete_observed_http

    session = NativeDiscoveryExchange(call, version, __version__)
    history = PassiveHistory()
    compatible_pages = None
    outgoing = session.initial
    transcript = b""
    advertised: set[str] = set()
    for _ in range(5):
        for frame in outgoing.splitlines():
            if time.monotonic() >= client.deadline:
                raise TimeoutError
            request = json.loads(frame, object_pairs_hook=unique_json_object)
            method = request.get("method")
            if not isinstance(method, str) or method not in {
                "initialize",
                "server/discover",
                "notifications/initialized",
                *(f"{field}/list" for field in DISCOVERY_FIELDS),
            }:
                raise DiscoveryUnavailableError("Native HTTP method is not passive discovery")
            if method.endswith("/list") and method.split("/")[0] not in advertised:
                continue
            request_id = request.get("id", 0)
            if type(request_id) is not int:
                raise DiscoveryUnavailableError("Native HTTP request identifier invalid")
            if len(transcript) >= CAP:
                raise DiscoveryUnavailableError("HTTP discovery transcript exceeds limit")
            body = client.exchange(frame, CAP - len(transcript) - 1)
            if len(body) > CAP - len(transcript) - 1:
                raise DiscoveryUnavailableError("HTTP discovery reply exceeds limit")
            expected = transcript if method == "notifications/initialized" else transcript + body + b"\n"
            if compatible_pages is None and method != "notifications/initialized" and deep_json(body):
                # The endpoint reply has already been observed. Reconstruct
                # only parser state from prior rounds, never repeat an exchange.
                observed = accept_observed_http_reply(body, version, method, request_id, advertised)
                migrated = history.restore(expected, version, None)
                if migrated is None or session.initial != _mcp_probe_input(version).encode():
                    raise DiscoveryUnavailableError("Unsupported deep HTTP discovery state")
                if request_id != 1:
                    previous = _mcp_responses_by_id(
                        _parse_mcp_messages(transcript, session=version in SESSION_VERSIONS)
                    )
                    lifecycle = previous.get(1, {}).get("result")
                    caps = lifecycle.get("capabilities") if isinstance(lifecycle, dict) else None
                    if not isinstance(caps, dict):
                        raise DiscoveryUnavailableError("HTTP discovery capability history invalid")
                    historic = set(caps).intersection(("tools", "prompts", "resources"))
                    historic.update(field for field in ("tasks", "skills") if field in migrated.requests)
                    if historic != advertised:
                        raise DiscoveryUnavailableError("HTTP capability history disagrees with issued frames")
                compatible_pages = migrated
                advertised = observed
                transcript = expected
                continue
            if compatible_pages is not None:
                if method != "notifications/initialized":
                    advertised = accept_observed_http_reply(body, version, method, request_id, advertised)
                    transcript = expected
                continue
            receipt = _request(
                call,
                "http_exchange",
                version=version,
                request_id=request_id,
                method=method,
                body_base64=_b64(body),
                transcript_base64=_b64(transcript),
            )
            if set(receipt) != {
                "operation",
                "advertised",
                "transcript_base64",
            } or receipt["transcript_base64"] != _b64(expected):
                raise DiscoveryUnavailableError("Native HTTP capture does not match observed bytes")
            transcript = expected
            if request_id == 1:
                advertised = _fields(receipt["advertised"])
            elif receipt["advertised"] is not None:
                raise DiscoveryUnavailableError("Unexpected HTTP capability evidence")
        if compatible_pages is not None:
            outgoing, done = compatible_pages.advance(transcript)
            if len(compatible_pages.sent_ids) == 1:
                raise DiscoveryUnavailableError("Historical HTTP lifecycle incomplete")
            advertised.update(field for field in ("tasks", "skills") if field in compatible_pages.requests)
            if done or not outgoing:
                break
            continue
        outgoing, done = session.advance(transcript)
        history.remember(transcript, (outgoing, done))
        state = session.state
        if state is None or not isinstance(state.get("page"), dict):
            raise DiscoveryUnavailableError("Native HTTP lifecycle state unavailable")
        page = state["page"]
        sent = page.get("sent")
        requests = page.get("requests")
        if (
            not isinstance(sent, list)
            or len(sent) <= 1
            or not all(type(i) is int for i in sent)
            or not isinstance(requests, list)
        ):
            raise DiscoveryUnavailableError("Native HTTP lifecycle incomplete")
        for req in requests:
            if (
                not isinstance(req, dict)
                or not isinstance(req.get("field"), str)
                or req["field"] not in DISCOVERY_FIELDS
            ):
                raise DiscoveryUnavailableError("Invalid native HTTP request state")
            if req["field"] in {"skills", "tasks"}:
                advertised.add(req["field"])
        if done or not outgoing:
            break
    if compatible_pages is not None:
        return complete_observed_http(transcript, compatible_pages, version, advertised, client.deadline)
    state = session.state
    if state is None or not isinstance(state.get("page"), dict):
        raise DiscoveryUnavailableError("Native HTTP final state unavailable")
    evidence = {
        "version": version,
        "state": state["page"],
        "transcript_base64": _b64(transcript),
        "advertised": sorted(advertised),
    }
    prepared = _request(call, "http_prepare", **evidence)
    if set(prepared) != {"operation", "evidence_sha256", "tools_json"} or not _digest(prepared["evidence_sha256"]):
        raise DiscoveryUnavailableError("Invalid native analyzer evidence")
    verdict = analyzer_verdict(prepared["tools_json"])
    if verdict == "unavailable":
        raise SchemaAnalyzerUnavailableError("Bundled schema analyzer unavailable")
    if verdict == "invalid":
        raise ValueError("Invalid discovered tool schemas")
    result = _request(
        call,
        "http_finish",
        **evidence,
        evidence_sha256=prepared["evidence_sha256"],
        analyzer=verdict,
    )
    if (
        set(result) != {"operation", "evidence_sha256", "fields"}
        or result["evidence_sha256"] != prepared["evidence_sha256"]
    ):
        raise DiscoveryUnavailableError("Native HTTP evidence receipt mismatch")
    fields = _fields(result["fields"])
    if fields != advertised or time.monotonic() >= client.deadline:
        raise ValueError("HTTP discovery incomplete")
    return fields
