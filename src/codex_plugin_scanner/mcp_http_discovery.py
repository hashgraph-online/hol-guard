"""Bounded read-only discovery for one operator-selected MCP endpoint."""

from __future__ import annotations

import json
import time
from pathlib import Path

from .mcp_http_transport import DiscoveryStatusError, DiscoveryTransport
from .mcp_remote_verification import RemoteURLValidator
from .mcp_stdio_capabilities import SESSION_VERSIONS, SUPPORTED_VERSIONS
from .mcp_stdio_protocol import (
    _MAX_DISCOVERY_OUTPUT_BYTES,
    _mcp_probe_input,
    _mcp_responses_by_id,
    _McpDiscoveryPages,
    _parse_mcp_messages,
)
from .mcp_tool_schema import SchemaAnalyzerUnavailableError, valid_tool_schemas
from .verification_case import VerificationCase, VerificationResult

_DISCOVERY_SECONDS = 12.0


def _is_notification(message: dict[str, object]) -> bool:
    method = message.get("method")
    return (
        isinstance(method, str)
        and bool(method.strip())
        and not {"id", "result", "error"}.intersection(message)
        and isinstance(message.get("params", {}), dict)
    )


def _discover(client: DiscoveryTransport, version: str) -> set[str]:
    pages = _McpDiscoveryPages(version)
    outgoing = _mcp_probe_input(version).encode()
    transcript = bytearray()
    advertised: set[str] = set()
    for _ in range(5):  # handshake and at most four pages per list
        for frame in outgoing.splitlines():
            request = json.loads(frame)
            method = request["method"]
            if method.endswith("/list") and method.split("/")[0] not in advertised:
                continue
            body = client.exchange(frame, _MAX_DISCOVERY_OUTPUT_BYTES - len(transcript) - 1)
            if method == "notifications/initialized":
                continue
            march_response = version == "2025-03-26" and method.endswith("/list")
            if not body.lstrip().startswith((b"{", b"[") if march_response else b"{"):
                raise ValueError
            messages = _parse_mcp_messages(body, march_response=march_response)
            if march_response:
                messages = [message for message in messages if not _is_notification(message)]
            (reply,) = messages
            if (
                type(reply.get("id")) is not int
                or reply["id"] != request["id"]
                or "method" in reply
                or "error" in reply
                or not isinstance(reply.get("result"), dict)
            ):
                raise ValueError
            if request["id"] == 1:
                result = reply["result"]
                assert isinstance(result, dict)
                if version in SESSION_VERSIONS and result.get("protocolVersion") != version:
                    raise ValueError
                caps = result.get("capabilities")
                if not isinstance(caps, dict):
                    raise ValueError
                advertised = set(caps).intersection(("tools", "prompts", "resources"))
            transcript.extend(body + b"\n")
        outgoing, done = pages.advance(bytes(transcript))
        if len(pages.sent_ids) == 1:
            raise ValueError
        if "skills" in pages.requests:
            advertised.add("skills")
        if "tasks" in pages.requests:
            advertised.add("tasks")
        if done or not outgoing:
            break
    messages = _parse_mcp_messages(bytes(transcript), session=version in SESSION_VERSIONS)
    replies = _mcp_responses_by_id(messages)
    complete = pages.completed_fields(replies, messages)
    if "tools" in complete:
        tools = []
        for request_id in pages.requests["tools"]:
            result = replies[request_id]["result"]
            assert isinstance(result, dict)
            tools.extend(result["tools"])
        if not valid_tool_schemas(tools):
            raise ValueError
    if complete != advertised or time.monotonic() >= client.deadline:
        raise ValueError
    return complete


def verify_selected_endpoint(
    root: Path, payload: object, url: str, version: str, validate_url: RemoteURLValidator
) -> VerificationResult:
    """Never infer permission for another endpoint or protocol from a manifest or response."""

    def report(passed: bool, classification: str, message: str) -> VerificationResult:
        case = VerificationCase("mcp", "HTTPS discovery", passed, message, classification)
        return VerificationResult(passed, (case,), str(root))

    remotes = payload.get("remotes") if isinstance(payload, dict) else None
    if (
        version not in SUPPORTED_VERSIONS
        or not isinstance(remotes, list)
        or not any(isinstance(row, dict) and row.get("url") == url for row in remotes)
        or len(url) > 2048
        or not url.isascii()
        or any(c in url for c in "?#;\\")
        or any(not "!" <= c <= "~" for c in url)
    ):
        return report(
            False, "unsafe-destination", "Select a declared HTTPS endpoint without parameters and a supported version."
        )
    try:
        deadline = time.monotonic() + _DISCOVERY_SECONDS
        parsed, error, addresses = validate_url(url, resolve_dns=True, deadline=deadline)
        if error or not addresses or parsed.path.startswith("//") or "%" in parsed.netloc or parsed.port == 0:
            return report(False, "unsafe-destination", "Endpoint validation failed.")
        fields = _discover(DiscoveryTransport(parsed, addresses[0], version, deadline), version)
    except DiscoveryStatusError as exc:
        if exc.status == 429:
            return report(False, "rate-limited", "Discovery rate limited. No retry attempted.")
        if exc.status in (401, 403):
            return report(False, "auth-required", "Discovery requires authorization. No credentials sent.")
        if 300 <= exc.status < 400:
            return report(False, "unsafe-redirect", "Discovery redirect refused.")
        return report(False, "transport", f"Unexpected discovery status {exc.status}.")
    except SchemaAnalyzerUnavailableError:
        return report(False, "protocol", "Tool schemas could not be checked. Install the scanner dependencies.")
    except TimeoutError:
        return report(False, "transport", "Discovery deadline exceeded.")
    except Exception:
        return report(
            False, "protocol", "Discovery incomplete. Check the selected version, session and list responses."
        )
    summary = ", ".join(sorted(fields)) or "no supported lists advertised"
    return report(True, "discovery", f"MCP {version} discovery completed ({summary}). No tool was called.")
