"""Bounded read-only discovery for one operator-selected MCP endpoint."""

from __future__ import annotations

import time
from pathlib import Path

from .mcp_http_transport import DiscoveryStatusError, DiscoveryTransport
from .mcp_remote_verification import RemoteURLValidator
from .mcp_stdio_capabilities import SUPPORTED_VERSIONS
from .mcp_tool_schema import SchemaAnalyzerUnavailableError
from .verification_case import VerificationCase, VerificationResult

_DISCOVERY_SECONDS = 12.0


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
        from .native_mcp_discovery_http import discover_native
        from .native_mcp_discovery_transport import select

        client = DiscoveryTransport(parsed, addresses[0], version, deadline)
        selected_native = select(deadline=deadline)
        if selected_native is None:
            return report(False, "protocol", "The native MCP discovery runtime is unavailable.")
        fields = discover_native(client, version, selected_native)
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
