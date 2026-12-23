"""Bounded reachability and rate-limit evidence for remote MCP servers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
import urllib.parse
from contextlib import suppress
from typing import Protocol

from .mcp_oauth_metadata import MetadataProbe, probe_remote_authorization_metadata
from .pinned_https import rate_limit_details
from .verification_case import AuthorizationMetadata, RemoteRateLimit, RuntimeTrace, VerificationCase, rate_limited_case

MCP_REMOTE_TIMEOUT_SECONDS = 3.0


class RemoteURLValidator(Protocol):
    def __call__(
        self, url: str, *, resolve_dns: bool, deadline: float | None
    ) -> tuple[urllib.parse.ParseResult, str | None, tuple[str, ...]]: ...


def _remote_origin(parsed: urllib.parse.ParseResult) -> tuple[str, int]:
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        with suppress(UnicodeError):
            host = host.encode("idna").decode("ascii").rstrip(".")
    return host, parsed.port or 443


def _remote_evidence_url(parsed: urllib.parse.ParseResult) -> str:
    hostname = parsed.hostname or "invalid-host"
    if ":" in hostname:
        hostname = f"[{hostname}]"
    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        port = ""
    return urllib.parse.urlunparse((parsed.scheme, f"{hostname}{port}", parsed.path, "", "", ""))


def _authorization_metadata(details: dict[str, object]) -> AuthorizationMetadata:
    """Summarize advertised configuration without claiming a token was tested."""
    resource = details.get("metadataStatus")
    if resource in ("invalid", "unsafe"):
        return "resource-invalid"
    if resource != "verified":
        return "unverified"
    if details.get("status") == "invalid":
        return "issuer-invalid"
    missing = details.get("unadvertisedScopeCount")
    if type(missing) is int and missing > 0:
        return "scope-gap"
    if details.get("status") == "verified":
        return "advertised"
    return "unverified"


def _remote_probe_trace(
    *,
    evidence_url: str,
    status: int,
    auth_required: bool | None,
    details: dict[str, object] | None = None,
    rate_limit: dict[str, int] | None = None,
) -> RuntimeTrace:
    """Record bounded reachability without presenting it as local behavior or credentialed access."""
    payload: dict[str, object] = {"authRequired": auth_required, "status": status}
    if details:
        payload["authorization"] = details
    if rate_limit is not None:
        payload["rateLimit"] = rate_limit
    observed_limit = None
    if rate_limit is not None:
        observed_limit = RemoteRateLimit("endpoint", rate_limit.get("retryAfterSeconds"))
    elif details is not None and isinstance(metadata_limit := details.get("rateLimit"), dict):
        delay = metadata_limit.get("retryAfterSeconds")
        observed_limit = RemoteRateLimit(
            "resource-metadata" if details.get("metadataStatus") == "rate-limited" else "issuer-metadata",
            delay if type(delay) is int else None,
        )
    summary = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    evidence_hash = hashlib.sha256(f"{evidence_url}\n{summary}".encode()).hexdigest()
    return RuntimeTrace(
        component="mcp",
        name="remote",
        command=(),
        returncode=status,
        stdout=summary,
        stderr="[remote probe response redacted]",
        transport="streamable-http",
        evidence_hash=evidence_hash,
        evidence_type="remote",
        remote_rate_limit=observed_limit,
        authorization_metadata=(
            _authorization_metadata(details)
            if status in (401, 403) and details is not None and observed_limit is None
            else None
        ),
    )


def check_mcp_http(
    remotes: list[object],
    *,
    online: bool,
    validate_url: RemoteURLValidator,
    probe: MetadataProbe,
    rate_limited_origins: set[tuple[str, int]] | None = None,
) -> tuple[list[VerificationCase], list[RuntimeTrace]]:
    cases: list[VerificationCase] = []
    traces: list[RuntimeTrace] = []
    if rate_limited_origins is None:
        rate_limited_origins = set()
    for index, remote in enumerate(remotes, start=1):
        if not isinstance(remote, dict):
            continue
        url = str(remote.get("url", ""))
        if not url:
            continue
        deadline = time.monotonic() + MCP_REMOTE_TIMEOUT_SECONDS if online else None
        parsed, validation_error, addresses = validate_url(url, resolve_dns=online, deadline=deadline)
        endpoint_label = f"remote #{index}"
        if validation_error is not None:
            cases.append(VerificationCase("mcp", "remote destination", False, validation_error, "unsafe-destination"))
            continue
        if online:
            assert deadline is not None
            origin = _remote_origin(parsed)
            if origin in rate_limited_origins:
                cases.append(
                    VerificationCase(
                        "mcp",
                        "remote reachability",
                        False,
                        f"Skipped rate-limited origin: {endpoint_label}",
                        "rate-limited",
                    )
                )
                continue
            try:
                timeout_seconds = deadline - time.monotonic()
                if timeout_seconds <= 0:
                    raise TimeoutError
                challenge = probe(
                    parsed,
                    addresses,
                    timeout_seconds=timeout_seconds,
                    max_body_bytes=0,
                )
                status = challenge.status
                if status == 429:
                    rate_limited_origins.add(origin)
                    rate_limit = rate_limit_details(challenge)
                    traces.append(
                        _remote_probe_trace(
                            evidence_url=_remote_evidence_url(parsed),
                            status=status,
                            auth_required=None,
                            rate_limit=rate_limit,
                        )
                    )
                    cases.append(
                        rate_limited_case("remote reachability", f"Rate limited: {endpoint_label}", rate_limit)
                    )
                elif time.monotonic() >= deadline:
                    raise TimeoutError
                elif status in (401, 403):
                    authorization_details: dict[str, object] = {"metadataStatus": "not-probed"}
                    try:
                        metadata_cases, authorization_details = probe_remote_authorization_metadata(
                            parsed,
                            addresses,
                            probe=probe,
                            deadline=deadline,
                            headers=challenge.headers,
                        )
                        cases.extend(metadata_cases)
                        if "rateLimit" in authorization_details:
                            rate_limited_origins.add(origin)
                    except Exception:
                        cases.append(
                            VerificationCase(
                                "mcp",
                                "remote auth metadata",
                                False,
                                f"Authorization metadata probe failed for {endpoint_label}",
                                "authorization-metadata",
                            )
                        )
                        authorization_details = {"metadataStatus": "probe-failed"}
                    traces.append(
                        _remote_probe_trace(
                            evidence_url=_remote_evidence_url(parsed),
                            status=status,
                            auth_required=True,
                            details=authorization_details,
                        )
                    )
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote auth",
                            True,
                            f"Auth required for {endpoint_label}",
                            "auth-required",
                        )
                    )
                elif status == 405:
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote reachability",
                            True,
                            f"GET returned 405 for {endpoint_label}. Discovery unverified. "
                            "Use --mcp-discovery URL VERSION only with permission to send POST requests.",
                            "discovery-skipped",
                        )
                    )
                elif 200 <= status < 300:
                    traces.append(
                        _remote_probe_trace(
                            evidence_url=_remote_evidence_url(parsed),
                            status=status,
                            auth_required=False,
                        )
                    )
                    cases.append(VerificationCase("mcp", "remote reachability", True, f"Reachable: {endpoint_label}"))
                elif 300 <= status < 400:
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote reachability",
                            False,
                            f"Redirect refused for {endpoint_label}",
                            "unsafe-redirect",
                        )
                    )
                else:
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote reachability",
                            False,
                            f"HTTP {status} for {endpoint_label}",
                            "transport",
                        )
                    )
            except TimeoutError:
                cases.append(
                    VerificationCase("mcp", "remote reachability", False, f"Timed out: {endpoint_label}", "transport")
                )
            except Exception:
                cases.append(
                    VerificationCase(
                        "mcp",
                        "remote reachability",
                        False,
                        f"Transport failure for {endpoint_label}",
                        "transport",
                    )
                )
        else:
            cases.append(
                VerificationCase(
                    "mcp",
                    "remote reachability",
                    True,
                    f"Offline mode skipped: {endpoint_label}",
                    "offline-skip",
                )
            )
    return cases, traces
