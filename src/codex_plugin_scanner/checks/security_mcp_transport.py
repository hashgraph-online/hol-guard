"""Pure URL transport observation and shared historical MCP check projection."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from ..models import CheckResult, Finding, Severity


def _is_loopback_host(hostname: str | None) -> bool:
    if hostname is None:
        return False
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def mcp_transport_url_hardened(url: str) -> bool:
    """Observe the existing URL transport predicate without retaining URL text."""
    try:
        parsed = urlparse(url)
        _ = parsed.port
        return bool(
            parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and (parsed.scheme == "https" or (parsed.scheme == "http" and _is_loopback_host(parsed.hostname)))
        )
    except ValueError:
        return False


def check_mcp_transport_urls(urls: list[str], file_path: str) -> CheckResult:
    return check_mcp_transport_facts(tuple(mcp_transport_url_hardened(url) for url in urls), file_path)


def check_mcp_transport_facts(hardened: tuple[bool, ...], file_path: str) -> CheckResult:
    if not hardened:
        return CheckResult(
            name="MCP remote transports are hardened",
            passed=True,
            points=0,
            max_points=0,
            message="The configuration declares no remote MCP URLs.",
            applicable=False,
        )

    issues = [index for index, valid in enumerate(hardened, start=1) if not valid]

    if not issues:
        return CheckResult(
            name="MCP remote transports are hardened",
            passed=True,
            points=4,
            max_points=4,
            message="Remote MCP URLs use hardened transports or stay on loopback for local development.",
        )

    return CheckResult(
        name="MCP remote transports are hardened",
        passed=False,
        points=0,
        max_points=4,
        message=f"Insecure or invalid MCP remote URL declarations: {len(issues)}.",
        findings=tuple(
            Finding(
                rule_id="MCP_REMOTE_URL_INSECURE",
                severity=Severity.HIGH,
                category="security",
                title="MCP remote transport uses an insecure URL",
                description=f"Remote endpoint declaration {index} requires a valid HTTPS or loopback HTTP URL.",
                remediation="Use HTTPS and keep credentials out of URLs. Reserve HTTP for localhost.",
                file_path=file_path,
            )
            for index in issues
        ),
    )
