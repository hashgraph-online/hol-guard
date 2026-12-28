"""Validate verification traces before using them as universal evidence."""

from __future__ import annotations

import re
from collections.abc import Mapping

from .capabilities import public_observation
from .mcp_stdio_capabilities import MCP_PROTOCOL_VERSIONS, SUPPORTED_VERSIONS

_SHA256 = re.compile(r"[a-f0-9]{64}")
_EVIDENCE_TRANSPORTS = (("behavior", "stdio"), ("remote", "streamable-http"))


def redacted_verification_traces(verification: Mapping[str, object] | None) -> list[Mapping[str, object]]:
    """Keep supported, redacted receipts with valid hashes and status fields."""

    traces = verification.get("traces") if verification is not None else None
    if not isinstance(traces, list):
        return []
    accepted: list[Mapping[str, object]] = []
    for trace in traces:
        if not isinstance(trace, Mapping):
            continue
        evidence_hash = trace.get("evidenceHash")
        transport = trace.get("transport")
        protocol = trace.get("protocolVersion")
        capabilities = trace.get("capabilities", [])
        # A redaction flag alone cannot make arbitrary probe metadata public.
        if protocol is not None and protocol not in SUPPORTED_VERSIONS:
            continue
        if not isinstance(capabilities, list) or any(
            not isinstance(item, str) or not public_observation(f"capability:{item}") for item in capabilities
        ):
            continue
        # Only a legacy stdio listing observes tasks. Extension declarations
        # and remote reachability cannot establish a task inventory.
        if "tasks" in capabilities and (transport != "stdio" or protocol != MCP_PROTOCOL_VERSIONS[1]):
            continue
        if (
            (trace.get("evidenceType", "behavior"), transport) not in _EVIDENCE_TRANSPORTS
            or trace.get("redacted") is not True
            or type(trace.get("timed_out")) is not bool
            or not isinstance(evidence_hash, str)
            or not _SHA256.fullmatch(evidence_hash)
        ):
            continue
        status = trace.get("returncode")
        if transport == "streamable-http" and (type(status) is not int or not 100 <= status <= 599):
            continue
        accepted.append(trace)
    return accepted


def successful_stdio_trace(trace: Mapping[str, object]) -> bool:
    """A retained failure receipt never counts as successful discovery."""

    exit_code = trace.get("returncode")
    return (
        trace.get("transport") == "stdio"
        and trace.get("discoveryComplete") is True
        and trace.get("timed_out") is False
        and type(exit_code) is int
        and exit_code == 0
    )


def failed_stdio_case(verification: Mapping[str, object] | None) -> bool:
    """Recognize stdio failures that occur before a receipt can be produced."""
    cases = verification.get("cases") if verification is not None else None
    if not isinstance(cases, list):
        return False
    for case in cases:
        if not isinstance(case, Mapping) or case.get("component") != "mcp" or case.get("passed") is not False:
            continue
        name = case.get("name")
        if isinstance(name, str) and (name.startswith("stdio ") or " · stdio " in name):
            return True
    return False
