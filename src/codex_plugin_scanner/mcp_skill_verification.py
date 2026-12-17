"""Verify files from one selected MCP skill against an optional trusted digest."""

from pathlib import Path

from .mcp_skill_integrity import is_mcp_skill_uri
from .mcp_stdio_verification import probe_mcp_stdio_server
from .verification_case import VerificationCase, VerificationResult


def verify_selected_skill(
    plugin_dir: Path,
    payload: dict[str, object] | list[object] | None,
    server_name: str,
    skill_uri: str,
    expected_manifest: str | None,
    expected_origin: str | None = None,
) -> VerificationResult:
    servers = payload.get("mcpServers") if isinstance(payload, dict) else None
    server = servers.get(server_name) if isinstance(servers, dict) else None
    trace = None
    if not is_mcp_skill_uri(skill_uri):
        cases = [VerificationCase("mcp", "Skill address", False, "Provide a URI ending in SKILL.md", "schema")]
    elif not isinstance(server, dict) or not server.get("command"):
        cases = [VerificationCase("mcp", "Skill server", False, "No named stdio server in .mcp.json", "unavailable")]
    else:
        cases, trace = probe_mcp_stdio_server(
            plugin_dir, server_name, server, skill_uri=skill_uri, expected_origin=expected_origin
        )
    if expected_manifest is not None:
        observed = trace.skill_manifest_sha256 if trace else None
        if observed is None:
            message, classification = "Could not verify the selected skill files", "skill-pin-unavailable"
        elif observed != expected_manifest.lower():
            message, classification = "Skill files or identity changed since the pinned scan", "skill-pin-changed"
        else:
            message, classification = "Skill files and identity match the pinned scan", "skill-pin-match"
        cases.append(VerificationCase("mcp", "Skill pin", classification == "skill-pin-match", message, classification))
    return VerificationResult(
        verify_pass=all(case.passed for case in cases),
        cases=tuple(cases),
        workspace=str(plugin_dir),
        traces=(trace,) if trace is not None else (),
    )
