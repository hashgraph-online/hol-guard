"""Server capability declarations and discovery credit."""

import json
import sys

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.parametrize("version", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize("tools", [None, True, [], {"listChanged": 1}, {"listChanged": False}])
def test_stdio_checks_declared_capabilities_before_crediting_tools(tmp_path, monkeypatch, version, tools):
    def probe(_command, *, input_text, **_kwargs):
        modern = json.loads(input_text)["method"] == "server/discover"
        result = {"capabilities": {"tools": tools, "example.custom": True}}
        if modern:
            result.update(resultType="complete", supportedVersions=[version])
        else:
            result.update(protocolVersion=version)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "result": result},
            {"jsonrpc": "2.0", "id": 2, "result": {"resultType": "complete", "tools": []}},
        ]
        return ScannerProcessResult(0, "\n".join(json.dumps(message) for message in messages), "", False)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", probe)
    _, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    assert trace is not None
    valid = tools == {"listChanged": False}
    assert trace.discovery_complete is valid
    assert trace.capabilities == (("tools",) if valid else ())
    assert trace.protocol_version == (version if valid else None)
    assert (trace.tool_inventory_sha256 is not None) is valid


@pytest.mark.parametrize(
    ("version", "capabilities", "valid"),
    [
        ("2026-07-28", {"extensions": {"example": {}}}, True),
        ("2026-07-28", {"extensions": {"example": None}}, False),
        ("2026-07-28", {"resources": {"subscribe": 1}}, False),
        ("2026-07-28", {"prompts": {"listChanged": "false"}}, False),
        ("2025-11-25", {"experimental": {"example": []}}, False),
        ("2025-11-25", {"tasks": {"cancel": False}}, False),
        ("2025-11-25", {"tasks": {"requests": {"tools": {"call": True}}}}, False),
        ("2025-11-25", {"tasks": {"requests": {"tools": {"call": {}}}}}, True),
    ],
)
def test_stdio_only_sends_list_requests_after_valid_declarations(version, capabilities, valid):
    result = {"capabilities": capabilities}
    if version == "2026-07-28":
        result.update(resultType="complete", supportedVersions=[version])
    else:
        result.update(protocolVersion=version)
    frame = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
    outgoing, done = _McpDiscoveryPages(version).advance(frame)
    assert done is not valid
    assert (b"tools/list" in outgoing) is valid
