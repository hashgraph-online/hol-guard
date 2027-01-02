"""Server capability declarations and discovery credit."""

import json
import sys

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.usefixtures("native_hook_force")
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
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", "tools": []},
            },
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


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("version", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize(
    ("field", "item", "valid"),
    [
        ("resources", {"name": "readme", "uri": "docs:readme", "size": 0}, True),
        ("resources", {"name": "readme"}, False),
        ("resources", {"name": "readme", "uri": "docs:readme", "size": True}, False),
        ("resources", {"name": "readme", "uri": "docs:readme", "annotations": {"priority": 2}}, False),
        ("resources", {"name": "readme", "uri": "docs:readme", "annotations": {"audience": ["user"]}}, True),
        ("resources", {"name": "readme", "uri": "docs:readme", "annotations": {"audience": [1]}}, False),
        ("resources", {"name": "readme", "uri": "docs:readme", "mimeType": []}, False),
        ("prompts", {"name": "format", "arguments": [{"name": "style", "required": False}]}, True),
        ("prompts", {"name": "format", "arguments": [{"name": "style", "required": "false"}]}, False),
        ("prompts", {"name": "format", "arguments": [None]}, False),
        ("prompts", {"name": "format", "arguments": [{"name": "style"}, {"name": "style"}]}, False),
        ("prompts", {"name": "format", "description": {}}, False),
        ("prompts", "private-prompt", False),
    ],
)
def test_advertised_list_entries_gate_inventory(tmp_path, monkeypatch, version, field, item, valid):
    def probe(_command, *, input_text, **_kwargs):
        lifecycle = {"capabilities": {"tools": {}, field: {}}}
        if json.loads(input_text)["method"] == "server/discover":
            lifecycle.update(resultType="complete", supportedVersions=[version])
        else:
            lifecycle.update(protocolVersion=version)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "result": lifecycle},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", "tools": []},
            },
            {
                "jsonrpc": "2.0",
                "id": 3 if field == "resources" else 4,
                "result": {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", field: [item]},
            },
        ]
        return ScannerProcessResult(0, "\n".join(json.dumps(message) for message in messages), "", False)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", probe)
    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    assert trace is not None and trace.protocol_version == version
    assert trace.discovery_complete is valid
    assert (trace.tool_inventory_sha256 is not None) is valid
    assert "private-prompt" not in str((trace, cases))
    if not valid:
        assert any(f"{field}/list" in case.message for case in cases if not case.passed)
