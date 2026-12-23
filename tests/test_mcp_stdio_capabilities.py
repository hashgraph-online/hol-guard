"""Server capability declarations and discovery credit."""

import json
import sys

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_capabilities import valid_list_cache, valid_list_metadata
from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages, _parse_mcp_messages
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.parametrize(
    ("number", "priority_ok", "size_ok"),
    [
        ("0.99999999999999999999", True, True),
        ("1.00000000000000000001", False, True),
        ("1e-324", True, True),
        ("-1e-324", False, False),
        ("true", False, False),
        ("1e0", True, True),
    ],
)
def test_resource_numbers_keep_exact_bounds(number, priority_ok, size_ok):
    message = '{"jsonrpc":"2.0","id":1,"result":' + number + "}"
    value = _parse_mcp_messages(message)[0]["result"]
    item = {"name": "readme", "uri": "docs:readme"}
    assert valid_list_metadata("resources", [{**item, "annotations": {"priority": value}}]) is priority_ok
    assert valid_list_metadata("resources", [{**item, "size": value}]) is size_ok
    assert valid_list_cache({"ttlMs": value, "cacheScope": "private"}) is size_ok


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


@pytest.mark.parametrize("field", ["resources", "prompts"])
def test_later_malformed_page_prevents_completion(field):
    pages = _McpDiscoveryPages("2026-07-28")
    first = pages.requests[field][0]
    pages.requests[field].append(5)
    responses = {
        first: {
            "result": {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", field: [], "nextCursor": "next"}
        },
        5: {"result": {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", field: [None]}},
    }
    assert field not in pages.completed_fields(responses, [])


@pytest.mark.parametrize("field", ["tools", "resources", "prompts"])
@pytest.mark.parametrize(
    "hints, valid",
    [
        ({}, False),
        ({"ttlMs": True, "cacheScope": "public"}, False),
        ({"ttlMs": -1, "cacheScope": "private"}, False),
        ({"ttlMs": 10, "cacheScope": []}, False),
        ({"ttlMs": 0.5, "cacheScope": "private"}, True),
        ({"ttlMs": 0, "cacheScope": "public"}, False),
        ({"ttlMs": 0, "cacheScope": "private"}, True),
    ],
)
def test_modern_list_cache_is_consistent_across_pages(field, hints, valid):
    pages = _McpDiscoveryPages("2026-07-28")
    first = pages.requests[field][0]
    pages.requests[field].append(5)
    base = {"resultType": "complete", field: []}
    responses = {
        first: {"result": {**base, "ttlMs": 10, "cacheScope": "private", "nextCursor": "next"}},
        5: {"result": {**base, **hints}},
    }
    assert (field in pages.completed_fields(responses, [])) is valid
