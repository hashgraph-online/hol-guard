"""MCP stdio tool discovery schemas and pagination."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_protocol import _complete_list_result
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.parametrize("protocol", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize(
    ("fields", "modern_pass", "legacy_pass"),
    [
        ({"name": ""}, False, False),
        ({"name": " "}, False, False),
        ({"name": 5}, False, False),
        ({"name": None}, False, False),
        ({"inputSchema": None}, False, False),
        ({"inputSchema": {"type": "array"}}, False, False),
        ({"outputSchema": []}, False, False),
        ({"outputSchema": {"type": "array"}}, True, False),
        ({"outputSchema": {"type": "object"}}, True, True),
        ({}, True, True),
    ],
)
def test_tool_list_schema_shapes(protocol, fields, modern_pass, legacy_pass):
    tool = {"name": "fixture-reader", "inputSchema": {"type": "object"}} | fields
    tool = {key: value for key, value in tool.items() if value is not None}
    result = {"tools": [tool]}
    if protocol == "2026-07-28":
        result["resultType"] = "complete"
    expected = modern_pass if protocol == "2026-07-28" else legacy_pass

    assert (_complete_list_result({"result": result}, "tools", protocol) is not None) is expected


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize("protocol", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize(
    ("mode", "expected_pages"),
    [
        ("complete", 2),
        ("invalid-schema", 2),
        ("repeat", 2),
        ("overflow", 4),
        ("1024", 2),
        ("1025", 1),
    ],
)
def test_stdio_follows_bounded_pages_in_the_same_process(tmp_path: Path, protocol: str, mode: str, expected_pages: int):
    server_script = textwrap.dedent("""
        import json
        import sys

        protocol, mode = sys.argv[1:]
        page = 0
        previous_cursor = None
        for line in sys.stdin:
            request = json.loads(line)
            method = request["method"]
            if method == "notifications/initialized":
                continue
            response = {"jsonrpc": "2.0", "id": request["id"]}
            result = {"resultType": "complete"} if protocol == "2026-07-28" else {}
            if method == "server/discover":
                if protocol != "2026-07-28":
                    response["error"] = {"code": -32601, "message": "Method unavailable"}
                    print(json.dumps(response), flush=True)
                    break
                result.update(supportedVersions=[protocol], capabilities={"tools": {}})
            elif method == "initialize":
                result.update(protocolVersion=protocol, capabilities={"tools": {}})
            elif method == "tools/list":
                assert request["params"].get("cursor") == previous_cursor
                assert ("_meta" in request["params"]) == (protocol == "2026-07-28")
                page += 1
                schema_type = "array" if mode == "invalid-schema" and page == 2 else "object"
                output_type = "array" if protocol == "2026-07-28" else "object"
                result["tools"] = [{
                    "name": "fixture-reader",
                    "inputSchema": {"type": schema_type},
                    "outputSchema": {"type": output_type},
                }]
                if mode.isdigit() and page == 1:
                    previous_cursor = "x" * int(mode)
                    result["nextCursor"] = previous_cursor
                elif mode in ("repeat", "overflow") or (mode in ("complete", "invalid-schema") and page == 1):
                    previous_cursor = f"private-fixture-{page}" if mode == "overflow" else ""
                    result["nextCursor"] = previous_cursor
            elif method in ("resources/list", "prompts/list"):
                result[method.split("/")[0]] = []
            else:
                raise AssertionError("Unexpected MCP method")
            response["result"] = result
            print(json.dumps(response), flush=True)
        """)
    cases, trace = probe_mcp_stdio_server(
        tmp_path, "sample", {"command": sys.executable, "args": ["-c", server_script, protocol, mode]}
    )

    discovery = next(case for case in cases if case.name == "stdio discovery:sample")
    assert discovery.passed is (mode in ("complete", "1024"))
    assert trace is not None and trace.protocol_version == protocol and not trace.timed_out
    assert trace.discovery_complete is discovery.passed
    assert trace.capabilities == (("prompts", "resources", "tools") if discovery.passed else ())
    assert "private-fixture-" not in trace.stdout
    assert "x" * 1024 not in trace.stdout
    assert sum("toolsCount" in response for response in json.loads(trace.stdout)) == expected_pages
