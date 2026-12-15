"""MCP stdio tool discovery schemas and pagination."""

import hashlib
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _complete_list_result, _tool_inventory
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server
from codex_plugin_scanner.verification import _prefixed_traces
from codex_plugin_scanner.verification_case import RuntimeTrace


def test_stdio_receipt_counts_captured_bytes_before_diagnostic_escaping(tmp_path, monkeypatch):
    stdout = b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}}}}\n'
    stdout += b'{"jsonrpc":"2.0","id":2,"result":{"tools":[],"extra":"\xc3\xa9"}}'

    def capture(raw):
        text = raw.decode(errors="backslashreplace")
        process = ScannerProcessResult(0, stdout.decode(), text, stdout_bytes=stdout, stderr_bytes=raw)
        monkeypatch.setattr(
            "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", lambda *a, **k: process
        )
        _, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
        assert trace is not None and trace.discovery_complete
        assert trace.stderr == f"[stderr redacted; {len(raw)} bytes; sha256={hashlib.sha256(raw).hexdigest()}]"
        assert trace.captured_stdout_bytes == len(stdout)
        assert trace.captured_stderr_bytes == len(raw)
        return trace.evidence_hash

    assert capture(b"\xff") != capture(b"\\xff")
    assert capture(b"")


@pytest.mark.parametrize("framed", [False, True])
@pytest.mark.parametrize(
    "fields",
    [
        '"tools":[{"name":"private-marker"}],"tools":[]',
        r'"tools":[],"\u0074ools":[]',
        '"tools":[{"name":"sample","inputSchema":{"type":"object"},"annotations":'
        '{"readOnlyHint":false,"readOnlyHint":true}}]',
        '"tools":[],"private-marker":NaN',
        '"tools":[],"private-marker":Infinity',
        '"tools":[],"private-marker":-Infinity',
        '"tools":[],"private-marker":1e500',
    ],
)
def test_ambiguous_discovery_cannot_issue_a_receipt(tmp_path, monkeypatch, framed, fields):
    hello = (
        b'{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],'
        b'"resultType":"complete","capabilities":{"tools":{}}}}\n'
    )
    reply = ('{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete",' + fields + "}}").encode()
    if framed:
        reply = f"Content-Length: {len(reply)}\r\n\r\n".encode() + reply
    output = hello + reply

    def exchange(*args, stdin_exchange, **kwargs):
        assert stdin_exchange(hello)[0]
        assert stdin_exchange(hello + reply[:8]) == (b"", False)
        assert stdin_exchange(output) == (b"", True)
        return ScannerProcessResult(0, output.decode(), "", stdout_bytes=output)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", exchange)

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    assert trace is None
    assert len(cases) == 1 and not cases[0].passed and cases[0].classification == "protocol"
    assert "private-marker" not in cases[0].message


def test_repository_detects_tool_swaps_even_with_duplicate_display_names():
    def bound(path, digest):
        trace = RuntimeTrace("mcp", "local", (), 0, "", "", tool_inventory_sha256=digest * 64)
        return _prefixed_traces("same", (trace,), path)[0].tool_inventory_sha256

    before = {bound("first", "a"), bound("second", "b")}
    assert before.isdisjoint({bound("first", "b"), bound("second", "a")})
    assert bound("first", "a") in before


def test_contract_digest_ignores_order_and_page_boundaries_but_tracks_same_count_changes():
    first = {"name": "fixture-one", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}
    second = {"name": "fixture-two", "inputSchema": {"type": "object"}}

    def inventory(*pages):
        replies = {index: {"result": {"tools": tools}} for index, tools in enumerate(pages)}
        return _tool_inventory(replies, list(replies))

    baseline = inventory([first, second])
    assert inventory([second], [dict(reversed(first.items()))]) == baseline
    assert baseline[1] == {"readOnly": 1, "unknown": 1}
    for change in (
        {"name": "fixture-replacement"},
        {"inputSchema": {"type": "object", "required": ["value"]}},
        {"outputSchema": {"type": "object"}},
        {"description": "Updated fixture description"},
        {"annotations": {"destructiveHint": True}},
    ):
        assert inventory([first | change, second])[0] != baseline[0]


def test_hints_never_infer_read_only_from_missing_invalid_or_conflicting_metadata():
    tools = [
        {"name": "fixture", "inputSchema": {"type": "object"}, "annotations": hints}
        for hints in (
            None,
            {},
            {"idempotentHint": True},
            {"readOnlyHint": 1},
            {"readOnlyHint": True, "destructiveHint": "false"},
            {"readOnlyHint": True, "destructiveHint": True},
            {"readOnlyHint": False, "destructiveHint": False},
        )
    ]
    _, counts = _tool_inventory({2: {"result": {"tools": tools}}}, [2])
    assert counts == {"unknown": 5, "destructive": 1, "write": 1}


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
                    "annotations": {"readOnlyHint": page == 1, "destructiveHint": page != 1},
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
    inventories = [response["toolInventory"] for response in json.loads(trace.stdout) if "toolInventory" in response]
    if discovery.passed:
        assert len(inventories) == 1
        assert inventories[0]["declaredEffects"] == {"readOnly": 1, "destructive": 1}
        assert len(inventories[0]["sha256"]) == 64
        assert trace.tool_inventory_sha256 and len(trace.tool_inventory_sha256) == 64
        assert "fixture-reader" not in trace.stdout
        assert "destructive: 1" in next(case.message for case in cases if case.name == "stdio side effects:sample")
    else:
        assert not inventories
        assert trace.tool_inventory_sha256 is None
