"""MCP stdio tool discovery schemas and pagination."""

import hashlib
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _complete_list_result, _parse_mcp_messages, _tool_inventory
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server
from codex_plugin_scanner.mcp_tool_schema import valid_tool_schemas
from codex_plugin_scanner.verification import _prefixed_traces
from codex_plugin_scanner.verification_case import RuntimeTrace


@pytest.mark.parametrize(
    ("schema", "valid"),
    [
        ({"$schema": "http://json-schema.org/draft-07/schema#", "items": [{"type": "integer"}]}, True),
        ({"items": [{"type": "integer"}]}, False),
        ({"$schema": "urn:example:unsupported"}, False),
        ({"$schema": []}, False),
        ({"properties": {"value": False}}, True),
        ({"$ref": "urn:example:external"}, True),
        ({"$ref": "#/examples/0", "examples": [{"type": "invalid"}]}, False),
        ({"$ref": "#/missing"}, False),
        ({"$ref": "#/examples/-1", "examples": [True]}, False),
        ({"$ref": "#/examples/00", "examples": [True]}, False),
        ({"$ref": "#%2Fexamples%2F0", "examples": [False]}, True),
        ({"$ref": "#/examples/x~2", "examples": {"x~2": True}}, False),
        ({"$defs": {"child": {"$id": "urn:child", "$ref": "#/examples/0", "examples": [True]}}}, True),
        ({"$ref": "#/examples/0", "examples": [{"$ref": "#/examples/0"}]}, True),
        ({"$ref": "#/examples/0", "examples": [{"$ref": "#/examples/1"}, {"required": 1}]}, False),
        ({"properties": {"key": {"$ref": "invalid reference"}}}, False),
        ({"$defs": {"value": {"$id": "urn:example:child", "$schema": "urn:example:unknown"}}}, False),
        ({"properties": {"x": {"$schema": "http://json-schema.org/draft-07/schema#"}}}, False),
        ({"examples": [{"$schema": "urn:example:unknown"}]}, True),
        ({"enum": [{"n": n} for n in range(257)]}, False),
        ({"examples": [{"properties": [], "type": "sample"}]}, True),
    ],
)
def test_discovery_uses_only_bundled_schema_dialects(schema, valid):
    assert valid_tool_schemas([{"inputSchema": {"type": "object", **schema}}]) is valid


@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("declared", [True, False])
def test_pointer_uses_nearest_declared_resource(valid, declared):
    good, bad = {"type": "integer"}, {"type": "invalid"}
    child = {
        "$id": "urn:child",
        "examples": [{"$ref": "#/examples/1"}, good if valid else bad],
    }
    schema = {
        "type": "object",
        "$ref": "#/$defs/child/examples/0" if declared else "#/default/examples/0",
        "examples": [True, bad if valid else good],
        "$defs": {"child": child} if declared else {},
        "default": child.copy(),
    }
    assert valid_tool_schemas([{"inputSchema": schema}]) is (valid if declared else not valid)


@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("reverse", [True, False])
def test_local_pointer_scope_is_independent_of_other_references(valid, reverse):
    good, bad = {"type": "integer"}, {"type": "invalid"}
    child = {
        "$id": "urn:child",
        "examples": [{"$ref": "#/examples/1"}, bad if valid else good],
    }
    pointers = ["#/p/$defs/child/examples/0", "#/p"]
    if reverse:
        pointers.reverse()
    schema = {
        "type": "object",
        "$ref": pointers[0],
        "$defs": {"other": {"$ref": pointers[1]}},
        "p": {"$defs": {"child": child}},
        "examples": [True, good if valid else bad],
    }
    assert valid_tool_schemas([{"inputSchema": schema}]) is valid


@pytest.mark.parametrize("keyword", ["$defs", "definitions"])
@pytest.mark.parametrize(
    "target, valid", [({"type": "invalid"}, False), ({"$schema": "urn:unknown"}, False), ({"type": "integer"}, True)]
)
def test_local_schema_targets_in_older_drafts(keyword, target, valid):
    schema = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "$ref": f"#/{keyword}/x~1y",
        keyword: {"x/y": target},
    }
    assert valid_tool_schemas([{"inputSchema": schema}]) is valid


@pytest.mark.parametrize("failure", [ImportError, KeyError])
def test_missing_schema_analyzer_withholds_discovery(tmp_path, monkeypatch, failure):
    def unavailable():
        raise failure("private-marker")

    stdout = '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}}}}\n'
    stdout += '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"sample","inputSchema":{"type":"object"}}]}}'
    monkeypatch.setattr("codex_plugin_scanner.mcp_tool_schema._meta_validators", unavailable)
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *a, **k: ScannerProcessResult(0, stdout, ""),
    )
    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    discovery = next(case for case in cases if case.name == "stdio discovery:sample")
    assert not discovery.passed and discovery.classification == "unavailable"
    assert "analyzer" in discovery.message
    assert trace is not None and not trace.discovery_complete
    assert not trace.capabilities and trace.tool_inventory_sha256 is None
    assert "private-marker" not in repr((cases, trace))


@pytest.mark.parametrize(("exit_code", "timeout"), [(1, False), (-9, False), (0, True)])
def test_complete_replies_cannot_override_process_failure(tmp_path, monkeypatch, exit_code, timeout):
    stdout = '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}}}}\n'
    stdout += '{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}'
    process = ScannerProcessResult(exit_code, stdout, "", timed_out=timeout)
    attempts = []

    def launch(_command, **kwargs):
        attempts.append(json.loads(kwargs["input_text"])["method"])
        return process if len(attempts) == 1 else ScannerProcessResult(0, stdout, "", timed_out=False)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", launch)
    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    assert attempts == ["server/discover"]
    discovery = next(case for case in cases if case.name.startswith("stdio discovery"))
    assert not discovery.passed and discovery.classification == "runtime"
    assert trace is not None and not trace.discovery_complete
    assert not trace.capabilities and trace.tool_inventory_sha256 is None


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


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("0.0", "1e-400"),
        ("1.0", "1.00000000000000001"),
        ("0.5", "0.50000000000000001"),
        ("9007199254740992.0", "9007199254740993.0"),
    ],
)
def test_inventory_preserves_numeric_schema_changes_lost_by_float_rounding(before, after):
    def digest(left, right):
        schema = {"type": "object", "properties": {"amount": {"minimum": "LEFT", "maximum": "RIGHT"}}}
        result = {"tools": [{"name": "fixture", "inputSchema": schema}]}
        raw = json.dumps({"jsonrpc": "2.0", "id": 2, "result": result})
        (message,) = _parse_mcp_messages(raw.replace('"LEFT"', left).replace('"RIGHT"', right))
        return _tool_inventory({2: message}, [2])[0]

    assert digest(before, before) != digest(after, before)
    assert digest(before, after) != digest(after, before)
    equivalent = "10e-401" if after == "1e-400" else after + "0"
    assert digest(after, before) == digest(equivalent, before)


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
        result.update(resultType="complete", ttlMs=0, cacheScope="private")
    expected = modern_pass if protocol == "2026-07-28" else legacy_pass

    assert (_complete_list_result({"result": result}, "tools", protocol) is not None) is expected


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize("protocol", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize(
    ("mode", "expected_pages"),
    [
        ("complete", 2),
        ("duplicate-name", 2),
        ("changed-list", 2),
        ("early-change", 2),
        ("bad-hint", 2),
        ("bad-description", 2),
        ("invalid-schema", 2),
        ("bad-required", 2),
        ("bad-output", 2),
        ("bad-property", 2),
        ("bad-type", 2),
        ("valid-reference", 2),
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
            result = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"} if protocol == "2026-07-28" else {}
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
                    "name": "fixture-reader" if mode == "duplicate-name" else f"fixture-reader-{page}",
                    "annotations": {"readOnlyHint": page == 1, "destructiveHint": page != 1},
                    "inputSchema": {"type": schema_type},
                    "outputSchema": {"type": output_type},
                }]
                tool = result["tools"][0]
                if page == 1 and mode == "early-change":
                    print(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}), flush=True)
                if page == 2:
                    if mode == "changed-list":
                        print(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}), flush=True)
                    if mode == "bad-hint":
                        tool["annotations"]["readOnlyHint"] = "false"
                    if mode == "bad-description":
                        tool["description"] = ["private-fixture-description"]
                    if mode == "bad-required":
                        tool["inputSchema"]["required"] = ["key", "key"]
                    elif mode == "bad-output":
                        tool["outputSchema"]["properties"] = []
                    elif mode == "bad-property":
                        tool["inputSchema"]["properties"] = {"key": {"anyOf": [None]}}
                    elif mode == "bad-type":
                        tool["outputSchema"]["type"] = "invalid"
                    elif mode == "valid-reference":
                        tool["inputSchema"]["properties"] = {"key": {"$ref": "#/$defs/key"}}
                        tool["inputSchema"]["$defs"] = {"key": {"type": ["string", "null"]}}
                if mode.isdigit() and page == 1:
                    previous_cursor = "x" * int(mode)
                    result["nextCursor"] = previous_cursor
                elif mode in ("repeat", "overflow") or (not mode.isdigit() and page == 1):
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
    assert discovery.passed is (mode in ("complete", "1024", "valid-reference"))
    if mode in {"duplicate-name", "changed-list", "early-change"}:
        assert "tools/list" in discovery.message
        assert "fixture-reader" not in discovery.message
    if mode.startswith("bad-"):
        assert "tool schema" in discovery.message
        assert "additional pages" not in discovery.message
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
