"""MCP stdio framing, bounded probe behavior, and protocol evidence."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _parse_mcp_messages
from codex_plugin_scanner.mcp_stdio_verification import (
    _resolve_mcp_stdio_command,
    probe_mcp_stdio_server,
)
from codex_plugin_scanner.verification import verify_plugin


def test_mcp_message_parser_accepts_line_and_content_length_frames() -> None:
    line_message = '{"jsonrpc":"2.0","id":1,"result":{}}\n'
    body = '{"jsonrpc":"2.0","id":2,"result":{"tools":[],"label":"é"}}'
    framed_message = f"Content-Length: {len(body.encode())}\r\n\r\n{body}"

    messages = _parse_mcp_messages(line_message + framed_message)

    assert [message["id"] for message in messages] == [1, 2]


def test_mcp_message_parser_rejects_stdout_banners() -> None:
    with pytest.raises(ValueError, match="non-JSON"):
        _parse_mcp_messages('startup banner\n{"jsonrpc":"2.0","id":1,"result":{}}')


def test_mcp_message_parser_honors_content_length_bytes() -> None:
    body = b'{"jsonrpc":"2.0","id":1,"result":{"label":"\xc3\xa9"}}'
    framed = b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body

    messages = _parse_mcp_messages(framed)

    assert messages[0]["result"] == {"label": "é"}


def test_mcp_message_parser_rejects_invalid_utf8() -> None:
    with pytest.raises(ValueError, match="valid UTF-8"):
        _parse_mcp_messages(b'{"jsonrpc":"2.0","id":1,"result":{"label":"\xff"}}')


def test_verify_plugin_skips_stdio_execution_for_untrusted_servers(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"command":"python","args":["-c","print(1)"]}}}',
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.name == "stdio execution:demo" for case in result.cases)
    assert any(case.classification == "safety-skip" for case in result.cases)
    assert all(not trace.name.startswith("stdio") for trace in result.traces)


def test_verify_plugin_reports_stdio_servers_without_spawning_them(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"command":"python","args":["-c","print(1)"]}}}',
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    expected_message = (
        "Skipped stdio command execution for safety; run verify with --behavior to request a bounded probe."
    )
    assert any(case.message == expected_message for case in result.cases)


@pytest.mark.parametrize(
    ("discovery", "legacy_response_version", "expected_version"),
    [
        ({}, "2025-11-25", "2025-11-25"),
        (
            {"resultType": "complete", "supportedVersions": ["2025-11-25"], "capabilities": {}},
            "2025-11-25",
            "2025-11-25",
        ),
        (
            {"resultType": "input_required", "supportedVersions": ["2026-07-28"], "capabilities": {}},
            "2025-11-25",
            "2025-11-25",
        ),
        (
            {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": []},
            "2025-11-25",
            "2025-11-25",
        ),
        ({}, "2026-07-28", None),
    ],
)
def test_stdio_only_records_the_verified_protocol_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, discovery, legacy_response_version, expected_version
) -> None:
    attempts = []

    def probe(_command, *, input_text, **_kwargs):
        method = json.loads(input_text.splitlines()[0])["method"]
        attempts.append(method)
        response = (
            discovery
            if method == "server/discover"
            else {
                "protocolVersion": legacy_response_version,
                "capabilities": {"tools": {}},
            }
        )
        messages = [
            {"jsonrpc": "2.0", "id": 1, "result": response},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
        ]
        return ScannerProcessResult(0, "\n".join(json.dumps(message) for message in messages), "", False)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", probe)
    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert attempts == ["server/discover", "initialize"]
    assert trace is not None and trace.protocol_version == expected_version
    protocol = next(case for case in cases if case.name == "stdio protocol:sample")
    assert protocol.passed == (expected_version is not None)
    discovery_case = next(case for case in cases if case.name == "stdio discovery:sample")
    assert discovery_case.passed == (expected_version is not None)


def test_stdio_input_required_does_not_count_as_completed_modern_discovery(tmp_path, monkeypatch):
    tools_result = {"resultType": "input_required", "tools": []}
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}},
            },
        },
        {"jsonrpc": "2.0", "id": 2, "result": tools_result},
    ]
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(
            0, "\n".join(json.dumps(message) for message in messages), "", False
        ),
    )

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert trace is not None and trace.protocol_version == "2026-07-28"
    assert not next(case for case in cases if case.name == "stdio discovery:sample").passed
    assert json.loads(trace.stdout)[1]["resultComplete"] is False

    tools_result["resultType"] = "complete"
    completed_cases, completed_trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert next(case for case in completed_cases if case.name == "stdio discovery:sample").passed
    assert completed_trace is not None and completed_trace.evidence_hash != trace.evidence_hash
    assert json.loads(completed_trace.stdout)[1]["resultComplete"] is True


@pytest.mark.parametrize("protocol_version", ["2026-07-28", "2025-11-25"])
@pytest.mark.parametrize("cursor", ["private-fixture-page-token", ""])
def test_stdio_paginated_discovery_reports_incomplete_evidence(tmp_path, monkeypatch, protocol_version, cursor):
    if protocol_version == "2026-07-28":
        handshake = {
            "resultType": "complete",
            "supportedVersions": [protocol_version],
            "capabilities": {"resources": {}},
        }
        page = {"resultType": "complete", "resources": [], "nextCursor": cursor}
    else:
        handshake = {"protocolVersion": protocol_version, "capabilities": {"resources": {}}}
        page = {"resources": [], "nextCursor": cursor}

    messages = [
        {"jsonrpc": "2.0", "id": 1, "result": handshake},
        {"jsonrpc": "2.0", "id": 3, "result": page},
    ]
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(
            0, "\n".join(json.dumps(message) for message in messages), "", False
        ),
    )

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    discovery = next(case for case in cases if case.name == "stdio discovery:sample")
    assert not discovery.passed
    assert "additional pages" in discovery.message
    assert trace is not None and trace.protocol_version == protocol_version
    assert trace.discovery_complete is False
    assert trace.capabilities == ()
    assert json.loads(trace.stdout)[1]["hasNextPage"] is True
    if cursor:
        assert cursor not in trace.stdout

    page["nextCursor"] = None
    completed_cases, completed_trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})
    assert next(case for case in completed_cases if case.name == "stdio discovery:sample").passed
    assert completed_trace is not None and completed_trace.evidence_hash != trace.evidence_hash
    assert "hasNextPage" not in json.loads(completed_trace.stdout)[1]


def test_duplicate_stdio_lifecycle_replies_do_not_verify_discovery(tmp_path, monkeypatch):
    def probe(_command, *, input_text, **_kwargs):
        request = json.loads(input_text.splitlines()[0])
        handshake: dict[str, object] = {"capabilities": {"tools": {}}}
        tools: dict[str, object] = {"tools": []}
        if request["method"] == "server/discover":
            handshake.update(resultType="complete", supportedVersions=["2026-07-28"])
            tools["resultType"] = "complete"
        else:
            handshake["protocolVersion"] = "2025-11-25"
        messages = [
            {"jsonrpc": "2.0", "id": 1, "result": handshake},
            {"jsonrpc": "2.0", "id": 1, "result": handshake},
            {"jsonrpc": "2.0", "id": 2, "result": tools},
        ]
        return ScannerProcessResult(0, "\n".join(json.dumps(message) for message in messages), "", False)

    monkeypatch.setattr("codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process", probe)

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert not next(case for case in cases if case.name == "stdio discovery:sample").passed
    assert trace is not None and trace.protocol_version is None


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


@pytest.mark.parametrize("ping_first", [True, False])
def test_legacy_server_requests_do_not_collide_with_discovery_replies(tmp_path, monkeypatch, ping_first):
    initialize = {"id": 1, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}}
    listing = {"id": 2, "result": {"tools": []}}
    ping = {"id": 2, "method": "ping"}
    messages = [initialize, *((ping, listing) if ping_first else (listing, ping))]
    output = "\n".join(json.dumps({"jsonrpc": "2.0", **message}) for message in messages)
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(0, output, "", False),
    )

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert all(case.passed for case in cases)
    assert trace is not None and trace.protocol_version == "2025-11-25"


@pytest.mark.parametrize("extra_bytes", [0, 1])
def test_stdio_transcript_boundary_keeps_raw_content_out_of_reports(tmp_path, monkeypatch, extra_bytes):
    discovery = {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
    marker = "private-fixture-output"
    listing = {"resultType": "complete", "tools": [], "note": marker}

    def transcript() -> bytes:
        return b"".join(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": result,
                }
            ).encode()
            + b"\n"
            for request_id, result in enumerate((discovery, listing), start=1)
        )

    listing["note"] += " " * (256 * 1024 + extra_bytes - len(transcript()))
    output = transcript()
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(0, "", "", stdout_bytes=output),
    )

    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert all(marker not in case.message for case in cases)
    if extra_bytes:
        assert trace is None
        assert any(not case.passed and "output exceeded" in case.message for case in cases)
    else:
        assert all(case.passed for case in cases)
        assert trace is not None and marker not in trace.stdout


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_behavior_verification_runs_redacted_read_only_stdio_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"mcp-demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    server = tmp_path / "mcp_server.py"
    server.write_text(
        """
import json
import os
import sys

for line in sys.stdin:
    request = json.loads(line)
    method = request.get("method")
    try:
        with open(os.path.join(os.environ["HOME"], "write-test"), "w", encoding="utf-8"):
            raise SystemExit("filesystem write was not denied")
    except OSError:
        pass
    if method == "server/discover":
        result = {
            "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}, "resources": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "fixture", "version": "1"}},
        }
    elif method == "initialize":
        result = {
            "protocolVersion": request["params"]["protocolVersion"],
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "fixture", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": []}
    elif method == "resources/list":
        result = {"resources": []}
    elif method == "prompts/list":
        result = {"prompts": []}
    else:
        continue
    if "io.modelcontextprotocol/protocolVersion" in request.get("params", {}).get("_meta", {}):
        result["resultType"] = "complete"
    if "AWS_SECRET_ACCESS_KEY" in os.environ:
        raise SystemExit("ambient credential leaked")
    print("token=fixture-secret", file=sys.stderr, flush=True)
    print(json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "result": result}), flush=True)
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"command": sys.executable, "args": [str(server)]}}}),
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path, behavior=True)

    assert result.verify_pass is True
    assert any(case.name == "stdio protocol:fixture" and case.passed for case in result.cases)
    assert any(case.name == "stdio side effects:fixture" and case.passed for case in result.cases)
    assert len(result.traces) == 1
    trace = result.traces[0]
    assert trace.transport == "stdio"
    assert trace.protocol_version == "2026-07-28"
    assert trace.evidence_hash and len(trace.evidence_hash) == 64
    assert trace.redacted is True
    assert "fixture-secret" not in trace.stdout
    assert "fixture-secret" not in trace.stderr
    assert trace.stderr.startswith("[stderr redacted;")
    assert trace.command == ()


def test_behavior_verification_rejects_configured_environment_variables(tmp_path: Path) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"mcp-demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fixture": {
                        "command": sys.executable,
                        "args": ["-c", "print('should not run')"],
                        "env": {"TOKEN": "fixture-secret"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path, behavior=True)

    assert result.verify_pass is False
    assert any(case.classification == "sandbox" for case in result.cases)
    assert result.traces == ()


def test_behavior_verification_keeps_virtualenv_launcher_path(tmp_path: Path) -> None:
    launcher = tmp_path.parent / f"{tmp_path.name}-python-launcher"
    launcher.symlink_to(sys.executable)

    command, error = _resolve_mcp_stdio_command(tmp_path, {"command": str(launcher), "args": []})

    assert error is None
    assert command is not None
    assert command[0] == str(launcher.absolute())


def test_stdio_does_not_credit_a_paginated_unadvertised_list(tmp_path, monkeypatch):
    messages = [
        {
            "id": 1,
            "result": {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}},
            },
        },
        {"id": 2, "result": {"resultType": "complete", "tools": []}},
        {"id": 3, "result": {"resultType": "complete", "resources": [], "nextCursor": "next-page"}},
        {"id": 3, "result": {"resultType": "complete", "resources": []}},
    ]
    output = "\n".join(json.dumps({"jsonrpc": "2.0", **message}) for message in messages)
    monkeypatch.setattr(
        "codex_plugin_scanner.mcp_stdio_verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(0, output, "", False),
    )
    cases, trace = probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert all(case.passed for case in cases)
    assert trace is not None and trace.capabilities == ("tools",)
