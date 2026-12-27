"""Probe negotiated sessions in a real, contained stdio subprocess."""

import os
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.skipif(os.name == "nt", reason="requires network containment")
@pytest.mark.parametrize(("version", "malformed"), [("2025-03-26", False), ("2025-03-26", True), ("2025-06-18", False)])
def test_earlier_session_discovery(tmp_path: Path, version: str, malformed: bool) -> None:
    server = tmp_path / "session.py"
    server.write_text(
        """
import json
import sys

initialized = False
for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    if method == "server/discover":
        break
    if method == "initialize":
        result = {"protocolVersion": sys.argv[1], "serverInfo": {"name": "demo", "version": "1"},
                  "capabilities": {"tools": {}, "tasks": {"list": {}}}}
    elif method == "notifications/initialized":
        if sys.argv[1] == "2025-03-26":
            notice = {"jsonrpc": "2.0", "method": "notifications/message",
                      "params": {"level": "info", "data": "private message"}}
            print(json.dumps([notice, notice]), flush=True)
        initialized = True
        continue
    elif initialized and method in ("tools/list", "prompts/list", "resources/list"):
        result = {method.split("/")[0]: []}
    else:
        raise SystemExit(1)
    reply = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    if method == "tools/list" and sys.argv[1] == "2025-03-26":
        if sys.argv[2] == "bad":
            notice["params"] = "private message"
        reply = [notice, reply]
    print(json.dumps(reply), flush=True)
""",
        encoding="utf-8",
    )
    config = {"command": sys.executable, "args": [str(server), version, "bad" if malformed else "ok"]}
    cases, trace = probe_mcp_stdio_server(tmp_path, "demo", config)
    if malformed:
        assert any(not case.passed for case in cases)
        assert "private message" not in repr((cases, trace))
        return
    assert all(case.passed for case in cases)
    assert trace and trace.protocol_version == version
    assert "private message" not in trace.stdout
    assert "tools" in trace.capabilities and "tasks" not in trace.capabilities


def _session_frame(value, content_length):
    import json

    body = json.dumps(value).encode()
    if content_length:
        return b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    return body + b"\n"


def _march_initialize():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-03-26",
            "serverInfo": {"name": "demo", "version": "1"},
            "capabilities": {"tools": {}},
        },
    }


@pytest.mark.parametrize("content_length", [False, True])
@pytest.mark.parametrize(
    ("notice", "accepted"),
    [
        ({"method": "notifications/message", "params": {"level": "info", "data": "synthetic"}}, True),
        ({"method": "notifications/message"}, True),
        ({"method": "notifications/message", "params": "not-an-object"}, False),
        ({"method": "notifications/message", "params": []}, False),
        ({"method": "notifications/message", "params": None}, False),
        ({"method": " "}, False),
        ({"method": 8}, False),
        ({"method": "notifications/message", "result": {}}, False),
        ({"method": "notifications/message", "error": {"code": -32600, "message": "synthetic"}}, False),
    ],
)
def test_march_stdio_batch_notification_shape(notice, accepted, content_length):
    import json

    from codex_plugin_scanner.mcp_discovery_frames import _DiscoveryValueError, _parse_mcp_messages
    from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages, _mcp_responses_by_id

    session = _McpDiscoveryPages("2025-11-25")
    initialize = _session_frame(_march_initialize(), content_length)
    outgoing, done = session.advance(initialize)
    assert not done and session.protocol == "2025-03-26"
    assert [json.loads(line)["method"] for line in outgoing.splitlines()] == [
        "notifications/initialized",
        "tools/list",
        "resources/list",
        "prompts/list",
    ]
    ping_id = 2 if content_length else "fixture-ping"
    ping = {"jsonrpc": "2.0", "method": "ping", "id": ping_id, "params": {}}
    batch = [
        {"jsonrpc": "2.0", **notice},
        ping,
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
    ]
    transcript = initialize + _session_frame(batch, content_length)
    transcript += _session_frame({"jsonrpc": "2.0", "id": 3, "result": {"resources": []}}, content_length)
    transcript += _session_frame({"jsonrpc": "2.0", "id": 4, "result": {"prompts": []}}, content_length)
    if not accepted:
        assert session.advance(transcript) == (b"", True)
        with pytest.raises(_DiscoveryValueError, match="Invalid MCP discovery batch member"):
            _parse_mcp_messages(transcript, session=True)
        return
    outgoing, done = session.advance(transcript)
    assert done and json.loads(outgoing) == {"jsonrpc": "2.0", "id": ping_id, "result": {}}
    messages = _parse_mcp_messages(transcript, session=True)
    replies = _mcp_responses_by_id(messages)
    assert set(replies) == {1, 2, 3, 4}
    assert session.completed_fields(replies, messages) == {"tools", "resources", "prompts"}


@pytest.mark.parametrize("content_length", [False, True])
def test_march_stdio_batch_keeps_the_message_budget(content_length):
    from codex_plugin_scanner.mcp_discovery_frames import _DiscoveryValueError, _parse_mcp_messages

    initialize = _session_frame(_march_initialize(), content_length)
    notice = {"jsonrpc": "2.0", "method": "notifications/message"}
    reply = {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}
    at_limit = initialize + _session_frame([notice] * 46 + [reply], content_length)
    assert len(_parse_mcp_messages(at_limit, session=True)) == 48
    too_many = initialize + _session_frame([notice] * 47 + [reply], content_length)
    with pytest.raises(_DiscoveryValueError, match="message budget"):
        _parse_mcp_messages(too_many, session=True)


@pytest.mark.parametrize(
    "changes",
    [
        {"id": None},
        {"id": True},
        {"params": []},
        {"params": "not-an-object"},
        {"params": None},
        {"result": {}},
        {"error": {"code": -32600, "message": "synthetic"}},
        {"method": "sampling/createMessage"},
    ],
)
def test_march_stdio_malformed_or_interactive_batch_request_is_not_answered(changes):
    from codex_plugin_scanner.mcp_discovery_frames import _DiscoveryValueError, _parse_mcp_messages
    from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages

    session = _McpDiscoveryPages("2025-11-25")
    initialize = _session_frame(_march_initialize(), False)
    _, done = session.advance(initialize)
    assert not done
    ping = {"jsonrpc": "2.0", "method": "ping", "id": "fixture-ping", **changes}
    reply = {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}
    transcript = initialize + _session_frame([ping, reply], False)
    assert session.advance(transcript) == (b"", True)
    with pytest.raises(_DiscoveryValueError, match="Invalid MCP discovery batch member"):
        _parse_mcp_messages(transcript, session=True)


@pytest.mark.parametrize("identifier", [2**53, "x" * 129])
def test_march_stdio_retains_lists_without_echoing_large_ping_ids(identifier):
    from codex_plugin_scanner.mcp_discovery_frames import _parse_mcp_messages
    from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages

    session = _McpDiscoveryPages("2025-11-25")
    initialize = _session_frame(_march_initialize(), False)
    session.advance(initialize)
    ping = {"jsonrpc": "2.0", "method": "ping", "id": identifier}
    lists = [
        {"jsonrpc": "2.0", "id": index, "result": {field: []}}
        for index, field in enumerate(("tools", "resources", "prompts"), 2)
    ]
    transcript = initialize + _session_frame([ping, *lists], False)
    assert session.advance(transcript) == (b"", True)
    messages = _parse_mcp_messages(transcript, session=True)
    assert messages[-3:] == lists


@pytest.mark.parametrize("identifier", [2, "fixture-ping"])
def test_march_http_batch_does_not_accept_an_interactive_ping(identifier):
    from codex_plugin_scanner.mcp_discovery_frames import _DiscoveryValueError, _parse_mcp_messages

    ping = {"jsonrpc": "2.0", "method": "ping", "id": identifier}
    reply = {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}
    with pytest.raises(_DiscoveryValueError, match="Invalid MCP discovery batch member"):
        _parse_mcp_messages(_session_frame([ping, reply], False), march_response=True)
