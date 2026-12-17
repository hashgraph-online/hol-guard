"""Legacy initialization and bounded server ping handling."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_legacy_stdio_waits_for_initialize_and_answers_pings(tmp_path: Path):
    server = textwrap.dedent("""
        import json
        import sys

        def receive():
            return json.loads(sys.stdin.readline())

        def send(**message):
            print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)

        initial = receive()
        if initial["method"] == "server/discover":
            send(id=initial["id"], error={"code": -32601, "message": "Method unavailable"})
            raise SystemExit()
        assert initial["method"] == "initialize"
        send(id="opaque-fixture-ping", method="ping")
        assert receive() == {"jsonrpc": "2.0", "id": "opaque-fixture-ping", "result": {}}
        send(id=initial["id"], result={"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}})
        assert receive()["method"] == "notifications/initialized"
        for _ in range(3):
            request = receive()
            field, action = request["method"].split("/")
            assert action == "list"
            if field == "tools":
                send(id=request["id"], method="ping")
            send(id=request["id"], result={field: []})
        assert receive() == {"jsonrpc": "2.0", "id": 2, "result": {}}
        assert not sys.stdin.readline()
        """)

    cases, trace = probe_mcp_stdio_server(
        tmp_path,
        "fixture",
        {"command": sys.executable, "args": ["-c", server]},
    )

    assert all(case.passed for case in cases)
    assert trace is not None and trace.protocol_version == "2025-11-25"
    assert trace.discovery_complete is True
    assert "opaque-fixture-ping" not in trace.stdout
    assert sum(entry.get("id") == 2 for entry in json.loads(trace.stdout)) == 1


def test_legacy_stdio_answers_only_bounded_valid_server_pings():
    discovery = _McpDiscoveryPages("2025-11-25")
    identifiers = [True, "x" * 129, *range(9)]
    transcript = b"".join(
        json.dumps({"jsonrpc": "2.0", "id": identifier, "method": "ping"}).encode() + b"\n"
        for identifier in identifiers
    )

    replies, done = discovery.advance(transcript)

    assert not done
    assert [json.loads(line)["id"] for line in replies.splitlines()] == list(range(8))
    assert discovery.advance(transcript) == (b"", False)


def test_pending_ping_cancellation_is_directional_and_does_not_consume_reply_budget():
    discovery = _McpDiscoveryPages("2025-11-25")

    def frame(**message):
        return json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"

    transcript = frame(method="ping", id=2)
    transcript += frame(method="notifications/cancelled", params={"requestId": 2, "reason": "private"})
    transcript += frame(method="ping", id="2")
    transcript += frame(method="ping", id=1)
    transcript += frame(method="notifications/cancelled", params={"requestId": True})
    transcript += b"".join(frame(method="ping", id=i) for i in range(3, 10))
    replies, done = discovery.advance(transcript)
    assert not done
    assert [json.loads(line)["id"] for line in replies.splitlines()] == ["2", 1, *range(3, 9)]
    assert discovery.sent_ids == {1}
    assert discovery.advance(transcript) == (b"", False)


def test_unknown_and_late_cancellations_do_not_change_ping_replies():
    discovery = _McpDiscoveryPages("2025-11-25")
    cancellation = b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}\n'
    ping = b'{"jsonrpc":"2.0","id":3,"method":"ping"}\n'
    replies, _ = discovery.advance(cancellation + ping)
    assert json.loads(replies)["id"] == 3
    assert discovery.advance(cancellation + ping + cancellation) == (b"", False)
