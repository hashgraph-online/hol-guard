"""Check server requests against the negotiated MCP protocol."""

import json

import pytest

from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages


@pytest.mark.parametrize(
    ("protocol", "expected"),
    [("2026-07-28", []), ("2025-11-25", ["2", 1, *range(3, 9)])],
)
def test_pending_ping_cancellation_is_directional_and_does_not_consume_reply_budget(protocol, expected):
    discovery = _McpDiscoveryPages(protocol)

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
    assert [json.loads(line)["id"] for line in replies.splitlines()] == expected
    assert discovery.sent_ids == {1}
    assert discovery.advance(transcript) == (b"", False)


@pytest.mark.parametrize(("protocol", "expected"), [("2026-07-28", []), ("2025-11-25", [3])])
def test_unknown_and_late_cancellations_do_not_change_ping_replies(protocol, expected):
    discovery = _McpDiscoveryPages(protocol)
    cancellation = b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}\n'
    ping = b'{"jsonrpc":"2.0","id":3,"method":"ping"}\n'
    replies, _ = discovery.advance(cancellation + ping)
    assert [json.loads(line)["id"] for line in replies.splitlines()] == expected
    assert discovery.advance(cancellation + ping + cancellation) == (b"", False)
