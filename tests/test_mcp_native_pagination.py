import base64
import hashlib
import json

import pytest
from codex_plugin_scanner.mcp_stdio_protocol import (
    _mcp_probe_input,
    _mcp_request_metadata,
)
from codex_plugin_scanner.native_mcp_discovery_session import (
    SCHEMA,
    NativeDiscoveryExchange,
)
from codex_plugin_scanner.version import __version__

PROTOCOL = "2026-07-28"


class Reply:
    def __init__(self):
        self.pending = []
        self.sent = [1]
        self.next = 2
        self.skill = {"uri": None, "request_id": None, "reads": {}}

    def __call__(self, raw):
        req = json.loads(raw)
        begin = req["operation"] == "begin"
        capture = b"" if begin else base64.b64decode(req["capture_base64"])
        outgoing = _mcp_probe_input(PROTOCOL) if begin else "".join(json.dumps(row) + "\n" for row in self.pending)
        receipt = {
            "schema": SCHEMA,
            "request_sha256": hashlib.sha256(raw).hexdigest(),
            "body": {
                "operation": req["operation"],
                "write": outgoing,
                "done": False,
                "state": {
                    "page": {
                        "sent": self.sent,
                        "pings": [],
                        "protocol": PROTOCOL,
                        "version": __version__,
                        "skill": self.skill,
                    },
                    "captured_bytes": len(capture),
                    "captured_sha256": hashlib.sha256(capture).hexdigest(),
                },
            },
        }
        return json.dumps(receipt).encode()

    def page(self, method, cursor=None):
        params = _mcp_request_metadata(PROTOCOL)
        if cursor is not None:
            params["cursor"] = cursor
        self.pending = [{"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}]
        self.sent.append(self.next)
        self.next += 1


def test_page_limit_and_distinct_cursors():
    reply = Reply()
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    for index, cursor in enumerate([None, "a", "b", "c"]):
        reply.page("tools/list", cursor)
        assert exchange.advance(b"x" * (index + 1))[1] is False
    assert len(exchange.list_cursors["tools/list"]) == 4
    reply.page("tools/list", "d")
    with pytest.raises(ValueError, match="Repeated or excessive"):
        exchange.advance(b"x" * 5)
    assert len(exchange.list_cursors["tools/list"]) == 4


@pytest.mark.parametrize(
    "method,cursors",
    [
        ("tools/list", ["unexpected"]),
        ("tools/list", [None, None]),
        ("tools/list", [None, "a", "a"]),
        ("tasks/list", [None]),
    ],
)
def test_invalid_pagination_is_rejected_before_state_update(method, cursors):
    reply = Reply()
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    for index, cursor in enumerate(cursors[:-1]):
        reply.page(method, cursor)
        exchange.advance(b"x" * (index + 1))
    reply.page(method, cursors[-1])
    with pytest.raises(ValueError):
        exchange.advance(b"x" * len(cursors))
    assert len(exchange.list_cursors.get(method, set())) == len(cursors) - 1


def test_skill_frontmatter_is_preserved_as_opaque_lexical_json():
    reply = Reply()
    uri = "skill://fixture/sample/SKILL.md"
    reply.skill["uri"] = uri
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__, uri)
    params = {**_mcp_request_metadata(PROTOCOL), "uri": uri}
    reply.pending = [{"jsonrpc": "2.0", "id": 2, "method": "skills/get", "params": params}]
    reply.sent.append(2)
    reply.skill["request_id"] = 2
    exchange.advance(b"x")
    reply.pending = [{"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": params}]
    reply.sent.append(3)
    reply.skill["reads"] = {"3": {"uri": uri, "digest": "sha256:" + "a" * 64, "size": 12}}
    lexical = '{"number":0.100000000000000000000000000000000001}'
    reply.skill["frontmatter"] = lexical
    exchange.advance(b"xy")
    assert exchange.state["page"]["skill"]["frontmatter"] == lexical
    reply.pending = []
    for mutated in ('{"number":0.1}', None, {"number": 0.1}):
        reply.skill["frontmatter"] = mutated
        with pytest.raises(ValueError, match="metadata binding"):
            exchange.advance(b"xyz")
        assert exchange.state["page"]["skill"]["frontmatter"] == lexical
    reply.skill["frontmatter"] = lexical
    exchange.advance(b"xyz")
