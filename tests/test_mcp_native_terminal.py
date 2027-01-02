import base64
import hashlib
import json

import pytest
from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input
from codex_plugin_scanner.version import __version__

from codex_plugin_scanner.native_mcp_discovery_session import (
    MAX_CAPTURE,
    SCHEMA,
    NativeDiscoveryExchange,
)

PROTOCOL = "2026-07-28"


class Reply:
    def __init__(self, *, early=False, text=False):
        self.early = early
        self.text = text
        self.calls = 0

    def __call__(self, wire):
        self.calls += 1
        request = json.loads(wire)
        begin = request["operation"] == "begin"
        captured = b"" if begin else base64.b64decode(request["capture_base64"])
        receipt = {
            "schema": SCHEMA,
            "request_sha256": hashlib.sha256(wire).hexdigest(),
            "body": {
                "operation": request["operation"],
                "write": _mcp_probe_input(PROTOCOL) if begin else "",
                "done": self.early or not begin,
                "state": {
                    "page": {
                        "sent": [1],
                        "pings": [],
                        "protocol": PROTOCOL,
                        "version": __version__,
                        "skill": {"uri": None, "request_id": None, "reads": {}},
                    },
                    "captured_bytes": len(captured),
                    "captured_sha256": hashlib.sha256(captured).hexdigest(),
                },
            },
        }
        raw = json.dumps(receipt)
        return raw if self.text else raw.encode()


def test_native_terminal_response_cannot_continue():
    reply = Reply()
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    assert exchange.advance(b"fixture") == (b"", True)
    with pytest.raises(ValueError, match="already finished"):
        exchange.advance(b"fixture-more")
    assert reply.calls == 2


def test_capture_limit_stops_without_new_request():
    reply = Reply()
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    assert exchange.advance(b"x" * (MAX_CAPTURE + 1)) == (b"", True)
    with pytest.raises(ValueError, match="already finished"):
        exchange.advance(b"")
    assert reply.calls == 1


@pytest.mark.parametrize("options", [{"early": True}, {"text": True}])
def test_handshake_requires_real_nonterminal_receipt(options):
    reply = Reply(**options)
    with pytest.raises(ValueError):
        NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    assert reply.calls == 1


def test_capture_must_be_bytes_before_dispatch():
    reply = Reply()
    exchange = NativeDiscoveryExchange(reply, PROTOCOL, __version__)
    with pytest.raises(ValueError, match="Invalid discovery capture bytes"):
        exchange.advance("not bytes")
    assert reply.calls == 1


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32", "utf-8-sig"])
def test_session_requires_utf8_native_receipt(encoding):
    reply = Reply()
    with pytest.raises(ValueError):
        NativeDiscoveryExchange(lambda raw: reply(raw).decode("utf-8").encode(encoding), PROTOCOL, __version__)
    assert reply.calls == 1
