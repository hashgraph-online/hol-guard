import base64
import hashlib
import json
import time

from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input, _McpDiscoveryPages
from codex_plugin_scanner.version import __version__

from codex_plugin_scanner.mcp_http_discovery import _discover
from codex_plugin_scanner.native_mcp_discovery_http import discover_native

PROTOCOL = "2026-07-28"


class Client:
    def __init__(self, deep_handshake=False):
        self.deadline = time.monotonic() + 10
        self.exchanges = []
        self.deep_handshake = deep_handshake

    def exchange(self, frame, limit):
        req = json.loads(frame)
        self.exchanges.append(frame)
        if req["id"] == 1:
            result = {
                "resultType": "complete",
                "supportedVersions": [PROTOCOL],
                "capabilities": {"tools": {}},
                "cacheScope": "private",
                "ttlMs": 10,
            }
            if self.deep_handshake:
                deep = None
                for _ in range(160):
                    deep = [deep]
                result["fixture"] = deep
        else:
            assert req["method"] == "tools/list"
            result = {"resultType": "complete", "tools": [], "cacheScope": "private", "ttlMs": 10}
            deep = None
            for _ in range(160):
                deep = [deep]
            result["fixture"] = deep
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode()
        assert len(body) <= limit
        return body


class NativeStub:
    def __init__(self):
        self.pages = _McpDiscoveryPages(PROTOCOL)
        self.calls = []

    def call(self, raw, **kwargs):
        req = json.loads(raw)
        operation = req["operation"]
        self.calls.append(operation)
        if operation in ("begin", "advance"):
            if operation == "begin":
                capture, write, done = b"", _mcp_probe_input(PROTOCOL), False
            else:
                capture = base64.b64decode(req["capture_base64"])
                write, done = self.pages.advance(capture)
                write = write.decode()
            body = {
                "operation": operation,
                "write": write,
                "done": done,
                "state": {
                    "page": {
                        "sent": sorted(self.pages.sent_ids),
                        "pings": [],
                        "protocol": PROTOCOL,
                        "version": __version__,
                        "skill": {"uri": None, "request_id": None, "reads": {}},
                        "requests": [{"field": field} for field in self.pages.requests],
                    },
                    "captured_bytes": len(capture),
                    "captured_sha256": hashlib.sha256(capture).hexdigest(),
                },
            }
        elif operation == "http_exchange":
            assert req["request_id"] == 1, "native operation must not receive deep response"
            transcript = base64.b64decode(req["transcript_base64"]) + base64.b64decode(req["body_base64"]) + b"\n"
            body = {
                "operation": operation,
                "advertised": ["tools"],
                "transcript_base64": base64.b64encode(transcript).decode(),
            }
        else:
            raise AssertionError("native completion must not be used after positive depth switch")
        return json.dumps(
            {"schema": req["schema"], "request_sha256": hashlib.sha256(raw).hexdigest(), "body": body}
        ).encode()


def test_deep_list_switch_preserves_exact_http_exchanges_no_replay():
    legacy = Client()
    expected = _discover(legacy, PROTOCOL)
    native = NativeStub()
    selected = Client()
    assert discover_native(selected, PROTOCOL, native) == expected
    assert selected.exchanges == legacy.exchanges
    assert native.calls == ["begin", "http_exchange", "advance"]


def test_deep_handshake_switch_before_native_reply_validation():
    legacy = Client(True)
    expected = _discover(legacy, PROTOCOL)
    native = NativeStub()
    selected = Client(True)
    assert discover_native(selected, PROTOCOL, native) == expected
    assert selected.exchanges == legacy.exchanges
    assert native.calls == ["begin"]
