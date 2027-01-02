import base64
import hashlib
import json
import time

from codex_plugin_scanner.mcp_http_discovery import _discover
from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input, _McpDiscoveryPages
from codex_plugin_scanner.native_mcp_discovery_http import discover_native
from codex_plugin_scanner.version import __version__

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


def test_native_deadline_reaches_http_timeout_result_without_retry(monkeypatch, tmp_path):
    from urllib.parse import urlsplit

    from codex_plugin_scanner import mcp_http_discovery as http
    from codex_plugin_scanner import native_mcp_discovery_http as native_http
    from codex_plugin_scanner import native_mcp_discovery_transport as transport

    url = "https://fixture.invalid/mcp"
    calls = []
    compatibility_calls = []

    def compatibility(*args):
        compatibility_calls.append(args)
        raise AssertionError("Compatibility discovery was retried")

    monkeypatch.setattr(http, "_discover", compatibility)
    monkeypatch.setattr(transport, "select", lambda **_kwargs: object())
    monkeypatch.setattr(http, "DiscoveryTransport", lambda *args: object())

    def validate(endpoint, **_kwargs):
        assert endpoint == url
        return urlsplit(url), None, ["192.0.2.1"]

    def fail_with(error):
        def fail(*_args):
            calls.append(error)
            raise error

        return fail

    expired = transport.DiscoveryDeadlineExpiredError("fixture deadline")
    unavailable = transport.DiscoveryUnavailableError("fixture uncertainty")
    for error, classification, message in (
        (expired, "transport", "Discovery deadline exceeded."),
        (unavailable, "protocol", "Discovery incomplete. Check the selected version, session and list responses."),
    ):
        monkeypatch.setattr(native_http, "discover_native", fail_with(error))
        result = http.verify_selected_endpoint(tmp_path, {"remotes": [{"url": url}]}, url, PROTOCOL, validate)
        assert result.cases[0].classification == classification
        assert result.cases[0].message == message
        assert not result.cases[0].passed
    assert calls == [expired, unavailable]
    assert not compatibility_calls


def test_pinned_helper_distinguishes_actual_clock_expiry_from_other_failures(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import pytest

    from codex_plugin_scanner import native_mcp_discovery_transport as transport
    from codex_plugin_scanner.guard.native_runtime_values import NativeRuntimeIdentity

    current = [10.0]
    stopping = [False]
    identity = NativeRuntimeIdentity(tmp_path / "synthetic-runtime", 10, 1, "a" * 64)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=identity,
        capabilities=SimpleNamespace(features=(transport.FEATURE,)),
        manifest=None,
    )
    monkeypatch.setattr(transport.time, "monotonic", lambda: current[0])
    monkeypatch.setattr(transport, "native_process_stop_requested", lambda: stopping[0])
    monkeypatch.setattr(transport.PinnedDiscoveryTransport, "_current", lambda _self, _deadline: status)
    selected = transport.PinnedDiscoveryTransport(identity, False)
    called = []

    def run_native(*args, **kwargs):
        called.append(kwargs)
        return None

    monkeypatch.setattr(transport.native, "_run_native_process", run_native)
    with pytest.raises(transport.DiscoveryUnavailableError):
        selected.call(b"{}", deadline=11.0)
    assert len(called) == 1

    def expire(*args, **kwargs):
        called.append(kwargs)
        current[0] = 11.0
        return None

    monkeypatch.setattr(transport.native, "_run_native_process", expire)
    with pytest.raises(transport.DiscoveryDeadlineExpiredError):
        selected.call(b"{}", deadline=11.0)
    assert len(called) == 2
    assert called[-1]["bounded_input_deadline"] == 11.0

    with pytest.raises(transport.DiscoveryDeadlineExpiredError):
        selected.call(b"{}", deadline=11.0)
    stopping[0] = True
    with pytest.raises(transport.DiscoveryUnavailableError):
        selected.call(b"{}", deadline=11.0)
    assert len(called) == 2
    current[0] = 10.0
    stopping[0] = False
    status.identity = NativeRuntimeIdentity(tmp_path / "changed", 10, 1, "b" * 64)
    with pytest.raises(transport.DiscoveryUnavailableError):
        selected.call(b"{}", deadline=11.0)
    assert len(called) == 2
