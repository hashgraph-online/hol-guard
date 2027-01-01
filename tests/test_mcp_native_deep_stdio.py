import base64
import hashlib
import json
from unittest.mock import patch

from codex_plugin_scanner.integrations.scanner_process_io import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input, _McpDiscoveryPages
from codex_plugin_scanner.version import __version__

from codex_plugin_scanner import native_mcp_discovery_stdio as stdio
from codex_plugin_scanner.native_mcp_discovery_compat import project_observed_stdio
from codex_plugin_scanner.native_mcp_discovery_session import SCHEMA

PROTOCOL = "2026-07-28"


def encoded(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode()


def captures():
    first = encoded(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "resultType": "complete",
                "supportedVersions": [PROTOCOL],
                "capabilities": {"tools": {}},
                "ttlMs": 10,
                "cacheScope": "private",
            },
        }
    )
    second = first
    for ident, field in ((2, "tools"), (3, "resources"), (4, "prompts")):
        second += encoded(
            {
                "jsonrpc": "2.0",
                "id": ident,
                "result": {
                    "resultType": "complete",
                    field: [],
                    "ttlMs": 10,
                    "cacheScope": "private",
                },
            }
        )
    second += (
        b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"fixture":'
        + b"[" * 160
        + b"null"
        + b"]" * 160
        + b"}}\n"
    )
    return first, second


class NativeStub:
    def __init__(self):
        self.pages = _McpDiscoveryPages(PROTOCOL)
        self.calls = []

    def call(self, raw, **kwargs):
        req = json.loads(raw)
        assert req["schema"] == SCHEMA, "native finalization after known depth limit"
        self.calls.append(req["operation"])
        if req["operation"] == "begin":
            capture = b""
            write = _mcp_probe_input(PROTOCOL)
            done = False
        else:
            capture = base64.b64decode(req["capture_base64"])
            write, done = self.pages.advance(capture)
            write = write.decode()
        body = {
            "operation": req["operation"],
            "write": write,
            "done": done,
            "state": {
                "page": {
                    "sent": sorted(self.pages.sent_ids),
                    "pings": [],
                    "protocol": PROTOCOL,
                    "version": __version__,
                    "skill": {"uri": None, "request_id": None, "reads": {}},
                },
                "captured_bytes": len(capture),
                "captured_sha256": hashlib.sha256(capture).hexdigest(),
            },
        }
        return json.dumps({"schema": SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "body": body}).encode()


def test_same_process_deep_capture_preserves_final_projection_without_replay():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "synthetic", False, second, b"synthetic")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["deny_network"] is True
        assert kwargs["input_text"] == _mcp_probe_input(PROTOCOL)
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert actual == expected
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1


def test_deep_final_capture_not_advanced_if_no_callback_was_made():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    result = ScannerProcessResult(0, second.decode(), "", False, second, b"")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["stdin_exchange"](first) == first_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert actual == expected
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1


def test_changed_final_capture_after_transition_fails_without_relaunch():
    first, second = captures()
    native = NativeStub()
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        kwargs["stdin_exchange"](first)
        kwargs["stdin_exchange"](second)
        changed = second.replace(b'"ttlMs":10', b'"ttlMs":11', 1)
        assert changed != second
        return ScannerProcessResult(0, changed.decode(), "", False, changed, b"")

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        cases, trace = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert trace is None and not cases[0].passed
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1


def test_native_route_uses_the_existing_bounded_process_callable():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "", False, second, b"")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)

    def process(command, **kwargs):
        assert kwargs["deny_network"] is True
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=AssertionError("unexpected alternate launch")):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    assert actual == expected
    assert native.calls == ["begin", "advance"]
