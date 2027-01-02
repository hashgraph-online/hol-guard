import json
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.native_mcp_discovery_http import discover_native
from codex_plugin_scanner.native_mcp_discovery_transport import PinnedDiscoveryTransport, select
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


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("deep_handshake", [False, True])
def test_deep_discovery_preserves_exact_http_exchanges_no_replay(deep_handshake, monkeypatch):
    rows = json.loads((Path(__file__).parent / "fixtures" / "mcp_discovery_deep_http.json").read_text())
    row = next(r for r in rows if r["deep_handshake"] == deep_handshake)
    client = Client(deep_handshake)
    selected = select(deadline=client.deadline)
    assert isinstance(selected, PinnedDiscoveryTransport)
    original = PinnedDiscoveryTransport.call
    operations = []

    def call(self, raw, **kwargs):
        operations.append(json.loads(raw)["operation"])
        return original(self, raw, **kwargs)

    monkeypatch.setattr(PinnedDiscoveryTransport, "call", call)
    assert discover_native(client, PROTOCOL, selected) == set(row["fields"])
    expected = [f.replace('"version":"3.63.0"', f'"version":"{__version__}"').encode() for f in row["frames"]]
    assert client.exchanges == expected
    assert operations == [
        "begin",
        "http_exchange",
        "advance",
        "http_exchange",
        "advance",
        "http_prepare",
        "http_finish",
    ]


def test_native_deadline_reaches_http_timeout_result_without_retry(monkeypatch, tmp_path):
    from urllib.parse import urlsplit

    from codex_plugin_scanner import mcp_http_discovery as http
    from codex_plugin_scanner import native_mcp_discovery_http as native_http
    from codex_plugin_scanner import native_mcp_discovery_transport as transport

    url = "https://fixture.invalid/mcp"
    calls = []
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
