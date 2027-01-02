"""Discovery uses only the approved origin and never promotes GET status to protocol evidence."""

import io
import json
import socket
import time
from email.message import Message
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import pytest

from codex_plugin_scanner import mcp_http_transport as transport
from codex_plugin_scanner import verification
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse


def endpoint_url(host="service.example", scheme="https", path="/private-path"):
    return urlunparse((scheme, host, path, "", "", ""))


URL = endpoint_url()
ADDRESS = str(IPv4Address(bytes([8] * 4)))
MODERN, LEGACY = transport.MCP_PROTOCOL_VERSIONS


class Reply(io.BytesIO):
    def __init__(self, body=b"", status=200, media="application/json", session=None):
        super().__init__(body)
        self.length = len(body)
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = media
        if session:
            self.headers["Mcp-Session-Id"] = session


def test_empty_priming_event_keeps_budget():
    stream = b"id: start\ndata:\n\ndata: {}\n\n"
    assert transport._read_event(Reply(stream), len(stream)) == b"{}"
    with pytest.raises(ValueError):
        transport._read_event(Reply(stream), len(stream) - 1)


@pytest.fixture
def endpoint(tmp_path: Path, monkeypatch, native_hook_force):
    remotes = [{"url": URL}, {"url": endpoint_url("other.example")}]
    (tmp_path / ".mcp.json").write_text(json.dumps({"remotes": remotes}))
    calls = []
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *a, **kw: (ADDRESS,))

    class Connection:
        sock = object()

        def __init__(self, host, port, address, *, deadline):
            assert (host, port, address) == ("service.example", 443, ADDRESS)
            assert deadline > time.monotonic()

        def connect(self):
            pass

        def close(self):
            pass

        def request(self, verb, target, *, body, headers):
            assert (verb, target) == ("POST", "/private-path")
            self.req = json.loads(body)
            calls.append((self.req, headers))

        def getresponse(self):
            method = self.req["method"]
            caps = {"tools": {}}
            if method == "initialize":
                result = {
                    "protocolVersion": LEGACY,
                    "capabilities": caps,
                    "serverInfo": {"name": "test", "version": "1"},
                }
            elif method == "server/discover":
                result = {"supportedVersions": [MODERN], "capabilities": caps, "resultType": "complete"}
            elif method == "notifications/initialized":
                return Reply(status=202)
            else:
                assert method == "tools/list"
                result = {"tools": [], "resultType": "complete", "cacheScope": "private", "ttlMs": 0}
                if not self.req.get("params", {}).get("cursor"):
                    result["nextCursor"] = "private-cursor"
                else:
                    schema = {"type": "object", "required": ["key"]}
                    result["tools"] = [{"name": "inspect", "inputSchema": schema}]
            body = json.dumps({"jsonrpc": "2.0", "id": self.req["id"], "result": result}).encode()
            if method == "tools/list":
                return Reply(b": hello\n\nevent: message\ndata: " + body + b"\n\n", media="text/event-stream")
            return Reply(body, session="private-session" if method == "initialize" else None)

    monkeypatch.setattr(transport, "_PinnedHTTPSConnection", Connection)
    return calls


@pytest.mark.parametrize("version", [MODERN, LEGACY])
def test_selected_only(tmp_path, endpoint, version, capsys):
    assert main(["verify", str(tmp_path), "--mcp-discovery", URL, version, "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert "private-" not in out and version in out
    assert json.loads(out)["traces"] == []
    methods = [req["method"] for req, _ in endpoint]
    assert methods == (["server/discover"] if version == MODERN else ["initialize", "notifications/initialized"]) + [
        "tools/list",
        "tools/list",
    ]
    for req, headers in endpoint:
        assert "Authorization" not in headers and "Cookie" not in headers
        if version == MODERN:
            assert headers["Mcp-Method"] == req["method"]
            assert headers["MCP-Protocol-Version"] == req["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
            assert "Mcp-Session-Id" not in headers
        elif req["method"] != "initialize":
            assert headers["Mcp-Session-Id"] == "private-session"
            assert headers["MCP-Protocol-Version"] == LEGACY


@pytest.mark.parametrize(
    "url",
    [
        URL + "/",
        URL + "?page=a",
        URL + "#fragment",
        endpoint_url(str(IPv4Address(socket.INADDR_LOOPBACK))),
        endpoint_url(scheme="http"),
        endpoint_url("@".join(("user", "service.example"))),
        endpoint_url(path="//bad"),
        URL + ";params",
    ],
)
def test_destination(tmp_path, endpoint, url):
    if url != URL + "/":
        (tmp_path / ".mcp.json").write_text(json.dumps({"remotes": [{"url": url}]}))
    result = verification.verify_mcp_endpoint(tmp_path, url, MODERN)
    assert not result.verify_pass and not endpoint and url not in repr(result)


def test_ordinary_get(monkeypatch, endpoint):
    monkeypatch.setattr(
        verification, "probe_pinned_https_response", lambda *a, **kw: PinnedHTTPSResponse(405, (), b"", False)
    )
    cases, traces = verification._check_mcp_http([{"url": URL}], online=True)
    assert cases[0].passed and cases[0].classification == "discovery-skipped"
    assert not traces and not endpoint


@pytest.mark.parametrize("version", [MODERN, LEGACY])
def test_invalid_schema_on_second_page(tmp_path, endpoint, monkeypatch, version):
    fetch = transport._PinnedHTTPSConnection.getresponse

    def broken(self):
        reply = fetch(self)
        if self.req.get("params", {}).get("cursor"):
            return Reply(reply.getvalue().replace(b'["key"]', b'"bad"'), media="text/event-stream")
        return reply

    monkeypatch.setattr(transport._PinnedHTTPSConnection, "getresponse", broken)
    result = verification.verify_mcp_endpoint(tmp_path, URL, version)
    assert not result.verify_pass and not result.traces
    assert endpoint[-1][0]["params"]["cursor"] == "private-cursor"


@pytest.mark.parametrize("status", [301, 401, 403, 429, 500])
def test_no_retry(tmp_path, endpoint, monkeypatch, status):
    monkeypatch.setattr(transport._PinnedHTTPSConnection, "getresponse", lambda self: Reply(status=status))
    result = verification.verify_mcp_endpoint(tmp_path, URL, MODERN)
    assert not result.verify_pass and len(endpoint) == 1 and not result.traces


@pytest.mark.parametrize(
    "reply",
    [
        Reply(b"{}", session="invalid id"),
        Reply(b"{}", session="unexpected"),
        Reply(b"{}", media="text/html"),
        Reply(b"data: {}", media="text/event-stream"),
        Reply(b"data: abcdefghi\n\n", media="text/event-stream"),
        Reply(b"123456789"),
    ],
)
def test_reject_bad_response(reply):
    client = transport.DiscoveryTransport(urlparse(URL), ADDRESS, MODERN, time.monotonic() + 5)
    with pytest.raises(ValueError):
        client._receive(reply, "server/discover", 8)


@pytest.mark.parametrize("version", [MODERN, LEGACY])
def test_cancellation(version, monkeypatch):
    calls = []

    def send(self, frame, limit):
        calls.append(json.loads(frame))
        if len(calls) == 1:
            raise TimeoutError
        return b""

    monkeypatch.setattr(transport.DiscoveryTransport, "post", send)
    client = transport.DiscoveryTransport(urlparse(URL), ADDRESS, version, time.monotonic() + 5)
    with pytest.raises(TimeoutError):
        client.exchange(b'{"jsonrpc":"2.0","id":3,"method":"tools/list"}', 100)
    assert len(calls) == (2 if version == LEGACY else 1)
    if version == LEGACY:
        assert calls[-1]["method"] == "notifications/cancelled" and calls[-1]["params"] == {"requestId": 3}


_MARCH = "2025-03-26"
_JUNE = "2025-06-18"


def _earlier_http_replies(monkeypatch, negotiated, batch, *, sse):
    original = transport._PinnedHTTPSConnection.getresponse

    def response(self):
        method = self.req["method"]
        if method == "initialize":
            reply = json.loads(original(self).getvalue())
            reply["result"]["protocolVersion"] = negotiated
            reply["result"]["capabilities"]["tasks"] = {"list": {}}
            return Reply(json.dumps(reply).encode(), session="private-session")
        if method != "tools/list":
            return original(self)
        result = {"tools": []}
        if not self.req.get("params", {}).get("cursor"):
            result["nextCursor"] = "private-cursor"
        else:
            result["tools"] = [{"name": "inspect", "inputSchema": {"type": "object"}}]
        reply = {"jsonrpc": "2.0", "id": self.req["id"], "result": result}
        notice = {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": "private-batch-note"},
        }
        if batch == "notice":
            value = [notice, reply]
        elif batch == "duplicate":
            value = [reply, reply]
        elif batch == "invalid-notice":
            value = [{**notice, "params": "not-an-object"}, reply]
        else:
            value = reply
        body = json.dumps(value).encode()
        if sse:
            return Reply(b"event: message\ndata: " + body + b"\n\n", media="text/event-stream")
        return Reply(body)

    monkeypatch.setattr(transport._PinnedHTTPSConnection, "getresponse", response)


@pytest.mark.parametrize("sse", [False, True])
@pytest.mark.parametrize(
    ("version", "batch", "passed"),
    [
        (_MARCH, "none", True),
        (_JUNE, "none", True),
        (_MARCH, "notice", True),
        (_JUNE, "notice", False),
        (LEGACY, "notice", False),
        (_MARCH, "duplicate", False),
        (_MARCH, "invalid-notice", False),
    ],
)
def test_earlier_http_discovery_binds_session_and_batches(tmp_path, endpoint, monkeypatch, version, batch, passed, sse):
    _earlier_http_replies(monkeypatch, version, batch, sse=sse)
    result = verification.verify_mcp_endpoint(tmp_path, URL, version)
    assert result.verify_pass is passed and not result.traces
    assert "private-" not in repr(result)
    expected = ["initialize", "notifications/initialized", "tools/list"]
    if passed:
        expected.append("tools/list")
    assert [request["method"] for request, _ in endpoint] == expected
    for request, headers in endpoint:
        assert not {"Authorization", "Cookie", "Mcp-Method"}.intersection(headers)
        if request["method"] == "initialize":
            assert request["params"]["protocolVersion"] == version
            assert "Mcp-Session-Id" not in headers and "MCP-Protocol-Version" not in headers
        else:
            assert headers["Mcp-Session-Id"] == "private-session"
            assert headers["MCP-Protocol-Version"] == version
    if passed:
        assert endpoint[-1][0]["params"]["cursor"] == "private-cursor"


@pytest.mark.parametrize(
    ("selected", "negotiated"),
    [(_MARCH, _JUNE), (_JUNE, _MARCH), (LEGACY, _MARCH), (_MARCH, "2024-11-05")],
)
def test_http_version_mismatch_never_initializes_or_lists(tmp_path, endpoint, monkeypatch, selected, negotiated):
    _earlier_http_replies(monkeypatch, negotiated, "none", sse=False)
    result = verification.verify_mcp_endpoint(tmp_path, URL, selected)
    assert not result.verify_pass and not result.traces
    assert [request["method"] for request, _ in endpoint] == ["initialize"]
    assert endpoint[0][0]["params"]["protocolVersion"] == selected


@pytest.mark.parametrize("version", [_MARCH, _JUNE])
def test_earlier_http_cancellation_is_bound_to_list(version, monkeypatch):
    calls = []

    def post(self, frame, limit):
        calls.append((self.version, json.loads(frame), limit))
        if len(calls) == 1:
            raise TimeoutError
        return b""

    monkeypatch.setattr(transport.DiscoveryTransport, "post", post)
    client = transport.DiscoveryTransport(urlparse(URL), ADDRESS, version, time.monotonic() + 5)
    with pytest.raises(TimeoutError):
        client.exchange(b'{"jsonrpc":"2.0","id":9,"method":"tools/list"}', 100)
    assert calls == [
        (version, {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}, 100),
        (version, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}}, 1024),
    ]


def test_march_batched_sse_keeps_the_existing_byte_budget():
    batch = b'[{"jsonrpc":"2.0","method":"notifications/message"},{"jsonrpc":"2.0","id":2,"result":{}}]'
    stream = b"event: message\ndata: " + batch + b"\n\n"
    assert transport._read_event(Reply(stream), len(stream)) == batch
    with pytest.raises(ValueError):
        transport._read_event(Reply(stream), len(stream) - 1)


@pytest.mark.parametrize("program", ["hol-guard", "hol-guard.EXE"])
def test_guard_scanner_alias_runs_selected_earlier_http_check(tmp_path, endpoint, monkeypatch, capsys, program):
    monkeypatch.setattr("sys.argv", [program])
    _earlier_http_replies(monkeypatch, _MARCH, "notice", sse=True)
    args = ["scanner", "verify", str(tmp_path), "--mcp-discovery", URL, _MARCH, "--format", "json"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "private-" not in out and _MARCH in out and json.loads(out)["traces"] == []
    assert [request["method"] for request, _ in endpoint] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
    ]
