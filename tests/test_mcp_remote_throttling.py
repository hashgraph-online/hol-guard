"""Remote MCP throttling tests using only synthetic responses."""

import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import pinned_https, verification
from codex_plugin_scanner.cli_ui import build_verification_text
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

ROOT = Path(__file__).resolve().parents[1]


def test_remote_case_messages_hide_private_paths_and_transport_errors(monkeypatch):
    def probe(parsed, *_args, **_kwargs):
        if parsed.path == "/private-failure":
            raise OSError("private-response")
        return PinnedHTTPSResponse(200, (), b"", False)

    monkeypatch.setattr(verification, "_validate_remote_url", lambda url, **_kwargs: (urlparse(url), None, ()))
    monkeypatch.setattr(verification, "probe_pinned_https_response", probe)
    remotes = [
        {"url": f"https://scanner.example/private-{name}?private-query"} for name in ("first", "second", "failure")
    ]
    offline, _ = verification._check_mcp_http(remotes, online=False)
    cases, traces = verification._check_mcp_http(remotes, online=True)
    assert [case.passed for case in cases] == [True, True, False]
    assert cases[-1].classification == "transport"
    assert traces[0].evidence_hash != traces[1].evidence_hash
    assert cases[0].message != cases[1].message
    assert "private-" not in repr((offline, cases, traces))


@pytest.mark.parametrize(
    ("values", "seconds"),
    [
        (("120",), 120),
        ((" 0 ",), 0),
        (("Fri, 01 Jan 2027 00:00:12 GMT",), 12),
        (("Thu Dec 31 23:59:59 2026",), 0),
        ((), None),
        (("120", "60"), None),
        (("-1",), None),
        (("42 synthetic private text",), None),
        (("9" * 32,), None),
    ],
)
def test_retry_after_reports_only_a_valid_delay(monkeypatch, values, seconds):
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2027, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(pinned_https, "datetime", FixedDatetime)
    response = PinnedHTTPSResponse(429, tuple(("Retry-After", value) for value in values), b"", False)

    assert pinned_https.rate_limit_details(response) == ({"retryAfterSeconds": seconds} if seconds is not None else {})


@pytest.mark.parametrize(
    "limited_path", ["/mcp", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"]
)
def test_rate_limit_stops_metadata_fallback_and_same_origin_probes(monkeypatch, limited_path):
    addresses = ("93.184.216.34",)
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *_args, **_kwargs: addresses)
    requests = []
    resource_path = "/.well-known/oauth-protected-resource/mcp"
    issuer_path = "/.well-known/oauth-authorization-server"

    def probe(parsed, resolved, **_limits):
        requests.append((parsed.hostname, parsed.path, resolved))
        if parsed.hostname == "alternate.example":
            return PinnedHTTPSResponse(200, (), b"", False)
        if parsed.path == limited_path:
            return PinnedHTTPSResponse(429, (("retry-after", "42"),), b"synthetic private text", False)
        if parsed.path == "/mcp":
            return PinnedHTTPSResponse(401, (), b"", False)
        if parsed.path == resource_path:
            document = {"resource": "https://scanner.example/mcp", "authorization_servers": ["https://scanner.example"]}
            return PinnedHTTPSResponse(
                200, (("content-type", "application/json"),), json.dumps(document).encode(), False
            )
        return PinnedHTTPSResponse(404, (), b"", False)

    monkeypatch.setattr(verification, "probe_pinned_https_response", probe)
    cases, traces = verification._check_mcp_http(
        [
            {"url": "https://scanner.example/mcp"},
            {"url": "https://SCANNER.example.:443/another"},
            {"url": "https://scanner.example\u3002/unicode-dot"},
            {"url": "https://alternate.example/mcp"},
        ],
        online=True,
    )

    expected_paths = ["/mcp", resource_path, issuer_path]
    expected_paths = expected_paths[: expected_paths.index(limited_path) + 1]
    assert requests == [("scanner.example", path, addresses) for path in expected_paths] + [
        ("alternate.example", "/mcp", addresses)
    ]
    assert [case.passed for case in cases if case.classification == "rate-limited"] == [False] * 3
    assert len(traces) == 2
    report = json.loads(traces[0].stdout)
    if limited_path == "/mcp":
        assert report == {"status": 429, "authRequired": None, "rateLimit": {"retryAfterSeconds": 42}}
    else:
        assert report["status"] == 401
        assert report["authRequired"] is True
        assert report["authorization"]["rateLimit"] == {"retryAfterSeconds": 42}
    assert "synthetic private text" not in traces[0].stdout
    result = verification.VerificationResult(False, tuple(cases), "sample", tuple(traces))
    payload = verification.build_verification_payload(result)
    assert "Retry after 42 seconds." in build_verification_text(payload)
    schema = json.loads((ROOT / "schemas/verify-result.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(payload)
    scan = scan_plugin(ROOT / "tests" / "fixtures" / "good-plugin")
    report = build_json_payload(scan, verification=result)
    scan_schema = json.loads((ROOT / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    universal_schema = json.loads(
        (ROOT / "docs" / "guard" / "schemas" / "universal-scan-result.v1.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator(scan_schema).validate(report)
    Draft202012Validator(universal_schema).validate(report["universal"])
    remote = next(entry for entry in report["universal"]["evidence"] if entry["type"] == "remote")
    stage = {"/mcp": "endpoint", resource_path: "resource-metadata", issuer_path: "issuer-metadata"}[limited_path]
    assert remote["receipts"][0]["rateLimit"] == {"stage": stage, "retryAfterSeconds": 42}
    assert "authorizationMetadata" not in remote["receipts"][0]
    assert remote["receipts"][0]["statusCode"] == (429 if limited_path == "/mcp" else 401)
    assert "rateLimit" not in remote["receipts"][1]


def test_equivalent_ipv6_literals_share_a_rate_limit(monkeypatch):
    address = "2001:db8::1"
    monkeypatch.setattr(verification, "_validate_remote_url", lambda url, **_kwargs: (urlparse(url), None, (address,)))
    requests = []

    def probe(parsed, _addresses, **_limits):
        requests.append(parsed.path)
        return PinnedHTTPSResponse(429, (), b"", False)

    monkeypatch.setattr(verification, "probe_pinned_https_response", probe)
    cases, traces = verification._check_mcp_http(
        [
            {"url": f"https://[{address}]/mcp"},
            {"url": "https://[2001:0db8:0:0:0:0:0:1]:443/other"},
            {"url": f"https://[{address}]:8443/mcp-on-another-port"},
        ],
        online=True,
    )

    assert requests == ["/mcp", "/mcp-on-another-port"]
    assert len(traces) == 2
    assert [case.classification for case in cases] == ["rate-limited"] * 3


def test_repository_verification_shares_rate_limits_across_plugins(tmp_path, monkeypatch):
    entries = []
    for name in ("first", "second"):
        plugin_dir = tmp_path / name
        manifest_dir = plugin_dir / ".codex-plugin"
        manifest_dir.mkdir(parents=True)
        (manifest_dir / "plugin.json").write_text(json.dumps({"name": name}), encoding="utf-8")
        (plugin_dir / ".mcp.json").write_text(
            json.dumps({"remotes": [{"url": f"https://scanner.example/{name}"}]}), encoding="utf-8"
        )
        entries.append({"name": name, "source": {"source": "local", "path": f"./{name}"}})
    (tmp_path / "marketplace.json").write_text(
        json.dumps({"name": "synthetic-marketplace", "plugins": entries}), encoding="utf-8"
    )
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *_args, **_kwargs: ("93.184.216.34",))
    requests = []

    def probe(parsed, _addresses, **_limits):
        requests.append(parsed.path)
        return PinnedHTTPSResponse(429, (), b"", False)

    monkeypatch.setattr(verification, "probe_pinned_https_response", probe)
    result = verification.verify_plugin(tmp_path, online=True)

    assert result.scope == "repository"
    assert requests == ["/first"]
    assert not result.verify_pass
    assert len(result.traces) == 1
    assert json.loads(result.traces[0].stdout)["rateLimit"] == {}
    assert len([case for case in result.cases if case.classification == "rate-limited"]) == 2


def test_throttled_https_response_is_returned_without_reading_body_or_trying_another_address(monkeypatch):
    addresses = []

    class Response:
        status = 429
        length = 12

        def read(self, *_args):
            raise AssertionError("Throttle headers are enough. The body must stay unread.")

        def getheaders(self):
            return [("Retry-After", "60")]

    class Connection:
        sock = None

        def __init__(self, _host, _port, address, **_kwargs):
            addresses.append(address)

        def request(self, _method, _target):
            return None

        def getresponse(self):
            return Response()

        def close(self):
            return None

    monkeypatch.setattr(pinned_https, "_PinnedHTTPSConnection", Connection)
    response = pinned_https.probe_pinned_https_response(
        urlparse("https://scanner.example/mcp"), ("192.0.2.1", "192.0.2.2"), timeout_seconds=1
    )

    assert addresses == ["192.0.2.1"]
    assert response.status == 429
    assert response.body == b""
    assert pinned_https.rate_limit_details(response) == {"retryAfterSeconds": 60}
