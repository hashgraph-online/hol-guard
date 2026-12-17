"""Synthetic remote evidence. No network, token exchange or tool calls."""

import json
import time
from urllib.parse import urlparse

import pytest

from codex_plugin_scanner import verification
from codex_plugin_scanner.mcp_oauth_metadata import probe_remote_authorization_metadata
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse

BASE = "https://example.com"
RESOURCE = BASE + "/mcp"
META = BASE + "/private-metadata"
ISSUER = "/.well-known/oauth-authorization-server"


def _probe(*challenges, resource_extra="", issuer_extra="", first_response=None):
    paths = []
    resource = '{"resource":"' + RESOURCE + '","authorization_servers":["' + BASE + '"]}'
    issuer = json.dumps(
        {
            "issuer": BASE,
            "authorization_endpoint": BASE + "/authorize",
            "token_endpoint": BASE + "/token",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code"],
        }
    )

    def get(parsed, addresses, **limits):
        paths.append(parsed.path)
        assert addresses == ("192.0.2.7",)
        assert limits["timeout_seconds"] <= 3
        assert 0 < limits["max_body_bytes"] <= 32768
        if first_response and parsed.path == first_response[0]:
            return first_response[1]
        is_issuer = parsed.path in (ISSUER, "/.well-known/openid-configuration")
        document, extra = (issuer, issuer_extra) if is_issuer else (resource, resource_extra)
        raw = "{" + extra + document[1:]
        return PinnedHTTPSResponse(200, (("content-type", "application/json"),), raw.encode(), False)

    cases, evidence = probe_remote_authorization_metadata(
        urlparse(RESOURCE),
        ("192.0.2.7",),
        probe=get,
        deadline=time.monotonic() + 3,
        headers=tuple(("www-authenticate", value) for value in challenges),
    )
    assert "private-" not in repr((cases, evidence))
    return cases, evidence, paths


@pytest.mark.parametrize(
    "challenges",
    [
        (f'Bearer resource_metadata="{META}",resource_metadata="{META}"',),
        (f'Bearer resource_metadata="{META}"', 'Bearer resource_metadata="https://other.example/meta"'),
        (f'Bearer resource_metadata="{META}',),
        (f'Bearer resource_metadata="{META}"trailing',),
        ('Bearer resource_metadata=""',),
        ('Bearer scope="private-read"', f'Bearer resource_metadata="{META}"'),
        (f'Bearer scope="private-read", Bearer resource_metadata="{META}"',),
        ('Bearer realm="example", resource_metadata',),
        (f"Bearer resource_metadata={META}",),
        ("Bearer scope=read write",),
        ("Bearer scope=read:all",),
        ("Bearer scope=read/write",),
        ("Bearer scope=read=write",),
    ],
)
def test_conflicting_or_broken_challenge_stops_before_any_fetch(challenges):
    cases, evidence, paths = _probe(*challenges)
    assert paths == []
    assert not cases[0].passed and evidence["metadataStatus"] == "invalid"


@pytest.mark.parametrize("path", ["/.well-known/oauth-protected-resource/mcp", ISSUER])
@pytest.mark.parametrize("status", [200, 302, 404])
def test_discovery_fallback_cannot_hide_malformed_json(path, status):
    response = PinnedHTTPSResponse(
        status, (("content-type", "application/json"), ("location", BASE + "/private-redirect")), b"{", False
    )
    cases, evidence, paths = _probe(first_response=(path, response))
    assert "/private-redirect" not in paths
    if status == 200:
        assert paths[-1] == path
        assert evidence["status" if path == ISSUER else "metadataStatus"] == "invalid"
        assert not cases[-1].passed
    else:
        assert paths[-1] != path
        assert evidence["status"] == "verified"


@pytest.mark.parametrize(
    "supported, missing", [(None, None), ([], 2), (["private-read"], 1), (["private-read", "private-write"], 0)]
)
def test_scope_comparison_is_count_only_and_distinguishes_missing_metadata(supported, missing):
    extra = "" if supported is None else '"scopes_supported":' + json.dumps(supported) + ","
    cases, evidence, _ = _probe(
        'Basic scope="private-other", Bearer scope="private-read private-write private-read"', resource_extra=extra
    )
    assert all(case.passed for case in cases)
    assert evidence["challengeScopeCount"] == 2
    assert evidence.get("unadvertisedScopeCount") == missing


@pytest.mark.parametrize("parameter", ['scope=""', 'scope="a  b"', 'scope="a", SCOPE="b"', 'scope="a\tb"'])
def test_malformed_scope_does_not_select_metadata(parameter):
    cases, evidence, paths = _probe(f'Bearer {parameter}, resource_metadata="{META}"')
    assert paths == []
    assert not cases[0].passed and evidence["metadataStatus"] == "invalid"


@pytest.mark.parametrize("scope", ["read-only", '"read:all"', '"read/write"', "read+write"])
def test_quoted_scope_or_unquoted_http_token(scope):
    cases, evidence, paths = _probe(f'Bearer scope={scope}, resource_metadata="{META}"')
    assert all(case.passed for case in cases)
    assert paths == ["/private-metadata", ISSUER]
    assert evidence["challengeScopeCount"] == 1


def test_only_bearer_parameters_choose_the_endpoint():
    cases, evidence, paths = _probe(
        'Basic resource_metadata="https://other.example/private-decoy", '
        f'Bearer realm="private-a,b", resource_metadata="{META}"'
    )
    assert paths == ["/private-metadata", ISSUER]
    assert all(case.passed for case in cases) and evidence["status"] == "verified"


@pytest.mark.parametrize(
    "extra",
    [
        '"resource":"https://other.example/private-resource",',
        '"extension":{"id":1,"id":2},',
        '"extension":1e999,',
        '"extension":' + "[" * 1100 + "1" + "]" * 1100 + ",",
    ],
    ids=["resource", "nested", "overflow", "depth"],
)
def test_invalid_resource_cannot_become_a_verified_audience(extra):
    cases, evidence, paths = _probe(f'Bearer resource_metadata="{META}"', resource_extra=extra)
    assert paths == ["/private-metadata"]
    assert not cases[0].passed and evidence["metadataStatus"] == "invalid"


def test_duplicate_issuer_does_not_earn_verified_status():
    cases, evidence, _ = _probe(issuer_extra='"issuer":"https://other.example/private-issuer",')
    assert not cases[-1].passed and evidence["status"] != "verified"


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com:0/mcp",
        "https://example.com:/mcp",
        "https://exa\tmple.com/mcp",
        "https://example.com/private- path",
        "https://example.com\\path/mcp",
        "https://[2001:db8::1]suffix/mcp",
        "https://224.0.0.1/mcp",
        "https://[ff02::1]/mcp",
    ],
)
def test_invalid_destination_never_reaches_dns(monkeypatch, endpoint):
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *a, **kw: pytest.fail("DNS lookup"))
    _, error, addresses = verification._validate_remote_url(endpoint, resolve_dns=True)
    assert error and not addresses and "private-" not in error


def test_mixed_address_answer_rejects_multicast(monkeypatch):
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *a, **kw: ("8.8.8.8", "224.0.0.1"))
    _, error, addresses = verification._validate_remote_url(RESOURCE, resolve_dns=True)
    assert error and not addresses
