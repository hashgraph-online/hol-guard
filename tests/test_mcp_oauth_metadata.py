"""MCP OAuth discovery checks with synthetic responses and no network traffic."""

import json
import shutil
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

from codex_plugin_scanner import verification
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse

ADDRESSES = ("192.0.2.42",)
ENDPOINT = "https://example.com/mcp"
PRM_PATH = "/.well-known/oauth-protected-resource/mcp"
AS_PATH = "/.well-known/oauth-authorization-server"


def metadata_response(document):
    return PinnedHTTPSResponse(
        200, (("content-type", "application/json; charset=utf-8"),), json.dumps(document).encode(), False
    )


def protected_resource(**changes):
    return {"resource": ENDPOINT, "authorization_servers": ["https://example.com"], **changes}


def authorization_server(**changes):
    return {
        "issuer": "https://example.com",
        "authorization_endpoint": "https://login.example.com/authorize",
        "token_endpoint": "https://login.example.com/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        **changes,
    }


def probe(monkeypatch, responses, *, endpoint=ENDPOINT, headers=()):
    requests = []
    connections = []

    def get(parsed, addresses, **_limits):
        requests.append(parsed.geturl())
        connections.append((parsed.hostname, addresses))
        return responses.get(parsed.path, PinnedHTTPSResponse(404, (), b"", False))

    monkeypatch.setattr(verification, "probe_pinned_https_response", get)
    cases, evidence = verification._probe_remote_authorization_metadata(
        urlparse(endpoint), ADDRESSES, deadline=time.monotonic() + 1, headers=headers
    )
    assert connections == [("example.com", ADDRESSES)] * len(requests)
    return cases, evidence, requests


def test_discovery_counts_scopes_without_exposing_them_or_fetching_advertised_endpoints(monkeypatch):
    cases, evidence, requests = probe(
        monkeypatch,
        {
            PRM_PATH: metadata_response(
                protected_resource(
                    scopes_supported=["catalog:read", "catalog:read", "profile"],
                    bearer_methods_supported=["header", "body", "query"],
                )
            ),
            AS_PATH: metadata_response(authorization_server(scopes_supported=["identity"])),
        },
    )

    assert all(case.passed for case in cases)
    assert evidence["status"] == "verified"
    assert evidence["resourceScopeCount"] == 2
    assert evidence["authorizationScopeCount"] == 1
    assert evidence["bearerHeaderAdvertised"] is True
    assert evidence["bearerBodyAdvertised"] is True
    assert evidence["bearerQueryAdvertised"] is True
    assert evidence["authorizationEndpointHttps"] is True
    assert evidence["tokenEndpointHttps"] is True
    assert requests == [f"https://example.com{PRM_PATH}", f"https://example.com{AS_PATH}"]
    assert not any(value in json.dumps(evidence) for value in ("catalog:read", "identity", "login.example.com"))


@pytest.mark.parametrize(
    "updates",
    [
        {"scopes_supported": ["two words"]},
        {"scopes_supported": None},
        {"bearer_methods_supported": "header"},
        {"bearer_methods_supported": ["query"]},
        {"authorization_servers": ["https://example.com", "http://other.example.com"]},
        {"authorization_servers": ["https://example.com?view=expanded"]},
    ],
)
def test_invalid_resource_metadata_does_not_lead_to_issuer_discovery(monkeypatch, updates):
    cases, evidence, requests = probe(monkeypatch, {PRM_PATH: metadata_response(protected_resource(**updates))})

    assert not cases[-1].passed
    assert evidence["metadataStatus"] == "invalid"
    assert requests == [f"https://example.com{PRM_PATH}"]


@pytest.mark.parametrize(
    "updates",
    [
        {"authorization_endpoint": "http://login.example.com/authorize"},
        {"token_endpoint": None},
        {"token_endpoint": "https://login.example.com/token#label"},
        {"token_endpoint": "https://login|example.com/token"},
        {"token_endpoint": "https://[2001:db8::1]extra/token"},
        {"response_types_supported": ["token"]},
        {"grant_types_supported": ["implicit"]},
        {"grant_types_supported": ["client_credentials", "implicit"], "code_challenge_methods_supported": []},
        {"scopes_supported": ["two words"]},
    ],
)
def test_invalid_issuer_metadata_never_reports_interactive_oauth_verified(monkeypatch, updates):
    cases, evidence, _ = probe(
        monkeypatch,
        {
            PRM_PATH: metadata_response(protected_resource()),
            AS_PATH: metadata_response(authorization_server(**updates)),
        },
    )

    assert cases[0].passed
    assert not cases[-1].passed
    assert evidence["metadataStatus"] == "verified"
    assert evidence["status"] == "invalid"


def test_client_credentials_metadata_keeps_access_unverified(monkeypatch):
    cases, evidence, requests = probe(
        monkeypatch,
        {
            PRM_PATH: metadata_response(protected_resource()),
            AS_PATH: metadata_response(
                {
                    "issuer": "https://example.com",
                    "token_endpoint": "https://login.example.com/token",
                    "grant_types_supported": ["client_credentials"],
                }
            ),
        },
    )

    assert cases[-1].classification == "unverified-authorization-metadata"
    assert evidence["clientCredentialsAdvertised"] is True
    assert evidence["status"] == "unverified"
    assert len(requests) == 2


@pytest.mark.parametrize("resource_matches", [True, False])
def test_challenge_metadata_binds_the_full_configured_resource_without_logging_query(monkeypatch, resource_matches):
    endpoint = ENDPOINT + "?workspace=sample"
    cases, evidence, requests = probe(
        monkeypatch,
        {
            "/metadata": metadata_response(protected_resource(resource=endpoint if resource_matches else ENDPOINT)),
            AS_PATH: metadata_response(authorization_server()),
        },
        endpoint=endpoint,
        headers=(("www-authenticate", 'Bearer resource_metadata="https://example.com/metadata"'),),
    )

    assert cases[0].passed is resource_matches
    assert evidence["metadataStatus"] == ("verified" if resource_matches else "invalid")
    assert requests[0] == "https://example.com/metadata"
    assert "workspace" not in json.dumps(evidence)


@pytest.mark.parametrize("prefix", ['Bearer realm="sample"', 'Bearer scope="duplicate"', 'Basic realm="sample"'])
def test_repeated_authenticate_fields_keep_challenge_boundaries(monkeypatch, prefix):
    endpoint = ENDPOINT + "?workspace=sample"
    _, evidence, requests = probe(
        monkeypatch,
        {
            "/metadata": metadata_response(protected_resource(resource=endpoint)),
            AS_PATH: metadata_response(authorization_server()),
        },
        endpoint=endpoint,
        headers=(
            ("WWW-Authenticate", prefix),
            ("Vary", "Origin"),
            ("www-authenticate", 'resource_metadata="https://example.com/metadata", scope="read"'),
        ),
    )
    if prefix.startswith("Basic"):
        assert evidence["metadataStatus"] == "not-probed" and not requests
    elif "duplicate" in prefix:
        assert evidence["metadataStatus"] == "invalid" and not requests
    else:
        assert evidence["metadataStatus"] == "verified" and evidence["challengeScopeCount"] == 1
        assert requests[0] == "https://example.com/metadata"


def test_configured_query_is_not_copied_to_inferred_metadata_request(monkeypatch):
    cases, evidence, requests = probe(monkeypatch, {}, endpoint=ENDPOINT + "?workspace=sample")

    assert cases[0].classification == "unverified-authorization-metadata"
    assert evidence["metadataStatus"] == "not-probed"
    assert requests == []


def test_resource_comparison_ignores_fragment_but_keeps_query(monkeypatch):
    resource = ENDPOINT + "?workspace=sample"
    cases, evidence, requests = probe(
        monkeypatch,
        {
            "/metadata": metadata_response(protected_resource(resource=resource)),
            AS_PATH: metadata_response(authorization_server()),
        },
        endpoint=resource + "#section",
        headers=(("www-authenticate", 'Bearer resource_metadata="https://example.com/metadata"'),),
    )
    assert all(case.passed for case in cases)
    assert evidence["metadataStatus"] == "verified"
    assert requests == ["https://example.com/metadata", f"https://example.com{AS_PATH}"]


@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")])
def test_non_json_numeric_values_in_resource_metadata_fail_closed(monkeypatch, constant):
    cases, evidence, requests = probe(
        monkeypatch, {PRM_PATH: metadata_response(protected_resource(extension=constant))}
    )
    assert not cases[-1].passed
    assert evidence["metadataStatus"] == "invalid"
    assert requests[0] == f"https://example.com{PRM_PATH}"


def test_inferred_html_page_leaves_legacy_authorization_unverified(monkeypatch):
    cases, evidence, requests = probe(
        monkeypatch,
        {
            PRM_PATH: PinnedHTTPSResponse(200, (("content-type", "text/html"),), b"<html></html>", False),
        },
    )

    assert cases[0].classification == "unverified-authorization-metadata"
    assert evidence["metadataStatus"] == "missing"
    assert requests[0] == f"https://example.com{PRM_PATH}"


@pytest.mark.parametrize("status", [401, 403])
def test_online_scope_receipt_contains_counts_only(tmp_path, monkeypatch, capsys, status):
    plugin = tmp_path / "sample-plugin"
    shutil.copytree(Path(__file__).parent / "fixtures" / "good-plugin", plugin)
    (plugin / ".mcp.json").write_text(json.dumps({"remotes": [{"url": ENDPOINT}]}), encoding="utf-8")
    monkeypatch.setattr(verification, "resolve_host_addresses", lambda *_a, **_kw: ("93.184.216.34",))
    paths = []

    def get(parsed, addresses, **_limits):
        paths.append(parsed.path)
        assert addresses == ("93.184.216.34",)
        if parsed.path == "/mcp":
            challenge = (
                'Bearer scope="private-read private-write", resource_metadata="https://example.com/private-meta"'
            )
            return PinnedHTTPSResponse(status, (("www-authenticate", challenge),), b"private-body", False)
        if parsed.path == "/private-meta":
            return metadata_response(protected_resource(scopes_supported=["private-read"]))
        assert parsed.path == AS_PATH
        return metadata_response(authorization_server(scopes_supported=["private-admin"]))

    monkeypatch.setattr(verification, "probe_pinned_https_response", get)
    assert main(["verify", str(plugin), "--online", "--format", "json"]) == 0
    output = capsys.readouterr()
    assert "private-" not in output.out + output.err
    assert paths == ["/mcp", "/private-meta", AS_PATH]
    receipt = json.loads(json.loads(output.out)["traces"][0]["stdout"])
    assert receipt["status"] == status and receipt["authRequired"] is True
    details = receipt["authorization"]
    assert details["challengeScopeCount"] == 2
    assert details["unadvertisedScopeCount"] == 1
    assert details["resourceScopeCount"] == details["authorizationScopeCount"] == 1


def test_verify_online_reports_invalid_metadata_in_the_remote_receipt(tmp_path, monkeypatch, capsys):
    plugin = tmp_path / "sample-plugin"
    shutil.copytree(Path(__file__).parent / "fixtures" / "good-plugin", plugin)
    (plugin / ".mcp.json").write_text(json.dumps({"remotes": [{"url": ENDPOINT}]}), encoding="utf-8")
    monkeypatch.setattr(
        verification, "_validate_remote_url", lambda *_args, **_kwargs: (urlparse(ENDPOINT), None, ADDRESSES)
    )

    def get(parsed, _addresses, **_limits):
        if parsed.path == "/mcp":
            return PinnedHTTPSResponse(
                401,
                (("www-authenticate", 'Bearer resource_metadata="https://example.com/metadata"'),),
                b"",
                False,
            )
        return PinnedHTTPSResponse(200, (("content-type", "text/html"),), b"{}", False)

    monkeypatch.setattr(verification, "probe_pinned_https_response", get)
    assert main(["verify", str(plugin), "--online", "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)

    assert any(not case["passed"] and case["name"] == "remote auth metadata" for case in report["cases"])
    assert json.loads(report["traces"][0]["stdout"]) == {
        "authRequired": True,
        "authorization": {"metadataStatus": "invalid"},
        "status": 401,
    }
