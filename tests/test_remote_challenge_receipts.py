"""Offline authorization metadata evidence for challenged MCP endpoints."""

import json
from pathlib import Path
from urllib.parse import urlparse

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import verification
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def sample_scan():
    # Function scope runs after the per-test native distribution and runtime pins.
    # This still exercises the real scanner, not a fabricated receipt.
    return scan_plugin(ROOT / "tests/fixtures/good-plugin")


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("valid", "advertised"),
        ("other-resource", "resource-invalid"),
        ("other-issuer", "issuer-invalid"),
        ("missing-pkce", "issuer-invalid"),
        ("other-origin", "unverified"),
        ("missing-resource", "unverified"),
        ("extra-scope", "scope-gap"),
        ("public", None),
    ],
)
def test_challenge_receipt(monkeypatch, case, expected, sample_scan):
    base = "https://orchard.example"
    paths = []

    def get(parsed, *_args, **_kwargs):
        paths.append((parsed.hostname, parsed.path))
        if parsed.path == "/mcp":
            if case == "public":
                return PinnedHTTPSResponse(200, (), b"", False)
            scope = "private-read private-write" if case == "extra-scope" else "private-read"
            return PinnedHTTPSResponse(403, (("www-authenticate", f'Bearer scope="{scope}"'),), b"", False)
        if "oauth-protected-resource" in parsed.path:
            if case == "missing-resource":
                return PinnedHTTPSResponse(404, (), b"", False)
            data = {
                "resource": base + ("/private-other" if case == "other-resource" else "/mcp"),
                "authorization_servers": ["https://other.example" if case == "other-origin" else base],
                "scopes_supported": ["private-read"],
            }
        else:
            data = {
                "issuer": base + ("/private-other" if case == "other-issuer" else ""),
                "authorization_endpoint": base + "/private-login",
                "token_endpoint": base + "/private-token",
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": [] if case == "missing-pkce" else ["S256"],
            }
        return PinnedHTTPSResponse(200, (("content-type", "application/json"),), json.dumps(data).encode(), False)

    monkeypatch.setattr(verification, "_validate_remote_url", lambda url, **_kw: (urlparse(url), None, ()))
    monkeypatch.setattr(verification, "probe_pinned_https_response", get)
    cases, traces = verification._check_mcp_http([{"url": base + "/mcp"}], online=True)
    assert paths and all(host == "orchard.example" and "private-" not in path for host, path in paths)
    result = verification.VerificationResult(all(c.passed for c in cases), tuple(cases), "sample", tuple(traces))
    standalone = verification.build_verification_payload(result)
    schema = json.loads((ROOT / "schemas/verify-result.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(standalone)
    report = build_json_payload(sample_scan, verification=result)
    universal = report["universal"]
    entry = next(item for item in universal["evidence"] if item["type"] == "remote")
    (receipt,) = entry["receipts"]
    assert receipt.get("authorizationMetadata") == expected
    assert "private-" not in json.dumps(entry)
    for schema, payload in [
        ("schemas/scan-result.v1.json", report),
        ("docs/guard/schemas/universal-scan-result.v1.schema.json", universal),
    ]:
        validator = Draft202012Validator(json.loads((ROOT / schema).read_text(encoding="utf-8")))
        validator.validate(payload)
        receipt["authorizationMetadata"] = "private-read"
        assert not validator.is_valid(payload)
        receipt["authorizationMetadata"] = "advertised"
        original = receipt["statusCode"]
        receipt["statusCode"] = 200
        assert not validator.is_valid(payload)
        receipt["statusCode"] = original
        receipt.pop("authorizationMetadata")
        if expected:
            receipt["authorizationMetadata"] = expected
