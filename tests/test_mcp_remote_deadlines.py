"""One budget across resolution, endpoint and authorization metadata."""

import json
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from codex_plugin_scanner import mcp_oauth_metadata, mcp_remote_verification
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse


@pytest.mark.parametrize("late", ["dns", "endpoint", "resource", "issuer", "timeout", "limit"])
def test_deadline_cannot_turn_into_verified_evidence(monkeypatch, late):
    now = 10.0
    clock = SimpleNamespace(monotonic=lambda: now)
    for module in (mcp_remote_verification, mcp_oauth_metadata):
        monkeypatch.setattr(module, "time", clock)
    calls = []
    base = "https://scanner.example"

    def validate(url, *, resolve_dns, deadline):
        nonlocal now
        assert resolve_dns and deadline == 13
        now = deadline if late == "dns" else 11
        return urlparse(url), None, ("fixture",)

    def probe(parsed, addresses, *, timeout_seconds, max_body_bytes):
        nonlocal now
        assert timeout_seconds == 13 - now > 0
        assert addresses == ("fixture",)
        calls.append(parsed.path)
        now += 0.25
        if len(calls) == 1:
            if late in ("endpoint", "limit"):
                now = 13
                return PinnedHTTPSResponse(429 if late == "limit" else 200, (), b"", False)
            return PinnedHTTPSResponse(401, (), b"", False)
        if late == "timeout":
            raise TimeoutError("private-detail")
        if len(calls) == 2:
            if late == "resource":
                now = 13
            document = {"resource": base + "/mcp", "authorization_servers": [base]}
        else:
            now = 13
            document = {
                "issuer": base,
                "authorization_endpoint": base + "/authorize",
                "token_endpoint": base + "/token",
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "grant_types_supported": ["authorization_code"],
            }
        return PinnedHTTPSResponse(200, (("content-type", "application/json"),), json.dumps(document).encode(), False)

    cases, traces = mcp_remote_verification.check_mcp_http(
        [{"url": base + "/mcp"}], online=True, validate_url=validate, probe=probe
    )
    assert len(calls) == {"dns": 0, "endpoint": 1, "limit": 1, "resource": 2, "timeout": 2, "issuer": 3}[late]
    assert any(not case.passed for case in cases)
    assert "private-detail" not in repr((cases, traces))
    if late in ("dns", "endpoint"):
        assert not traces
    elif late == "limit":
        assert traces[0].remote_rate_limit is not None
    else:
        assert json.loads(traces[0].stdout)["authorization"].get("status") != "verified"
