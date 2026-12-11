"""Tests for runtime verification engine."""

import json
import os
import socket
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.mcp_oauth_metadata import _metadata_url_from_challenge
from codex_plugin_scanner.pinned_https import PinnedHTTPSResponse, probe_pinned_https
from codex_plugin_scanner.verification import (
    MAX_VALIDATED_HTTPS_ADDRESSES,
    RuntimeTrace,
    _check_mcp_http,
    _parse_mcp_messages,
    _prefixed_traces,
    _probe_mcp_stdio_server,
    _probe_remote_authorization_metadata,
    _resolve_mcp_stdio_command,
    _validate_remote_url,
    build_doctor_report,
    verify_plugin,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_mcp_message_parser_accepts_line_and_content_length_frames() -> None:
    line_message = '{"jsonrpc":"2.0","id":1,"result":{}}\n'
    body = '{"jsonrpc":"2.0","id":2,"result":{"tools":[],"label":"é"}}'
    framed_message = f"Content-Length: {len(body.encode())}\r\n\r\n{body}"

    messages = _parse_mcp_messages(line_message + framed_message)

    assert [message["id"] for message in messages] == [1, 2]


def test_mcp_message_parser_rejects_stdout_banners() -> None:
    with pytest.raises(ValueError, match="non-JSON"):
        _parse_mcp_messages('startup banner\n{"jsonrpc":"2.0","id":1,"result":{}}')


def test_mcp_message_parser_honors_content_length_bytes() -> None:
    body = b'{"jsonrpc":"2.0","id":1,"result":{"label":"\xc3\xa9"}}'
    framed = b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body

    messages = _parse_mcp_messages(framed)

    assert messages[0]["result"] == {"label": "é"}


def test_mcp_message_parser_rejects_invalid_utf8() -> None:
    with pytest.raises(ValueError, match="valid UTF-8"):
        _parse_mcp_messages(b'{"jsonrpc":"2.0","id":1,"result":{"label":"\xff"}}')


def test_verify_plugin_passes_for_good_fixture():
    result = verify_plugin(FIXTURES / "good-plugin")
    assert result.verify_pass is True


def test_verify_plugin_fails_for_insecure_remote(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text('{"remotes":[{"url":"http://example.com"}]}', encoding="utf-8")
    result = verify_plugin(tmp_path)
    assert result.verify_pass is False


def test_online_mcp_verification_rejects_private_dns_without_connecting(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )

    cases, traces = _check_mcp_http([{"url": "https://metadata.example/token?secret=value"}], online=True)

    assert len(cases) == 1
    assert cases[0].passed is False
    assert cases[0].classification == "unsafe-destination"
    assert traces == []
    assert "secret" not in cases[0].message


def test_online_mcp_verification_refuses_redirects(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    monkeypatch.setattr(
        "codex_plugin_scanner.verification.probe_pinned_https_response",
        lambda *_args, **_kwargs: PinnedHTTPSResponse(302, (), b"", False),
    )

    cases, traces = _check_mcp_http([{"url": "https://example.com/redirect"}], online=True)

    assert cases[0].passed is False
    assert cases[0].classification == "unsafe-redirect"
    assert traces == []


def test_online_mcp_verification_pins_the_validated_address(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    observed_addresses: list[tuple[str, ...]] = []

    def _probe(_parsed, addresses, *, timeout_seconds, **_kwargs):
        observed_addresses.append(addresses)
        assert 0 < timeout_seconds <= 3.00001
        return PinnedHTTPSResponse(200, (), b"", False)

    monkeypatch.setattr("codex_plugin_scanner.verification.probe_pinned_https_response", _probe)

    cases, traces = _check_mcp_http([{"url": "https://example.com/health"}], online=True)

    assert cases[0].passed is True
    assert observed_addresses == [("93.184.216.34",)]
    assert traces[0].evidence_type == "remote"
    assert traces[0].transport == "streamable-http"
    assert traces[0].returncode == 200


def test_remote_auth_metadata_verifies_same_origin_issuer_and_pkce(monkeypatch):
    endpoint = urllib.parse.urlparse("https://example.com/mcp")

    def _response(parsed, _addresses, **_kwargs):
        if parsed.path == "/.well-known/oauth-protected-resource/mcp":
            body = json.dumps(
                {"resource": "https://example.com/mcp", "authorization_servers": ["https://example.com"]}
            ).encode()
            return PinnedHTTPSResponse(200, (("content-type", "application/json"),), body, False)
        if parsed.path == "/.well-known/oauth-authorization-server":
            body = json.dumps(
                {
                    "issuer": "https://example.com",
                    "authorization_endpoint": "https://example.com/authorize",
                    "token_endpoint": "https://example.com/token",
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                }
            ).encode()
            return PinnedHTTPSResponse(200, (("content-type", "application/json"),), body, False)
        return PinnedHTTPSResponse(404, (), b"", False)

    monkeypatch.setattr("codex_plugin_scanner.verification.probe_pinned_https_response", _response)

    cases, details = _probe_remote_authorization_metadata(
        endpoint,
        ("93.184.216.34",),
        deadline=time.monotonic() + 1.0,
        headers=(),
    )

    assert all(case.passed for case in cases)
    assert details["metadataStatus"] == "verified"
    assert details["pkceS256"] is True
    assert "example.com" not in json.dumps(details)


def test_remote_auth_metadata_rejects_cross_origin_challenge():
    endpoint = urllib.parse.urlparse("https://example.com/mcp")

    cases, details = _probe_remote_authorization_metadata(
        endpoint,
        ("93.184.216.34",),
        deadline=time.monotonic() + 1.0,
        headers=(("www-authenticate", 'Bearer resource_metadata="https://auth.example/metadata"'),),
    )

    assert cases[0].passed is False
    assert cases[0].classification == "unsafe-authorization-metadata"
    assert details["metadataStatus"] == "unsafe"


def test_remote_auth_metadata_rejects_a_document_for_another_resource(monkeypatch):
    endpoint = urllib.parse.urlparse("https://example.com/mcp")

    def _response(_parsed, _addresses, **_kwargs):
        body = json.dumps(
            {"resource": "https://example.com/other", "authorization_servers": ["https://example.com"]}
        ).encode()
        return PinnedHTTPSResponse(200, (("content-type", "application/json"),), body, False)

    monkeypatch.setattr("codex_plugin_scanner.verification.probe_pinned_https_response", _response)

    cases, details = _probe_remote_authorization_metadata(
        endpoint,
        ("93.184.216.34",),
        deadline=time.monotonic() + 1.0,
        headers=(),
    )

    assert cases[0].passed is False
    assert cases[0].classification == "authorization-metadata"
    assert details["metadataStatus"] == "invalid"


def test_remote_auth_metadata_challenge_matches_exact_parameter_name():
    assert (
        _metadata_url_from_challenge(
            (
                (
                    "www-authenticate",
                    'Bearer x_resource_metadata="https://wrong.example", resource_metadata="https://example.com/meta"',
                ),
            )
        )
        == "https://example.com/meta"
    )


def test_repository_trace_prefix_preserves_remote_evidence_type() -> None:
    trace = RuntimeTrace(
        component="mcp",
        name="remote",
        command=(),
        returncode=200,
        stdout="{}",
        stderr="",
        transport="streamable-http",
        evidence_hash="a" * 64,
        evidence_type="remote",
    )

    prefixed = _prefixed_traces("demo", (trace,))

    assert prefixed[0].name == "demo · remote"
    assert prefixed[0].evidence_type == "remote"


def test_online_mcp_verification_caps_validated_addresses(monkeypatch):
    resolved = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"8.8.8.{index}", 443))
        for index in range(1, MAX_VALIDATED_HTTPS_ADDRESSES + 5)
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: resolved)

    _parsed, error, addresses = _validate_remote_url("https://example.com", resolve_dns=True)

    assert error is None
    assert len(addresses) == MAX_VALIDATED_HTTPS_ADDRESSES


def test_online_mcp_verification_bounds_stalled_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def stalled_resolver(*_args, **_kwargs):
        release.wait(10)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", stalled_resolver)
    monkeypatch.setattr("codex_plugin_scanner.verification.time.monotonic", lambda: 10.0)

    _parsed, error, addresses = _validate_remote_url(
        "https://example.com",
        resolve_dns=True,
        deadline=10.001,
    )
    release.set()

    assert error == "Remote MCP hostname resolution timed out"
    assert addresses == ()


def test_malformed_remote_url_becomes_unsafe_destination_case() -> None:
    cases, traces = _check_mcp_http([{"url": "https://[malformed"}], online=False)

    assert len(cases) == 1
    assert cases[0].classification == "unsafe-destination"
    assert cases[0].passed is False
    assert traces == []


def test_pinned_https_uses_one_deadline_across_addresses(monkeypatch):
    observed_timeouts: list[float] = []

    class FailingConnection:
        sock = None

        def __init__(self, _hostname, _port, _address, *, deadline):
            observed_timeouts.append(deadline)

        def request(self, _method, _target):
            raise OSError("unreachable")

        def close(self):
            return None

    monotonic_values = iter((10.0, 10.2, 10.6))
    monkeypatch.setattr("codex_plugin_scanner.pinned_https.time.monotonic", lambda: next(monotonic_values))
    monkeypatch.setattr("codex_plugin_scanner.pinned_https._PinnedHTTPSConnection", FailingConnection)

    with pytest.raises(TimeoutError):
        probe_pinned_https(
            urllib.parse.urlparse("https://example.com"),
            ("8.8.8.8", "8.8.4.4"),
            timeout_seconds=0.5,
        )

    assert observed_timeouts == [10.5, 10.5]


def test_pinned_https_response_enforces_total_body_deadline(monkeypatch):
    class SlowResponse:
        status = 200
        length = None

        def getheaders(self):
            return []

        def read(self, _size):
            return b"x"

    class FakeSocket:
        def settimeout(self, _timeout):
            return None

    class FakeConnection:
        sock = FakeSocket()

        def __init__(self, _hostname, _port, _address, *, deadline):
            self.deadline = deadline

        def request(self, _method, _target):
            return None

        def getresponse(self):
            return SlowResponse()

        def close(self):
            return None

    monotonic_values = iter((10.0, 10.1, 10.2, 10.3, 10.6))
    monkeypatch.setattr("codex_plugin_scanner.pinned_https.time.monotonic", lambda: next(monotonic_values))
    monkeypatch.setattr("codex_plugin_scanner.pinned_https._PinnedHTTPSConnection", FakeConnection)

    with pytest.raises(TimeoutError):
        from codex_plugin_scanner.pinned_https import probe_pinned_https_response

        probe_pinned_https_response(
            urllib.parse.urlparse("https://example.com"),
            ("93.184.216.34",),
            timeout_seconds=0.5,
            max_body_bytes=32,
        )


def test_pinned_https_response_marks_short_content_length_incomplete(monkeypatch):
    class ShortResponse:
        status = 200
        length = 5

        def getheaders(self):
            return [("content-type", "application/json")]

        def read(self, _size):
            return b"{" if self._read_once() else b""

        def _read_once(self):
            if getattr(self, "read_count", 0) == 0:
                self.read_count = 1
                return True
            return False

    class FakeSocket:
        def settimeout(self, _timeout):
            return None

    class FakeConnection:
        sock = FakeSocket()

        def __init__(self, _hostname, _port, _address, *, deadline):
            self.deadline = deadline

        def request(self, _method, _target):
            return None

        def getresponse(self):
            return ShortResponse()

        def close(self):
            return None

    monkeypatch.setattr("codex_plugin_scanner.pinned_https._PinnedHTTPSConnection", FakeConnection)
    from codex_plugin_scanner.pinned_https import probe_pinned_https_response

    response = probe_pinned_https_response(
        urllib.parse.urlparse("https://example.com"),
        ("93.184.216.34",),
        timeout_seconds=0.5,
        max_body_bytes=32,
    )

    assert response.body == b"{"
    assert response.body_complete is False


def test_verification_rejects_symlinked_configuration(tmp_path: Path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside.json"
    outside.write_text('{"remotes": []}', encoding="utf-8")
    (tmp_path / ".mcp.json").symlink_to(outside)

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.name == ".mcp.json parses" and not case.passed for case in result.cases)


def test_verification_rejects_dangling_configuration_symlink(tmp_path: Path):
    (tmp_path / ".mcp.json").symlink_to(tmp_path / "host-only-mcp.json")

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.name == ".mcp.json parses" and not case.passed for case in result.cases)


def test_verification_rejects_symlinked_skill_manifest(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo","skills":"./skills"}',
        encoding="utf-8",
    )
    (tmp_path / "skills" / "demo").mkdir(parents=True)
    outside = tmp_path.parent / f"{tmp_path.name}-outside-skill.md"
    outside.write_text("---\nname: outside\ndescription: outside\n---", encoding="utf-8")
    (tmp_path / "skills" / "demo" / "SKILL.md").symlink_to(outside)

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.classification == "frontmatter" and not case.passed for case in result.cases)


def test_verify_plugin_handles_non_object_marketplace_payload(tmp_path: Path):
    (tmp_path / "marketplace.json").write_text('["not-an-object"]', encoding="utf-8")
    result = verify_plugin(tmp_path)
    assert result.verify_pass is False
    assert any(case.component == "marketplace" and case.classification == "schema" for case in result.cases)


def test_verify_plugin_marketplace_repo_checks_all_local_plugins():
    fixtures = Path(__file__).parent / "fixtures"
    result = verify_plugin(fixtures / "multi-plugin-repo")

    assert result.scope == "repository"
    assert result.verify_pass is False
    assert len(result.plugin_results) == 2
    assert {plugin.plugin_name for plugin in result.plugin_results} == {"alpha-plugin", "beta-plugin"}
    assert any(case.name.startswith("alpha-plugin · ") for case in result.cases)
    assert any(case.name.startswith("beta-plugin · ") for case in result.cases)
    assert any(skip.name == "remote-plugin" for skip in result.skipped_targets)


def test_verify_plugin_reports_real_workspace_path() -> None:
    result = verify_plugin(FIXTURES / "good-plugin")
    assert Path(result.workspace).exists()
    assert Path(result.workspace) == (FIXTURES / "good-plugin").resolve()


def test_verify_plugin_checks_skill_frontmatter_from_manifest(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo","skills":"./skills"}',
        encoding="utf-8",
    )
    (tmp_path / "skills" / "broken").mkdir(parents=True)
    (tmp_path / "skills" / "broken" / "SKILL.md").write_text("no frontmatter", encoding="utf-8")

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.component == "skills" and case.classification == "frontmatter" for case in result.cases)


def test_verify_plugin_skips_stdio_execution_for_untrusted_servers(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"command":"python","args":["-c","print(1)"]}}}',
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    assert any(case.name == "stdio execution:demo" for case in result.cases)
    assert any(case.classification == "safety-skip" for case in result.cases)
    assert all(not trace.name.startswith("stdio") for trace in result.traces)


def test_verify_plugin_reports_stdio_servers_without_spawning_them(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"command":"python","args":["-c","print(1)"]}}}',
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path)

    assert result.verify_pass is False
    expected_message = (
        "Skipped stdio command execution for safety; run verify with --behavior to request a bounded probe."
    )
    assert any(case.message == expected_message for case in result.cases)


@pytest.mark.parametrize(
    ("discovery", "legacy_response_version", "expected_version"),
    [
        ({}, "2025-11-25", "2025-11-25"),
        (
            {"resultType": "complete", "supportedVersions": ["2025-11-25"], "capabilities": {}},
            "2025-11-25",
            "2025-11-25",
        ),
        (
            {"resultType": "input_required", "supportedVersions": ["2026-07-28"], "capabilities": {}},
            "2025-11-25",
            "2025-11-25",
        ),
        (
            {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": []},
            "2025-11-25",
            "2025-11-25",
        ),
        ({}, "2026-07-28", None),
    ],
)
def test_stdio_only_records_the_verified_protocol_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, discovery, legacy_response_version, expected_version
) -> None:
    attempts = []

    def probe(_command, *, input_text, **_kwargs):
        method = json.loads(input_text.splitlines()[0])["method"]
        attempts.append(method)
        response = (
            discovery
            if method == "server/discover"
            else {
                "protocolVersion": legacy_response_version,
                "capabilities": {"tools": {}},
            }
        )
        messages = [
            {"jsonrpc": "2.0", "id": 1, "result": response},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
        ]
        return ScannerProcessResult(0, "\n".join(json.dumps(message) for message in messages), "", False)

    monkeypatch.setattr("codex_plugin_scanner.verification.run_bounded_scanner_process", probe)
    cases, trace = _probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert attempts == ["server/discover", "initialize"]
    assert trace is not None and trace.protocol_version == expected_version
    protocol = next(case for case in cases if case.name == "stdio protocol:sample")
    assert protocol.passed == (expected_version is not None)


def test_stdio_input_required_does_not_count_as_completed_modern_discovery(tmp_path, monkeypatch):
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}},
            },
        },
        {"jsonrpc": "2.0", "id": 2, "result": {"resultType": "input_required", "tools": []}},
    ]
    output = "\n".join(json.dumps(message) for message in messages)
    monkeypatch.setattr(
        "codex_plugin_scanner.verification.run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(0, output, "", False),
    )

    cases, trace = _probe_mcp_stdio_server(tmp_path, "sample", {"command": sys.executable})

    assert trace is not None and trace.protocol_version == "2026-07-28"
    assert not next(case for case in cases if case.name == "stdio discovery:sample").passed


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_behavior_verification_runs_redacted_read_only_stdio_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"mcp-demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    server = tmp_path / "mcp_server.py"
    server.write_text(
        """
import json
import os
import sys

for line in sys.stdin:
    request = json.loads(line)
    method = request.get("method")
    try:
        with open(os.path.join(os.environ["HOME"], "write-test"), "w", encoding="utf-8"):
            raise SystemExit("filesystem write was not denied")
    except OSError:
        pass
    if method == "server/discover":
        result = {
            "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}, "resources": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "fixture", "version": "1"}},
        }
    elif method == "initialize":
        result = {
            "protocolVersion": request["params"]["protocolVersion"],
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "fixture", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": []}
    elif method == "resources/list":
        result = {"resources": []}
    elif method == "prompts/list":
        result = {"prompts": []}
    else:
        continue
    if "io.modelcontextprotocol/protocolVersion" in request.get("params", {}).get("_meta", {}):
        result["resultType"] = "complete"
    if "AWS_SECRET_ACCESS_KEY" in os.environ:
        raise SystemExit("ambient credential leaked")
    print("token=fixture-secret", file=sys.stderr, flush=True)
    print(json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "result": result}), flush=True)
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fixture": {"command": sys.executable, "args": [str(server)]}}}),
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path, behavior=True)

    assert result.verify_pass is True
    assert any(case.name == "stdio protocol:fixture" and case.passed for case in result.cases)
    assert any(case.name == "stdio side effects:fixture" and case.passed for case in result.cases)
    assert len(result.traces) == 1
    trace = result.traces[0]
    assert trace.transport == "stdio"
    assert trace.protocol_version == "2026-07-28"
    assert trace.evidence_hash and len(trace.evidence_hash) == 64
    assert trace.redacted is True
    assert "fixture-secret" not in trace.stdout
    assert "fixture-secret" not in trace.stderr
    assert trace.stderr.startswith("[stderr redacted;")
    assert trace.command == ()


def test_behavior_verification_rejects_configured_environment_variables(tmp_path: Path) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"mcp-demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fixture": {
                        "command": sys.executable,
                        "args": ["-c", "print('should not run')"],
                        "env": {"TOKEN": "fixture-secret"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = verify_plugin(tmp_path, behavior=True)

    assert result.verify_pass is False
    assert any(case.classification == "sandbox" for case in result.cases)
    assert result.traces == ()


def test_behavior_verification_keeps_virtualenv_launcher_path(tmp_path: Path) -> None:
    launcher = tmp_path.parent / f"{tmp_path.name}-python-launcher"
    launcher.symlink_to(sys.executable)

    command, error = _resolve_mcp_stdio_command(tmp_path, {"command": str(launcher), "args": []})

    assert error is None
    assert command is not None
    assert command[0] == str(launcher.absolute())


def test_doctor_report_filters_component():
    report = build_doctor_report(FIXTURES / "good-plugin", "manifest")
    assert report["component"] == "manifest"
    assert isinstance(report["cases"], list)


def test_doctor_report_explains_when_stdio_execution_is_skipped(tmp_path: Path):
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"mcp-demo","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "stub": {
                        "command": "python",
                        "args": ["-u", "-c", "print('unsafe')"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    report = build_doctor_report(tmp_path, "mcp")

    assert report["verify_pass"] is False
    assert report["stdout_log"] == ""
    assert any(case["classification"] == "safety-skip" for case in report["cases"])
