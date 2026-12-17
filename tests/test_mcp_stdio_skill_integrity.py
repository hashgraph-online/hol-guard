"""Verify selected skill content without loading or exposing it."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server

_URI = "skill:///fixture/SKILL.md"
_SERVER = textwrap.dedent("""
    import base64
    import hashlib
    import json
    import sys

    uri, mode = sys.argv[1:]
    asset_uri = "skill:///fixture/example.txt"
    frontmatter = {"name": "fixture", "description": "Private example"}
    body = "---\\nname: fixture\\ndescription: Private example\\n---\\nExample document.\\n"
    if mode == "catalog-type":
        frontmatter["flag"] = 1
        body = body.replace("name: fixture", "name: fixture\\nflag: 1")
    if mode == "duplicate-name":
        body = body.replace("name: fixture", "name: other\\nname: fixture")
    if mode == "duplicate-description":
        body = body.replace("description:", "description: Other\\ndescription:")
    if mode == "duplicate-tools":
        frontmatter["allowed-tools"] = "Read"
        body = body.replace("name: fixture", "name: fixture\\nallowed-tools: Write\\nallowed-tools: Read")
    if mode == "duplicate-metadata":
        frontmatter["metadata"] = {"version": "second"}
        body = body.replace("name: fixture", "name: fixture\\nmetadata: {version: first, version: second}")
    if mode == "invalid-metadata":
        frontmatter["metadata"] = {"version": 123}
        body = body.replace("name: fixture", "name: fixture\\nmetadata: {version: 123}")
    files = {uri: body.encode(), asset_uri: b"A supporting example."}
    if mode == "updated":
        files[asset_uri] = b"B supporting example."
    manifest = [
        {"uri": key, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        for key, data in files.items()
    ]
    if mode == "over-budget":
        manifest[0]["size"] = 100000
    if mode == "reordered":
        manifest.reverse()
        print("new diagnostic", file=sys.stderr)
    if mode == "frontmatter-drift":
        frontmatter["description"] = "Different description"

    def reply(request, **values):
        result = {"resultType": "complete", **values}
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)

    for line in sys.stdin:
        request = json.loads(line)
        field, action = request["method"].split("/")
        if field == "server" and action == "discover":
            reply(request, supportedVersions=["2026-07-28"], capabilities={
                "resources": {}, "extensions": {"io.modelcontextprotocol/skills": {}},
            })
        elif action == "list":
            if field == "skills" and mode.startswith("catalog-"):
                if "cursor" not in request["params"]:
                    reply(request, skills=[], nextCursor="private-marker", ttlMs=0, cacheScope="private")
                    continue
                advertised = [dict(item) for item in reversed(manifest)]
                declared = dict(frontmatter)
                if mode == "catalog-type":
                    declared["flag"] = True
                if mode == "catalog-digest":
                    advertised[0]["digest"] = "sha256:" + "e" * 64
                if mode == "catalog-size":
                    advertised[0]["size"] += 1
                if mode == "catalog-frontmatter":
                    declared["allowed-tools"] = "Write"
                entry = {"uri": uri, "frontmatter": declared, "resources": advertised}
                reply(request, skills=[entry], ttlMs=0, cacheScope="private")
                continue
            reply(request, **{field: [], "ttlMs": 0, "cacheScope": "private"})
        elif request["method"] == "skills/get":
            assert mode != "discovery-only" and request["params"]["uri"] == uri
            hints = {"ttlMs": 0, "cacheScope": "private"}
            if mode.startswith("cache"):
                hints = {"ttlMs": 12000, "cacheScope": "public"}
            if mode == "cursor":
                hints["nextCursor"] = "private-token"
            reply(request, **hints, skill={
                "uri": uri, "frontmatter": frontmatter, "resources": "dynamic" if mode == "dynamic" else manifest,
            })
        elif request["method"] == "resources/read":
            assert mode not in {"discovery-only", "dynamic", "over-budget", "invalid-metadata"}
            resource = request["params"]["uri"]
            if resource == uri:
                contents = {"uri": uri, "text": body}
            else:
                data = files[resource]
                if mode == "byte-drift":
                    data = bytes(reversed(data))
                contents = {"uri": resource, "blob": base64.b64encode(data).decode()}
            hints = {"ttlMs": 30000, "cacheScope": "public"}
            if resource == asset_uri:
                if mode == "cache-private":
                    hints = {"ttlMs": 900, "cacheScope": "private"}
                if mode == "cache-zero":
                    hints["ttlMs"] = 0
                if mode == "cache-invalid":
                    hints["ttlMs"] = True
                if mode == "cache-absent":
                    hints = {}
                if mode == "cache-scope":
                    hints["cacheScope"] = "unknown"
            reply(request, contents=[contents], **hints)
        else:
            raise AssertionError(request["method"])
    """)


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize(
    ("mode", "classification"),
    [
        ("discovery-only", None),
        ("verified", "skill-verified"),
        ("catalog-reordered", "skill-verified"),
        ("catalog-digest", "skill-mismatch"),
        ("catalog-size", "skill-mismatch"),
        ("catalog-frontmatter", "skill-mismatch"),
        ("catalog-type", "skill-mismatch"),
        ("dynamic", "skill-dynamic"),
        ("over-budget", "skill-over-budget"),
        ("byte-drift", "skill-mismatch"),
        ("frontmatter-drift", "skill-mismatch"),
        ("duplicate-name", "skill-mismatch"),
        ("duplicate-description", "skill-mismatch"),
        ("duplicate-tools", "skill-mismatch"),
        ("duplicate-metadata", "skill-mismatch"),
        ("invalid-metadata", "skill-unavailable"),
        ("cursor", "skill-unavailable"),
        ("cache-invalid", "skill-verified"),
        ("cache-absent", "skill-verified"),
        ("cache-scope", "skill-verified"),
    ],
)
def test_stdio_reads_only_the_explicitly_requested_skill(tmp_path: Path, mode: str, classification: str | None):
    cases, trace = probe_mcp_stdio_server(
        tmp_path,
        "fixture",
        {"command": sys.executable, "args": ["-c", _SERVER, _URI, mode]},
        skill_uri=None if mode == "discovery-only" else _URI,
    )
    integrity = [case for case in cases if case.name == "stdio skill integrity:fixture"]
    assert [case.classification for case in integrity] == ([] if classification is None else [classification])
    invalid_cache = mode in {"cache-invalid", "cache-absent", "cache-scope"}
    assert any(case.classification == "skill-cache-invalid" and not case.passed for case in cases) is invalid_cache
    assert all(case.passed for case in cases) is (classification in {None, "skill-verified"} and not invalid_cache)
    assert trace is not None and trace.returncode == 0 and trace.discovery_complete
    assert bool(trace.skill_manifest_sha256) is (classification == "skill-verified")
    if invalid_cache or classification == "skill-mismatch":
        assert trace.skill_snapshot is None
    for private in ("skill:///", "Private example", "A supporting example"):
        assert private not in trace.stdout


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_verify_cli_selects_only_named_local_server(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {"command": "/missing-server"},
                    "fixture": {"command": sys.executable, "args": ["-c", _SERVER, _URI, "verified"]},
                }
            }
        ),
        encoding="utf-8",
    )

    assert main(["verify", str(tmp_path), "--mcp-skill", "fixture", _URI, "--format", "json"]) == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["verify_pass"] is True
    assert any(case["classification"] == "skill-verified" for case in report["cases"])
    assert len(report["traces"]) == 1
    assert all(value not in output for value in (_URI, "missing-server", "Private example"))


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_pin_compares_verified_content_independently_of_trace_noise(tmp_path: Path, capsys):
    def scan(mode, pin=None, server="fixture"):
        config = {"command": sys.executable, "args": ["-c", _SERVER, _URI, mode]}
        (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {server: config}}), encoding="utf-8")
        args = ["verify", str(tmp_path), "--mcp-skill", server, _URI, "--format", "json"]
        if pin is not None:
            args.extend(["--expect-skill-sha256", pin])
        code = main(args)
        report = json.loads(capsys.readouterr().out)
        return code, report["cases"][-1]["classification"], report["traces"][0]

    _, _, baseline = scan("verified")
    pin = baseline["skillManifestSha256"]
    code, status, reordered = scan("reordered", pin.upper())
    assert (code, status) == (0, "skill-pin-match")
    assert reordered["evidenceHash"] != baseline["evidenceHash"]
    code, status, uncached = scan("cache-absent", pin)
    assert (code, status) == (1, "skill-pin-match")
    assert uncached["skillManifestSha256"] == pin
    assert "skillSnapshot" not in uncached
    assert scan("updated", pin)[:2] == (1, "skill-pin-changed")
    assert scan("verified", pin, server="another")[:2] == (1, "skill-pin-changed")
    code, status, dynamic = scan("dynamic", pin)
    assert (code, status) == (1, "skill-pin-unavailable")
    assert "skillManifestSha256" not in dynamic
    assert "skillSnapshot" not in dynamic


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize(
    "mode, ttl, scope",
    [
        ("verified", 0, "private"),
        ("cache-public", 12000, "public"),
        ("cache-private", 900, "private"),
        ("cache-zero", 0, "public"),
    ],
)
def test_skill_snapshot_uses_strictest_file_hint(tmp_path: Path, capsys, mode, ttl, scope):
    config = {"command": sys.executable, "args": ["-c", _SERVER, _URI, mode]}
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"fixture": config}}))
    args = ["verify", str(tmp_path), "--mcp-skill", "fixture", _URI, "--format", "json"]
    assert main(args) == 0
    output = capsys.readouterr().out
    assert all(value not in output for value in (_URI, "example.txt", "Private example", sys.executable))
    trace = json.loads(output)["traces"][0]
    snapshot = trace["skillSnapshot"]
    assert snapshot["ttlMs"] == ttl and snapshot["cacheScope"] == scope
    assert snapshot["fileCount"] == 2 and len(snapshot["originSha256"]) == 64
    assert snapshot["manifestSha256"] == trace["skillManifestSha256"]
    assert main([*args, "--expect-skill-origin-sha256", snapshot["originSha256"].upper()]) == 0
    assert json.loads(capsys.readouterr().out)["traces"][0]["skillSnapshot"] == snapshot


def test_changed_origin_blocks_before_launch(tmp_path: Path, capsys, monkeypatch):
    from codex_plugin_scanner import mcp_stdio_verification

    def unexpected(*args, **kwargs):
        pytest.fail("changed launch configuration was executed")

    monkeypatch.setattr(mcp_stdio_verification, "run_bounded_scanner_process", unexpected)
    config = {"command": sys.executable, "args": ["-c", "private argument"]}
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"fixture": config}}))
    args = ["verify", str(tmp_path), "--mcp-skill", "fixture", _URI, "--format", "json"]
    assert main([*args, "--expect-skill-origin-sha256", "a" * 64]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["traces"] == [] and report["cases"][0]["classification"] == "skill-origin-changed"
    assert "private argument" not in str(report)


def test_pin_requires_a_valid_digest_and_explicit_selection(tmp_path: Path, capsys):
    for args in (["a" * 64], ["bad", "--mcp-skill", "fixture", _URI]):
        assert main(["verify", str(tmp_path), "--expect-skill-sha256", *args]) == 1
        assert "--expect-skill-sha256 requires" in capsys.readouterr().err
