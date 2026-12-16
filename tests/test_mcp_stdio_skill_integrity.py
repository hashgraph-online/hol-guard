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
            reply(request, **{field: [], "ttlMs": 0, "cacheScope": "private"})
        elif request["method"] == "skills/get":
            assert mode != "discovery-only" and request["params"]["uri"] == uri
            reply(request, ttlMs=0, cacheScope="private", skill={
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
            reply(request, contents=[contents])
        else:
            raise AssertionError(request["method"])
    """)


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize(
    ("mode", "classification"),
    [
        ("discovery-only", None),
        ("verified", "skill-verified"),
        ("dynamic", "skill-dynamic"),
        ("over-budget", "skill-over-budget"),
        ("byte-drift", "skill-mismatch"),
        ("frontmatter-drift", "skill-mismatch"),
        ("duplicate-name", "skill-mismatch"),
        ("duplicate-description", "skill-mismatch"),
        ("duplicate-tools", "skill-mismatch"),
        ("duplicate-metadata", "skill-mismatch"),
        ("invalid-metadata", "skill-unavailable"),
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
    assert all(case.passed for case in cases) is (classification in {None, "skill-verified"})
    assert trace is not None and trace.returncode == 0 and trace.discovery_complete
    assert bool(trace.skill_manifest_sha256) is (classification == "skill-verified")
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
    assert scan("updated", pin)[:2] == (1, "skill-pin-changed")
    assert scan("verified", pin, server="another")[:2] == (1, "skill-pin-changed")
    code, status, dynamic = scan("dynamic", pin)
    assert (code, status) == (1, "skill-pin-unavailable")
    assert "skillManifestSha256" not in dynamic


def test_pin_requires_a_valid_digest_and_explicit_selection(tmp_path: Path, capsys):
    for args in (["a" * 64], ["bad", "--mcp-skill", "fixture", _URI]):
        assert main(["verify", str(tmp_path), "--expect-skill-sha256", *args]) == 1
        assert "--expect-skill-sha256 requires" in capsys.readouterr().err
