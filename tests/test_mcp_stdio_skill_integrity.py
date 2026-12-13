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
    files = {uri: body.encode(), asset_uri: b"A supporting example."}
    manifest = [
        {"uri": key, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        for key, data in files.items()
    ]
    if mode == "over-budget":
        manifest[0]["size"] = 100000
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
            assert mode not in {"discovery-only", "dynamic", "over-budget"}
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
