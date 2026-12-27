"""Exercise read-only Skills over MCP discovery without loading instructions."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_protocol import _complete_list_result
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server

_SERVER = textwrap.dedent("""
    import json
    import sys

    mode = sys.argv[1]
    advertised = mode != "missing-resources"
    extension = "io.modelcontextprotocol/skills"

    def send(request, result):
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)

    discover = json.loads(sys.stdin.readline())
    assert discover["method"] == "server/discover"
    assert extension in discover["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
    capabilities = {"tools": {}, "extensions": {extension: {}}}
    if advertised:
        capabilities["resources"] = {}
    send(discover, {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": capabilities})

    for line in sys.stdin:
        request = json.loads(line)
        field, action = request["method"].split("/")
        assert action == "list"
        if field != "skills":
            send(request, {"ttlMs": 0, "cacheScope": "private", "resultType": "complete", field: []})
            continue
        assert advertised
        assert extension in request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
        result = {"resultType": "complete", "ttlMs": 1000, "cacheScope": "private"}
        cursor = request["params"].get("cursor")
        if cursor is None:
            result["nextCursor"] = "fixture-continuation"
        else:
            assert cursor == "fixture-continuation"
            if mode == "scope-changes":
                result["cacheScope"] = "public"
        name = "fixture-format" if cursor is None or mode == "duplicate-uri" else "fixture-check"
        uri = f"skill:///{name}/SKILL.md"
        if mode == "invalid-address" and cursor is None:
            uri = "not a uri"
        result["skills"] = [{
            "uri": uri,
            "frontmatter": {"name": name, "description": "Example description"},
            "resources": "dynamic" if cursor is None else [{"uri": uri, "digest": "sha256:" + "a" * 64, "size": 17}],
        }]
        send(request, result)
    """)


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
@pytest.mark.parametrize(
    "mode", ["missing-resources", "supported", "scope-changes", "invalid-address", "duplicate-uri"]
)
def test_stdio_skill_lists_are_bounded_and_redacted(tmp_path: Path, mode: str):
    cases, trace = probe_mcp_stdio_server(
        tmp_path,
        "fixture",
        {"command": sys.executable, "args": ["-c", _SERVER, mode]},
    )

    complete = mode in {"missing-resources", "supported"}
    assert all(case.passed for case in cases) is complete
    assert trace is not None and trace.discovery_complete is complete
    assert trace.capabilities == (("prompts", "resources", "tools") if complete else ())
    assert [entry["skillsCount"] for entry in json.loads(trace.stdout) if "skillsCount" in entry] == (
        [1, 1] if mode == "supported" else []
    )
    for private_data in ("fixture-continuation", "skill://", "Example description", "fixture-format", "a" * 64):
        assert private_data not in trace.stdout


@pytest.mark.parametrize("resources", [[], [{"uri": "skill://fixture/SKILL.md", "digest": "invalid", "size": 5}]])
def test_stdio_skill_list_rejects_invalid_manifests(resources):
    result = {
        "resultType": "complete",
        "ttlMs": 1000,
        "cacheScope": "public",
        "skills": [
            {
                "uri": "skill://fixture/SKILL.md",
                "frontmatter": {"name": "fixture", "description": "Format text"},
                "resources": resources,
            }
        ],
    }
    assert _complete_list_result({"result": result}, "skills", "2026-07-28") is None


@pytest.mark.parametrize(
    ("name", "description", "accepted"),
    [
        ("a" * 64, "x" * 1024, True),
        ("a" * 65, "Example", False),
        ("example", "x" * 1025, False),
        ("Example", "Example", False),
        ("a--b", "Example", False),
        ("-example", "Example", False),
        ("example-", "Example", False),
    ],
)
def test_skill_listing_checks_required_fields(name: str, description: str, accepted: bool):
    skill = {
        "uri": f"skill:///{name}/SKILL.md",
        "frontmatter": {"name": name, "description": description},
        "resources": "dynamic",
    }
    result = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "skills": [skill]}
    assert (_complete_list_result({"result": result}, "skills", "2026-07-28") is not None) is accepted


@pytest.mark.parametrize(
    ("uri", "name", "extra_uri", "accepted"),
    [
        ("skill://example/SKILL.md", "example", "skill://example/docs/guide.txt", True),
        ("custom:///example/SKILL.md", "example", "custom:///example/docs/guide.txt", True),
        ("skill:///base{example}/example/SKILL.md", "example", None, False),
        ("skill:///example/SKILL.md", "different", None, False),
        ("skill:///example/SKILL.md", "example", "skill:///examples/guide.txt", False),
        ("skill://example/SKILL.md", "example", "skill://another/guide.txt", False),
    ],
)
def test_skill_addresses_and_directory_membership(uri: str, name: str, extra_uri: str | None, accepted: bool):
    resources = (
        "dynamic"
        if extra_uri is None
        else [{"uri": address, "digest": "sha256:" + "a" * 64, "size": 1} for address in (uri, extra_uri)]
    )
    result = {
        "resultType": "complete",
        "ttlMs": 1000,
        "cacheScope": "private",
        "skills": [{"uri": uri, "frontmatter": {"name": name, "description": "Example skill"}, "resources": resources}],
    }
    assert (_complete_list_result({"result": result}, "skills", "2026-07-28") is not None) is accepted
