"""Release snapshots separate launch declarations from publisher claims."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def snapshot(root: Path, declaration: dict, publisher: str = "sample"):
    manifest = {"name": "test.example/sample", "version": "1.0.0", "publisher": publisher, **declaration}
    (root / "server.json").write_text(json.dumps(manifest))
    result = scan_plugin(root, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert "mcp" in result.ecosystems
    universal = build_json_payload(result)["universal"]
    assert publisher != "private-canary" or publisher not in str(universal)
    return universal["capabilitySnapshot"], universal["decision"]


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ({"command": "node", "args": ["./first.js"]}, {"command": "node", "args": ["./second.js"]}),
        ({"command": "python3", "args": ["app.py"]}, {"command": "python3", "args": ["other.py"]}),
        ({"command": "python", "args": ["-I", "app.py"]}, {"command": "python", "args": ["-I", "other.py"]}),
        ({"command": "npx", "args": ["lookup@1"]}, {"command": "npx", "args": ["lookup@2"]}),
        ({"url": "https://first.example.com/mcp"}, {"url": "https://second.example.com/mcp"}),
    ],
)
def test_server_reassignment_changes_snapshot_without_publisher_credit(tmp_path, left, right):
    servers = {"mcpServers": {"one": left, "two": right}}
    before, decision = snapshot(tmp_path, servers)
    assert snapshot(tmp_path, servers, "private-canary") == (before, decision)
    after, _ = snapshot(tmp_path, {"mcpServers": {"one": right, "two": left}})
    assert before["digest"] != after["digest"]
    assert before["observed"] == after["observed"]


@pytest.mark.parametrize(("registry", "identifier"), [("npm", "@example/lookup"), ("pypi", "example-lookup")])
def test_registry_version_changes_are_distinct_from_publisher_metadata(tmp_path, registry, identifier):
    def scan(version, publisher):
        row = {"registryType": registry, "identifier": identifier, "version": version, "transport": {"type": "stdio"}}
        return snapshot(tmp_path, {"packages": [row]}, publisher)

    before, decision = scan("1.2.3", "sample")
    assert scan("1.2.3", "private-canary") == (before, decision)
    assert before["digest"] != scan("1.2.4", "sample")[0]["digest"]
    assert identifier not in str(before)


def test_private_arguments_never_contribute_to_a_launch_binding(tmp_path):
    def scan(value):
        return snapshot(
            tmp_path,
            {
                "mcpServers": {
                    "local": {"command": "node", "args": ["app.js", "--token", value]},
                    "unknown": {"command": "python", "args": ["-c", value + ".py"]},
                    "remote": {"url": "https://public.example.com/mcp?token=" + value},
                    "private": {"url": "https://" + value + ".internal/mcp"},
                }
            },
        )[0]

    assert scan("private-canary") == scan("alternate-canary")
