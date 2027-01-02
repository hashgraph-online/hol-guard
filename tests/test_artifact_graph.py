"""Regression coverage for public artifact graph capability labels."""

import json

import pytest
from codex_plugin_scanner import artifact_graph
from codex_plugin_scanner.artifact_graph import build_artifact_graph
from codex_plugin_scanner.models import PackageSummary, ScanResult


@pytest.mark.parametrize("fallback", [False, True])
def test_public_graph_and_release_comparison_withhold_private_endpoints(monkeypatch, fallback):
    if fallback:
        from codex_plugin_scanner.guard.mdm import runtime_request

        monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    expected = ["network_destinations:https://api.example.test:8443", "tools:search"]
    local = (
        "network_destinations:http://localhost:8080",
        "network_destinations:https://inventory.internal",
        "network_destinations:printer.example.local",
        "network_destinations:intranet",
        "network_destinations:https://[::1]",
        "resources:https://127.0.0.1",
        "network_destinations:https://api.example.test?private=1",
        "network_destinations:https://api.example.test/account/secret",
        "network_destinations:https://api.example.test:broken",
        *expected,
    )
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="example",
        declared_capabilities=local,
        packages=(PackageSummary("mcp", "mcp-server", "example", declared_capabilities=local),),
    )
    if fallback:
        with pytest.raises(artifact_graph.ArtifactGraphUnavailableError):
            artifact_graph.project_artifact_graph(result)
        with pytest.raises(artifact_graph.ArtifactGraphUnavailableError):
            artifact_graph.public_capabilities(local, snapshot=True)
        return
    graph, labels = artifact_graph.project_artifact_graph(result)
    assert labels == expected
    assert artifact_graph.public_capabilities(local, snapshot=True) == expected
    assert all(item not in json.dumps(graph) for item in local[:-2])
    assert result.packages[0].declared_capabilities == local


def test_artifact_graph_omits_path_bearing_capabilities() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="example",
        packages=(
            PackageSummary(
                ecosystem="claude",
                package_kind="plugin",
                root_path="example",
                name="./example-local-name",
                components=("skills",),
                declared_capabilities=(
                    "tools:forecast",
                    "network_destinations:example.test/mcp",
                    "component:skills:/example/local/skills",
                    "component:skills:C:\\example\\skills",
                    "component:skills:../skills",
                    "file_paths:reports/example.csv",
                ),
            ),
        ),
    )
    graph = build_artifact_graph(result)
    expected = ["network_destinations:example.test/mcp", "tools:forecast"]
    package = next(node for node in graph["nodes"] if node["kind"] == "package")
    assert package["declaredCapabilities"] == expected
    assert sorted(node["value"] for node in graph["nodes"] if node["kind"] == "capability") == expected
