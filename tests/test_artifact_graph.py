"""Regression coverage for public artifact graph capability labels."""

from codex_plugin_scanner.artifact_graph import build_artifact_graph
from codex_plugin_scanner.models import PackageSummary, ScanResult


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
