"""Dependency evidence from supported manifests is bounded and redacted."""

import json
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from codex_plugin_scanner.dependency_declarations import read_dependency_declarations
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

ROOT = Path(__file__).resolve().parents[1]
OFFLINE = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")


def test_scan_reports_direct_manifest_dependencies_without_exposing_references(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text('{"mcpServers":{"forecast":{"command":"forecast-server"}}}', encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"fixture-module": "file:./fixture-private-path"},
                "devDependencies": {"fixture-module": "file:./fixture-private-path"},
                "optionalDependencies": {"fixture-optional": "^1.0.0"},
                "peerDependencies": {"fixture-peer": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "forecast"\ndependencies = ["Example-Reader>=1,<3"]\n'
        '[project.optional-dependencies]\nreport = ["Example_Reader<3,>=1"]\n'
        '[dependency-groups]\ntest = ["fixture-tests>=1"]\n'
        'quality = [{include-group = "test"}]\n',
        encoding="utf-8",
    )

    scan = scan_plugin(tmp_path, OFFLINE)
    payload = build_json_payload(scan)
    graph = payload["universal"]["artifactGraph"]
    dependency_nodes = {node["id"]: node for node in graph["nodes"] if node["kind"] == "dependency"}
    edges = [edge for edge in graph["edges"] if edge["type"] == "declaresDependency"]

    assert graph["truncated"] is False
    assert len(dependency_nodes) == 5
    assert len(edges) == 7
    assert len({edge["from"] for edge in edges}) == 1
    assert {(dependency_nodes[edge["to"]]["dependencyEcosystem"], edge["scope"]) for edge in edges} == {
        ("npm", "runtime"),
        ("npm", "development"),
        ("npm", "optional"),
        ("npm", "peer"),
        ("pypi", "runtime"),
        ("pypi", "optional"),
        ("pypi", "development"),
    }
    for private_value in ("fixture-private-path", "fixture-module", "fixture-tests", "Example-Reader"):
        assert private_value not in json.dumps(dependency_nodes)
    for schema_path in ("schemas/scan-result.v1.json", "docs/guard/schemas/universal-scan-result.v1.schema.json"):
        schema = json.loads((ROOT / schema_path).read_text(encoding="utf-8"))
        validator = Draft202012Validator(schema["$defs"]["artifactGraph"])
        validator.validate(graph)
        edge_without_scope = {key: value for key, value in edges[0].items() if key != "scope"}
        with pytest.raises(ValidationError, match="scope"):
            validator.validate({**graph, "edges": [edge_without_scope]})


def test_npm_empty_range_matches_an_explicit_wildcard(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"fixture-reader":""},"devDependencies":{"fixture-reader":"*"}}',
        encoding="utf-8",
    )

    declarations, incomplete = read_dependency_declarations(tmp_path)

    assert incomplete is False
    assert len(declarations) == 1
    assert declarations[0].ecosystem == "npm"
    assert set(declarations[0].scopes) == {"runtime", "development"}


def test_read_preserves_available_declarations_when_another_manifest_is_unreadable(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{" + " " * (1024 * 1024), encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["forecast-core>=1"]\n', encoding="utf-8")

    declarations, incomplete = read_dependency_declarations(tmp_path)

    assert incomplete is True
    assert len(declarations) == 1
    assert declarations[0].ecosystem == "pypi"


@pytest.mark.parametrize(
    "table",
    ["tool.poetry.dependencies", "tool.poetry.dev-dependencies", "tool.poetry.group.test.dependencies"],
)
def test_poetry_only_dependencies_are_reported_as_incomplete(tmp_path: Path, table: str) -> None:
    (tmp_path / "pyproject.toml").write_text(f'[{table}]\nfixture-reader = "^1.0"\n', encoding="utf-8")

    declarations, incomplete = read_dependency_declarations(tmp_path)

    assert declarations == ()
    assert incomplete is True


def test_graph_cannot_distinguish_dependencies_with_the_same_public_shape(tmp_path: Path) -> None:
    manifest = tmp_path / "package.json"

    def graph_for(name: str, requirement: str) -> object:
        manifest.write_text(json.dumps({"dependencies": {name: requirement}}), encoding="utf-8")
        return build_json_payload(scan_plugin(tmp_path, OFFLINE))["universal"]["artifactGraph"]

    assert graph_for("fixture-first", "^1.2.0") == graph_for("fixture-second", "^4.5.0")


def test_declaration_limit_is_reported_instead_of_implying_a_complete_graph(tmp_path: Path) -> None:
    manifest = {"dependencies": {f"fixture-{i}": "1.0.0" for i in range(150)}}
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")

    scan = scan_plugin(tmp_path, OFFLINE)
    graph = build_json_payload(scan)["universal"]["artifactGraph"]

    assert graph["truncated"] is True
    assert len([node for node in graph["nodes"] if node["kind"] == "dependency"]) == 128


def test_dependencies_remain_bound_to_their_packages_in_a_mixed_repository(tmp_path: Path) -> None:
    plugin = tmp_path / "plugin"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text('{"name":"forecast-plugin"}', encoding="utf-8")
    (plugin / "package.json").write_text('{"dependencies":{"fixture-reader":"^1.0.0"}}', encoding="utf-8")
    server = tmp_path / "server"
    server.mkdir()
    (server / "mcp.json").write_text('{"mcpServers":{"forecast":{"command":"forecast-server"}}}', encoding="utf-8")
    (server / "pyproject.toml").write_text('[project]\ndependencies = ["fixture-reader>=1"]\n', encoding="utf-8")

    graph = build_json_payload(scan_plugin(tmp_path, OFFLINE))["universal"]["artifactGraph"]
    nodes = {node["id"]: node for node in graph["nodes"]}

    assert {
        (nodes[edge["from"]]["ecosystem"], nodes[edge["to"]]["dependencyEcosystem"])
        for edge in graph["edges"]
        if edge["type"] == "declaresDependency"
    } == {("codex", "npm"), ("mcp", "pypi")}


def test_mixed_graph_retains_codex_marketplace_child_declarations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "tests" / "fixtures" / "multi-plugin-repo", repo)
    gemini = repo / "gemini-ext"
    gemini.mkdir()
    (gemini / "gemini-extension.json").write_text('{"name":"demo-gemini","version":"1.0.0"}', encoding="utf-8")
    child_path = repo / "plugins" / "alpha-plugin"
    (child_path / "package.json").write_text('{"dependencies":{"fixture-child":"1.0.0"}}', encoding="utf-8")

    graph = build_json_payload(scan_plugin(repo, OFFLINE))["universal"]["artifactGraph"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    edges = [edge for edge in graph["edges"] if edge["type"] == "declaresDependency"]

    assert len(edges) == 1
    assert nodes[edges[0]["from"]]["name"] == "alpha-plugin"
