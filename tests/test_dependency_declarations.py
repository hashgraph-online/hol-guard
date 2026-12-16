"""Dependency evidence from supported manifests is bounded and redacted."""

import json
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from codex_plugin_scanner.dependency_declarations import read_dependency_declarations
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload, format_markdown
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
    universal = payload["universal"]
    assert isinstance(universal, dict)
    graph = universal["artifactGraph"]
    dependency_nodes = {node["id"]: node for node in graph["nodes"] if node["kind"] == "dependency"}
    edges = [edge for edge in graph["edges"] if edge["type"] == "declaresDependency"]

    assert graph["truncated"] is False
    assert len(dependency_nodes) == 5
    assert len(edges) == 7
    assert universal["evidence"][0]["dependencySources"] == {"local": 2, "exact": 0, "other": 5, "direct": 0}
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


def test_source_changes_with_equal_counts_and_redaction(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text('{"mcpServers":{"fixture":{"command":"fixture"}}}')
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies=["one==1.0", "two==1.*"]')

    def receipt(reference: str):
        (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"private-fixture": reference}}))
        scan = scan_plugin(tmp_path, OFFLINE)
        result = build_json_payload(scan)["universal"]
        assert isinstance(result, dict)
        assert "private-fixture" not in json.dumps(result)
        report = format_markdown(scan)
        assert ("Review direct URLs" in report) == reference.startswith("https:")
        assert "private-fixture.invalid" not in report
        return result["evidence"][0]

    assert receipt("1.0.0")["dependencySources"] == {"local": 0, "exact": 2, "other": 1, "direct": 0}
    assert receipt("https://private-fixture.invalid/file")["dependencySources"] == {
        "local": 0,
        "exact": 1,
        "other": 1,
        "direct": 1,
    }
    (tmp_path / "pyproject.toml").write_text("[invalid")
    assert "dependencySources" not in receipt("1.0.0")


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
        result = build_json_payload(scan_plugin(tmp_path, OFFLINE))["universal"]
        assert isinstance(result, dict)
        return result["artifactGraph"]

    assert graph_for("fixture-first", "^1.2.0") == graph_for("fixture-second", "^4.5.0")


def test_declaration_limit_is_reported_instead_of_implying_a_complete_graph(tmp_path: Path) -> None:
    manifest = {"dependencies": {f"fixture-{i}": "1.0.0" for i in range(150)}}
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")

    scan = scan_plugin(tmp_path, OFFLINE)
    result = build_json_payload(scan)["universal"]
    assert isinstance(result, dict)
    graph = result["artifactGraph"]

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

    result = build_json_payload(scan_plugin(tmp_path, OFFLINE))["universal"]
    assert isinstance(result, dict)
    graph = result["artifactGraph"]
    nodes = {node["id"]: node for node in graph["nodes"]}

    assert result["evidence"][0]["dependencySources"] == {"local": 0, "exact": 0, "direct": 0, "other": 2}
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

    result = build_json_payload(scan_plugin(repo, OFFLINE))["universal"]
    assert isinstance(result, dict)
    graph = result["artifactGraph"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    edges = [edge for edge in graph["edges"] if edge["type"] == "declaresDependency"]

    assert len(edges) == 1
    assert nodes[edges[0]["from"]]["name"] == "alpha-plugin"


def test_native_dependency_wire_is_ephemeral_and_contains_no_private_facts(tmp_path: Path) -> None:
    from codex_plugin_scanner import dependency_declarations as module

    (tmp_path / "package.json").write_text(
        '{"dependencies":{"synthetic-reader":"file:./synthetic-local-ref"},'
        '"optionalDependencies":{"synthetic-reader":"file:./synthetic-local-ref"}}',
        encoding="utf-8",
    )
    facts = module._manifest_facts(tmp_path)
    first = next(module._request_frames(facts, float("inf")))
    second = next(module._request_frames(facts, float("inf")))
    assert first is not None and second is not None and first != second
    assert "synthetic-reader" not in first
    assert "synthetic-local-ref" not in first
    assert "file:" not in first
    rows = json.loads(first)["manifests"][0]["entries"]
    assert rows[0][1] == rows[1][1] and len(rows[0][1]) == 64


@pytest.mark.parametrize("failure", ["refused", "row_budget", "recursive_reply"])
def test_selected_dependency_runtime_preserves_unknown_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    from collections.abc import Callable

    from codex_plugin_scanner import dependency_declarations as module

    (tmp_path / "package.json").write_text('{"dependencies":{"synthetic-reader":"^1"}}', encoding="utf-8")
    if failure == "row_budget":
        monkeypatch.setattr(module, "_MAX_TOKEN_ROWS", 0)

    def unavailable(
        _feature: str,
        _command: str,
        prepare: Callable[[], str | None],
        *,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> None:
        wire = prepare()
        if failure == "row_budget":
            assert wire is None
            return
        assert wire is not None
        on_dispatch()
        if failure == "recursive_reply":
            raise RecursionError("synthetic excessive nesting")

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Selected native projection must not silently run the compatibility projector")

    monkeypatch.setattr(module, "_compatibility_projection", no_legacy)
    monkeypatch.setattr(module, "runtime_answer", unavailable)
    assert read_dependency_declarations(tmp_path) == ((), True)


def test_installed_dependency_declarations_match_public_cli_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os
    import sys

    from codex_plugin_scanner import dependency_declarations as module
    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    offered = runtime_offers("native-dependency-declarations-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered
    elif not offered:
        pytest.skip("Matching installed native projection unavailable")

    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        '{"name":"offline-fixture","version":"1.0.0","description":"Public fixture"}', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"synthetic-reader": "^3"},"devDependencies":{"synthetic-reader":"^3"}}',
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["Synthetic_Adjuster<3,>=1"]\n'
        '[project.optional-dependencies]\nreport = ["Synthetic-Adjuster>=1,<3"]\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    args = ["scan", str(tmp_path), "--format", "json", "--cisco-mcp-scan", "off", "--cisco-skill-scan", "off"]

    def scan_graph() -> dict[str, object]:
        assert main(args) == 0
        return json.loads(capsys.readouterr().out)["universal"]["artifactGraph"]

    def not_available(*_args: object, **_kwargs: object) -> None:
        return None

    with monkeypatch.context() as patch:
        patch.setattr(module, "runtime_answer", not_available)
        expected = scan_graph()

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Matching runtime did not own dependency declaration projection")

    monkeypatch.setattr(module, "_compatibility_projection", no_legacy)
    actual = scan_graph()
    assert actual == expected
    assert actual["truncated"] is False
    wire = json.dumps(actual)
    for private_value in ("synthetic-reader", "Synthetic_Adjuster", "Synthetic-Adjuster", "^3"):
        assert private_value not in wire
