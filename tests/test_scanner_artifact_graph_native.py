"""The scanner only publishes a graph or snapshot from a checked projection."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from codex_plugin_scanner import artifact_graph
from codex_plugin_scanner.github_reporting import build_scan_quality_signals
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.models import PackageSummary, ScanResult
from codex_plugin_scanner.reporting import build_json_payload


def _historical():
    return json.loads(Path(__file__).with_name("artifact-graph-historical.json").read_text(encoding="utf-8"))


def _sample() -> ScanResult:
    return ScanResult(
        85,
        "B",
        (),
        "2026-01-01T00:00:00Z",
        "/fixture/checkout",
        packages=(
            PackageSummary(
                "skill",
                "skill",
                "/fixture/checkout/example",
                version="1.0",
                declared_capabilities=("tools:forecast",),
            ),
        ),
        declared_capabilities=("tools:forecast", "component:skill:skills/example.md"),
    )


def test_public_projection_uses_one_native_reply_without_a_local_root(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _sample()
    expected = _historical()["graph"]
    snapshots = _historical()["labels"]
    seen: list[str] = []

    def answer(
        feature: str, command: str, request: str, *, on_dispatch: Callable[[], None], **_options: object
    ) -> dict[str, object]:
        assert feature == "native-scanner-artifact-graph-v1"
        assert command == "scanner-artifact-graph"
        assert "/fixture/checkout" not in request
        payload = json.loads(request)
        assert payload["input"]["packages"][0]["manifest_relative"] == "example"
        on_dispatch()
        seen.append(payload["operation"])
        # Match serde_json's object-key order, which differs from the public report.
        wire_graph = json.loads(json.dumps(expected, sort_keys=True))
        return {"schema": payload["schema"], "result": "report", "graph": wire_graph, "snapshot_labels": snapshots}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    graph, public_labels = artifact_graph.project_artifact_graph(sample)
    assert json.dumps(graph, indent=2) == json.dumps(expected, indent=2)
    assert public_labels == snapshots
    assert seen == ["report"]


def test_a_dispatched_native_failure_cannot_run_the_legacy_report(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuses(*_args: object, on_dispatch: Callable[[], None], **_options: object) -> None:
        on_dispatch()

    monkeypatch.setattr(runtime_request, "runtime_answer", refuses)
    with pytest.raises(artifact_graph.ArtifactGraphUnavailableError):
        artifact_graph.project_artifact_graph(_sample())


def test_matching_runtime_keeps_the_public_report_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    offers_graph = runtime_request.runtime_offers("native-scanner-artifact-graph-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offers_graph, "Native regression jobs must expose the scanner artifact graph command"
    elif not offers_graph:
        pytest.skip("The current native scanner artifact graph command is not installed")

    sample = _sample()
    now = datetime(2026, 1, 5, tzinfo=timezone.utc)
    expected = json.dumps(_historical()["report"], indent=2)
    assert json.dumps(build_json_payload(sample, now=now), indent=2) == expected


def test_unknown_node_fields_never_get_published(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _sample()
    graph = _historical()["graph"]
    nodes = graph["nodes"]
    assert isinstance(nodes, list)
    nodes[0]["extra_fixture_field"] = "sample excluded text"

    def malformed(*_args: object, on_dispatch: Callable[[], None], **_options: object) -> dict[str, object]:
        on_dispatch()
        return {"schema": "guard.scanner-artifact-graph.v1", "result": "report", "graph": graph, "snapshot_labels": []}

    monkeypatch.setattr(runtime_request, "runtime_answer", malformed)
    with pytest.raises(artifact_graph.ArtifactGraphUnavailableError, match="graph node"):
        artifact_graph.project_artifact_graph(sample)


def test_non_ascii_wire_bound_is_checked_before_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    initial = _sample()
    package = replace(
        initial.packages[0],
        ecosystem="claude",
        package_kind="single-plugin",
        manifest_path="/fixture/checkout/.claude-plugin/marketplace.json",
        name="Weather \U0001f321",
    )
    sample = replace(initial, packages=(package,))
    wire = {
        "schema": artifact_graph._SCHEMA,
        "operation": "report",
        "input": artifact_graph.graph_input(sample),
        "snapshot_labels": list(sample.declared_capabilities),
    }
    utf8_size = len(json.dumps(wire, ensure_ascii=False, separators=(",", ":")).encode())
    ascii_size = len(json.dumps(wire, ensure_ascii=True, separators=(",", ":")))
    assert utf8_size < ascii_size

    def no_dispatch(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a report outside the canonical transport bound must not dispatch")

    monkeypatch.setattr(artifact_graph, "_LIMIT", utf8_size - 1)
    monkeypatch.setattr(runtime_request, "runtime_answer", no_dispatch)
    with pytest.raises(artifact_graph.ArtifactGraphUnavailableError, match="bound"):
        artifact_graph._request(wire)

    def at_limit(_feature, _command, raw, **_options):
        assert len(raw.encode("utf-8")) == utf8_size
        assert json.loads(raw) == json.loads(json.dumps(wire))
        return {"schema": artifact_graph._SCHEMA, "result": "report"}

    monkeypatch.setattr(artifact_graph, "_LIMIT", utf8_size)
    monkeypatch.setattr(runtime_request, "runtime_answer", at_limit)
    assert artifact_graph._request(wire)["result"] == "report"


@pytest.mark.usefixtures("native_hook_force")
def test_supplementary_unicode_package_fits_native_graph() -> None:
    initial = _sample()
    labels = tuple(f"tools:{'😀' * 170}:{index:03}" for index in range(512))
    sample = replace(initial, packages=(replace(initial.packages[0], declared_capabilities=labels),))
    wire = artifact_graph.graph_input(sample)
    assert len(json.dumps(wire, ensure_ascii=True)) > artifact_graph._LIMIT
    assert len(json.dumps(wire, ensure_ascii=False).encode("utf-8")) < artifact_graph._LIMIT
    graph, _ = artifact_graph.project_artifact_graph(sample)
    package = next(node for node in graph["nodes"] if node["kind"] == "package")
    assert package["declaredCapabilities"] == sorted(labels)
    assert graph["truncated"] is True


@pytest.mark.parametrize(
    "case", ["empty_version", "missing_kind", "invalid_id", "invalid_list", "edge_type", "edge_scope"]
)
def test_schema_invalid_native_values_never_get_published(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    sample = _sample()
    graph = _historical()["graph"]
    nodes, edges = graph["nodes"], graph["edges"]
    assert isinstance(nodes, list) and isinstance(edges, list)
    package = next(node for node in nodes if node["kind"] == "package")
    if case == "empty_version":
        package["version"] = ""
    elif case == "missing_kind":
        del package["packageKind"]
    elif case == "invalid_id":
        package["id"] = "package-invalid"
    elif case == "invalid_list":
        package["components"] = ["skills", 5]
    elif case == "edge_type":
        edges[0]["type"] = []
    else:
        edges[0]["scope"] = "runtime"

    def malformed(_args: dict[str, object], **_kwargs: object) -> dict[str, object]:
        return {
            "schema": "guard.scanner-artifact-graph.v1",
            "result": "report",
            "graph": graph,
            "snapshot_labels": [],
        }

    monkeypatch.setattr(artifact_graph, "_request", malformed)
    with pytest.raises(artifact_graph.ArtifactGraphUnavailableError):
        artifact_graph.project_artifact_graph(sample)


def test_quality_signals_do_not_depend_on_graph_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _sample()
    expected = build_scan_quality_signals(sample)

    def unavailable(*_args: object, **_kwargs: object) -> None:
        raise artifact_graph.ArtifactGraphUnavailableError("fixture outage")

    monkeypatch.setattr("codex_plugin_scanner.universal_result.project_artifact_graph", unavailable)
    assert build_scan_quality_signals(sample) == expected
    with pytest.raises(artifact_graph.ArtifactGraphUnavailableError, match="fixture outage"):
        build_json_payload(sample)
