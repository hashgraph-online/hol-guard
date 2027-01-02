from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from codex_plugin_scanner.guard import native_aibom_attribution as bridge


def _artifact() -> object:
    return SimpleNamespace(artifact_type="skill", config_path="workspace/skills/example/SKILL.md", name="example")


def _run() -> object:
    return SimpleNamespace(
        source="cisco-skill-scanner",
        metadata={"_targetPath": "workspace/skills", "private-label": "not on the wire"},
        findings=(SimpleNamespace(file_path="workspace/skills/example/SKILL.md", description="stay local"),),
    )


def _ask() -> list[bridge.Projection]:
    return bridge.project_attributions(
        [_artifact()], [{"item_kind": "skill"}], cisco_runs=(_run(),), workspace_dir=Path("workspace")
    )


def _reply(request, projection):
    wire = request().encode("utf-8")
    body = json.loads(wire)
    assert body["runs"] == [
        {
            "source": "cisco-skill-scanner",
            "config_path": None,
            "target_path": "workspace/skills",
            "finding_paths": ["workspace/skills/example/SKILL.md"],
        }
    ]
    return {"schema": body["schema"], "request_sha256": hashlib.sha256(wire).hexdigest(), "entries": [projection]}


def test_bound_batch_restores_original_run_and_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def answer(feature, command, request, **kwargs):
        calls.append((feature, command))
        return _reply(
            request,
            {
                "status": "ok",
                "projection": {
                    "root": "workspace/skills/example",
                    "run_indices": [0],
                    "findings": [{"index": 0, "file": "SKILL.md"}],
                },
            },
        )

    monkeypatch.setattr(bridge, "runtime_answer", answer)
    (projection,) = _ask()
    assert isinstance(projection, bridge.Attribution)
    assert len(calls) == 1
    run = _run()
    layers, security = bridge.materialize_attribution(
        projection,
        artifact=_artifact(),
        item_kind="skill",
        metadata={"artifactType": "skill"},
        cisco_runs=(run,),
        render_run=lambda value: {"source": value.source},
        render_finding=lambda value, file: {"description": value.description, "file": file},
    )
    assert layers == [{"scanner": "skill", "run": {"source": run.source}}]
    assert security is not None
    assert security["findings"] == [{"description": "stay local", "file": "SKILL.md"}]


@pytest.mark.parametrize(
    "projection",
    [
        {"status": "ok", "projection": {"root": "/unrelated", "run_indices": [0], "findings": []}},
        {"status": "ok", "projection": {"root": "workspace/skills/example", "run_indices": [1], "findings": []}},
        {
            "status": "ok",
            "projection": {
                "root": "workspace/skills/example",
                "run_indices": [0],
                "findings": [{"index": 2, "file": "SKILL.md"}],
            },
        },
        {
            "status": "ok",
            "projection": {
                "root": "workspace/skills/example",
                "run_indices": [0],
                "findings": [{"index": 0, "file": "/unrelated"}],
            },
        },
    ],
)
def test_malformed_selected_reply_never_replays(monkeypatch: pytest.MonkeyPatch, projection) -> None:
    monkeypatch.setattr(bridge, "runtime_answer", lambda _f, _c, request, **_kwargs: _reply(request, projection))
    assert _ask() == [bridge.UNAVAILABLE]


def test_prior_and_exact_unsupported_are_the_only_compatibility_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "runtime_answer", lambda *_args, **_kwargs: None)
    assert _ask() == [None]
    monkeypatch.setattr(
        bridge, "runtime_answer", lambda _f, _c, request, **_kwargs: _reply(request, {"status": "unsupported"})
    )
    assert _ask() == [None]

    def missing(_f, _c, request, **_kwargs):
        request()
        return None

    monkeypatch.setattr(bridge, "runtime_answer", missing)
    assert _ask() == [bridge.UNAVAILABLE]


def test_stored_skill_paths_are_batched_and_snapshot_items_are_excluded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codex_plugin_scanner import guard
    from codex_plugin_scanner.guard import aibom_reporting

    path = tmp_path / "SKILL.md"
    path.write_text("synthetic", encoding="utf-8")
    snapshot = {"artifact_type": "skill_file", "config_path": str(path), "artifact_id": "one", "harness": "codex"}
    store_only = {**snapshot, "artifact_id": "two"}
    missing = {**snapshot, "artifact_id": "three", "config_path": str(tmp_path / "missing")}
    non_skill = {**snapshot, "artifact_type": "agent"}
    monkeypatch.setattr(
        guard,
        "aibom_cli",
        SimpleNamespace(_store_row_config_path=aibom_reporting._store_row_config_path),
        raising=False,
    )
    calls = []
    expected = bridge.Attribution(path.parent, (), ())

    def project(artifacts, evidence, **kwargs):
        calls.append((artifacts, evidence, kwargs))
        assert [a.artifact_id for a in artifacts] == ["two"]
        return [expected]

    monkeypatch.setattr(aibom_reporting, "project_attributions", project)
    rows = aibom_reporting._stored_skill_attributions(
        [snapshot, store_only, missing, non_skill], {("codex", "one"): {"trustLayers": ["fixture"]}}, tmp_path
    )
    assert rows == [(path, True, None), (path, True, expected), (tmp_path / "missing", False, None), (None, None, None)]
    assert len(calls) == 1


def test_native_stored_export_reuses_cached_attribution_without_opening_other_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codex_plugin_scanner import guard
    from codex_plugin_scanner.guard import aibom_reporting
    from codex_plugin_scanner.guard import native_aibom_stored_export as export

    path = tmp_path / "SKILL.md"
    path.write_text("synthetic", encoding="utf-8")
    row = {
        "artifact_type": "skill_file",
        "artifact_id": "fixture",
        "artifact_name": "example",
        "config_path": str(path),
    }
    request = {
        "index": 0,
        "artifact": {
            "artifact_type": "skill_file",
            "artifact_id": "fixture",
            "name": "example",
            "config_path": str(path),
        },
    }
    projection = bridge.Attribution(path.parent, (), ())
    calls = []

    def materialize(artifact, **kwargs):
        assert kwargs["attribution"] == projection
        return {"versionInfo": {"label": artifact.name}}

    def project(artifacts, evidence, **_kwargs):
        if artifacts:
            calls.append(artifacts)
            return [projection]
        return []

    monkeypatch.setattr(
        guard,
        "aibom_cli",
        SimpleNamespace(
            _store_row_config_path=aibom_reporting._store_row_config_path,
            apply_local_trust_metadata=materialize,
        ),
        raising=False,
    )
    monkeypatch.setattr(export, "project_attributions", project)
    cache = {}
    context = SimpleNamespace(workspace_dir=tmp_path)
    first = export._evidence([request], [row], context, "2026-01-01T00:00:00Z", offset=0, cached=cache)
    second = export._evidence([request], [row], context, "2026-01-01T00:00:00Z", offset=0, cached=cache)
    assert first == second
    assert len(calls) == 1


def test_bound_budget_refusal_preserves_other_projections(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(_feature, _command, request, **_kwargs):
        wire = request().encode("utf-8")
        return {
            "schema": json.loads(wire)["schema"],
            "request_sha256": hashlib.sha256(wire).hexdigest(),
            "entries": [
                {
                    "status": "ok",
                    "projection": {"root": "workspace/skills/example", "run_indices": [0], "findings": []},
                },
                {"status": "budget_exhausted"},
                {"status": "ok", "projection": {"root": None, "run_indices": [], "findings": []}},
            ],
        }

    monkeypatch.setattr(bridge, "runtime_answer", answer)
    answers = bridge.project_attributions(
        [_artifact(), _artifact(), SimpleNamespace(artifact_type="unknown", config_path=None)],
        [{"item_kind": "skill"}, {"item_kind": "skill"}, {"item_kind": "unknown"}],
        cisco_runs=(_run(),),
        workspace_dir=Path("workspace"),
    )
    assert answers == [
        bridge.Attribution(Path("workspace/skills/example"), (0,), ()),
        None,
        bridge.Attribution(None, (), ()),
    ]


def test_selected_attribution_failure_cannot_publish_incomplete_trust() -> None:
    from codex_plugin_scanner.guard import aibom_trust_metadata
    from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError

    with pytest.raises(NativeRunnerAuthorityError, match="native_aibom_attribution_unavailable"):
        aibom_trust_metadata.apply_local_trust_metadata(
            _artifact(),
            captured_at="2026-01-01T00:00:00Z",
            item_kind="skill",
            metadata={"artifactType": "skill"},
            workspace_dir=Path("workspace"),
            cisco_runs=(_run(),),
            attribution=bridge.UNAVAILABLE,
        )


def test_stored_export_does_not_cache_a_partial_selected_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner import guard
    from codex_plugin_scanner.guard import aibom_reporting
    from codex_plugin_scanner.guard import native_aibom_stored_export as export

    path = tmp_path / "SKILL.md"
    path.write_text("synthetic", encoding="utf-8")
    rows = [
        {
            "artifact_type": "skill_file",
            "artifact_id": f"fixture-{index}",
            "artifact_name": "example",
            "config_path": str(path),
        }
        for index in range(2)
    ]
    requests = [
        {
            "index": index,
            "artifact": {
                "artifact_type": "skill_file",
                "artifact_id": row["artifact_id"],
                "name": "example",
                "config_path": str(path),
            },
        }
        for index, row in enumerate(rows)
    ]

    def must_not_materialize(*_args, **_kwargs):
        pytest.fail("selected failure must not populate the evidence cache")

    monkeypatch.setattr(
        guard,
        "aibom_cli",
        SimpleNamespace(
            _store_row_config_path=aibom_reporting._store_row_config_path,
            apply_local_trust_metadata=must_not_materialize,
        ),
        raising=False,
    )
    monkeypatch.setattr(
        export,
        "project_attributions",
        lambda *_args, **_kwargs: [bridge.Attribution(path.parent, (), ()), bridge.UNAVAILABLE],
    )
    cache = {}
    with pytest.raises(export.NativeStoredExportError):
        export._evidence(
            requests, rows, SimpleNamespace(workspace_dir=tmp_path), "2026-01-01T00:00:00Z", offset=0, cached=cache
        )
    assert cache == {}


@pytest.mark.parametrize(
    ("command", "builder", "kind", "error_kind"),
    [
        ("inventory", "build_inventory_json_payload", "inventory", "attribution"),
        ("inventory", "build_inventory_json_payload", "inventory", "summary"),
        ("status", "build_aibom_status_payload", "aibom.status", "attribution"),
        ("sync", "sync_aibom_snapshots", "aibom.sync", "attribution"),
        ("export", "build_aibom_export_payload", "aibom", "attribution"),
    ],
)
def test_cli_selected_attribution_failure_has_structured_error(
    monkeypatch: pytest.MonkeyPatch, command: str, builder: str, kind: str, error_kind: str
) -> None:
    import argparse
    from unittest.mock import Mock

    from codex_plugin_scanner.guard.cli import commands_dispatch_records as dispatch
    from codex_plugin_scanner.guard.native_aibom_summaries import NativeAibomSummariesError

    error = (
        bridge.NativeAibomAttributionError("native_aibom_attribution_unavailable")
        if error_kind == "attribution"
        else NativeAibomSummariesError("native_aibom_report_presentation_unavailable")
    )
    monkeypatch.setattr(dispatch, builder, Mock(side_effect=error))
    monkeypatch.setattr(dispatch, "_require_guard_store", Mock())
    monkeypatch.setattr(dispatch, "_require_guard_context", Mock())
    emit = Mock()
    monkeypatch.setattr(dispatch, "_emit", emit)
    args = argparse.Namespace(json=True, aibom_command=command, sync=error_kind == "summary")
    if command == "inventory":
        result = dispatch._run_guard_inventory_command(args)
    else:
        result = dispatch._run_guard_aibom_command(args)
    expected: dict[str, object] = {"error": str(error)}
    if command == "sync":
        expected["synced"] = False
    assert result == 1
    emit.assert_called_once_with(kind, expected, True)


def test_doctor_retains_other_sections_on_selected_attribution_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from unittest.mock import Mock

    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard.cli import commands_dispatch_admin as dispatch
    from codex_plugin_scanner.guard.store import GuardStore

    home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    GuardStore(home)
    error = bridge.NativeAibomAttributionError("native_aibom_attribution_unavailable")
    monkeypatch.setattr(dispatch, "build_aibom_status_payload", Mock(side_effect=error))
    assert main(["guard", "doctor", "--home", str(home), "--workspace", str(workspace), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["aibom"] == {"available": False, "error": str(error)}
    assert "native_runtime" in output and "trust" in output and "browser_protection" in output
