"""The candidate wheel uses native scanner attribution; the pinned previous runtime retains parity."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.guard import native_aibom_attribution as bridge
from codex_plugin_scanner.guard.aibom_scanner_attribution import (
    _cisco_layer_requests,
    _local_skill_security_findings,
    _trust_root_for_artifact,
)
from tests.test_installed_surface_read_retirement import _selected_identity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_aibom_attribution_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(bridge.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_aibom_attribution.py"
        )
    monkeypatch.chdir(tmp_path)
    root = Path("workspace/skills/example")
    root.mkdir(parents=True)
    (root / "SKILL.md").write_text("synthetic", encoding="utf-8")
    (root / "notes.md").write_text("synthetic", encoding="utf-8")
    Path("workspace/sibling").mkdir()
    artifact = SimpleNamespace(artifact_type="skill", config_path=str(root / "SKILL.md"), name="example 🐈")
    run = SimpleNamespace(
        source="cisco-skill-scanner",
        metadata={"_targetPath": "workspace/skills"},
        findings=(
            SimpleNamespace(file_path=str(root / "notes.md")),
            SimpleNamespace(file_path="workspace/sibling"),
            SimpleNamespace(file_path=None),
        ),
    )
    runs = (run,)
    legacy_root = _trust_root_for_artifact(artifact, item_kind="skill", workspace_dir=Path("workspace"))
    legacy_layers = _cisco_layer_requests(
        artifact,
        item_kind="skill",
        cisco_runs=runs,
        workspace_dir=Path("workspace"),
        render_run=lambda _run: {"run": "fixture"},
    )
    assert legacy_root == root
    assert legacy_layers == [{"scanner": "skill", "run": {"run": "fixture"}}]
    expected = _local_skill_security_findings(
        run, skill_root=root, render_finding=lambda _finding, file: {"file": file}
    )
    (answer,) = bridge.project_attributions(
        [artifact], [{"item_kind": "skill"}], cisco_runs=runs, workspace_dir=Path("workspace")
    )
    if kind == "previous":
        assert answer is None
    else:
        assert isinstance(answer, bridge.Attribution)
        assert answer.root == legacy_root
        layers, security = bridge.materialize_attribution(
            answer,
            artifact=artifact,
            item_kind="skill",
            metadata={"artifactType": "skill"},
            cisco_runs=runs,
            render_run=lambda _run: {"run": "fixture"},
            render_finding=lambda _finding, file: {"file": file},
        )
        assert layers == legacy_layers
        assert security is not None and security["findings"] == expected
    assert _selected_identity(kind) == selected
