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


def test_installed_native_aibom_report_display(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import time

    from codex_plugin_scanner.guard import native_aibom_presentation as display
    from codex_plugin_scanner.guard import native_runtime

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert "codex_plugin_scanner/guard/aibom_report_compat.py" not in archive.namelist()
        assert Path(display.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_aibom_presentation.py"
        )
    helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 20)
    assert helper.manifest is not None and helper.identity is not None
    expected = selected[0] if kind == "current" else helper.identity.path.resolve()
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("aibom-report-display", "--stdin"):
            assert Path(path).resolve() == expected
            calls.append(json.loads(kwargs["input_text"])["operation"]["kind"])
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    assert display.aggregate_redaction_report(()) == {
        "rawValuesIncluded": False,
        "redactedFields": [],
        "symlinkItems": 0,
        "snapshots": 0,
    }
    header, footer = display.markdown_frame({}, {"eligible": 0, "covered": 0, "coverage_percent": 100})
    assert "# HOL Guard AIBOM" in header and "Coverage: 100%" in footer
    assert (
        display.markdown_page(
            {"markdown_rows": [{"cells": ["<img>|", "codex", "skill", "global", "allow"], "present": True}]}
        )
        == "| &lt;img&gt;\\| | codex | skill | global | allow | yes |\n"
    )
    assert calls == ["redaction", "frame", "rows"]
    assert _selected_identity(kind) == selected


@pytest.mark.parametrize("command", ["aibom-report-display", "policy-passive-display"])
def test_installed_passive_display_refusal_leaves_guard_home_untouched(tmp_path: Path, command: str) -> None:
    import json
    import subprocess
    import time

    from codex_plugin_scanner.guard import native_runtime

    helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 20)
    assert helper.identity is not None and helper.manifest is not None
    home = tmp_path / "guard-home"
    home.mkdir()
    env = {**os.environ, "HOL_GUARD_HOME": str(home)}
    for flags, payload in [(["--stdin"], b"{"), (["--guard-home", str(home)], b"")]:
        result = subprocess.run(
            [str(helper.identity.path), command, *flags],
            input=payload,
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        assert result.returncode == 2
        assert result.stdout == b""
        assert b"native_passive_display_unavailable" in result.stderr
        assert list(home.iterdir()) == []

    # The pipe is closed before stdin can finish, so serialization cannot
    # send a successful response and must take the same no-log refusal path.
    valid = (
        {"schema": "guard.aibom-report-display.v1", "operation": {"kind": "rows", "rows": []}}
        if command == "aibom-report-display"
        else {"schema": "guard.policy-passive-display.v1", "operation": "render", "facts": {}}
    )
    with subprocess.Popen(
        [str(helper.identity.path), command, "--stdin"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    ) as process:
        assert process.stdin is not None and process.stdout is not None and process.stderr is not None
        process.stdout.close()
        process.stdin.write(json.dumps(valid).encode("utf-8"))
        process.stdin.close()
        assert process.wait(timeout=30) == 2
        assert b"native_passive_display_unavailable" in process.stderr.read()
    assert list(home.iterdir()) == []
