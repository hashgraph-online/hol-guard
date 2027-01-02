"""Exercise static verification from the installed candidate with both runtime generations."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner import verification_static_manifest as static
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.verification import verify_plugin
from tests.test_installed_surface_read_retirement import _selected_identity

from tests.test_native_scanner_static_verification import expected_manifest_cases

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires the isolated candidate wheel",
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_static_verification_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(static.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/verification_static_manifest.py"
        )
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    assert (static._CHUNK_FEATURE in status.capabilities.features) == (kind == "current")
    if kind == "current":
        helper_path = selected[0]
    else:
        bundle = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
        assert bundle.manifest is not None and bundle.identity is not None
        helper_path = bundle.identity.path.resolve()
    manifest = tmp_path / ".codex-plugin"
    manifest.mkdir()
    (manifest / "plugin.json").write_text(
        json.dumps(
            {
                "name": "synthetic-private-plugin",
                "version": "1",
                "description": "synthetic-private-description",
                "interface": {"composerIcon": "./synthetic-private-asset.png"},
            }
        ),
        encoding="utf-8",
    )
    expected = expected_manifest_cases("./synthetic-private-asset.png")
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == ("scanner-static-verification", "--stdin"):
            assert Path(path).resolve() == helper_path
            wire = kwargs["input_text"]
            assert "synthetic-private" not in wire
            assert json.loads(wire)["schema"] == static._SCHEMA
            calls.append(args)
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    report = verify_plugin(tmp_path)
    assert not report.verify_pass
    assert [row for row in report.cases if row.component in {"manifest", "marketplace"}] == expected
    assert len(calls) == 1
    assert _selected_identity(kind) == selected


def test_installed_native_only_report_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import artifact_graph, release_diff, task_coverage

    from tests.test_release_diff_native import historical
    from tests.test_scanner_artifact_graph_native import _historical, _sample
    from tests.test_task_coverage_comparison import task_side

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        names = set(archive.namelist())
        for retired in ("artifact_graph_legacy", "release_diff_legacy", "verification_static_manifest_legacy"):
            assert f"codex_plugin_scanner/{retired}.py" not in names
        for module in (artifact_graph, release_diff, task_coverage):
            assert Path(module.__file__).read_bytes() == archive.read(
                f"codex_plugin_scanner/{Path(module.__file__).name}"
            )
    bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert bundled.manifest is not None and bundled.identity is not None
    helper = selected[0] if kind == "current" else bundled.identity.path.resolve()
    calls = []
    original = native_runtime._run_native_process

    def observed(path, args, **kwargs):
        if args[0] in ("scanner-artifact-graph", "scanner-release-diff", "scanner-release-task-absence"):
            assert Path(path).resolve() == helper
            calls.append(args[0])
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observed)
    graph, labels = artifact_graph.project_artifact_graph(_sample())
    reference = _historical()
    assert json.dumps(graph, indent=2) == json.dumps(reference["graph"], indent=2)
    assert labels == reference["labels"]
    now = task_side("2025-11-25", extra=("resources",))
    old = task_side("2025-11-25", tasks=True)
    actual = release_diff.build_release_diff(now, old)
    assert json.dumps(actual, indent=2) == json.dumps(historical("feature-2025-11-25"), indent=2)
    assert calls == [
        "scanner-artifact-graph",
        "scanner-artifact-graph",
        "scanner-release-task-absence",
        "scanner-release-diff",
    ]
    assert _selected_identity(kind) == selected
