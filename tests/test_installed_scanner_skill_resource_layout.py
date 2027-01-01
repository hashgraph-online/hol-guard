"""Current and pinned prior installed scanners agree on bounded resource layout."""

from __future__ import annotations

import json
import os
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.checks import skill_resources as layout
from codex_plugin_scanner.guard import native_runtime
from tests.test_installed_surface_read_retirement import _selected_identity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_skill_resource_layout_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(layout.__file__).read_bytes() == archive.read("codex_plugin_scanner/checks/skill_resources.py")
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    assert (layout._FEATURE in status.capabilities.features) == (kind == "current")
    root = (tmp_path / "skill").resolve()
    root.mkdir()
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "synthetic-private-file").write_text("synthetic-private-body", encoding="utf-8")
    (root / "assets").touch()
    with monkeypatch.context() as prior:
        prior.setattr(layout, "_native_layout_available", lambda: False)
        expected = layout.check_skill_resources(root, "fixture")
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == ("scanner-skill-resource-layout", "--stdin"):
            assert Path(path).resolve() == selected[0]
            wire = kwargs["input_text"]
            assert "synthetic-private" not in wire
            assert json.loads(wire)["schema"] == layout._SCHEMA
            calls.append(args)
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    assert layout.check_skill_resources(root, "fixture") == expected
    nested = root / "references"
    for _ in range(34):
        nested.mkdir()
        nested /= "d"
    with monkeypatch.context() as prior:
        prior.setattr(layout, "_native_layout_available", lambda: False)
        expected = layout.check_skill_resources(root, "fixture")
    result, gap = layout.check_skill_resources(root, "fixture")
    assert (result, gap) == expected
    assert not result.completed and gap and len(result.findings) == 2
    assert len(calls) == (2 if kind == "current" else 0)
    assert _selected_identity(kind) == selected
