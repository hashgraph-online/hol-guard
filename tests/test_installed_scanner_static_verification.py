"""Exercise static verification from the installed candidate with both runtime generations."""

from __future__ import annotations

import json
import os
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner import verification_static_manifest as static
from codex_plugin_scanner import verification_static_manifest_legacy as legacy
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.verification import verify_plugin
from tests.test_installed_surface_read_retirement import _selected_identity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires the isolated candidate wheel",
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_static_verification_current_or_prior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(static.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/verification_static_manifest.py"
        )
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    assert (static._FEATURE in status.capabilities.features) == (kind == "current")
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
    expected = [*legacy._check_manifest(tmp_path), *legacy._check_marketplace(tmp_path)]
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == ("scanner-static-verification", "--stdin"):
            assert Path(path).resolve() == selected[0]
            wire = kwargs["input_text"]
            assert "synthetic-private" not in wire
            assert json.loads(wire)["schema"] == static._SCHEMA
            calls.append(args)
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    report = verify_plugin(tmp_path)
    assert not report.verify_pass
    assert [
        row for row in report.cases if row.component in {"manifest", "marketplace"}
    ] == expected
    assert len(calls) == (1 if kind == "current" else 0)
    assert _selected_identity(kind) == selected
