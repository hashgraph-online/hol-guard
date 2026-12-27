"""Compare installed adapter launches with the explicit manifest protocol."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_harness_client as adapter
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires an installed runtime",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]


def test_installed_launch_preserves_manifest_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, guard = tmp_path / "home", tmp_path / "guard"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    GuardStore(guard, allow_system_keyring=False)
    try:
        context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
        config = adapter.codex_paths(context).config
        assert config.is_relative_to(home)
        config.parent.mkdir(parents=True, exist_ok=True)
        target = home / "target.toml"
        for linked in (False, True):
            if linked:
                if os.name == "nt":
                    # Creating symlinks can require elevated privileges on Windows.
                    break
                target.write_text("", encoding="utf-8")
                config.symlink_to(target)
            for current in (False, True):
                fields = adapter._launch_fields(context, home_is_current=current)
                if os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") == "current":
                    assert "manifest_path" not in fields
                runtime_home = Path(str(fields["runtime_guard_home"]))
                expected = adapter._legacy_paths(runtime_home, target if linked else config)["manifest_path"]
                explicit = {**fields, "manifest_path": expected}
                assert adapter._codex("argv", context, **fields) == adapter._codex("argv", context, **explicit)
    finally:
        close_native_residents(guard)
