"""OpenCode loads Guard's rendered plugin module.

OpenCode calls every function a plugin module exports as a plugin, with its
own context, and one that throws stops the whole module from loading. These
tests load the rendered plugin the same way.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.opencode_test_support import pretool_plugin_source


def _bun_executable() -> str | None:
    path_without_guard_shims = os.pathsep.join(
        entry for entry in os.environ.get("PATH", "").split(os.pathsep) if "package-shims" not in entry
    )
    unwrapped = shutil.which("bun", path=path_without_guard_shims)
    if unwrapped is not None:
        return unwrapped
    user_install = Path.home() / ".bun" / "bin" / "bun"
    if user_install.is_file():
        return str(user_install)
    return shutil.which("bun")


def _ctx(tmp_path: Path) -> HarnessContext:
    return HarnessContext(home_dir=tmp_path / "home", workspace_dir=None, guard_home=tmp_path / "guard-home")


def test_opencode_loads_the_rendered_plugin_module(tmp_path: Path) -> None:
    """OpenCode calls every function a plugin module exports as a plugin, with
    its own context, and one that throws stops the whole module from loading.
    Load the plugin the same way and require each export to answer hooks."""
    bun = _bun_executable()
    if bun is None:
        pytest.skip("bun not installed")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (tmp_path / "plugin.ts").write_text(pretool_plugin_source(_ctx(tmp_path)), encoding="utf-8")
    runner = tmp_path / "loader.ts"
    runner.write_text(
        "import * as mod from './plugin';\n"
        f"const context = {{ directory: {json.dumps(str(workspace))}, worktree: {json.dumps(str(workspace))} }};\n"
        "const loaded: string[] = [];\n"
        "for (const [name, value] of Object.entries(mod)) {\n"
        "  const entry = typeof value === 'function' ? value : (value as { server?: unknown })?.server;\n"
        "  if (typeof entry !== 'function') throw new Error(`export ${name} is not a plugin`);\n"
        "  const hooks = await entry(context);\n"
        "  if (typeof hooks?.['tool.execute.before'] !== 'function') throw new Error(`export ${name} has no hook`);\n"
        "  loaded.push(name);\n"
        "}\n"
        "console.log(loaded.sort().join(','));\n",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(runner)], capture_output=True, text=True, check=False, timeout=20)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "HolGuardPretoolPlugin,default"
