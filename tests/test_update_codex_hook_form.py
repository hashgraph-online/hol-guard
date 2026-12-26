"""An update rewrites a Codex hook that Codex would let a call run past."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli import update_commands
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.store import GuardStore

_HEALTHY = {"protection_active": True, "integrity_status": "valid", "shell_protection_active": True}


@pytest.mark.parametrize("outdated", [True, False])
def test_update_rewrites_a_working_hook_only_in_its_old_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outdated: bool
) -> None:
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    states = [_HEALTHY | ({"hook_form_outdated": True} if outdated else {}), _HEALTHY]
    installs: list[str] = []

    def install(action: str, harness: str, *_rest: object) -> dict[str, object]:
        installs.append(f"{action} {harness}")
        return {"managed_install": {"harness": harness}}

    monkeypatch.setattr(update_commands, "_codex_repair_target", lambda *_args: (context, None))
    monkeypatch.setattr(update_commands, "codex_native_hook_state", lambda _context: states.pop(0))
    monkeypatch.setattr(update_commands, "apply_managed_install", install)

    repaired = update_commands._repair_codex_install(
        context=context, store=GuardStore(context.guard_home), workspace=None, now="2026-01-01T00:00:00+00:00"
    )

    assert installs == (["install codex"] if outdated else [])
    assert repaired == (({"harness": "codex"} if outdated else None), None)
