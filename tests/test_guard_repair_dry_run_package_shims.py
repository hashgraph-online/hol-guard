"""A repair dry run plans only the package shims that are not intact."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import repair_engine, shims
from codex_plugin_scanner.guard.harness_context import HarnessContext


def _context(tmp_path: Path) -> HarnessContext:
    guard_home = tmp_path / "guard-home"
    (guard_home / "package-shims").mkdir(parents=True)
    (guard_home / "package-shims" / "manifest.json").write_text("{}", encoding="utf-8")
    return HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=guard_home)


def _status(**integrity: str) -> dict[str, object]:
    return {
        "installed_managers": list(integrity),
        "manager_details": [{"manager": manager, "integrity": state} for manager, state in integrity.items()],
    }


def _dry_run(tmp_path: Path) -> dict[str, object]:
    return repair_engine._package_shims_result(_context(tmp_path), dry_run=True)  # pyright: ignore[reportPrivateUsage]


def test_a_dry_run_over_intact_shims_plans_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shims, "package_shim_dashboard_status", lambda _context: _status(npm="ok", uv="ok"))

    # No managers renders as the step's "ok" outcome, so the report reads healthy.
    assert _dry_run(tmp_path) == {"step": "package_shims", "managers": []}


def test_a_dry_run_plans_only_the_shims_that_are_not_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        shims, "package_shim_dashboard_status", lambda _context: _status(npm="ok", uv="stale", pip="missing")
    )

    assert _dry_run(tmp_path) == {"step": "package_shims", "managers": ["uv", "pip"]}


def test_a_dry_run_without_integrity_details_still_plans_every_shim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shims, "package_shim_dashboard_status", lambda _context: {"installed_managers": ["npm"]})

    assert _dry_run(tmp_path) == {"step": "package_shims", "managers": ["npm"]}
