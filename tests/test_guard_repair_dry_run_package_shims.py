"""A repair hands the runtime each shim's integrity and PATH state."""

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


def _dry_run(tmp_path: Path) -> dict[str, object]:
    return repair_engine._package_shims_result(_context(tmp_path), dry_run=True)  # pyright: ignore[reportPrivateUsage]


@pytest.fixture(autouse=True)
def _kept_guard_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pytest's own folder is a temporary one, which these cases are not about."""
    monkeypatch.setattr(shims, "_is_transient_path", lambda _path: False)


def test_a_temporary_guard_home_is_reported_for_the_shim_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[Path] = []

    def transient(path: Path) -> bool:
        asked.append(path)
        return True

    monkeypatch.setattr(shims, "_is_transient_path", transient)
    monkeypatch.setattr(shims, "package_shim_dashboard_status", lambda _context: {"installed_managers": ["npm"]})

    assert _dry_run(tmp_path)["shim_dir_transient"] is True
    assert asked == [tmp_path / "guard-home" / "package-shims" / "bin"]


def test_a_dry_run_forwards_each_shims_integrity_and_path_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = {
        "installed_managers": ["npm", "uv"],
        "shell_profile_configured": True,
        "manager_details": [
            {"manager": "npm", "integrity": "ok", "path_active": True, "shim_path": "ignored"},
            {"manager": "uv", "integrity": "stale", "path_active": False},
        ],
    }
    monkeypatch.setattr(shims, "package_shim_dashboard_status", lambda _context: status)

    assert _dry_run(tmp_path) == {
        "step": "package_shims",
        "managers": ["npm", "uv"],
        "manager_states": [
            {"manager": "npm", "integrity": "ok", "path_active": True},
            {"manager": "uv", "integrity": "stale", "path_active": False},
        ],
        "shell_profile_configured": True,
        "shim_dir_transient": False,
    }


def test_a_dry_run_without_details_forwards_no_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shims, "package_shim_dashboard_status", lambda _context: {"installed_managers": ["npm"]})

    assert _dry_run(tmp_path) == {
        "step": "package_shims",
        "managers": ["npm"],
        "manager_states": [],
        "shell_profile_configured": False,
        "shim_dir_transient": False,
    }


def test_a_repair_forwards_the_state_it_found_and_what_it_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = {"manager": "uv", "integrity": "ok", "path_active": False}
    monkeypatch.setattr(
        shims,
        "package_shim_dashboard_status",
        lambda _context: {
            "installed_managers": ["uv"],
            "shell_profile_configured": True,
            "manager_details": [found],
        },
    )
    monkeypatch.setattr(
        shims,
        "activate_package_shims",
        lambda _context, **_options: {"repaired": ["uv"], "profile": {"changed": True}, "restart_shell_required": True},
    )

    result = repair_engine._package_shims_result(_context(tmp_path), dry_run=False)  # pyright: ignore[reportPrivateUsage]

    assert result == {
        "step": "package_shims",
        "managers": ["uv"],
        "manager_states": [found],
        "shell_profile_configured": True,
        "shim_dir_transient": False,
        "repaired": ["uv"],
        "profile_changed": True,
        "restart_shell_required": True,
    }
