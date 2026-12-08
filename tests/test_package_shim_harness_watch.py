"""A package command from a harness set to Watch is observed, not stopped."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import package_posture
from codex_plugin_scanner.guard.config import load_guard_config
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError
from codex_plugin_scanner.guard.protect import build_protect_payload
from codex_plugin_scanner.guard.runtime import package_protect_projection
from codex_plugin_scanner.guard.store import GuardStore
from tests.package_review_settings import review_package_signals
from tests.test_guard_protect_harness_attribution import _install_fake_package_manager

_PROJECTION = "codex_plugin_scanner.guard.runtime.package_protect_projection"
_SUPPLY_CHAIN = "codex_plugin_scanner.guard.local_supply_chain"
_POSTURE = "codex_plugin_scanner.guard.package_posture"


@pytest.mark.parametrize(
    ("environment", "parent", "expected"),
    [
        ("devin", "devin", "devin"),
        ("devin", "claude-code", None),
        ("devin", None, None),
        (None, "devin", None),
        (None, None, None),
    ],
)
def test_posture_harness_needs_markers_and_signed_parent_to_agree(
    monkeypatch: pytest.MonkeyPatch,
    environment: str | None,
    parent: str | None,
    expected: str | None,
) -> None:
    monkeypatch.setattr(f"{_PROJECTION}.resolve_environment_harness", lambda: environment)
    monkeypatch.setattr(f"{_PROJECTION}.resolve_signed_parent_process_harness", lambda: parent)

    assert package_protect_projection.resolve_package_posture_harness() == expected


def test_posture_harness_falls_back_to_global_when_attribution_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable() -> str | None:
        raise NativeRunnerAuthorityError("unavailable")

    monkeypatch.setattr(f"{_PROJECTION}.resolve_environment_harness", unavailable)

    assert package_protect_projection.resolve_package_posture_harness() is None


@pytest.mark.parametrize("package_manager", ["npm", "bun"])
@pytest.mark.parametrize(
    ("posture_harness", "expected_rc"),
    [("devin", 0), (None, 2), ("codex", 2)],
    ids=["watch-harness", "unattributed", "other-harness"],
)
def test_package_request_from_watch_harness_is_observed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    package_manager: str,
    posture_harness: str | None,
    expected_rc: int,
    install_fake_system_keyring,
) -> None:
    install_fake_system_keyring()
    _install_fake_package_manager(monkeypatch, tmp_path, package_manager)
    guard_home = tmp_path / "guard-home"
    set_watch = ["guard", "settings", "set", "protection", "watch", "--harness", "devin", "--home", str(guard_home)]
    assert main(set_watch) == 0
    config = load_guard_config(guard_home)
    assert config.harness_postures == {"devin": "watch"}
    monkeypatch.setattr(f"{_SUPPLY_CHAIN}._resolve_local_supply_chain_harness", lambda: posture_harness or "guard-cli")
    monkeypatch.setattr(f"{_POSTURE}.resolve_package_posture_harness", lambda: posture_harness)
    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir()
    store = GuardStore(guard_home)
    review_package_signals(guard_home)

    _payload, rc = build_protect_payload(
        command=[package_manager, "install", "reviewpkg"],
        store=store,
        workspace_dir=workspace_dir,
        dry_run=True,
        now="2026-09-10T00:00:00+00:00",
        config=config,
        current_config_provider=lambda: load_guard_config(guard_home),
    )

    assert rc == expected_rc


def test_posture_is_only_resolved_when_a_harness_has_its_own_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected() -> str:
        raise AssertionError("attribution is skipped without a per-harness setting")

    monkeypatch.setattr(f"{_POSTURE}.resolve_package_posture_harness", unexpected)
    config = load_guard_config(tmp_path / "guard-home")
    assert package_posture.package_posture_config(config, None) == (config, None)
    assert package_posture.package_posture_config(None, None) == (None, None)


def test_refreshed_config_keeps_the_watch_harness_view(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_home = tmp_path / "guard-home"
    set_watch = ["guard", "settings", "set", "protection", "watch", "--harness", "devin", "--home", str(guard_home)]
    assert main(set_watch) == 0
    config = load_guard_config(guard_home)
    assert config.mode != "observe"
    monkeypatch.setattr(f"{_POSTURE}.resolve_package_posture_harness", lambda: "devin")

    view, provider = package_posture.package_posture_config(config, lambda: load_guard_config(guard_home))

    assert view is not None and view.mode == "observe"
    assert provider is not None and provider().mode == "observe"
