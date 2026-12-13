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
    ("platform", "parent", "expected"),
    [
        ("darwin", "devin", "devin"),
        ("darwin", "claude-code", "claude-code"),
        ("darwin", None, None),
        ("linux", "devin", None),
        ("win32", "codex", None),
    ],
)
def test_only_a_signed_macos_parent_names_the_harness(
    monkeypatch: pytest.MonkeyPatch, platform: str, parent: str | None, expected: str | None
) -> None:
    monkeypatch.setattr(f"{_PROJECTION}.sys.platform", platform)
    monkeypatch.setattr(f"{_PROJECTION}.resolve_signed_parent_process_harness", lambda: parent)

    assert package_protect_projection.signed_package_harness() == expected


def test_environment_markers_never_name_the_harness(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(f"{_PROJECTION}.sys.platform", "darwin")
    monkeypatch.setattr(f"{_PROJECTION}.resolve_environment_harness", lambda: "devin")
    monkeypatch.setattr(f"{_PROJECTION}.resolve_signed_parent_process_harness", lambda: None)

    assert package_protect_projection.signed_package_harness() is None


def test_attribution_failure_keeps_the_global_posture(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable() -> str | None:
        raise NativeRunnerAuthorityError("unavailable")

    monkeypatch.setattr(f"{_PROJECTION}.sys.platform", "darwin")
    monkeypatch.setattr(f"{_PROJECTION}.resolve_signed_parent_process_harness", unavailable)

    assert package_protect_projection.signed_package_harness() is None


def _attribute(monkeypatch: pytest.MonkeyPatch, harness: str | None) -> None:
    monkeypatch.setattr(f"{_POSTURE}.signed_package_harness", lambda: harness)


def _set_watch(guard_home: Path) -> None:
    set_watch = ["guard", "settings", "set", "protection", "watch", "--harness", "devin", "--home", str(guard_home)]
    assert main(set_watch) == 0


@pytest.mark.parametrize("package_shim", [True, False], ids=["package-shim", "wrapped-command"])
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
    package_shim: bool,
    posture_harness: str | None,
    expected_rc: int,
    install_fake_system_keyring,
) -> None:
    install_fake_system_keyring()
    _install_fake_package_manager(monkeypatch, tmp_path, package_manager)
    guard_home = tmp_path / "guard-home"
    _set_watch(guard_home)
    config = load_guard_config(guard_home)
    assert config.harness_postures == {"devin": "watch"}
    monkeypatch.setattr(f"{_SUPPLY_CHAIN}._resolve_local_supply_chain_harness", lambda: posture_harness or "guard-cli")
    _attribute(monkeypatch, posture_harness)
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
        package_shim=package_shim,
    )

    assert rc == (expected_rc if package_shim else 2)


def test_attribution_is_skipped_without_a_per_harness_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args: object) -> str:
        raise AssertionError("attribution is skipped without a per-harness setting")

    monkeypatch.setattr(f"{_POSTURE}.signed_package_harness", unexpected)
    config = load_guard_config(tmp_path / "guard-home")
    assert package_posture.package_posture_config(config, None, package_shim=True) == (config, None)
    assert package_posture.package_posture_config(None, None, package_shim=True) == (None, None)


def test_a_command_outside_the_package_shim_is_never_attributed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(*_args: object) -> str:
        raise AssertionError("only the package shim takes a harness posture")

    monkeypatch.setattr(f"{_POSTURE}.signed_package_harness", unexpected)
    guard_home = tmp_path / "guard-home"
    _set_watch(guard_home)
    config = load_guard_config(guard_home)

    view, provider = package_posture.package_posture_config(config, lambda: config, package_shim=False)

    assert view is config
    assert provider is not None and provider() is config


def test_refreshed_config_keeps_the_watch_harness_view(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_home = tmp_path / "guard-home"
    _set_watch(guard_home)
    config = load_guard_config(guard_home)
    assert config.mode != "observe"
    _attribute(monkeypatch, "devin")

    view, provider = package_posture.package_posture_config(
        config, lambda: load_guard_config(guard_home), package_shim=True
    )

    assert view is not None and view.mode == "observe"
    assert provider is not None and provider().mode == "observe"


def test_watch_set_during_the_wait_is_honored_once_and_signed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    config = load_guard_config(guard_home)
    checks: list[str] = []
    monkeypatch.setattr(f"{_POSTURE}.signed_package_harness", lambda: checks.append("walk") or "devin")

    view, provider = package_posture.package_posture_config(
        config, lambda: load_guard_config(guard_home), package_shim=True
    )
    assert view is config
    assert checks == []
    _set_watch(guard_home)

    assert provider is not None and provider().mode == "observe"
    assert provider().mode == "observe"
    assert checks == ["walk"]


def test_a_signed_harness_without_its_own_setting_keeps_the_global_posture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    _set_watch(guard_home)
    config = load_guard_config(guard_home)
    _attribute(monkeypatch, "claude-code")

    view, _provider = package_posture.package_posture_config(config, None, package_shim=True)

    assert view is config
