"""Regression test: busy authority migration serves verified snapshot instead of tampered view."""

from __future__ import annotations

import threading
from pathlib import Path
from unittest.mock import patch

from codex_plugin_scanner.guard.extension_control_host import (
    ExtensionControlHost,
    installed_authority_migration_turn,
)
from codex_plugin_scanner.guard.runtime.extension_control_authority import AuthorityHealth
from codex_plugin_scanner.guard.store import GuardStore


def test_extension_control_host_serves_verified_authority_while_migration_turn_is_busy(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    guard_home.mkdir(parents=True, exist_ok=True)
    store = GuardStore(guard_home)
    with patch(
        "codex_plugin_scanner.guard.catalog_delivery.preparation_authority.load_installed_bundle",
        return_value=None,
    ):
        # First host initializes and commits the verified protected authority snapshot.
        initial = ExtensionControlHost(store)
        assert initial.runtime.current().health is AuthorityHealth.PROTECTED

        ready = threading.Event()
        release = threading.Event()

        def hold_turn() -> None:
            with installed_authority_migration_turn(guard_home, wait_seconds=2.0) as held:
                assert held is True
                ready.set()
                release.wait(timeout=5.0)

        holder = threading.Thread(target=hold_turn, daemon=True)
        holder.start()
        assert ready.wait(timeout=2.0)
        try:
            second = ExtensionControlHost(store)
            assert second._installed_authority_pending is True
            assert second._on_core_registry is False
            assert second.runtime.current().health is AuthorityHealth.PROTECTED
        finally:
            release.set()
            holder.join(timeout=2.0)
