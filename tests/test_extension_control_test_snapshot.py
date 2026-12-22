"""The Test Lab reports the protection state its decision was made under."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard.extension_controls import extension_control_test_api as test_api
from codex_plugin_scanner.guard.runtime.command_extensions import CommandSafetyExtensionRegistry
from codex_plugin_scanner.guard.runtime.extension_control_runtime import ExtensionControlRuntime


def _snapshot(revision: int, health: str, digest: str) -> SimpleNamespace:
    return SimpleNamespace(revision=revision, health=SimpleNamespace(value=health), catalog_digest=digest)


def test_a_settings_change_during_evaluation_is_not_reported_as_the_evaluated_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    evaluated = _snapshot(7, "healthy", "a" * 64)
    changed = _snapshot(8, "degraded", "b" * 64)
    state = {"current": evaluated}
    seen: list[object] = []

    def evaluate(_command: str, **kwargs: object) -> SimpleNamespace:
        seen.append(kwargs["extension_control_snapshot"])
        state["current"] = changed
        return SimpleNamespace(matches=(), matched=False, minimum_action="allow")

    monkeypatch.setattr(test_api, "evaluate_command_native", evaluate)
    result = test_api.evaluate_extension_control_test(
        registry=cast(CommandSafetyExtensionRegistry, SimpleNamespace()),
        runtime=cast(ExtensionControlRuntime, SimpleNamespace(current=lambda: state["current"])),
        payload={"command": "printf ok"},
        guard_home=tmp_path,
    )

    assert seen == [evaluated]
    assert result["decision"] == "allowed"
    assert (result["revision"], result["authority_health"], result["catalog_digest"]) == (7, "healthy", "a" * 64)
