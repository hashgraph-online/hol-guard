"""Isolate runner loader paths from CLI hook tests."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _isolate_hook_cli_loader_search_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the runner's loader search paths out of `hol-guard hook` reviews.

    The hook CLI stamps the caller's environment like a bridge does. CI's Python
    exports LD_LIBRARY_PATH, which the native review rightly treats as a loader
    override, so hook tests would answer for the runner rather than the fixture.
    Child processes still inherit the variable.
    """
    from codex_plugin_scanner.guard import hook_execution_environment
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as hook_authority

    # Preserve values explicitly supplied by a test of the native sender.
    runner_paths = {
        key: os.environ[key] for key in hook_execution_environment.LIBRARY_SEARCH_PATH_NAMES if key in os.environ
    }

    def inherited(name: str) -> bool:
        return name in runner_paths and os.environ.get(name) == runner_paths[name]

    collect = hook_authority.unverified_environment
    capture = hook_execution_environment.cli_hook_environment_inputs

    def remove_runner_loader_names(stamped: dict[str, object]) -> None:
        names = stamped.get("environment_names")
        if isinstance(names, list):
            stamped["environment_names"] = [name for name in names if not inherited(name)]

    def collect_without_runner_loader_paths() -> dict[str, object]:
        stamped = collect()
        remove_runner_loader_names(stamped)
        return {**stamped, "library_search_paths": {}}

    def capture_without_runner_loader_paths() -> tuple[dict[str, str], dict[str, object]] | None:
        captured = capture()
        if captured is None:
            return None
        inputs, identity = captured
        remove_runner_loader_names(identity)
        return {name: value for name, value in inputs.items() if not inherited(name)}, identity

    monkeypatch.setattr(hook_authority, "unverified_environment", collect_without_runner_loader_paths)
    monkeypatch.setattr(hook_execution_environment, "cli_hook_environment_inputs", capture_without_runner_loader_paths)
