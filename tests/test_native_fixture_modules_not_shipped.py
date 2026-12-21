"""Retired native parity helpers stay outside the installed Guard package."""

from importlib.util import find_spec

import pytest


@pytest.mark.parametrize(
    "module",
    [
        "codex_plugin_scanner.guard.review_correlation",
        "codex_plugin_scanner.guard.runtime.skill_protection",
        "codex_plugin_scanner.guard.native_secret_execution",
    ],
)
def test_retired_native_fixture_module_is_not_importable(module: str) -> None:
    assert find_spec(module) is None
