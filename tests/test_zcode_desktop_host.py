"""ZCode Desktop runs Guard's hooks without a `zcode` command on PATH."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_harness_ops as harness_ops
from tests import harness_ops_support as harness_support
from tests.zcode_test_support import write_cli_config, zcode_context

# Every variable the adapter reads as a sign that ZCode is running.
_ZCODE_SIGNAL_ENV = (
    "__CFBundleIdentifier",
    "ZCODE_HOME",
    "ZCODE_BASE_URL",
    "ZCODE_APP_VERSION",
    "ZCODE_ENV",
    "ZCODE_RUNTIME_ENV",
    "ZCODE_PROCESS_LABEL",
    "ZCODE_RG_BINARY",
    "ZAI_OAUTH_ORIGIN",
    "ZAI_OAUTH_CLIENT_ID",
)


def _without_zcode_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    for name in _ZCODE_SIGNAL_ENV:
        monkeypatch.delenv(name, raising=False)


def _installed_context(tmp_path: Path, *, desktop: bool):
    context = zcode_context(tmp_path)
    write_cli_config(context.home_dir, {})
    if desktop:
        desktop_state = context.home_dir / ".zcode" / "v2" / "config.json"
        desktop_state.parent.mkdir(parents=True, exist_ok=True)
        desktop_state.write_text(json.dumps({"provider": {}}), encoding="utf-8")
    harness_support.install("zcode", context)
    return context


def test_zcode_desktop_without_the_cli_keeps_guard_hooks_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_zcode_command(monkeypatch, tmp_path)
    context = _installed_context(tmp_path, desktop=True)

    payload = harness_ops.diagnostics("zcode", context)

    assert payload["command_available"] is True
    assert payload["setup_status"] == "active"
    assert not any("leftover Guard configuration" in str(warning) for warning in payload["warnings"])


def test_zcode_hooks_without_desktop_or_cli_still_report_the_tool_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_zcode_command(monkeypatch, tmp_path)
    context = _installed_context(tmp_path, desktop=False)

    payload = harness_ops.diagnostics("zcode", context)

    assert payload["command_available"] is False
    assert payload["setup_status"] == "not_found"
    assert any("leftover Guard configuration" in str(warning) for warning in payload["warnings"])
