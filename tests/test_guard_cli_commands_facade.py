from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from codex_plugin_scanner.guard.cli import commands as guard_commands_module
from tests.guard_cli_facade_isolation import _support_overrides


def test_commands_facade_exports_legacy_symbols() -> None:
    for name in (
        "add_guard_parser",
        "add_guard_root_parser",
        "run_guard_command",
        "_build_guard_device_connect_payload",
        "_finalize_guard_connect_payload",
        "_headless_approval_resolver",
        "_resolve_guard_workspace",
        "_runtime_detector_perf_payload",
    ):
        assert getattr(guard_commands_module, name) is not None


def test_guard_package_lazily_resolves_legacy_command_export_in_fresh_process() -> None:
    repository_root = Path(__file__).resolve().parents[1]
    probe = """
import importlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "src"))
guard = importlib.import_module("codex_plugin_scanner.guard")
assert "codex_plugin_scanner.guard.cli.commands" not in sys.modules
assert guard.__all__ == ["run_guard_command"]
assert "run_guard_command" in dir(guard)
from codex_plugin_scanner.guard import run_guard_command
from codex_plugin_scanner.guard.cli.commands import run_guard_command as cli_run_guard_command
assert run_guard_command is cli_run_guard_command
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(repository_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_commands_facade_wrapped_helpers_report_facade_module() -> None:
    assert guard_commands_module.add_guard_parser.__module__ == guard_commands_module.__name__
    assert guard_commands_module.run_guard_command.__module__ == guard_commands_module.__name__
    assert guard_commands_module._finalize_guard_connect_payload.__module__ == guard_commands_module.__name__
    assert guard_commands_module._headless_approval_resolver.__module__ == guard_commands_module.__name__


def test_commands_facade_restores_overrides_captured_by_modules_imported_inside_window(monkeypatch) -> None:
    import sys
    from types import ModuleType

    from codex_plugin_scanner.guard.cli import _commands_shared as shared_commands
    from codex_plugin_scanner.guard.cli import commands_support as support_module

    real_queue = support_module.queue_blocked_approvals

    def replacement(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("override leaked past the scoped call")

    monkeypatch.setattr(guard_commands_module, "queue_blocked_approvals", replacement)

    probe_name = f"{guard_commands_module.__package__}.commands_hook_probe_leak"
    probe = ModuleType(probe_name)
    monkeypatch.setitem(sys.modules, probe_name, probe)

    with _support_overrides():
        probe.queue_blocked_approvals = shared_commands.queue_blocked_approvals
        assert probe.queue_blocked_approvals is replacement

    assert probe.queue_blocked_approvals is real_queue


def test_clean_process_dispatch_does_not_rebind_command_modules() -> None:
    repository_root = Path(__file__).resolve().parents[1]
    probe = """
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "src"))
from codex_plugin_scanner.guard.cli import commands, commands_support

def unexpected(*_args, **_kwargs):
    raise AssertionError("dispatch rebuilt the command module exports")

args = argparse.Namespace()
commands_support._build_export_map = unexpected
commands_support._sync_namespace = unexpected
commands_support.run_guard_command = lambda actual, **_kwargs: 47 if actual is args else 48
assert commands.run_guard_command(args) == 47
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(repository_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_lazy_synced_helper_scopes_test_overrides(monkeypatch) -> None:
    from codex_plugin_scanner.guard.cli import commands_support as support
    from codex_plugin_scanner.guard.cli import commands_support_runtime_resolution as owner

    marker = object()
    original = owner.schedule_guard_daemon_ensure

    def probe():
        return owner.schedule_guard_daemon_ensure

    monkeypatch.setattr(owner, "_run_hermes_mcp_proxy", probe)
    monkeypatch.setattr(support, "_run_hermes_mcp_proxy", probe)
    monkeypatch.setattr(guard_commands_module, "schedule_guard_daemon_ensure", marker)

    assert guard_commands_module._run_hermes_mcp_proxy() is marker
    assert owner.schedule_guard_daemon_ensure is original
