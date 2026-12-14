"""Desktop's post-update ``install`` rebind must not need approval for installs that are already active."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.guard.approval_gate import ApprovalGateError
from codex_plugin_scanner.guard.cli import commands_router, install_rebind
from codex_plugin_scanner.guard.cli.commands_parser import add_guard_root_parser
from codex_plugin_scanner.guard.cli.commands_router import run_guard_command
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.runtime_artifact_reconciliation import RuntimeArtifactReconciliation


class _Store:
    def __init__(self, installs: list[dict[str, object]]) -> None:
        self.installs = installs

    def list_managed_installs(self) -> list[dict[str, object]]:
        return list(self.installs)


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    add_guard_root_parser(parser)
    return parser.parse_args(argv)


def _wire(
    monkeypatch: pytest.MonkeyPatch,
    installs: list[dict[str, object]],
    *,
    failed: tuple[str, ...] = (),
    repaired: tuple[str, ...] = (),
    errors: tuple[str, ...] = (),
) -> list[str]:
    calls: list[str] = []
    store = _Store(installs)

    def reconcile(_store: object, *, home_dir: Path | None = None) -> RuntimeArtifactReconciliation:
        calls.append("reconcile")
        return RuntimeArtifactReconciliation(
            refreshed_launchers=(),
            repaired_harnesses=repaired,
            repaired_package_managers=("npm",),
            failed_harnesses=failed,
            errors=errors,
        )

    monkeypatch.setattr(install_rebind, "GuardStore", lambda _home, **_kwargs: store)
    monkeypatch.setattr(
        install_rebind,
        "_resolve_targets",
        lambda _command, requested, _all, _context, _store: list(requested),
    )
    monkeypatch.setattr(install_rebind, "reconcile_runtime_artifacts", reconcile)
    monkeypatch.setattr(install_rebind, "managed_install_payload", lambda row: {**row, "summarized": True})
    return calls


def _context(tmp_path: Path) -> HarnessContext:
    return HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / ".hol-guard")


def test_active_installs_are_rebound_without_the_gate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _wire(
        monkeypatch,
        [{"harness": "codex", "active": True}, {"harness": "claude-code", "active": True}],
        repaired=("codex",),
    )
    output = io.StringIO()

    exit_code = install_rebind.rebind_active_installs(
        _parse(["install", "codex", "claude-code", "--json"]),
        context=_context(tmp_path),
        output_stream=output,
    )

    assert exit_code == 0
    assert calls == ["reconcile"]
    payload = cast(dict[str, object], json.loads(output.getvalue()))
    assert payload["status"] == "current"
    assert payload["rebound"] == ["codex"]
    assert payload["repaired_package_managers"] == ["npm"]
    assert "managed_install" not in payload


def test_single_target_reply_keeps_the_install_shape_and_redacts_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    workspace = str(Path.home() / "private-checkout")
    _wire(monkeypatch, [{"harness": "codex", "active": True, "workspace": workspace}])
    output = io.StringIO()

    exit_code = install_rebind.rebind_active_installs(
        _parse(["install", "codex", "--json"]),
        context=_context(tmp_path),
        output_stream=output,
    )

    assert exit_code == 0
    payload = cast(dict[str, object], json.loads(output.getvalue()))
    managed = cast(dict[str, object], payload["managed_install"])
    assert managed["harness"] == "codex"
    assert managed["summarized"] is True
    assert payload["auto_detected"] is False
    assert workspace not in output.getvalue()


@pytest.mark.parametrize(
    "error",
    [RuntimeError("native list_managed_installs returned no answer"), TimeoutError("schema lock busy")],
)
def test_an_unavailable_store_falls_through_to_the_gated_install(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
) -> None:
    # The gated path restores a missing native runtime; the rebind must not stop first.
    def unavailable(_home: object, **_kwargs: object) -> object:
        raise error

    monkeypatch.setattr(install_rebind, "GuardStore", unavailable)

    exit_code = install_rebind.rebind_active_installs(
        _parse(["install", "codex", "--json"]),
        context=_context(tmp_path),
        output_stream=io.StringIO(),
    )

    assert exit_code is None


def test_a_reconcile_error_on_another_artifact_keeps_the_gate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # Desktop prunes old Cores after a success, so a package shim or launcher the
    # pass could not move onto this Core must keep the gated path.
    _wire(monkeypatch, [{"harness": "codex", "active": True}], errors=("package:repair_failed",))

    exit_code = install_rebind.rebind_active_installs(
        _parse(["install", "codex", "--json"]),
        context=_context(tmp_path),
        output_stream=io.StringIO(),
    )

    assert exit_code is None


@pytest.mark.parametrize(
    ("argv", "installs", "failed"),
    [
        (["install", "codex", "--json"], [{"harness": "codex", "active": True}], ("codex",)),
        (["install", "codex", "--json"], [{"harness": "codex", "active": False}], ()),
        (["install", "codex", "cursor", "--json"], [{"harness": "codex", "active": True}], ()),
        (["install", "--all", "--json"], [{"harness": "codex", "active": True}], ()),
        (["install", "codex", "--dry-run", "--json"], [{"harness": "codex", "active": True}], ()),
        (["install", "codex", "--home", "/tmp/other-home"], [{"harness": "codex", "active": True}], ()),
        (["install", "codex", "--guard-home", "/tmp/other-guard"], [{"harness": "codex", "active": True}], ()),
        (["install", "codex", "--workspace", "/tmp/other-work"], [{"harness": "codex", "active": True}], ()),
    ],
)
def test_anything_new_or_still_failing_keeps_the_gate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    argv: list[str],
    installs: list[dict[str, object]],
    failed: tuple[str, ...],
) -> None:
    _wire(monkeypatch, installs, failed=failed)

    exit_code = install_rebind.rebind_active_installs(
        _parse(argv),
        context=_context(tmp_path),
        output_stream=io.StringIO(),
    )

    assert exit_code is None


def test_router_skips_the_gate_only_when_the_rebind_answered(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    gate_calls: list[str] = []

    def gate(_args: object, **_kwargs: object) -> None:
        gate_calls.append("gate")
        raise ApprovalGateError("approval_gate_interactive_required", "approve first")

    monkeypatch.setattr(commands_router, "enforce_lifecycle_gate", gate)
    args = ["install", "codex", "--guard-home", str(tmp_path), "--json"]

    monkeypatch.setattr(install_rebind, "rebind_active_installs", lambda *_a, **_k: 0)
    assert run_guard_command(_parse(args), output_stream=io.StringIO()) == 0
    assert gate_calls == []

    monkeypatch.setattr(install_rebind, "rebind_active_installs", lambda *_a, **_k: None)
    output = io.StringIO()
    assert run_guard_command(_parse(args), output_stream=output) == 4
    assert gate_calls == ["gate"]
    assert cast(dict[str, object], json.loads(output.getvalue()))["error"] == "approval_gate_interactive_required"
