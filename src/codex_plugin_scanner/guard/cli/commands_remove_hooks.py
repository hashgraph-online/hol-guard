"""``hol-guard hooks remove``: strip every Guard hook from every known harness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from ..approval_gate import ApprovalGateError, public_config, validate_grant
from ..hook_removal import confirm_hook_removal, format_removal_summary, remove_all_guard_hooks
from ..hook_removal_sweep import _OFFLINE, removal_control
from ..native_resident_wire import _matches_variant
from .approval_gate_prompt import print_approval_gate_error
from .commands_lifecycle_gate import LifecycleGateRequirement, lifecycle_authority_home

if TYPE_CHECKING:
    from ..config import GuardConfig
    from ..harness_context import HarnessContext
    from ..store import GuardStore


def removal_gate_enabled(authority_home: Path) -> bool:
    return bool(public_config(authority_home).enabled)


_CLI = _OFFLINE["cli"]
_GATE = _CLI["gate"]


def run_hook_removal(
    args: argparse.Namespace,
    *,
    guard_home: Path,
    context: HarnessContext,
    store: GuardStore,
    output_stream: TextIO | None = None,
) -> int:
    """Revalidate the router's proof at the current authority before a write."""

    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False))
    if not dry_run:
        requirement = LifecycleGateRequirement(_GATE["action"], _GATE["subject"])
        try:
            authority_home = lifecycle_authority_home(guard_home, requirement=requirement)
            proof = _GATE["proof"][int(removal_gate_enabled(authority_home))]
            if proof == "terminal":
                confirm_hook_removal(context, store)
            elif proof == "validate_grant":
                lifecycle = getattr(args, "_lifecycle_gate_context", None)
                validate_grant(
                    authority_home,
                    getattr(lifecycle, "grant", None),
                    purpose="protection_lifecycle",
                    strict=True,
                    action=requirement.action,
                    scope=_GATE["scope"],
                    subject=requirement.subject,
                )
            else:
                raise ApprovalGateError("approval_gate_required", "Unknown removal proof requirement.")
        except ApprovalGateError as error:
            return print_approval_gate_error(error, as_json=as_json, output_stream=output_stream)
    report = remove_all_guard_hooks(context=context, store=store, dry_run=dry_run)
    stop_failure: str | None = None
    stop_requested = bool(getattr(args, "stop_daemon", False))
    try:
        disposition = removal_control(
            surface="cli", dry_run=dry_run, status=report.get("status"), stop_daemon=stop_requested
        )
    except (OSError, RuntimeError, ValueError):
        # Preserve the original report. Never repeat a write to recover its exit status.
        disposition = {}
    status = report.get("status")
    accepted = _CLI["accepted"][int(dry_run)][int(stop_requested)]
    expected = accepted.get(status) if isinstance(status, str) else None
    success = expected is not None and _matches_variant(disposition, expected)
    if success and disposition["stop_daemon"]:
        from ..daemon_stop import DaemonStopUnconfirmedError, stop_guard_daemon

        try:
            report["daemon"] = stop_guard_daemon(guard_home)
        except DaemonStopUnconfirmedError as error:
            report["daemon"] = error.as_payload()
            stop_failure = str(error)
    if as_json:
        print(json.dumps(report, sort_keys=True), file=output_stream or sys.stdout)
    else:
        print(format_removal_summary(report), file=output_stream or sys.stdout)
        if isinstance(report.get("daemon"), dict):
            print(stop_failure or "Guard daemon stopped.", file=output_stream or sys.stdout)
    return int(not success or stop_failure is not None)


def _run_guard_hooks_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    del workspace, config, input_text
    if guard_home is None or context is None or store is None:
        raise RuntimeError("Guard home, context, and store are required")
    if getattr(args, "hooks_command", None) != _CLI["parser"]["command"]:
        print("Unknown hooks command.", file=sys.stderr)
        return 2
    return run_hook_removal(args, guard_home=guard_home, context=context, store=store, output_stream=output_stream)


__all__ = ["_run_guard_hooks_command", "run_hook_removal"]
