"""Daemon-side logic for the dashboard "Repair Guard" and "Remove from all apps" actions.

Both mirror their CLI twins (`hol-guard repair`, `hol-guard hooks remove`) and
verify step-up proof on the server; a client-side modal alone never authorizes
anything. The HTTP layer only routes: it calls these functions and maps
``ApprovalGateError`` to its normal error response.

Gating:

* repair follows ``doctor.repair``: proof when the approval gate is enabled,
  advisory otherwise, and ``dry_run`` is exempt.
* hook removal always needs proof for a real run. It is stricter than the CLI
  on purpose: the CLI can fall back to a typed phrase on an interactive
  terminal, but a daemon request has no terminal, so with no gate configured
  the request is refused rather than trusted.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from .approval_gate import (
    ApprovalGateError,
    ApprovalGateInput,
    input_from_mapping,
    public_config,
    require_high_risk,
)
from .harness_context import HarnessContext
from .hook_removal import removal_post_state, remove_all_guard_hooks
from .hook_removal_sweep import _OFFLINE, removal_control
from .repair_engine import run_repair

if TYPE_CHECKING:
    from .store import GuardStore

_REMOVAL_GATE = _OFFLINE["cli"]["gate"]
REMOVE_CONFIRMATION: str = _REMOVAL_GATE["confirmation"]
REPAIR_ACTION = "doctor.repair"
REMOVE_ACTION: str = _REMOVAL_GATE["action"]


class RemovalConfirmationError(ValueError):
    """The request did not carry the explicit removal confirmation."""


def _authority_home(guard_home: Path, action: str) -> Path:
    from .cli.commands_lifecycle_gate import LifecycleGateRequirement, lifecycle_authority_home

    subject = _REMOVAL_GATE["subject"] if action == REMOVE_ACTION else "all"
    return lifecycle_authority_home(guard_home, requirement=LifecycleGateRequirement(action, subject))


def _gate_input(payload: Mapping[str, object]) -> ApprovalGateInput:
    gate_input = input_from_mapping(dict(payload)) or ApprovalGateInput()
    # A cooldown would let an earlier, unrelated proof authorize this action.
    return replace(gate_input, use_cooldown=False)


def _require_proof(guard_home: Path, payload: Mapping[str, object], *, action: str) -> bool:
    """Verify step-up proof for ``action``; return whether a gate was enforced."""

    required = action == REMOVE_ACTION
    authority_home = _authority_home(guard_home, action)
    gate = public_config(authority_home)
    if not gate.enabled:
        if required:
            raise ApprovalGateError(
                "approval_gate_configuration_required",
                _REMOVAL_GATE["gate_required"],
                status=423,
            )
        return False
    gate_input = _gate_input(payload)
    if gate.totp_enabled and not (gate_input.totp_code or "").strip():
        raise ApprovalGateError("approval_gate_totp_required", "TOTP code is required.")
    if required:
        gate_input = replace(gate_input, require_fresh_totp=True)
    grant = require_high_risk(
        authority_home,
        purpose="protection_lifecycle",
        approval_gate_input=gate_input,
        action=action,
        scope=_REMOVAL_GATE["scope"] if required else "local-protection",
        subject=_REMOVAL_GATE["subject"] if required else "all",
    )
    if required and grant is None:
        # Earlier residents return no grant if the gate was disabled in flight.
        raise ApprovalGateError("approval_gate_configuration_required", _REMOVAL_GATE["gate_required"], status=423)
    return True


def _context(guard_home: Path, home_dir: Path | None, workspace_dir: Path | None) -> HarnessContext:
    return HarnessContext(
        home_dir=home_dir if home_dir is not None else Path.home().resolve(),
        workspace_dir=workspace_dir,
        guard_home=guard_home,
    )


def repair_request(
    store: GuardStore,
    payload: Mapping[str, object],
    *,
    home_dir: Path | None = None,
    workspace_dir: Path | None = None,
) -> dict[str, object]:
    """Run the full repair from the daemon. The daemon never restarts itself."""

    dry_run = payload.get("dry_run") is True
    guard_home = store.guard_home
    if not dry_run:
        _require_proof(guard_home, payload, action=REPAIR_ACTION)
    return run_repair(
        guard_home=guard_home,
        context=_context(guard_home, home_dir, workspace_dir),
        store=store,
        dry_run=dry_run,
        include_daemon=False,
    )


def removal_request(
    store: GuardStore,
    payload: Mapping[str, object],
    *,
    home_dir: Path | None = None,
    workspace_dir: Path | None = None,
) -> dict[str, object]:
    """List (``dry_run``) or perform removal of every Guard hook from every app.

    The daemon passes the workspace it was started for so workspace-scoped
    hook files are swept exactly as ``hol-guard hooks remove`` run there would.
    """

    guard_home = store.guard_home
    context = _context(guard_home, home_dir, workspace_dir)
    dry_run = payload.get("dry_run") is True
    confirm = payload.get("confirm")
    try:
        decision = removal_control(
            surface="dashboard",
            dry_run=dry_run,
            confirm=confirm if isinstance(confirm, str) and not dry_run else None,
        )
    except (OSError, RuntimeError, ValueError):
        decision = {}
    confirmed = isinstance(confirm, str) and confirm == REMOVE_CONFIRMATION
    expected = _OFFLINE["cli"]["dashboard"][int(dry_run)][int(confirmed)]
    if decision != expected:
        raise ApprovalGateError("hook_removal_unavailable", "Guard could not verify the removal request.", status=503)
    if decision == {"action": "preview"}:
        return remove_all_guard_hooks(context=context, store=store, dry_run=True)
    if decision == {"action": "confirmation_required"}:
        raise RemovalConfirmationError(REMOVE_CONFIRMATION)
    if decision != {"action": "require_proof"}:
        raise ApprovalGateError("hook_removal_unavailable", "Guard could not verify the removal request.", status=503)
    _require_proof(guard_home, payload, action=REMOVE_ACTION)
    report = remove_all_guard_hooks(context=context, store=store, dry_run=False)
    report["post_state"] = removal_post_state(context, store)
    return report


__all__ = [
    "REMOVE_CONFIRMATION",
    "RemovalConfirmationError",
    "removal_request",
    "repair_request",
]
