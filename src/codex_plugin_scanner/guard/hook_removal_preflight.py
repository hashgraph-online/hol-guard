"""Use the fresh native scan to select a terminal report or adapter work."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import hook_removal
from .hook_removal_sweep import SweepUnavailableError, removal_preflight, supports_removal_preflight

if TYPE_CHECKING:
    from .harness_context import HarnessContext
    from .store import GuardStore


def prepare_removal(
    context: HarnessContext, store: GuardStore, *, dry_run: bool
) -> tuple[list[hook_removal.HarnessPlan], dict[str, object] | None]:
    if not supports_removal_preflight():
        plans = hook_removal.plan_hook_removal(context, store)
        return plans, _legacy_terminal_report(plans, dry_run=dry_run)

    harnesses, active = hook_removal._plan_inputs(store)
    try:
        answer = removal_preflight(context, harnesses, active, dry_run=dry_run)
        report = answer.get("report")
        if set(answer) == {"report"} and isinstance(report, dict) and report.get("dry_run") is dry_run:
            statuses = ("nothing_to_remove", "planned" if dry_run else "partial")
            if report.get("status") in statuses and isinstance(report.get("harnesses"), list):
                return [], report
        rows = answer.get("plans")
        if not dry_run and set(answer) == {"plans"} and isinstance(rows, list):
            plans = [hook_removal._decode_plan(row, harnesses) for row in rows]
            if (
                plans
                and len({plan.harness for plan in plans}) == len(plans)
                and all(plan.reasons and "hook_scan_unavailable" not in plan.reasons for plan in plans)
            ):
                return plans, None
        raise SweepUnavailableError("native hook removal preflight malformed")
    except SweepUnavailableError:
        unknown = hook_removal._unavailable_plans(harnesses, active)
        return unknown, _legacy_terminal_report(unknown, dry_run=dry_run)


def _legacy_terminal_report(plans: list[hook_removal.HarnessPlan], *, dry_run: bool) -> dict[str, object] | None:
    base: dict[str, object] = {
        "dry_run": dry_run,
        "harnesses": [plan.to_dict() for plan in plans],
        "reinstall_command": hook_removal.REINSTALL_COMMAND,
    }
    if dry_run:
        return {**base, "status": "planned" if plans else "nothing_to_remove", "removed_hook_count": 0}
    if not plans:
        return {**base, "status": "nothing_to_remove", "removed_hook_count": 0, "backup_dir": None}
    if any("hook_scan_unavailable" in plan.reasons for plan in plans):
        return unavailable_report(plans)
    return None


def unavailable_report(plans: list[hook_removal.HarnessPlan]) -> dict[str, object]:
    return {
        "dry_run": False,
        "reinstall_command": hook_removal.REINSTALL_COMMAND,
        "status": "partial",
        "harnesses": [
            {
                "harness": plan.harness,
                "reasons": list(plan.reasons),
                "adapter_uninstall": "skipped",
                "backup_error": "native hook removal plan unavailable",
            }
            for plan in plans
        ],
        "removed_hook_count": 0,
        "backup_dir": None,
        "backups": [],
        "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
        "affected_harness_count": 0,
    }
