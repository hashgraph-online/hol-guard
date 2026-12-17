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
        if not dry_run:
            unknown = hook_removal._unavailable_plans(harnesses, active)
            return unknown, unavailable_report(unknown)
        # Only a plan-only launcher needs the older preview. It omits scan
        # failures, so an empty legacy reply cannot certify a clean roster.
        preview = [] if supports_removal_preflight() else hook_removal._plan_hook_removal(context, harnesses, active)
        if not preview:
            preview = hook_removal._unavailable_plans(harnesses, active)
        return preview, {
            "dry_run": True,
            "status": "planned" if preview else "nothing_to_remove",
            "harnesses": [plan.to_dict() for plan in preview],
            "reinstall_command": hook_removal.REINSTALL_COMMAND,
            "removed_hook_count": 0,
        }


def unavailable_report(
    plans: list[hook_removal.HarnessPlan],
    *,
    detail: str = "native hook removal plan unavailable",
    unconfirmed_backup_dir: str | None = None,
) -> dict[str, object]:
    return {
        "dry_run": False,
        "reinstall_command": hook_removal.REINSTALL_COMMAND,
        "status": "partial",
        "harnesses": [
            {
                "harness": plan.harness,
                "reasons": list(plan.reasons),
                "adapter_uninstall": "error" if unconfirmed_backup_dir is not None else "skipped",
                "backup_error": detail,
            }
            for plan in plans
        ],
        "removed_hook_count": 0,
        "backup_dir": unconfirmed_backup_dir,
        **({"outcome_unconfirmed": True} if unconfirmed_backup_dir is not None else {}),
        "backups": [],
        "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
        "affected_harness_count": 0,
    }
