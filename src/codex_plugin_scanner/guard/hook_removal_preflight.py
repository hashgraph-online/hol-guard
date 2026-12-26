"""Use the fresh native scan to select a terminal report or adapter work."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import TYPE_CHECKING

from . import hook_removal
from .hook_removal_sweep import SweepUnavailableError, removal_preflight, supports_removal_preflight

if TYPE_CHECKING:
    from .harness_context import HarnessContext
    from .store import GuardStore


def prepare_removal(context: HarnessContext, store: GuardStore, *, dry_run: bool, now: str) -> dict[str, object]:
    from .hook_removal_workflow import run_native_workflow

    harnesses, active = hook_removal._plan_inputs(store)
    start = None if dry_run else {"now": now, "source": store.guard_source}
    try:
        answer = removal_preflight(context, harnesses, active, dry_run=dry_run, start=start)
        report = answer.get("report")
        if set(answer) == {"report"} and isinstance(report, dict) and report.get("dry_run") is dry_run:
            statuses = ("nothing_to_remove", "planned" if dry_run else "partial")
            if report.get("status") in statuses and isinstance(report.get("harnesses"), list):
                return report
        if start is None:
            raise SweepUnavailableError("native hook removal preview malformed")
        plans = _decode_start(answer, harnesses, start)
    except SweepUnavailableError:
        if not dry_run:
            unknown = hook_removal._unavailable_plans(harnesses, active)
            return unavailable_report(unknown)
        # Only a plan-only launcher needs the older preview. It omits scan
        # failures, so an empty legacy reply cannot certify a clean roster.
        preview = [] if supports_removal_preflight() else hook_removal._plan_hook_removal(context, harnesses, active)
        if not preview:
            preview = hook_removal._unavailable_plans(harnesses, active)
        return {**hook_removal._OFFLINE["preview"], "harnesses": [plan.to_dict() for plan in preview]}

    return run_native_workflow(context, plans, answer)


def _decode_start(
    answer: dict[str, object], harnesses: tuple[str, ...], start: dict[str, str]
) -> list[hook_removal.HarnessPlan]:
    """Accept only a fresh ledger without prior results or transport fields."""
    workflow = answer.get("workflow")
    receipt = answer.get("receipt_id")
    if (
        set(answer) != {"workflow", "receipt_id"}
        or not isinstance(receipt, str)
        or not re.fullmatch(r"[0-9a-f]{32}", receipt)
        or not isinstance(workflow, dict)
        or set(workflow) != {"targets", "now", "source", "stamp"}
        or any(workflow.get(key) != value for key, value in start.items())
        or not isinstance(workflow["stamp"], str)
        or not isinstance(workflow["targets"], list)
        or not workflow["targets"]
    ):
        raise SweepUnavailableError("native hook removal start malformed")
    plans: list[hook_removal.HarnessPlan] = []
    seen: set[str] = set()
    for row in workflow["targets"]:
        if not isinstance(row, dict) or set(row) != {"harness", "reasons", "hook_count"}:
            raise SweepUnavailableError("native hook removal target malformed")
        plan = hook_removal._decode_plan(row, harnesses, target=True)
        if plan.harness in seen or not plan.reasons or "hook_scan_unavailable" in plan.reasons:
            raise SweepUnavailableError("native hook removal scope malformed")
        seen.add(plan.harness)
        plans.append(plan)
    return plans


def unavailable_report(plans: list[hook_removal.HarnessPlan], failure: str = "scan") -> dict[str, object]:
    """Attach only observed target fields to the Rust controller's offline reply."""
    contract = hook_removal._OFFLINE
    template = contract["failures"][failure]
    return {
        **deepcopy(contract["partial"]),
        "harnesses": [{"harness": plan.harness, "reasons": list(plan.reasons), **template["row"]} for plan in plans],
        "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
        **deepcopy(template["report"]),
    }
