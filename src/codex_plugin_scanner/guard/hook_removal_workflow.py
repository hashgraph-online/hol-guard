"""Transport native hook-removal steps without replaying an unanswered write."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING
from uuid import uuid4

from .hook_removal import _error_text, _native_target_facts
from .hook_removal_preflight import unavailable_report
from .hook_removal_sweep import (
    SweepUnavailableError,
    encode_removal_controller,
    recover_removal_controller,
    removal_controller_request,
    retire_removal_workflow,
    run_removal_controller,
    supports_removal_controller,
)
from .native_failure import failure_from_answer
from .native_harness_client import wire_context

if TYPE_CHECKING:
    from .harness_context import HarnessContext
    from .hook_removal import HarnessPlan
    from .store import GuardStore


def _run_controller(
    context: HarnessContext, plans: list[HarnessPlan], workflow: dict[str, object], receipt_id: str
) -> dict[str, object]:
    from .native_context import _resolve_digest_home

    try:
        controller = removal_controller_request(context, workflow, receipt_id)
        request = encode_removal_controller(
            controller,
            {
                "resident_home": str(_resolve_digest_home(None).absolute()),
                "context": {
                    **wire_context(context),
                    **{key: controller[key] for key in ("home", "guard_home", "workspace")},
                },
                "facts": {plan.harness: _native_target_facts(context, plan.harness) for plan in plans},
            },
        )
    except (OSError, RuntimeError, ValueError, TypeError):
        return unavailable_report(plans, detail="native hook removal request could not be prepared")
    if request is None:
        return unavailable_report(plans, detail="native hook removal request exceeds the size limit")

    try:
        answer = run_removal_controller(request, target_count=len(plans))
        report = _controller_report(answer)
    except (OSError, RuntimeError, ValueError):
        # A controller can have committed multiple targets before its answer
        # was lost. Read receipts only, even when the runtime cannot answer.
        try:
            recovered = _controller_report(recover_removal_controller(controller))
            if recovered["status"] == "partial":
                return recovered
        except (OSError, RuntimeError, ValueError):
            pass
        backup_dir = context.guard_home.absolute() / "backups" / f"hook-removal-{workflow['stamp']}"
        return unavailable_report(
            plans,
            detail="native hook removal result could not be confirmed; backup copies may exist in the backup directory",
            unconfirmed_backup_dir=str(backup_dir),
        )
    completed = answer.get("completed_workflow")
    if isinstance(completed, dict):
        with suppress(OSError, RuntimeError, ValueError):
            retire_removal_workflow(context, completed, receipt_id)
    return report


def _controller_report(answer: dict[str, object]) -> dict[str, object]:
    report = answer.get("report")
    if not isinstance(report, dict):
        raise SweepUnavailableError("native removal controller report malformed")
    return _display_report(report)


def run_native_workflow(
    context: HarnessContext, store: GuardStore, plans: list[HarnessPlan], *, stamp: str, now: str
) -> dict[str, object]:
    rows = [{"harness": plan.harness, "hook_count": plan.hook_count, "reasons": plan.reasons} for plan in plans]
    workflow: dict[str, object] = {"targets": rows, "stamp": stamp, "now": now, "source": store.guard_source}
    if not supports_removal_controller():
        return unavailable_report(plans, detail="native hook removal controller unavailable; update Guard and retry")
    return _run_controller(context, plans, workflow, uuid4().hex)


def _display_report(report: dict[str, object]) -> dict[str, object]:
    results = report.get("harnesses")
    if report.get("status") not in ("removed", "partial") or not isinstance(results, list):
        raise SweepUnavailableError("native hook removal report malformed")
    report["harnesses"] = _display_results(results)
    return report


def _display_results(value: object) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("harness"), str):
            continue
        row = dict(item)
        if "adapter_failure" in row:
            row["adapter_error"] = _error_text(failure_from_answer({"failure": row.pop("adapter_failure")}))
        results.append(row)
    return results
