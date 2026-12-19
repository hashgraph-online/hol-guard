"""Transport native hook-removal steps without replaying an unanswered write."""

from __future__ import annotations

import re
from contextlib import suppress
from pathlib import Path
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
        return unavailable_report(
            plans,
            detail="native hook removal request could not be prepared",
            reason="native_hook_removal_preparation_failed",
        )
    if request is None:
        return unavailable_report(
            plans,
            detail="native hook removal request exceeds the size limit",
            reason="native_hook_removal_request_too_large",
        )

    dispatched = False

    def on_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    try:
        answer = run_removal_controller(request, target_count=len(plans), on_dispatch=on_dispatch)
        report = _controller_report(answer)
    except (OSError, RuntimeError, ValueError):
        if not dispatched:
            return unavailable_report(
                plans,
                detail="native hook removal controller refused the request before launch",
                reason="native_hook_removal_not_dispatched",
            )
        return _recover_unconfirmed(controller, plans, stamp=workflow["stamp"])
    completed = answer.get("completed_workflow")
    if isinstance(completed, dict):
        with suppress(OSError, RuntimeError, ValueError):
            retire_removal_workflow(context, completed, receipt_id)
    return report


def _recover_unconfirmed(
    controller: dict[str, object],
    plans: list[HarnessPlan],
    *,
    stamp: object,
) -> dict[str, object]:
    # The controller may have committed changes. Never send the write again.
    report = unavailable_report(
        plans, detail="native hook removal result could not be confirmed", outcome_unconfirmed=True
    )
    try:
        recovered = _controller_report(recover_removal_controller(controller))
        if recovered["status"] == "partial":
            if recovered.get("outcome_unconfirmed") is True:
                return recovered
            report = recovered
    except (OSError, RuntimeError, ValueError):
        pass
    # Older runtimes return a raw receipt report. If recovery gave no reply,
    # the fallback can identify only the planned directory.
    confirmed_dir = _receipt_backup_dir(report)
    guard_home = controller.get("guard_home")
    possible_dir = None
    if (
        confirmed_dir is None
        and isinstance(guard_home, str)
        and Path(guard_home).is_absolute()
        and isinstance(stamp, str)
        and re.fullmatch(r"[0-9]{5,8}T[0-9]{6}Z", stamp)
    ):
        possible_dir = str(Path(guard_home) / "backups" / f"hook-removal-{stamp}")
    return {
        **report,
        "outcome_unconfirmed": True,
        "backup_dir": confirmed_dir,
        "possible_backup_dir": possible_dir,
        "removed_hook_count": None,
        "affected_harness_count": None,
        "remaining": None,
    }


def _receipt_backup_dir(report: dict[str, object]) -> str | None:
    directory = report.get("backup_dir")
    backups = report.get("backups")
    if not isinstance(directory, str) or not directory.strip() or not isinstance(backups, list):
        return None
    root = Path(directory)
    if not root.is_absolute():
        return None
    # Rust recovery only reports regular files for acknowledged receipts.
    # Its directory field alone is a planned location, not proof of a copy.
    for item in backups:
        if isinstance(item, dict):
            copy = item.get("backup_path")
            if not isinstance(copy, str) or not copy.strip():
                continue
            candidate = Path(copy)
            if candidate.parent == root and candidate.name not in {"", ".", ".."}:
                return directory
    return None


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
        return unavailable_report(
            plans,
            detail="native hook removal controller unavailable; update Guard and retry",
            reason="native_hook_removal_controller_unavailable",
        )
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
