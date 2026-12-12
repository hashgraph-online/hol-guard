"""Transport native hook-removal steps without replaying an unanswered write."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING
from uuid import uuid4

from .hook_removal import _TARGET_TIMEOUT_SECONDS, REINSTALL_COMMAND, _error_text, _native_target_facts
from .hook_removal_sweep import (
    SweepUnavailableError,
    abandoned_removal_workflow,
    backup_entries,
    finish_removal_workflow,
    recover_removal_workflow,
    retained_backups,
    retire_removal_workflow,
)
from .native_failure import failure_from_answer
from .native_harness_client import ask, describe

if TYPE_CHECKING:
    from .harness_context import HarnessContext
    from .hook_removal import HarnessPlan
    from .store import GuardStore


def supports_native_workflow() -> bool:
    try:
        return describe().get("hook_removal_workflow") is True
    except (OSError, RuntimeError, ValueError):
        return False


def run_native_workflow(
    context: HarnessContext, store: GuardStore, plans: list[HarnessPlan], *, stamp: str, now: str
) -> dict[str, object]:
    rows = [{"harness": plan.harness, "hook_count": plan.hook_count, "reasons": plan.reasons} for plan in plans]
    workflow: dict[str, object] = {"targets": rows, "stamp": stamp, "now": now, "source": store.guard_source}
    receipt_id = uuid4().hex
    harness: str | None = plans[0].harness
    error: str | None = None
    for _ in plans:
        if harness is None:
            break
        try:
            reply = ask(
                "hook_removal_workflow",
                context,
                harness=harness,
                timeout_seconds=_TARGET_TIMEOUT_SECONDS,
                workflow=workflow,
                workflow_receipt_id=receipt_id,
                workspace=str(context.workspace_dir) if context.workspace_dir is not None else None,
                **_native_target_facts(context, harness),
            )
            candidate, next_harness = reply.get("workflow"), reply.get("next_harness")
            if (
                not isinstance(candidate, dict)
                or "next_harness" not in reply
                or (next_harness is not None and not isinstance(next_harness, str))
            ):
                raise SweepUnavailableError("native hook removal progress malformed")
            workflow, harness = candidate, next_harness
        except (OSError, RuntimeError, ValueError) as unavailable:
            error = _error_text(unavailable)
            break

    if error is not None:
        try:
            recovered = recover_removal_workflow(context, workflow, receipt_id)
            if recovered is not None and recovered.get("status") == "partial":
                return _display_report(recovered)
        except (OSError, RuntimeError, ValueError):
            pass

    def finish(transport_error: str | None) -> dict[str, object]:
        return _display_report(finish_removal_workflow(context, workflow, transport_error=transport_error))

    try:
        finished = finish(error)
    except (OSError, RuntimeError, ValueError) as unavailable:
        if error is None:
            try:
                return finish(_error_text(unavailable))
            except (OSError, RuntimeError, ValueError):
                pass
    else:
        if error is None and harness is None:
            with suppress(OSError, RuntimeError, ValueError):
                retire_removal_workflow(context, workflow, receipt_id)
        return finished

    try:
        recovered = abandoned_removal_workflow(context, workflow, harness=harness, error=error)
        if recovered is not None and recovered.get("status") == "partial":
            return _display_report(recovered)
    except (OSError, RuntimeError, ValueError):
        pass
    # Preserve the recovery copies when a native write or finalization could
    # have happened without a reply.
    results = _display_results(workflow.get("results"))
    confirmed = {row.get("harness") for row in results}
    for plan in plans:
        if plan.harness in confirmed:
            continue
        row: dict[str, object] = {"harness": plan.harness, "reasons": plan.reasons}
        if error is not None and plan.harness == harness:
            row.update(adapter_uninstall="error", adapter_error=error)
        else:
            row.update(adapter_uninstall="skipped", backup_error="previous native hook removal result unavailable")
        results.append(row)
    return {
        "dry_run": False,
        "status": "partial",
        "harnesses": results,
        "reinstall_command": REINSTALL_COMMAND,
        "removed_hook_count": 0,
        "affected_harness_count": sum(row.get("adapter_uninstall") == "ok" for row in results),
        "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
        "backup_dir": str(context.guard_home / "backups" / f"hook-removal-{stamp}"),
        "backups": retained_backups(backup_entries(workflow.get("entries", []))),
    }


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
