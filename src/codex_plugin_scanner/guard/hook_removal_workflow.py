"""Transport native hook-removal steps without replaying an unanswered write."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING
from uuid import uuid4

from .hook_removal import (
    _TARGET_TIMEOUT_SECONDS,
    REINSTALL_COMMAND,
    _error_text,
    _native_target_facts,
)
from .hook_removal_sweep import (
    SweepUnavailableError,
    abandoned_removal_workflow,
    backup_entries,
    finish_removal_workflow,
    next_removal_target,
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
    from .hook_removal import _native_target, _supports_native_targets

    integrated = supports_native_workflow()
    receipt_id = uuid4().hex if integrated else None
    harness: str | None = plans[0].harness
    skip: list[str] = []
    if not integrated:
        try:
            if not _supports_native_targets():
                raise SweepUnavailableError("native hook removal target unavailable")
            initial, skip = next_removal_target(workflow, harness)
            if skip or initial.get("targets") != rows or initial.get("results") or initial.get("entries"):
                raise SweepUnavailableError("native hook removal initial progress malformed")
        except (OSError, RuntimeError, ValueError):
            from .hook_removal_preflight import unavailable_report

            return unavailable_report(plans)
    error: str | None = None
    for index, plan in enumerate(plans):
        if harness is None:
            break
        try:
            if not integrated:
                outcome, copies = _native_target(context, store, harness, stamp=stamp, now=now, skip=skip)
                following = plans[index + 1].harness if index + 1 < len(plans) else None
                confirmed_rows = _display_results(workflow.get("results"))
                confirmed_rows.append({**outcome, "harness": harness, "reasons": plan.reasons})
                entries = backup_entries(workflow.get("entries", [])) + copies
                try:
                    candidate, exclusions = next_removal_target(
                        workflow, following, {"result": outcome, "backups": copies}
                    )
                    if (
                        candidate.get("entries") != entries
                        or set(exclusions) != {e["original_path"] for e in entries}
                        or candidate.get("targets") != rows
                        or candidate.get("stamp") != stamp
                        or candidate.get("results") != confirmed_rows
                    ):
                        raise SweepUnavailableError("native hook removal progress malformed")
                except (OSError, RuntimeError, ValueError):
                    # Only read-only recovery may consume a reply the launcher could not advance.
                    workflow = {**workflow, "results": confirmed_rows, "entries": entries}
                    harness = None
                    raise
                workflow, harness, skip = candidate, following, exclusions
                continue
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

    if error is not None and receipt_id is not None:
        try:
            recovered = recover_removal_workflow(context, workflow, receipt_id)
            if recovered is not None and recovered.get("status") == "partial":
                return _display_report(recovered)
        except (OSError, RuntimeError, ValueError):
            pass

    advancement_failed = not integrated and harness is None and error is not None

    def finish(transport_error: str | None) -> dict[str, object]:
        if advancement_failed:
            report = finish_removal_workflow(context, workflow, transport_error=None, advancement_error=error)
        else:
            report = finish_removal_workflow(context, workflow, transport_error=transport_error)
        if transport_error is not None and report.get("status") != "partial":
            raise SweepUnavailableError("unconfirmed removal reported success")
        if not integrated:
            _check_report(
                report,
                plans,
                _display_results(workflow.get("results")),
                backup_entries(workflow.get("entries", [])),
                context,
                stamp,
            )
        return _display_report(report)

    try:
        finished = finish(error)
    except (OSError, RuntimeError, ValueError) as unavailable:
        if error is None:
            try:
                return finish(_error_text(unavailable))
            except (OSError, RuntimeError, ValueError):
                pass
    else:
        if error is None and harness is None and receipt_id is not None:
            with suppress(OSError, RuntimeError, ValueError):
                retire_removal_workflow(context, workflow, receipt_id)
        return finished

    try:
        recovered = abandoned_removal_workflow(context, workflow, harness=harness, error=error)
        if recovered is not None and recovered.get("status") == "partial":
            if advancement_failed:
                recovered["workflow_error"] = error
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
        **({"workflow_error": error} if advancement_failed else {}),
        "reinstall_command": REINSTALL_COMMAND,
        "removed_hook_count": 0,
        "affected_harness_count": sum(row.get("adapter_uninstall") == "ok" for row in results),
        "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
        "backup_dir": str(context.guard_home / "backups" / f"hook-removal-{stamp}"),
        "backups": retained_backups(backup_entries(workflow.get("entries", []))),
    }


def _check_report(
    report: dict[str, object],
    plans: list[HarnessPlan],
    acknowledged: list[dict[str, object]],
    entries: list[dict[str, str]],
    context: HarnessContext,
    stamp: str,
) -> None:
    """Bind a standalone finalizer reply to the transported target results."""
    rows, copies = report.get("harnesses"), report.get("backups")
    directory = str(context.guard_home / "backups" / f"hook-removal-{stamp}")
    known = [{key: entry[key] for key in ("harness", "original_path", "backup_path")} for entry in entries]
    if (
        report.get("dry_run") is not False
        or not isinstance(rows, list)
        or rows[: len(acknowledged)] != acknowledged
        or len(rows) != len(plans)
        or any(
            not isinstance(row, dict) or row.get("harness") != plan.harness
            for row, plan in zip(rows, plans, strict=True)
        )
        or report.get("reinstall_command") != REINSTALL_COMMAND
        or not isinstance(report.get("remaining"), list)
        or any(
            type(value) is not int or value < 0
            for value in (report.get("removed_hook_count"), report.get("affected_harness_count"))
        )
        or not isinstance(copies, list)
        or any(copy not in known for copy in copies)
        or "backup_dir" not in report
        or (report["backup_dir"] != directory and (copies or report["backup_dir"] is not None))
    ):
        raise SweepUnavailableError("native hook removal report malformed")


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
