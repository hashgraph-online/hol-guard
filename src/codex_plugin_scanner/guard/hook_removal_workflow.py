"""Transport native hook-removal steps without replaying an unanswered write."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING
from uuid import uuid4

from .hook_removal import _native_target_facts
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
        return unavailable_report(plans, "prepare")
    if request is None:
        return unavailable_report(plans, "size")

    dispatched = False

    def on_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    try:
        answer = run_removal_controller(request, target_count=len(plans), on_dispatch=on_dispatch)
        report = _controller_report(answer)
    except (OSError, RuntimeError, ValueError):
        if not dispatched:
            return unavailable_report(plans, "launch")
        return _recover_unconfirmed(controller, plans)
    acknowledgement = answer.get("acknowledgement")
    if isinstance(acknowledgement, str):
        with suppress(OSError, RuntimeError, ValueError):
            retire_removal_workflow(controller, acknowledgement)
    return report


def _recover_unconfirmed(
    controller: dict[str, object],
    plans: list[HarnessPlan],
) -> dict[str, object]:
    # The controller may have committed changes. Never send the write again.
    try:
        recovered = _controller_report(recover_removal_controller(controller))
        if recovered["status"] == "partial" and recovered.get("outcome_unconfirmed") is True:
            return recovered
    except (OSError, RuntimeError, ValueError):
        pass
    return unavailable_report(plans, "unconfirmed")


def _controller_report(answer: dict[str, object]) -> dict[str, object]:
    report = answer.get("report")
    if not isinstance(report, dict) or report.get("status") not in ("removed", "partial"):
        raise SweepUnavailableError("native removal controller report malformed")
    rows = report.get("harnesses")
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("harness"), str) or "adapter_failure" in row for row in rows
    ):
        raise SweepUnavailableError("native removal controller report malformed")
    return report


def run_native_workflow(
    context: HarnessContext, store: GuardStore, plans: list[HarnessPlan], *, stamp: str, now: str
) -> dict[str, object]:
    rows = [{"harness": plan.harness, "hook_count": plan.hook_count, "reasons": plan.reasons} for plan in plans]
    workflow: dict[str, object] = {"targets": rows, "stamp": stamp, "now": now, "source": store.guard_source}
    if not supports_removal_controller():
        return unavailable_report(plans, "controller")
    return _run_controller(context, plans, workflow, uuid4().hex)
