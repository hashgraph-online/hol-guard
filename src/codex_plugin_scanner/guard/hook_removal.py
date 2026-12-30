"""Remove every Guard hook from every known harness, recorded or not.

Rust backs up each harness before managed uninstall and the sweep for
unrecorded Guard handlers. It skips a harness if backup fails and preserves
unrelated handlers. Callers must authorize removal before dispatch.
"""

from __future__ import annotations

import json
import sys
from contextlib import suppress
from copy import deepcopy
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, cast

from .harness_context import HarnessContext
from .hook_removal_sweep import (
    _OFFLINE,
    _WIRE,
    SweepUnavailableError,
    _roots,
    check_report,
    checked_targets,
    encode_removal_controller,
    recover_removal_controller,
    removal_plan_request,
    removal_plans,
    removal_preflight,
    removal_route,
    removal_scan,
    retire_removal_workflow,
    run_removal_controller,
    supports_removal_preflight,
)
from .native_execution import _matches_variant
from .native_harness_client import wire_context
from .native_harness_ops import list_harnesses
from .native_hook_availability import _same_field

if TYPE_CHECKING:
    from .store import GuardStore

REINSTALL_COMMAND: str = _OFFLINE["partial"]["reinstall_command"]
_MAX_ERROR_CHARS = 160


def removal_post_state(context: HarnessContext, store: GuardStore) -> dict[str, object]:
    """Require a fresh native verdict, including scan failures in the remaining scope."""
    harnesses, active = _plan_inputs(store)
    try:
        report = removal_scan(context, harnesses, active)
        for row in cast("list[object]", report["remaining_harnesses"]):
            _decode_plan(row, harnesses)
        return report
    except SweepUnavailableError:
        return {"remaining_harnesses": _unavailable_plans(harnesses, active), "clean": False}


def confirm_hook_removal(context: HarnessContext, store: GuardStore) -> None:
    """Confirm on the inherited terminal using the current removal scope."""

    harnesses, active = _plan_inputs(store)
    _confirm_plan(removal_plan_request(context, harnesses, active))


def _confirm_plan(plan: dict[str, object]) -> None:
    from .approval_gate import ApprovalGateError
    from .mdm.runtime_request import terminal_plan_status

    contract = _OFFLINE["presence"]
    errors = contract["errors"]
    try:
        status = terminal_plan_status(plan, contract)
    except KeyboardInterrupt:
        raise ApprovalGateError(*errors["declined"]) from None
    if type(status) is int and status == 0:
        return
    key = str(status)
    if status is None:
        key = str(contract["nonterminal"]) if not sys.stdin or not sys.stdin.isatty() else "missing"
    raise ApprovalGateError(*errors.get(key, errors["declined"]))


def _plan_inputs(store: GuardStore) -> tuple[tuple[str, ...], set[str]]:
    active = {
        str(item["harness"])
        for item in store.list_managed_installs()
        if bool(item.get("active")) and isinstance(item.get("harness"), str)
    }
    return list_harnesses(), active


def _plan_hook_removal(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> list[dict[str, Any]]:
    try:
        return [_decode_plan(row, harnesses) for row in removal_plans(context, harnesses, active)]
    except SweepUnavailableError:
        # An unavailable scanner leaves the config state unknown.
        return _unavailable_plans(harnesses, active)


def _unavailable_plans(harnesses: tuple[str, ...], active: set[str]) -> list[dict[str, Any]]:
    return [{**deepcopy(_OFFLINE["unknown_rows"][int(harness in active)]), "harness": harness} for harness in harnesses]


def _decode_plan(row: object, harnesses: tuple[str, ...]) -> dict[str, Any]:
    fields = _OFFLINE["scan"]["plan"]
    if not isinstance(row, dict) or not _matches_variant(row, fields) or row["harness"] not in harnesses:
        raise SweepUnavailableError("native hook removal plan malformed")
    return row


def _error_text(error: BaseException) -> str:
    return f"{type(error).__name__}: {str(error)[:_MAX_ERROR_CHARS]}".strip()


def _native_target_facts(context: HarnessContext, harness: str) -> dict[str, Any]:
    from .native_install_facts import install_facts
    from .native_owned import owner_request

    try:
        return {
            **owner_request(context.guard_home, actor="managed.uninstall"),
            **install_facts(context, [harness], uninstall=True),
        }
    except Exception as error:  # The resident can still back up and sweep this harness.
        return {"adapter_error": _error_text(error)}


def remove_all_guard_hooks(
    *,
    context: HarnessContext,
    store: GuardStore,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, object]:
    """Remove all Guard hooks; return a report with per-harness results."""

    moment = now or datetime.now(timezone.utc)
    return _prepare(context, store, dry_run=dry_run, now=moment.isoformat())


def format_removal_summary(report: dict[str, object]) -> str:
    """Render a completed report without rerunning removal or restarting the daemon."""
    from .hook_removal_sweep import removal_summary

    fields = _WIRE["summary_fields"]
    display = {key: report[key] for key in fields if key in report}
    rows = report.get("harnesses")
    if isinstance(rows, list):
        display["harnesses"] = [{"harness": row.get("harness")} for row in rows if isinstance(row, dict)]
    try:
        return removal_summary(display)
    except (OSError, RuntimeError, ValueError):
        return json.dumps(display, sort_keys=True)


def _prepare(context: HarnessContext, store: GuardStore, *, dry_run: bool, now: str) -> dict[str, object]:

    harnesses, active = _plan_inputs(store)
    start = None if dry_run else {"now": now, "source": store.guard_source}
    try:
        answer = removal_preflight(context, harnesses, active, dry_run=dry_run, start=start)
        report = answer.get("report")
        if harnesses and set(answer) == {"report"} and isinstance(report, dict) and report.get("dry_run") is dry_run:
            contract = _OFFLINE["preflight"][int(dry_run)]
            rows = report.get("harnesses")
            if _same_field(answer, contract["empty"]) or (
                report.get("status") == contract["status"] and isinstance(rows, list) and rows
            ):
                return report
            raise SweepUnavailableError("native hook removal report malformed")
        if start is None:
            raise SweepUnavailableError("native hook removal preview malformed")
        plans = checked_targets(answer, harnesses, start)
    except SweepUnavailableError:
        if not dry_run:
            unknown = _unavailable_plans(harnesses, active)
            return _failure(unknown)
        # Only a plan-only launcher needs the older preview. It omits scan
        # failures, so an empty legacy reply cannot certify a clean roster.
        preview = [] if supports_removal_preflight() else _plan_hook_removal(context, harnesses, active)
        if not preview:
            preview = _unavailable_plans(harnesses, active)
        return {**_OFFLINE["preview"], "harnesses": preview}

    return _dispatch(context, plans, answer)


def _failure(plans: list[dict[str, Any]], failure: str = "scan") -> dict[str, object]:
    """Attach only observed target fields to the Rust controller's offline reply."""
    contract = _OFFLINE
    template = contract["failures"][failure]
    report = deepcopy(contract["partial"])
    for name, fields in contract["failure_fields"].items():
        fixed = template[name] if name in template else contract[name]
        report[name] = [{**{key: plan[key] for key in fields}, **fixed} for plan in plans]
    return {**report, **deepcopy(template["report"])}


def _dispatch(context: HarnessContext, plans: list[dict[str, Any]], prepared: dict[str, object]) -> dict[str, object]:
    from .native_context import _resolve_digest_home

    try:
        route = removal_route()
        if route is None:
            return _failure(plans, "controller")
        controller = {
            **prepared,
            **_roots(context),
            "guard_home": str(context.guard_home.absolute()),
        }
        request = encode_removal_controller(
            route,
            controller,
            {
                "resident_home": str(_resolve_digest_home(None).absolute()),
                "context": {
                    **wire_context(context),
                    **{key: controller[key] for key in ("home", "guard_home", "workspace")},
                },
                "facts": {plan["harness"]: _native_target_facts(context, plan["harness"]) for plan in plans},
            },
        )
    except (OSError, RuntimeError, ValueError, TypeError):
        return _failure(plans, "prepare")
    if request is None:
        return _failure(plans, "size")

    dispatched = False

    def on_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    try:
        answer = run_removal_controller(request, target_count=len(plans), on_dispatch=on_dispatch)
        report, acknowledgement = _validated_report(answer, plans)
    except (OSError, RuntimeError, ValueError):
        action = _WIRE["after_failure"][int(dispatched)]
        if action != "recover":
            return _failure(plans, action)
        try:
            recovered, _ = _validated_report(recover_removal_controller(controller), plans, recovery=True)
            return recovered
        except (OSError, RuntimeError, ValueError):
            return _failure(plans, "unconfirmed")
    if acknowledgement is not None:
        with suppress(OSError, RuntimeError, ValueError):
            retire_removal_workflow(controller, acknowledgement)
    return report


def _validated_report(
    answer: dict[str, object], plans: list[dict[str, Any]], *, recovery: bool = False
) -> tuple[dict[str, object], str | None]:
    report = answer.get("report")
    if not isinstance(report, dict):
        raise SweepUnavailableError("native removal controller report malformed")
    binding = answer.get("acknowledgement") if check_report(report, [p["harness"] for p in plans], recovery) else None
    return report, binding if isinstance(binding, str) else None


__all__ = [
    "REINSTALL_COMMAND",
    "confirm_hook_removal",
    "format_removal_summary",
    "removal_post_state",
    "remove_all_guard_hooks",
]
