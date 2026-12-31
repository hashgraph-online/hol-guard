"""Remove every Guard hook from every known harness, recorded or not.

Rust backs up each harness before managed uninstall and the sweep for
unrecorded Guard handlers. It skips a harness if backup fails and preserves
unrelated handlers. Callers must authorize removal before dispatch.
"""

from __future__ import annotations

import json
import sys
import time
from copy import deepcopy
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, cast

from .harness_context import HarnessContext
from .hook_removal_sweep import (
    _OFFLINE,
    _WIRE,
    SweepUnavailableError,
    _resident_supports_removal_receipts,
    check_report,
    checked_targets,
    recover_removal_controller,
    removal_plan_request,
    removal_plans,
    removal_scan,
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
    from .native_context import _resolve_digest_home
    from .native_runtime import native_runtime_status
    from .native_stdio import FrameTooLargeError, driver_path, encode_frame, exchange

    harnesses, active = _plan_inputs(store)
    driver = _WIRE["driver"]
    launch_deadline = time.monotonic() + _WIRE["read_seconds"]
    ticket: dict[str, object] | None = None
    delivered: dict[str, object] | None = None
    targets: list[str] = []
    failure = "controller"
    start = None if dry_run else {"now": now, "source": store.guard_source}
    roots = removal_plan_request(context, harnesses, active)
    guard_home = str(context.guard_home.absolute())

    def respond(message: dict[str, Any]) -> dict[str, object] | None:
        nonlocal ticket, delivered, targets, failure
        if dry_run or delivered is not None:
            return None
        if ticket is not None:
            report = message.get("delivery")
            if not isinstance(report, dict) or not check_report(report, targets, False):
                return None
            delivered = report
            return {"received": True}
        names, recovery = message.get("targets"), message.get("recovery")
        if not isinstance(names, list) or not names or not isinstance(recovery, dict):
            return None
        if start is None or any(recovery.get(key) != roots[key] for key in ("home", "workspace")):
            return None
        if recovery.get("guard_home") != guard_home:
            return None
        prepared: dict[str, object] = {key: recovery.get(key) for key in ("workflow", "receipt_id")}
        if names != [row["harness"] for row in checked_targets(prepared, harnesses, start)]:
            return None
        failure = "prepare"
        facts: dict[str, object] = {
            "resident_receipts": _resident_supports_removal_receipts(),
            "resident_home": str(_resolve_digest_home(None).absolute()),
            "context": wire_context(context),
            "facts": {name: _native_target_facts(context, name) for name in names},
        }
        try:
            encode_frame(facts, driver["reply_limit"])
        except FrameTooLargeError:
            failure = "size"
            raise
        targets, ticket = names, recovery
        return facts

    try:
        executable = driver_path(driver, launch_deadline, native_runtime_status(deadline_monotonic=launch_deadline))
        if executable is not None:
            failure = "scan"
            reply = exchange(
                executable,
                time.monotonic() + (1 + (0 if dry_run else len(harnesses))) * _WIRE["target_seconds"],
                driver,
                {
                    "plan": roots,
                    "guard_home": guard_home,
                    "dry_run": dry_run,
                    "start": start,
                },
                respond,
            )
            if isinstance(reply, dict) and reply.get("dry_run") is dry_run and ticket is None:
                contract = _OFFLINE["preflight"][int(dry_run)]
                rows = reply.get("harnesses")
                if _same_field({"report": reply}, contract["empty"]) or (
                    reply.get("status") == contract["status"] and isinstance(rows, list) and rows
                ):
                    return reply
            if delivered is not None:
                return delivered
            if isinstance(reply, dict) and ticket is not None and not check_report(reply, targets, True):
                return reply
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    if delivered is not None:
        return delivered
    if ticket is not None:
        try:
            report = recover_removal_controller(ticket).get("report")
            if isinstance(report, dict) and not check_report(report, targets, True):
                return report
        except (OSError, RuntimeError, ValueError):
            pass
        return _failure([{"harness": name, "reasons": [], "hook_count": 0} for name in targets], "unconfirmed")
    if dry_run:
        preview = _plan_hook_removal(context, harnesses, active) if failure == "controller" else []
        return {**_OFFLINE["preview"], "harnesses": preview or _unavailable_plans(harnesses, active)}
    return _failure(_unavailable_plans(harnesses, active), failure)


def _failure(plans: list[dict[str, Any]], failure: str = "scan") -> dict[str, object]:
    """Attach only observed target fields to the Rust controller's offline reply."""
    contract = _OFFLINE
    template = contract["failures"][failure]
    report = deepcopy(contract["partial"])
    for name, fields in contract["failure_fields"].items():
        fixed = template[name] if name in template else contract[name]
        report[name] = [{**{key: plan[key] for key in fields}, **fixed} for plan in plans]
    return {**report, **deepcopy(template["report"])}


__all__ = [
    "REINSTALL_COMMAND",
    "confirm_hook_removal",
    "format_removal_summary",
    "removal_post_state",
    "remove_all_guard_hooks",
]
