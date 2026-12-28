"""Find and strip Guard-owned hook handlers from harness config files.

The per-harness adapters remove what Guard recorded at install time. This
sweep is the backstop for hooks the store no longer knows about (a lost state
directory, a half-finished update, an older Guard version): it scans each known
harness config file for hook handlers whose command carries a Guard signature
and removes only those handlers. Handlers that are not Guard's are preserved.

The native runtime's ``hook-removal-sweep`` command discovers the candidate
files, matches the signatures, and rewrites the files.
Only JSON and TOML files are rewritten, and a TOML edit is kept only when the
re-parsed file equals the pruned payload.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from typing import Any, NamedTuple, cast

from .harness_context import HarnessContext
from .mdm.runtime_request import runtime_answer, runtime_offers
from .native_hook_availability import _same_field, offline_removal

_OFFLINE = offline_removal()
_WIRE = _OFFLINE["transport"]
_COMMAND: str = _WIRE["command"]
_SCHEMA: str = _WIRE["schema"]
_OUTPUT_LIMIT: int = _WIRE["output_limit"]
_TIMEOUT_SECONDS = float(_WIRE["target_seconds"])
_READ_SECONDS = float(_WIRE["read_seconds"])


class SweepUnavailableError(OSError):
    """The native runtime could not scan or rewrite the hook files."""


def _runtime(
    request: Mapping[str, object], *, feature: str, timeout_seconds: float = _TIMEOUT_SECONDS
) -> dict[str, object]:
    answer = runtime_answer(
        feature,
        _COMMAND,
        {"schema": _SCHEMA, **request},
        output_limit=_OUTPUT_LIMIT,
        timeout_seconds=timeout_seconds,
        allow_bundled_helper=True,
    )
    if answer is None:
        raise SweepUnavailableError("native hook sweep unavailable")
    return answer


def checked_targets(
    prepared: dict[str, object], harnesses: tuple[str, ...], start: dict[str, str]
) -> list[dict[str, Any]]:
    control = {"surface": "check_start", "prepared": prepared, "harnesses": harnesses, **start}
    answer = _runtime(
        {"op": "control", "control": control}, feature=_WIRE["check_start"], timeout_seconds=_READ_SECONDS
    )
    if not _same_field(answer.get("checked_start"), prepared):
        raise SweepUnavailableError("native hook removal start mismatch")
    return cast("dict[str, list[dict[str, Any]]]", prepared["workflow"])["targets"]


def check_report(report: dict[str, Any], harnesses: list[str], recovery: bool) -> bool:
    """Send only delivery facts, without backup data or a retirement token."""
    rows = report.get("harnesses")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise SweepUnavailableError("native removal controller report malformed")
    facts = {
        "status": report.get("status"),
        "outcome_unconfirmed": report.get("outcome_unconfirmed", False),
        "harnesses": [
            {"harness": row.get("harness"), **({"adapter_failure": True} if "adapter_failure" in row else {})}
            for row in rows
        ],
    }
    control = {"surface": "check_report", "report": facts, "harnesses": harnesses, "recovery": recovery}
    try:
        reply = _runtime(
            {"op": "control", "control": control}, feature=_WIRE["check_report"], timeout_seconds=_READ_SECONDS
        )
    except SweepUnavailableError as error:
        raise SweepUnavailableError("native removal controller scope mismatch") from error
    ack = reply.get("acknowledge")
    expected = {"checked_report": facts, "harnesses": harnesses, "recovery": recovery, "acknowledge": ack}
    if not isinstance(ack, bool) or not _same_field(reply, expected):
        raise SweepUnavailableError("native removal controller scope mismatch")
    return ack


def removal_control(**control: object) -> dict[str, object]:
    """Send only removal control fields, never proof material or the report."""
    return _runtime(
        {"op": "control", "control": control},
        feature=_WIRE["control"],
        timeout_seconds=_READ_SECONDS,
    )


def removal_summary(report: Mapping[str, object]) -> str:
    answer = _runtime(
        {"op": "render-summary", "summary": report},
        feature=_WIRE["summary"][int("possible_backup_dir" in report)],
        timeout_seconds=_READ_SECONDS,
    )
    summary = answer.get("summary")
    if not isinstance(summary, str) or not summary:
        raise SweepUnavailableError("native removal summary malformed")
    return summary


def _roots(context: HarnessContext) -> dict[str, object]:
    workspace = context.workspace_dir
    return {
        "home": str(context.home_dir.absolute()),
        "workspace": str(workspace.absolute()) if workspace is not None else None,
    }


def removal_plan_request(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> dict[str, object]:
    return {**_roots(context), "harnesses": list(harnesses), "active": sorted(active)}


def removal_plans(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> list[object]:
    """Legacy previews only. A plan is never proof of successful removal."""
    plan = removal_plan_request(context, harnesses, active)
    answer = _runtime({"op": "plan", "plan": plan}, feature=_WIRE["plan"])
    rows = answer.get("plans")
    if not isinstance(rows, list):
        raise SweepUnavailableError("native hook removal plan malformed")
    if "clean" in answer and answer["clean"] is not _OFFLINE["scan"]["clean"][bool(harnesses)][bool(rows)]:
        raise SweepUnavailableError("native hook removal verification malformed")
    return rows


def removal_scan(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> dict[str, object]:
    plan = removal_plan_request(context, harnesses, active)
    answer = _runtime({"op": "post-state", "plan": plan}, feature=_WIRE["post_state"])
    rows = answer.get("remaining_harnesses")
    if (
        set(answer) != {"remaining_harnesses", "clean"}
        or not isinstance(rows, list)
        or answer["clean"] is not _OFFLINE["scan"]["clean"][bool(harnesses)][bool(rows)]
    ):
        raise SweepUnavailableError("native hook removal verification malformed")
    return answer


def supports_removal_preflight() -> bool:
    return runtime_offers(_WIRE["preflight"][0], allow_bundled_helper=True)


def removal_preflight(
    context: HarnessContext,
    harnesses: tuple[str, ...],
    active: set[str],
    *,
    dry_run: bool,
    start: dict[str, str] | None = None,
) -> dict[str, object]:
    request: dict[str, object] = {
        "op": "preflight",
        "plan": removal_plan_request(context, harnesses, active),
        "dry_run": dry_run,
    }
    if start is not None:
        request["start"] = start
    return _runtime(request, feature=_WIRE["preflight"][int(start is not None)])


def _resident_supports_removal_receipts() -> bool:
    from .native_harness_client import describe

    supported = describe().get(_WIRE["receipt_key"], False)
    if not isinstance(supported, bool):
        raise SweepUnavailableError("native hook removal receipt capability malformed")
    return supported


class ControllerRequest(NamedTuple):
    feature: str
    wire: str


def removal_route() -> dict[str, str] | None:
    try:
        route = cast("dict[str, str]", _WIRE["launch"][int(_resident_supports_removal_receipts())])
        if runtime_offers(route["feature"], allow_bundled_helper=True) and runtime_offers(
            _WIRE["ack"], allow_bundled_helper=True
        ):
            return route
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def encode_removal_controller(
    route: Mapping[str, str], controller: Mapping[str, object], transport: Mapping[str, object]
) -> ControllerRequest | None:
    wire = json.dumps(
        {
            "schema": _SCHEMA,
            "op": route["op"],
            "controller": {**controller, "transport": {**transport, "compact_receipt": True}},
        },
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return ControllerRequest(route["feature"], wire) if len(wire) <= _WIRE["input_limit"] else None


def run_removal_controller(
    request: ControllerRequest, *, target_count: int, on_dispatch: Callable[[], None]
) -> dict[str, object]:
    answer = runtime_answer(
        request.feature,
        _COMMAND,
        request.wire,
        output_limit=_OUTPUT_LIMIT,
        timeout_seconds=(target_count + 1) * _TIMEOUT_SECONDS,
        extra_features=(_WIRE["ack"],),
        bounded_input=True,
        on_dispatch=on_dispatch,
        allow_windows_breakaway=True,
        allow_bundled_helper=True,
    )
    if answer is None:
        raise SweepUnavailableError("native removal controller unavailable")
    return answer


def recover_removal_controller(controller: Mapping[str, object]) -> dict[str, object]:
    request = {"schema": _SCHEMA, "op": "recover-workflow", "controller": controller}
    deadline = time.monotonic() + _READ_SECONDS
    for attempt in _WIRE["recovery"]:
        answer = runtime_answer(
            attempt["feature"],
            _COMMAND,
            request,
            output_limit=_OUTPUT_LIMIT,
            deadline=deadline,
            allow_bundled_helper=attempt["bundled"],
        )
        if answer is not None:
            return answer
    raise SweepUnavailableError("native hook removal recovery unavailable")


def retire_removal_workflow(controller: Mapping[str, object], acknowledgement: str) -> None:
    """Return the controller's completion binding only after receiving the report."""
    initial = dict(controller)
    initial["receipt_workflow"] = initial.pop("workflow")
    _ = runtime_answer(
        _WIRE["ack"],
        _COMMAND,
        {
            "schema": _SCHEMA,
            "op": "finish-report",
            "finish_report": {
                "initial": initial,
                "acknowledgement": acknowledgement,
            },
        },
        output_limit=_OUTPUT_LIMIT,
        deadline=time.monotonic() + _READ_SECONDS,
        allow_bundled_helper=True,
    )
