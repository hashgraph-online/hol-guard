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

from .harness_context import HarnessContext
from .mdm.runtime_request import runtime_answer, runtime_offers

_PLAN_FEATURE = "native-hook-removal-plan-v1"
_POST_STATE_FEATURE = "native-hook-removal-post-state-v1"
_PREFLIGHT_FEATURE = "native-hook-removal-preflight-v1"
_START_FEATURE = "native-hook-removal-start-v1"
_ACK_FEATURE = "native-hook-removal-receipt-ack-v1"
_CONTROLLER_FEATURE = "native-hook-removal-controller-v1"
_RENDERED_CONTROLLER_FEATURE = "native-hook-removal-recovery-report-v1"
_LOCAL_TARGETS_FEATURE = "native-hook-removal-local-targets-v1"
_COMMAND = "hook-removal-sweep"
_SCHEMA = "hook-removal-sweep.v1"
_OUTPUT_LIMIT = 4 * 1024 * 1024
_CONTROLLER_INPUT_LIMIT = 1024 * 1024
_TIMEOUT_SECONDS = 60.0
_ABANDONED_REPORT_TIMEOUT_SECONDS = 5.0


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


def removal_control(**control: object) -> dict[str, object]:
    """Send only removal control fields, never proof material or the report."""
    return _runtime(
        {"op": "control", "control": control},
        feature="native-hook-removal-control-v1",
        timeout_seconds=5.0,
    )


def removal_summary(report: Mapping[str, object]) -> str:
    answer = _runtime(
        {"op": "render-summary", "summary": report},
        feature=(
            "native-hook-removal-summary-location-v1"
            if "possible_backup_dir" in report
            else "native-hook-removal-summary-v1"
        ),
        timeout_seconds=5.0,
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
    answer = _runtime({"op": "plan", "plan": plan}, feature=_PLAN_FEATURE)
    rows = answer.get("plans")
    if not isinstance(rows, list):
        raise SweepUnavailableError("native hook removal plan malformed")
    clean = answer.get("clean")
    if "clean" in answer and (not isinstance(clean, bool) or clean != (bool(harnesses) and not rows)):
        raise SweepUnavailableError("native hook removal verification malformed")
    return rows


def removal_scan(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> dict[str, object]:
    plan = removal_plan_request(context, harnesses, active)
    answer = _runtime({"op": "post-state", "plan": plan}, feature=_POST_STATE_FEATURE)
    rows = answer.get("remaining_harnesses")
    if (
        set(answer) != {"remaining_harnesses", "clean"}
        or not isinstance(rows, list)
        or answer["clean"] is not (bool(harnesses) and not rows)
    ):
        raise SweepUnavailableError("native hook removal verification malformed")
    return answer


def supports_removal_preflight() -> bool:
    return runtime_offers(_PREFLIGHT_FEATURE, allow_bundled_helper=True)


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
    return _runtime(request, feature=_START_FEATURE if start is not None else _PREFLIGHT_FEATURE)


def _resident_supports_removal_receipts() -> bool:
    from .native_harness_client import describe

    supported = describe().get("hook_removal_workflow_receipts", False)
    if not isinstance(supported, bool):
        raise SweepUnavailableError("native hook removal receipt capability malformed")
    return supported


def _controller_feature() -> str:
    # The launcher and resident can be from different installs during an update.
    if _resident_supports_removal_receipts():
        return _RENDERED_CONTROLLER_FEATURE
    return _LOCAL_TARGETS_FEATURE


def supports_removal_controller() -> bool:
    try:
        return runtime_offers(_controller_feature(), allow_bundled_helper=True) and runtime_offers(
            _ACK_FEATURE, allow_bundled_helper=True
        )
    except (OSError, RuntimeError, ValueError):
        return False


def encode_removal_controller(controller: Mapping[str, object], transport: Mapping[str, object]) -> str | None:
    request = json.dumps(
        {
            "schema": _SCHEMA,
            "op": "run-workflow",
            "controller": {**controller, "transport": {**transport, "compact_receipt": True}},
        }
    )
    # Refuse a request that exceeds the launcher's input limit before dispatch.
    return request if len(request) <= _CONTROLLER_INPUT_LIMIT else None


def run_removal_controller(request: str, *, target_count: int, on_dispatch: Callable[[], None]) -> dict[str, object]:
    feature = _controller_feature()
    if feature == _LOCAL_TARGETS_FEATURE:
        wire = json.loads(request)
        wire["op"] = "run-workflow-local"
        request = json.dumps(wire, ensure_ascii=True, separators=(",", ":"))
    answer = runtime_answer(
        feature,
        _COMMAND,
        request,
        output_limit=_OUTPUT_LIMIT,
        timeout_seconds=(target_count + 1) * _TIMEOUT_SECONDS,
        extra_features=(_ACK_FEATURE,),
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
    deadline = time.monotonic() + _ABANDONED_REPORT_TIMEOUT_SECONDS
    answer = runtime_answer(
        _RENDERED_CONTROLLER_FEATURE,
        _COMMAND,
        request,
        output_limit=_OUTPUT_LIMIT,
        deadline=deadline,
        allow_bundled_helper=True,
    )
    if answer is None:
        # A standalone runtime can already return the rendered result under
        # the original feature. Recovery only reads receipts.
        answer = runtime_answer(_CONTROLLER_FEATURE, _COMMAND, request, output_limit=_OUTPUT_LIMIT, deadline=deadline)
    if answer is None:
        raise SweepUnavailableError("native hook removal recovery unavailable")
    return answer


def retire_removal_workflow(controller: Mapping[str, object], acknowledgement: str) -> None:
    """Return the controller's completion binding only after receiving the report."""
    initial = dict(controller)
    initial["receipt_workflow"] = initial.pop("workflow")
    _ = runtime_answer(
        _ACK_FEATURE,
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
        deadline=time.monotonic() + _ABANDONED_REPORT_TIMEOUT_SECONDS,
        allow_bundled_helper=True,
    )
