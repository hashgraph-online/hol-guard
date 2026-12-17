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
import os
import time
from collections.abc import Mapping

from .harness_context import HarnessContext
from .mdm.runtime_request import runtime_answer, runtime_offers

_PLAN_FEATURE = "native-hook-removal-plan-v1"
_PREFLIGHT_FEATURE = "native-hook-removal-preflight-v1"
_LEGACY_CHECK_FEATURE = "native-hook-removal-report-check-v1"
_REPORT_CHECK_FEATURE = "native-hook-removal-verified-finish-v1"
_WORKFLOW_FEATURE = "native-hook-removal-workflow-v1"
_ABANDONED_REPORT_FEATURE = "native-hook-removal-abandoned-report-v1"
_PROGRESS_RECEIPT_FEATURE = "native-hook-removal-progress-receipt-v1"
_INTERRUPTED_REPORT_FEATURE = "native-hook-removal-interrupted-report-v1"
_CONTROLLER_FEATURE = "native-hook-removal-controller-v1"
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
        feature="native-hook-removal-summary-v1",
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
    return removal_scan(context, harnesses, active)[0]


def removal_scan(
    context: HarnessContext, harnesses: tuple[str, ...], active: set[str]
) -> tuple[list[object], bool | None]:
    plan = removal_plan_request(context, harnesses, active)
    answer = _runtime({"op": "plan", "plan": plan}, feature=_PLAN_FEATURE)
    rows = answer.get("plans")
    if not isinstance(rows, list):
        raise SweepUnavailableError("native hook removal plan malformed")
    clean = answer.get("clean")
    if "clean" in answer and (not isinstance(clean, bool) or clean != (bool(harnesses) and not rows)):
        raise SweepUnavailableError("native hook removal verification malformed")
    return rows, clean if isinstance(clean, bool) else None


def supports_removal_preflight() -> bool:
    return runtime_offers(_PREFLIGHT_FEATURE)


def removal_preflight(
    context: HarnessContext, harnesses: tuple[str, ...], active: set[str], *, dry_run: bool
) -> dict[str, object]:
    return _runtime(
        {"op": "preflight", "plan": removal_plan_request(context, harnesses, active), "dry_run": dry_run},
        feature=_PREFLIGHT_FEATURE,
    )


def supports_report_check() -> bool:
    return runtime_offers(_REPORT_CHECK_FEATURE)


def supports_removal_controller() -> bool:
    from .native_harness_client import describe

    # The launcher and resident can be from different installs during an update.
    try:
        return runtime_offers(_CONTROLLER_FEATURE) and describe().get("hook_removal_workflow_receipts") is True
    except (OSError, RuntimeError, ValueError):
        return False


def removal_controller_request(
    context: HarnessContext, workflow: Mapping[str, object], receipt_id: str
) -> dict[str, object]:
    return {
        **_roots(context),
        "guard_home": str(context.guard_home.absolute()),
        "workflow": workflow,
        "receipt_id": receipt_id,
    }


def encode_removal_controller(controller: Mapping[str, object], transport: Mapping[str, object]) -> str | None:
    request = json.dumps(
        {"schema": _SCHEMA, "op": "run-workflow", "controller": {**controller, "transport": transport}}
    )
    # Check before dispatch, so an oversized aggregate can still use the
    # original bounded per-target requests without replaying a write.
    return request if len(request) <= _CONTROLLER_INPUT_LIMIT else None


def run_removal_controller(request: str, *, target_count: int) -> dict[str, object]:
    answer = runtime_answer(
        _CONTROLLER_FEATURE,
        _COMMAND,
        request,
        output_limit=_OUTPUT_LIMIT,
        timeout_seconds=(target_count + 1) * _TIMEOUT_SECONDS,
        bounded_input=True,
        allow_windows_breakaway=True,
    )
    if answer is None:
        raise SweepUnavailableError("native removal controller unavailable")
    return answer


def recover_removal_controller(controller: Mapping[str, object]) -> dict[str, object]:
    return _runtime(
        {"op": "recover-workflow", "controller": controller},
        feature=_CONTROLLER_FEATURE,
        timeout_seconds=_ABANDONED_REPORT_TIMEOUT_SECONDS,
    )


def next_removal_target(
    workflow: Mapping[str, object],
    expected: str | None,
    answer: Mapping[str, object] | None = None,
) -> tuple[dict[str, object], list[str]]:
    """Advance a single-target reply without dispatching another write."""
    reply = _runtime(
        {"op": "next-target", "next_target": workflow, "target_answer": answer},
        feature="native-hook-removal-next-target-v1",
    )
    skip, candidate = reply.get("skip"), reply.get("workflow")
    if (
        "next_harness" not in reply
        or reply["next_harness"] != expected
        or not isinstance(candidate, dict)
        or not isinstance(skip, list)
        or not all(isinstance(p, str) for p in skip)
    ):
        raise SweepUnavailableError("native hook removal target malformed")
    return candidate, skip


def finish_removal_workflow(
    context: HarnessContext,
    workflow: Mapping[str, object],
    *,
    transport_error: str | None,
    advancement_error: str | None = None,
    verify_report: bool = False,
) -> dict[str, object]:
    # A launcher can change after admission. Select the wire format before
    # dispatch and never switch protocols in response to an unanswered write.
    legacy = verify_report and not supports_report_check()
    feature = _WORKFLOW_FEATURE
    if verify_report:
        feature = _LEGACY_CHECK_FEATURE if legacy else _REPORT_CHECK_FEATURE
    answer = _runtime(
        {
            "op": "finish-report",
            "finish_report": {
                **_roots(context),
                "guard_home": str(context.guard_home),
                "workflow": workflow,
                "transport_error": transport_error,
                **({"verify_report": True} if verify_report and not legacy else {}),
                **({"advancement_error": advancement_error} if advancement_error else {}),
            },
        },
        feature=feature,
        timeout_seconds=2 * _TIMEOUT_SECONDS,
    )
    if not verify_report:
        return answer
    if legacy:
        checked = _runtime(
            {
                "op": "check-report",
                "report_check": {
                    "guard_home": str(context.guard_home),
                    "workflow": workflow,
                    "report": answer,
                    "transport_error": transport_error,
                    "advancement_error": advancement_error,
                },
            },
            feature=_LEGACY_CHECK_FEATURE,
        )
        if checked.get("verified") is not True:
            raise SweepUnavailableError("native hook removal report unverified")
        return answer
    report = answer.get("verified_report")
    if not isinstance(report, dict):
        raise SweepUnavailableError("native hook removal report unverified")
    return report


def abandoned_removal_workflow(
    context: HarnessContext,
    workflow: Mapping[str, object],
    *,
    harness: str | None,
    error: str | None,
) -> dict[str, object] | None:
    """Report acknowledged work using the launcher's read-only recovery mode."""
    unanswered = {"harness": harness, "error": error} if harness is not None and error is not None else None
    return runtime_answer(
        _ABANDONED_REPORT_FEATURE,
        _COMMAND,
        {
            "schema": _SCHEMA,
            "op": "finish-report",
            "finish_report": {
                "guard_home": str(context.guard_home),
                "abandoned_workflow": workflow,
                "unanswered": unanswered,
            },
        },
        output_limit=_OUTPUT_LIMIT,
        deadline=time.monotonic() + _ABANDONED_REPORT_TIMEOUT_SECONDS,
    )


def recover_removal_workflow(
    context: HarnessContext, workflow: Mapping[str, object], receipt_id: str
) -> dict[str, object] | None:
    """Look for a committed step after losing its reply."""
    return runtime_answer(
        _PROGRESS_RECEIPT_FEATURE,
        _COMMAND,
        {
            "schema": _SCHEMA,
            "op": "finish-report",
            "finish_report": {
                **_roots(context),
                "guard_home": str(context.guard_home),
                "receipt_workflow": workflow,
                "receipt_id": receipt_id,
            },
        },
        output_limit=_OUTPUT_LIMIT,
        deadline=time.monotonic() + _ABANDONED_REPORT_TIMEOUT_SECONDS,
    )


def supports_interrupted_report() -> bool:
    return runtime_offers(_INTERRUPTED_REPORT_FEATURE)


def interrupted_removal_report(
    context: HarnessContext, workflow: Mapping[str, object], receipt_id: str, error: str
) -> dict[str, object]:
    return _runtime(
        {
            "op": "finish-report",
            "finish_report": {
                "interrupted_workflow": {
                    **_roots(context),
                    "guard_home": str(context.guard_home),
                    "receipt_workflow": workflow,
                    "receipt_id": receipt_id,
                },
                "transport_error": error,
            },
        },
        feature=_INTERRUPTED_REPORT_FEATURE,
        timeout_seconds=2 * _TIMEOUT_SECONDS,
    )


def retire_removal_workflow(context: HarnessContext, workflow: Mapping[str, object], receipt_id: str) -> None:
    """Retire completed receipt data after the finish report arrived."""
    _ = runtime_answer(
        _PROGRESS_RECEIPT_FEATURE,
        _COMMAND,
        {
            "schema": _SCHEMA,
            "op": "finish-report",
            "finish_report": {
                **_roots(context),
                "guard_home": str(context.guard_home),
                "retired_workflow": workflow,
                "receipt_id": receipt_id,
            },
        },
        output_limit=_OUTPUT_LIMIT,
        deadline=time.monotonic() + _ABANDONED_REPORT_TIMEOUT_SECONDS,
    )


def _entries(value: object, keys: frozenset[str]) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise SweepUnavailableError("native hook sweep answer malformed")
    entries: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != keys or not all(isinstance(text, str) for text in item.values()):
            raise SweepUnavailableError("native hook sweep answer malformed")
        entries.append({str(key): str(text) for key, text in item.items()})
    return entries


_BACKUP_KEYS = frozenset({"harness", "original_path", "backup_path"})


def backup_entries(value: object) -> list[dict[str, str]]:
    return _entries(value, _BACKUP_KEYS | {"sha256"})


def retained_backups(entries: list[dict[str, str]]) -> list[dict[str, str]]:
    return [{key: entry[key] for key in _BACKUP_KEYS} for entry in entries if os.path.lexists(entry["backup_path"])]
