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

import os
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path

from .harness_context import HarnessContext
from .mdm.runtime_request import runtime_answer, runtime_offers

_DISCOVERY_FEATURE = "native-hook-removal-discovery-v1"
_SCOPED_ACTIONS_FEATURE = "native-hook-removal-scoped-actions-v1"
_PLAN_FEATURE = "native-hook-removal-plan-v1"
_PREFLIGHT_FEATURE = "native-hook-removal-preflight-v1"
_REPORT_FEATURE = "native-hook-removal-report-v1"
_FULL_REPORT_FEATURE = "native-hook-removal-full-report-v1"
_FINISH_REPORT_FEATURE = "native-hook-removal-finish-report-v1"
_WORKFLOW_FEATURE = "native-hook-removal-workflow-v1"
_ABANDONED_REPORT_FEATURE = "native-hook-removal-abandoned-report-v1"
_PROGRESS_RECEIPT_FEATURE = "native-hook-removal-progress-receipt-v1"
_BACKUP_FEATURE = "native-hook-removal-backup-v1"
_COMMAND = "hook-removal-sweep"
_SCHEMA = "hook-removal-sweep.v1"
_OUTPUT_LIMIT = 4 * 1024 * 1024
_TIMEOUT_SECONDS = 60.0
_ABANDONED_REPORT_TIMEOUT_SECONDS = 5.0


class BackupError(OSError):
    """A config file could not be backed up, so its harness must not be edited."""


class SweepUnavailableError(OSError):
    """The native runtime could not scan or rewrite the hook files."""


@dataclass(frozen=True)
class SweepFileResult:
    path: Path
    removed: int = 0
    wrote: bool = False
    error: str | None = None
    event_names: tuple[str, ...] = ()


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


def _answer(request: Mapping[str, object], key: str, *, feature: str) -> object:
    answer = _runtime(request, feature=feature)
    if key not in answer:
        raise SweepUnavailableError("native hook sweep unavailable")
    return answer[key]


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


def _result(value: object) -> SweepFileResult:
    if not isinstance(value, dict):
        raise SweepUnavailableError("native hook sweep answer malformed")
    path = value.get("path")
    removed = value.get("removed")
    wrote = value.get("wrote")
    error = value.get("error")
    events = value.get("event_names")
    if (
        not isinstance(path, str)
        or not isinstance(removed, int)
        or isinstance(removed, bool)
        or removed < 0
        or not isinstance(wrote, bool)
        or (error is not None and not isinstance(error, str))
        or not isinstance(events, list)
        or not all(isinstance(name, str) for name in events)
    ):
        raise SweepUnavailableError("native hook sweep answer malformed")
    return SweepFileResult(path=Path(path), removed=removed, wrote=wrote, error=error, event_names=tuple(events))


def _roots(context: HarnessContext) -> dict[str, object]:
    workspace = context.workspace_dir
    return {
        "home": str(context.home_dir.absolute()),
        "workspace": str(workspace.absolute()) if workspace is not None else None,
    }


def _scope(harness: str, context: HarnessContext) -> dict[str, object]:
    return {"harness": harness, **_roots(context)}


def removal_plan_request(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> dict[str, object]:
    return {**_roots(context), "harnesses": list(harnesses), "active": sorted(active)}


def removal_plans(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> list[object]:
    plan = removal_plan_request(context, harnesses, active)
    rows = _answer({"op": "plan", "plan": plan}, "plans", feature=_PLAN_FEATURE)
    if not isinstance(rows, list):
        raise SweepUnavailableError("native hook removal plan malformed")
    return rows


def supports_removal_preflight() -> bool:
    return runtime_offers(_PREFLIGHT_FEATURE)


def removal_preflight(
    context: HarnessContext, harnesses: tuple[str, ...], active: set[str], *, dry_run: bool
) -> dict[str, object]:
    return _runtime(
        {"op": "preflight", "plan": removal_plan_request(context, harnesses, active), "dry_run": dry_run},
        feature=_PREFLIGHT_FEATURE,
    )


def removal_report(context: HarnessContext, outcomes: list[dict[str, object]]) -> dict[str, object]:
    """Read the runtime's post-removal verification and counts."""
    answer = _runtime(
        {"op": "report", "report": {**_roots(context), "outcomes": outcomes}},
        feature=_REPORT_FEATURE,
    )
    if (
        set(answer) != {"status", "remaining", "removed_hook_count", "affected_harness_count"}
        or answer.get("status") not in ("removed", "partial")
        or not isinstance(answer.get("remaining"), list)
        or any(
            not isinstance(count, int) or isinstance(count, bool) or count < 0
            for count in (answer.get("removed_hook_count"), answer.get("affected_harness_count"))
        )
    ):
        raise SweepUnavailableError("native hook removal report malformed")
    return answer


def full_removal_report(
    context: HarnessContext, outcomes: list[dict[str, object]], full: Mapping[str, object]
) -> dict[str, object]:
    """Ask the read-only verifier to assemble the complete report."""
    return _runtime(
        {"op": "report", "report": {**_roots(context), "outcomes": outcomes, "full": full}},
        feature=_FULL_REPORT_FEATURE,
    )


def finish_removal_report(
    context: HarnessContext,
    outcomes: list[dict[str, object]],
    results: list[dict[str, object]],
    *,
    backup_dir: str,
    entries: list[dict[str, str]],
    stamp: str,
    uncertain: bool,
) -> dict[str, object] | None:
    """Ask a current runtime to finish backups and verify the removal once."""
    if not runtime_offers(_FINISH_REPORT_FEATURE):
        return None
    return _runtime(
        {
            "op": "finish-report",
            "finish_report": {
                "report": {**_roots(context), "outcomes": outcomes},
                "harnesses": results,
                "backup_dir": backup_dir,
                "entries": entries,
                "stamp": stamp,
                "retain_existing": uncertain,
            },
        },
        feature=_FINISH_REPORT_FEATURE,
        timeout_seconds=2 * _TIMEOUT_SECONDS,
    )


def finish_removal_workflow(
    context: HarnessContext, workflow: Mapping[str, object], *, transport_error: str | None
) -> dict[str, object]:
    return _runtime(
        {
            "op": "finish-report",
            "finish_report": {
                **_roots(context),
                "guard_home": str(context.guard_home),
                "workflow": workflow,
                "transport_error": transport_error,
            },
        },
        feature=_WORKFLOW_FEATURE,
        timeout_seconds=2 * _TIMEOUT_SECONDS,
    )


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


def sweep_harness(harness: str, context: HarnessContext, *, dry_run: bool) -> dict[str, object]:
    """Sweep this harness and return Rust's counts and per-file errors."""
    scope = _scope(harness, context)
    if not runtime_offers(_SCOPED_ACTIONS_FEATURE):
        legacy_request = {"op": "sweep", "dry_run": dry_run, "scope": scope}
        legacy_reply = _answer(legacy_request, "files", feature=_DISCOVERY_FEATURE)
        if not isinstance(legacy_reply, list):
            raise SweepUnavailableError("native hook sweep answer malformed")
        files = [_result(item) for item in legacy_reply]
        return {
            "swept_hook_count": sum(item.removed for item in files),
            "sweep_errors": [f"{item.path.name}:{item.error}" for item in files if item.error],
        }
    answer = _runtime(
        {"op": "sweep-summary", "dry_run": dry_run, "scope": scope},
        feature=_SCOPED_ACTIONS_FEATURE,
    )
    count = answer.get("swept_hook_count")
    errors = answer.get("sweep_errors")
    if (
        set(answer) != {"swept_hook_count", "sweep_errors"}
        or not isinstance(count, int)
        or isinstance(count, bool)
        or count < 0
        or not isinstance(errors, list)
        or not all(isinstance(error, str) for error in errors)
    ):
        raise SweepUnavailableError("native hook sweep answer malformed")
    return answer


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


def backup_harness_files(
    backup_dir: Path, harness: str, context: HarnessContext, *, skip: Collection[str]
) -> list[dict[str, str]]:
    """Discover and copy this harness's existing files outside ``skip``.

    Returns one entry per copy, with the copied bytes' ``sha256``. Raises
    ``BackupError`` when any file cannot be copied (the runtime removes this
    harness's copies again).
    """

    scope = _scope(harness, context)
    common = {"backup_dir": str(backup_dir), "skip": sorted(skip)}
    if runtime_offers(_SCOPED_ACTIONS_FEATURE):
        answer = _runtime(
            {"op": "prepare-backup", "scope": scope, **common},
            feature=_SCOPED_ACTIONS_FEATURE,
            timeout_seconds=2 * _TIMEOUT_SECONDS,
        )
    else:
        files = _answer({"op": "files", "scope": scope}, "files", feature=_DISCOVERY_FEATURE)
        if not isinstance(files, list) or not all(isinstance(item, str) for item in files):
            raise SweepUnavailableError("native hook sweep answer malformed")
        answer = _runtime({"op": "backup", "harness": harness, "candidates": files, **common}, feature=_BACKUP_FEATURE)
    if answer.get("outcome") == "error":
        raise BackupError(str(answer.get("error", "backup_failed")))
    if answer.get("outcome") != "ok":
        raise SweepUnavailableError("native hook sweep answer malformed")
    return backup_entries(answer.get("entries"))


def finalize_backups(
    backup_dir: Path, entries: list[dict[str, str]], *, stamp: str
) -> tuple[Path | None, list[dict[str, str]]]:
    """Keep copies of files that changed, drop the rest, and write the manifest.

    Without a runtime answer every copy that still exists is kept, since
    nothing proved its file unchanged. The runtime may have removed some
    copies before the answer was lost, so the report lists only the copies
    still on disk.
    """

    request = {"op": "finalize-backups", "backup_dir": str(backup_dir), "stamp": stamp, "entries": entries}
    try:
        answer = _runtime(request, feature=_BACKUP_FEATURE)
        kept = _entries(answer.get("files"), _BACKUP_KEYS)
    except SweepUnavailableError:
        kept = retained_backups(entries)
        return (backup_dir if kept else None), kept
    directory = answer.get("backup_dir")
    return (Path(directory) if isinstance(directory, str) else None), kept


__all__ = [
    "BackupError",
    "SweepFileResult",
    "SweepUnavailableError",
    "backup_harness_files",
    "finalize_backups",
    "removal_plans",
    "removal_report",
    "sweep_harness",
]
