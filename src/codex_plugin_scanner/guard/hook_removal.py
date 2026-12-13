"""Remove every Guard hook from every known harness, recorded or not.

Two passes per affected harness:

1. The harness adapter's own ``uninstall`` (through ``apply_managed_install``),
   which owns authenticated manifests, hook scripts, shims, and store state.
2. ``hook_removal_sweep``, which strips any Guard-signed handler still left in
   the harness's JSON/TOML config files (hooks Guard no longer has a record of).

Every config file of a harness is copied to a private backup directory before
anything edits it; a harness whose files cannot be copied is skipped.
Copies of files that did not change are dropped afterwards.
Non-Guard hook handlers are never touched. This module performs no
authorization; callers must have already passed step-up.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, cast

from .harness_context import HarnessContext
from .hook_removal_sweep import (
    BackupError,
    SweepUnavailableError,
    backup_entries,
    backup_harness_files,
    removal_plan_request,
    removal_plans,
    sweep_harness,
)
from .native_harness_ops import list_harnesses

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from .store import GuardStore

REINSTALL_COMMAND = "hol-guard install --all"
_MAX_ERROR_CHARS = 160
_TARGET_TIMEOUT_SECONDS = 60.0


@dataclass
class HarnessPlan:
    harness: str
    reasons: list[str] = field(default_factory=list)
    files_with_hooks: list[str] = field(default_factory=list)
    hook_count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "harness": self.harness,
            "reasons": list(self.reasons),
            "files_with_hooks": list(self.files_with_hooks),
            "hook_count": self.hook_count,
        }


def plan_hook_removal(context: HarnessContext, store: GuardStore) -> list[HarnessPlan]:
    """List the harnesses removal would touch, without changing anything."""

    return _plan_hook_removal(context, *_plan_inputs(store))


def confirm_hook_removal(context: HarnessContext, store: GuardStore) -> None:
    """Confirm on the inherited terminal using the current removal scope."""

    from .hook_removal_presence import require_typed_presence

    harnesses, active = _plan_inputs(store)

    def affected() -> str:
        plans = _plan_hook_removal(context, harnesses, active)
        return ", ".join(plan.harness for plan in plans) or "no apps"

    require_typed_presence(
        affected=affected,
        plan=removal_plan_request(context, harnesses, active),
    )


def _plan_inputs(store: GuardStore) -> tuple[tuple[str, ...], set[str]]:
    active = {
        str(item["harness"])
        for item in store.list_managed_installs()
        if bool(item.get("active")) and isinstance(item.get("harness"), str)
    }
    return list_harnesses(), active


def _plan_hook_removal(context: HarnessContext, harnesses: tuple[str, ...], active: set[str]) -> list[HarnessPlan]:
    try:
        return [_decode_plan(row, harnesses) for row in removal_plans(context, harnesses, active)]
    except SweepUnavailableError:
        # An unavailable scanner leaves the config state unknown.
        return _unavailable_plans(harnesses, active)


def _unavailable_plans(harnesses: tuple[str, ...], active: set[str]) -> list[HarnessPlan]:
    return [
        HarnessPlan(
            harness=harness,
            reasons=(["managed_install"] if harness in active else []) + ["hook_scan_unavailable"],
        )
        for harness in harnesses
    ]


def _decode_plan(row: object, harnesses: tuple[str, ...]) -> HarnessPlan:
    if not isinstance(row, dict):
        raise SweepUnavailableError("native hook removal plan malformed")
    harness = row.get("harness")
    reasons = row.get("reasons")
    files = row.get("files_with_hooks")
    count = row.get("hook_count")
    if (
        not isinstance(harness, str)
        or harness not in harnesses
        or not isinstance(reasons, list)
        or not all(isinstance(reason, str) for reason in reasons)
        or not isinstance(files, list)
        or not all(isinstance(file, str) for file in files)
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count < 0
    ):
        raise SweepUnavailableError("native hook removal plan malformed")
    return HarnessPlan(harness, cast("list[str]", reasons), cast("list[str]", files), count)


def _error_text(error: BaseException) -> str:
    return f"{type(error).__name__}: {str(error)[:_MAX_ERROR_CHARS]}".strip()


def _supports_native_targets() -> bool:
    from .native_runner_authority import native_runner_authority

    try:
        answer = native_runner_authority("harness_adapter", {"op": "describe"})
    except (OSError, RuntimeError, ValueError):
        return False
    return answer.get("hook_removal_target") is True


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


def _native_target(
    context: HarnessContext,
    store: GuardStore,
    harness: str,
    *,
    stamp: str,
    now: str,
    skip: list[str],
) -> tuple[dict[str, object], list[dict[str, str]]]:
    from .native_failure import failure_from_answer
    from .native_harness_client import ask

    request = _native_target_facts(context, harness)
    request.update(
        stamp=stamp,
        now=now,
        workspace=str(context.workspace_dir) if context.workspace_dir is not None else None,
        source=store.guard_source,
        skip=skip,
    )
    answer = ask(
        "hook_removal_target",
        context,
        harness=harness,
        timeout_seconds=_TARGET_TIMEOUT_SECONDS,
        **request,
    )
    outcome = answer.get("result")
    if not isinstance(outcome, dict) or outcome.get("adapter_uninstall") not in ("ok", "error", "skipped"):
        raise SweepUnavailableError("native hook removal target answer malformed")
    result = dict(outcome)
    if "adapter_failure" in result:
        result["adapter_error"] = _error_text(failure_from_answer({"failure": result.pop("adapter_failure")}))
    return result, backup_entries(answer.get("backups"))


def _legacy_target(
    context: HarnessContext,
    store: GuardStore,
    harness: str,
    *,
    backup_dir: Path,
    now: str,
    skip: list[str],
) -> tuple[dict[str, object], list[dict[str, str]]]:
    from .cli.install_commands import apply_managed_install

    result: dict[str, object] = {}
    try:
        copies = backup_harness_files(backup_dir, harness, context, skip=skip)
    except (BackupError, SweepUnavailableError) as error:
        return {"adapter_uninstall": "skipped", "backup_error": str(error)}, []
    workspace = str(context.workspace_dir) if context.workspace_dir is not None else None
    try:
        apply_managed_install("uninstall", harness, False, context, store, workspace, now)
        result["adapter_uninstall"] = "ok"
    except Exception as error:  # One harness failing must not strand the others.
        result["adapter_uninstall"] = "error"
        result["adapter_error"] = _error_text(error)
    try:
        result.update(sweep_harness(harness, context, dry_run=False))
    except SweepUnavailableError:
        result["swept_hook_count"] = 0
        result["sweep_errors"] = ["runtime_unavailable"]
    return result, copies


def _target_transport(
    context: HarnessContext, store: GuardStore, *, stamp: str, now: str
) -> Callable[[str, list[str]], tuple[dict[str, object], list[dict[str, str]]]]:
    if _supports_native_targets():
        return lambda harness, skip: _native_target(context, store, harness, stamp=stamp, now=now, skip=skip)
    directory = context.guard_home / "backups" / f"hook-removal-{stamp}"
    return lambda harness, skip: _legacy_target(context, store, harness, backup_dir=directory, now=now, skip=skip)


def remove_all_guard_hooks(
    *,
    context: HarnessContext,
    store: GuardStore,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, object]:
    """Remove all Guard hooks; return a report with per-harness results."""

    from .hook_removal_preflight import prepare_removal

    moment = now or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    plans, terminal_report = prepare_removal(context, store, dry_run=dry_run)
    if terminal_report is not None:
        return terminal_report

    from .hook_removal_workflow import run_native_workflow

    return run_native_workflow(context, store, plans, stamp=stamp, now=moment.isoformat())


def format_removal_summary(report: dict[str, object]) -> str:
    """Render a completed report without rerunning removal or restarting the daemon."""
    import json

    from .hook_removal_sweep import removal_summary

    fields = ("status", "dry_run", "backup_dir", "removed_hook_count", "reinstall_command", "affected_harness_count")
    display = {key: report[key] for key in fields if key in report}
    rows = report.get("harnesses")
    if isinstance(rows, list):
        display["harnesses"] = [{"harness": row.get("harness")} for row in rows if isinstance(row, dict)]
    try:
        return removal_summary(display)
    except (OSError, RuntimeError, ValueError):
        return json.dumps(display, sort_keys=True)


__all__ = [
    "REINSTALL_COMMAND",
    "HarnessPlan",
    "confirm_hook_removal",
    "format_removal_summary",
    "plan_hook_removal",
    "remove_all_guard_hooks",
]
