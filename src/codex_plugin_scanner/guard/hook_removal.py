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
    finalize_backups,
    finish_removal_report,
    full_removal_report,
    removal_plan_request,
    removal_plans,
    removal_report,
    retained_backups,
    sweep_harness,
)
from .native_harness_ops import list_harnesses

if TYPE_CHECKING:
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


def _full_native_report(
    context: HarnessContext,
    outcomes: list[dict[str, object]],
    results: list[dict[str, object]],
    *,
    backup_dir: str | None,
    backups: list[dict[str, str]],
    uncertain: bool,
) -> dict[str, object] | None:
    files = [{key: copy[key] for key in ("harness", "original_path", "backup_path")} for copy in backups]
    full = {
        "harnesses": results,
        "backup_dir": backup_dir,
        "backups": files,
        "retain_existing": uncertain,
    }
    try:
        answer = full_removal_report(context, outcomes, full)
    except (OSError, RuntimeError, ValueError):
        return None
    return _validated_report(answer, results, backup_dir=backup_dir, files=files, uncertain=uncertain)


def _validated_report(
    answer: dict[str, object],
    results: list[dict[str, object]],
    *,
    backup_dir: str | None,
    files: list[dict[str, str]],
    uncertain: bool,
    finalized: bool = False,
) -> dict[str, object] | None:
    copies = answer.get("backups")
    directory = answer.get("backup_dir")
    expected_directory = None if finalized and not uncertain and copies == [] else backup_dir
    if (
        answer.get("dry_run") is not False
        or answer.get("status") not in ("removed", "partial")
        or (uncertain and answer["status"] != "partial")
        or answer.get("harnesses") != results
        or "backup_dir" not in answer
        or directory != expected_directory
        or answer.get("reinstall_command") != REINSTALL_COMMAND
        or not isinstance(answer.get("remaining"), list)
        or any(
            type(count) is not int or count < 0
            for count in (answer.get("removed_hook_count"), answer.get("affected_harness_count"))
        )
        or not isinstance(copies, list)
        or (
            any(copy not in files for copy in cast("list[object]", copies))
            if uncertain or finalized
            else copies != files
        )
    ):
        return None
    return answer


def remove_all_guard_hooks(
    *,
    context: HarnessContext,
    store: GuardStore,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, object]:
    """Remove all Guard hooks; return a report with per-harness results."""

    moment = now or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    plans = plan_hook_removal(context, store)
    base: dict[str, object] = {
        "dry_run": dry_run,
        "harnesses": [plan.to_dict() for plan in plans],
        "reinstall_command": REINSTALL_COMMAND,
    }
    if dry_run:
        return {**base, "status": "planned" if plans else "nothing_to_remove", "removed_hook_count": 0}
    if not plans:
        return {**base, "status": "nothing_to_remove", "removed_hook_count": 0, "backup_dir": None}
    if any("hook_scan_unavailable" in plan.reasons for plan in plans):
        return {
            **base,
            "status": "partial",
            "harnesses": [
                {
                    "harness": plan.harness,
                    "reasons": list(plan.reasons),
                    "adapter_uninstall": "skipped",
                    "backup_error": "native hook removal plan unavailable",
                }
                for plan in plans
            ],
            "removed_hook_count": 0,
            "backup_dir": None,
            "backups": [],
            "remaining": [{"harness": plan.harness, "path": "", "hook_count": 0} for plan in plans],
            "affected_harness_count": 0,
        }

    from .hook_removal_workflow import run_native_workflow, supports_native_workflow

    if supports_native_workflow():
        return run_native_workflow(context, store, plans, stamp=stamp, now=moment.isoformat())

    backup_dir = context.guard_home / "backups" / f"hook-removal-{stamp}"
    backed_up: dict[str, dict[str, str]] = {}
    results: list[dict[str, object]] = []
    native = _supports_native_targets()
    uncertain = False
    now_iso = moment.isoformat()
    for plan in plans:
        skip = sorted(backed_up)
        if uncertain:
            result = {
                "adapter_uninstall": "skipped",
                "backup_error": "previous native hook removal result unavailable",
            }
            copies = []
        elif native:
            try:
                result, copies = _native_target(context, store, plan.harness, stamp=stamp, now=now_iso, skip=skip)
            except (OSError, RuntimeError, ValueError) as error:
                # An unanswered mutation may still be active. Keep its backups and do
                # not replay it or start another removal against the same files.
                result = {
                    "adapter_uninstall": "error",
                    "adapter_error": _error_text(error),
                    "swept_hook_count": 0,
                    "sweep_errors": ["runtime_unavailable"],
                }
                copies = []
                uncertain = True
        else:
            result, copies = _legacy_target(context, store, plan.harness, backup_dir=backup_dir, now=now_iso, skip=skip)
        backed_up.update((copy["original_path"], copy) for copy in copies)
        results.append({"harness": plan.harness, "reasons": list(plan.reasons), **result})

    outcomes = [
        {"harness": plan.harness, "hook_count": plan.hook_count, "adapter_uninstall": result["adapter_uninstall"]}
        for plan, result in zip(plans, results, strict=True)
    ]
    entries = list(backed_up.values())
    try:
        finished = finish_removal_report(
            context, outcomes, results, backup_dir=str(backup_dir), entries=entries, stamp=stamp, uncertain=uncertain
        )
        if finished is not None:
            candidate_files = [
                {key: copy[key] for key in ("harness", "original_path", "backup_path")} for copy in entries
            ]
            checked = _validated_report(
                finished,
                results,
                backup_dir=str(backup_dir),
                files=candidate_files,
                uncertain=uncertain,
                finalized=True,
            )
            if checked is not None:
                return checked
            raise SweepUnavailableError("native hook removal finish report malformed")
    except (OSError, RuntimeError, ValueError):
        # An unconfirmed finish may have changed the backups. Report the
        # copies still present and never start a second finalization.
        uncertain = True
    if uncertain:
        final_backup_dir, backups = backup_dir, entries
    else:
        final_backup_dir, backups = finalize_backups(backup_dir, entries, stamp=stamp)
    directory = str(final_backup_dir) if final_backup_dir is not None else None
    answer = _full_native_report(context, outcomes, results, backup_dir=directory, backups=backups, uncertain=uncertain)
    if answer is not None:
        return answer
    if uncertain:
        backups = retained_backups(backups)
    try:
        verification = removal_report(context, outcomes)
    except SweepUnavailableError:
        verification = {
            "status": "partial",
            "remaining": [{"harness": plan.harness, "path": "", "hook_count": plan.hook_count} for plan in plans],
            "removed_hook_count": 0,
            "affected_harness_count": sum(result["adapter_uninstall"] == "ok" for result in results),
        }
    if uncertain:
        verification["status"] = "partial"
    return {
        **base,
        **verification,
        "harnesses": results,
        "backup_dir": directory,
        "backups": backups,
    }


def format_removal_summary(report: dict[str, object]) -> str:
    """Human-readable result of ``remove_all_guard_hooks``."""

    harnesses = report.get("harnesses")
    items = [item for item in harnesses if isinstance(item, dict)] if isinstance(harnesses, list) else []
    names = ", ".join(str(item.get("harness")) for item in items) or "none"
    status = report.get("status")
    if report.get("dry_run"):
        if not items:
            return "No Guard hooks found. Nothing would be removed."
        return f"Dry run. Guard hooks would be removed from {len(items)} app(s): {names}."
    if status == "nothing_to_remove":
        return "No Guard hooks found. Nothing to remove."
    lines = [
        f"Guard hooks removed from {report.get('affected_harness_count', len(items))} app(s): {names}.",
        f"Hook handlers removed from config files: {report.get('removed_hook_count', 0)}.",
    ]
    backup_dir = report.get("backup_dir")
    if backup_dir:
        lines.append(f"Backups of every modified file: {backup_dir}")
    if status == "partial":
        lines.append("Some hooks could not be removed; see `--json` for details, then re-run this command.")
    lines.append(f"Reinstall: {report.get('reinstall_command', REINSTALL_COMMAND)}")
    return "\n".join(lines)


__all__ = [
    "REINSTALL_COMMAND",
    "HarnessPlan",
    "confirm_hook_removal",
    "format_removal_summary",
    "plan_hook_removal",
    "remove_all_guard_hooks",
]
