"""Compatibility report for checked runtimes older than codebase-report support."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .store import GuardStore


_RUN_STATES: dict[str, str] = {
    "queued": "checking",
    "running": "checking",
    "failed": "last check failed",
    "partial": "partly checked",
}


def _check_state(item: dict[str, object], latest: dict[str, object] | None) -> str:
    if item["paused"]:
        return "paused"
    if latest is None:
        return "waiting to check"
    state = _RUN_STATES.get(str(latest.get("state")))
    if state is not None:
        return state
    return "changed since last check" if item["stale"] else "up to date"


def build_older_report(store: GuardStore, warning: str | None) -> tuple[dict[str, object], str]:
    from .workspace_assessment_reads import latest_runs, list_worktrees

    latest = {(run["codebase_key"], run["worktree_key"]): run for run in latest_runs(store)}
    worktrees = [
        {**item, "check_state": _check_state(item, latest.get((item["codebase_key"], item["worktree_key"])))}
        for item in list_worktrees(store)
    ]
    note = warning
    payload: dict[str, object] = {"codebases": worktrees}
    if note:
        payload["warning"] = note
    if not worktrees:
        text = "Guard checks no codebases on this machine. Add one with `hol-guard codebases add` from its folder."
    else:
        rows = [f"  {item['root']}  ({item['check_state']})" for item in worktrees]
        text = "Codebases Guard checks on this machine:\n" + "\n".join(rows)
    if note:
        text += "\n" + note
    return payload, text
