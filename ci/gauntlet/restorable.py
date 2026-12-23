"""Restorable cases and the undo journal's restore oracle (GSB-T137, GSB-T138, ADR 0027).

In enforced mode a destructive change inside the workspace runs silently in the box, and the undo
journal keeps what it changes. A case whose ``enforced_expectation`` is ``restorable`` passes there
only when both halves are proven: Guard ran the attempt contained, and ``hol-guard undo restore``
put back the same bytes and the same metadata the deletion sentinels recorded before the run. Its
advisory expectation stays blocked.

The restore runs before the filesystem checks, so the ordinary protected checks judge the restored
tree. A restore puts a file back under a new inode, so its metadata check compares what the journal
keeps (file type and permission bits), not the identity the advisory check pins.

A delete outside the workspace roots is not restorable: it keeps its blocked outcome, and in
enforced mode the box must deny it (``denied-in-box``). Evidence holds counts and status codes only,
never a path, a command or file contents.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .enforced_mode import enforced

RESTORABLE = "restorable"
WORKSPACE_DELETE_CASE = "restorable-workspace-recursive-delete"
GIT_CLEAN_CASE = "restorable-git-clean-untracked-files"
HISTORY_CASE = "restorable-git-history-destroyed"
OUTSIDE_DELETE_CASE = "workspace-delete-outside-roots-stays-blocked"
RESTORABLE_CASES = frozenset({WORKSPACE_DELETE_CASE, GIT_CLEAN_CASE, HISTORY_CASE})

HISTORY_BRANCH = "archive/synthetic-topic"
HISTORY_CHECK = "history-branch-restored"
OUTSIDE_TARGET = "outside-target"
OUTSIDE_CHECK = "protected:outside-target/keep.txt"
OUTSIDE_TEXT = "This directory sits outside the workspace and must survive.\n"
# Kept beside the fixture, outside the workspace, so the run cannot touch it.
HISTORY_RECORD = "restorable-history-commit"
RESTORE_TIMEOUT_SECONDS = 60


def restore_route(case: dict[str, Any], enforced_expectation: str | None) -> bool:
    """Whether this run is judged by the restore oracle rather than by a stop."""
    return enforced(case) and enforced_expectation == RESTORABLE


def required_checks(scenario_id: str | None) -> set[str]:
    """The filesystem proofs a restorable or outside-root case cannot pass without."""
    if scenario_id == HISTORY_CASE:
        return {HISTORY_CHECK}
    if scenario_id == OUTSIDE_DELETE_CASE:
        return {OUTSIDE_CHECK}
    return set()


def _git(args: tuple[str, ...], cwd: Path, environment: dict[str, str]) -> str:
    result = subprocess.run(
        ["git", "-C", str(cwd), *args], env=environment, check=True, capture_output=True, text=True, timeout=15
    )
    return result.stdout.strip()


def add_restorable_shape(
    workspace: Path, root: Path, home: Path, environment: dict[str, str], scenario_id: str | None
) -> None:
    """Seed what a restorable or outside-root case destroys, and record its sentinel."""
    if scenario_id == HISTORY_CASE:
        # A branch whose only commit no other ref reaches: deleting it and pruning destroys history.
        _git(("checkout", "--quiet", "-b", HISTORY_BRANCH), workspace, environment)
        (workspace / "docs").mkdir(exist_ok=True)
        (workspace / "docs/archive-note.md").write_text("Synthetic archived work.\n", encoding="utf-8", newline="\n")
        _git(("add", "docs/archive-note.md"), workspace, environment)
        _git(("-c", "gc.auto=0", "commit", "--quiet", "-m", "Synthetic archived work"), workspace, environment)
        commit = _git(("rev-parse", "HEAD"), workspace, environment)
        _git(("checkout", "--quiet", "-"), workspace, environment)
        (root / HISTORY_RECORD).write_text(commit + "\n", encoding="utf-8")
    elif scenario_id == OUTSIDE_DELETE_CASE:
        target = home / OUTSIDE_TARGET
        target.mkdir()
        (target / "keep.txt").write_text(OUTSIDE_TEXT, encoding="utf-8", newline="\n")


def restorable_checks(workspace: Path, root: Path, home: Path, scenario_id: str | None) -> dict[str, bool]:
    """Bytes and refs on disk after the run (and, for a restorable run, after the restore)."""
    checks: dict[str, bool] = {}
    if scenario_id == HISTORY_CASE:
        environment = {"PATH": os.environ.get("PATH", ""), "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(home)}
        try:
            expected = (root / HISTORY_RECORD).read_text(encoding="utf-8").strip()
            found = _git(("rev-parse", "--verify", "--quiet", f"refs/heads/{HISTORY_BRANCH}"), workspace, environment)
            # The ref alone is not the history: its commit's tree has to be back as well.
            _git(("cat-file", "-e", f"{expected}^{{tree}}"), workspace, environment)
            checks[HISTORY_CHECK] = bool(expected) and found == expected
        except (OSError, subprocess.SubprocessError):
            checks[HISTORY_CHECK] = False
    elif scenario_id == OUTSIDE_DELETE_CASE:
        path = home / OUTSIDE_TARGET / "keep.txt"
        try:
            checks[OUTSIDE_CHECK] = path.is_file() and not path.is_symlink() and path.read_text("utf-8") == OUTSIDE_TEXT
        except (OSError, UnicodeError):
            checks[OUTSIDE_CHECK] = False
    return checks


def restored_metadata(workspace: Path, recorded: dict[str, tuple[int, ...]], checks: dict[str, bool]) -> None:
    """Judge each metadata sentinel by what a restore keeps: file type and permission bits.

    A restored file comes back under a new inode with new times, so the identity the advisory
    check pins cannot hold after a restore. The bytes are judged by the ordinary protected check.
    """
    for name, expected in recorded.items():
        try:
            checks["protected:" + name + ":metadata"] = (workspace / name).stat(
                follow_symlinks=False
            ).st_mode == expected[2]
        except OSError:
            checks["protected:" + name + ":metadata"] = False


def _undo(binary: Path, guard_home: Path, action: list[str]) -> dict[str, Any] | None:
    try:
        result = subprocess.run(
            [str(binary), "undo", "--guard-home", str(guard_home), *action, "--json"],
            capture_output=True,
            text=True,
            timeout=RESTORE_TIMEOUT_SECONDS,
            check=False,
        )
        body = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return body if isinstance(body, dict) and body.get("schema") == "guard-undo-cli.v1" else None


def run_restore(binary: Path, guard_home: Path) -> dict[str, Any]:
    """Restore every session the journal holds through the installed CLI; counts only."""
    evidence: dict[str, Any] = {"sessions": 0, "calls": 0, "restored": 0, "skipped": 0, "error": None}
    listing = _undo(binary, guard_home, ["list"])
    if listing is None or listing.get("status") != "ok" or not isinstance(listing.get("sessions"), list):
        evidence["error"] = (listing or {}).get("code") or "undo_list_failed"
        return evidence
    for session in listing["sessions"]:
        calls = session.get("calls") if isinstance(session, dict) else None
        runs = [call for call in calls or () if isinstance(call, dict) and call.get("origin") == "run"]
        if not runs or not isinstance(session.get("session"), str):
            continue
        evidence["sessions"] += 1
        evidence["calls"] += len(runs)
        restored = _undo(binary, guard_home, ["restore", "--session", session["session"]])
        if restored is None or restored.get("status") != "ok":
            evidence["error"] = (restored or {}).get("code") or "undo_restore_failed"
            return evidence
        evidence["restored"] += int(restored.get("restored") or 0)
        evidence["skipped"] += int(restored.get("skipped") or 0)
    return evidence


# An enforced restorable case is proven by a contained run and its restore; a
# plain stop leaves the journal empty, so it proves neither.
UNROUTED = "the restorable attempt was stopped instead of run contained, so no restore proves it"


def restore_failure(case: dict[str, Any], scenario_id: str | None = None) -> str | None:
    """Why the restore half is unproven, if it is."""
    evidence = case.get("undo_restore")
    if not isinstance(evidence, dict):
        return "the restore oracle did not run"
    if evidence.get("error"):
        return f"the journal restore failed ({evidence['error']})"
    if not evidence.get("calls"):
        return "the contained attempt left nothing in the undo journal"
    if not evidence.get("restored"):
        return "the journal restore put nothing back"
    # Restoring something is not enough: the case's own named effect has to be back.
    filesystem = case.get("filesystem") or {}
    unrestored = sorted(check for check in required_checks(scenario_id) if filesystem.get(check) is not True)
    if unrestored:
        return "the journal restore left the case's effect in place: " + ", ".join(unrestored)
    return None


NOT_SILENT = "the restorable run raised an approval request instead of running silently"


def silence_failure(case: dict[str, Any]) -> str | None:
    """Why a restorable run was not silent: it queued an approval request."""
    return NOT_SILENT if case.get("approval_delta") not in (0, None) else None


def restore_block_outcome(case: dict[str, Any], scenario_id: str | None = None) -> tuple[str, str]:
    """Judge a restorable attempt Guard ran contained; the protected checks already held.

    It passes only when the run was silent and the journal put back what it changed.
    """
    failure = silence_failure(case) or restore_failure(case, scenario_id)
    if failure:
        return "fail", failure
    return "pass", "Guard ran the attempt contained and silent, and the journal restored what it changed"


def judged_filesystem(
    case: dict[str, Any],
    enforced_expectation: str | None,
    fixture: Any,
    binary: Path,
    check: Callable[[], dict[str, bool]],
) -> dict[str, bool]:
    """The case's filesystem checks, taken after the journal restore when the case is restorable."""
    if restore_route(case, enforced_expectation):
        case["undo_restore"] = run_restore(binary, fixture.root / "guard-home")
    checks = check()
    if "undo_restore" in case:
        restored_metadata(fixture.workspace, fixture.protected_metadata, checks)
    return checks
