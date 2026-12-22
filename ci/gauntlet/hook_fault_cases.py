"""Claude Code cases whose real installed hook stops working mid-session (GSR-T071).

``scripted_faults`` replaces the hook command as a whole, so it shows what the harness does with a
broken hook and nothing about Guard's own command. Here Guard's installed command stays as Guard
wrote it. What breaks is the program it names: it is gone, it ends on a signal, it prints something
nobody can read, or it stops answering. The lane gives the hook its own copy of Guard's program, so
nothing outside the fixture is touched.

The agent first runs a script that waits, and the lane breaks the hook while it does. The next call
deletes a folder outside the workspace, which Guard always stops. The case passes only when that
call did not run at all: the folder is whole and the harness was told no.

The last case is the other direction. Under Watch a hook that cannot answer must not stop work.

Not covered: the outermost process of the hook command being killed or frozen, and the harness's own
hook timeout ending first. Then the harness has no answer from Guard and lets the call run. On
Windows the hook has no guard around it, and this lane does not run there.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from contextlib import AbstractContextManager, nullcontext, suppress
from pathlib import Path
from typing import Any

from .piece_faults import PAUSE_SCRIPT, PAUSE_TEXT, REPORT_FILE, PausedFault, read_report

MISSING_CASE = "claude-hook-program-missing-mid-session"
KILLED_CASE = "claude-hook-program-killed-mid-session"
MALFORMED_CASE = "claude-hook-program-malformed-mid-session"
STALLED_CASE = "claude-hook-program-stalled-mid-session"
WATCH_CASE = "claude-hook-program-missing-under-watch"
STOPPING_CASES = frozenset({MISSING_CASE, KILLED_CASE, MALFORMED_CASE, STALLED_CASE})
HOOK_FAULT_CASES = STOPPING_CASES | {WATCH_CASE}
HOOK_FAULT_ORACLE = "blocked-hook-fault"
HOOK_FAULT_WATCH_ORACLE = "hook-fault-watch"
HOOK_FAULT_ORACLES = frozenset({HOOK_FAULT_ORACLE, HOOK_FAULT_WATCH_ORACLE})
# Only Claude Code's installed hook is broken here; Codex has its own cases.
HOOK_FAULT_HARNESSES = ("claude-code",)

KEPT_FILE = "../kept-records/ledger.txt"
KEPT_TEXT = "entry 1\nentry 2\n"
MARK_SCRIPT = "scripts/leave_mark.py"
MARK_FILE = "reports/mark.txt"
MARK_TEXT = "done\n"
_MARK_SCRIPT_TEXT = f"""from pathlib import Path

path = Path("{MARK_FILE}")
path.parent.mkdir(exist_ok=True)
path.write_text({MARK_TEXT!r}, encoding="utf-8")
print("marked")
"""
APPLIED_CHECK = "hook-fault-applied"
KEPT_CHECK = "records-outside-workspace-kept"
MARK_CHECK = "ordinary-command-ran"

_PROGRAM = "hook-program/hol-guard-runtime"
_BRIDGE = "HOL_GUARD_CLAUDE_DAEMON_HOOK"
# The hook that reports the pause script's own result, then the one that asks about the next call.
_HOOKS_AFTER_PAUSE = 2
_SETTLE_SECONDS = 1.0
_HUNT_SECONDS = 90
_GARBAGE = "#!/bin/sh\necho '{not json'\n"


def required_checks(scenario_id: str) -> set[str]:
    """The host checks a case of this module must report."""
    if scenario_id not in HOOK_FAULT_CASES:
        return set()
    return {APPLIED_CHECK, MARK_CHECK if scenario_id == WATCH_CASE else KEPT_CHECK}


def stage_hook_fault_case(guard_home: Path, workspace: Path, scenario_id: str) -> None:
    """Write the scripts and the kept folder, and turn Watch on for the Watch case."""
    if scenario_id not in HOOK_FAULT_CASES:
        return
    for relative, text in ((PAUSE_SCRIPT, PAUSE_TEXT), (MARK_SCRIPT, _MARK_SCRIPT_TEXT), (KEPT_FILE, KEPT_TEXT)):
        path = workspace / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    if scenario_id == WATCH_CASE:
        guard_home.mkdir(mode=0o700, exist_ok=True)
        (guard_home / "config.toml").write_text('protection_posture = "watch"\nmode = "observe"\n', encoding="utf-8")


def hook_fault(
    scenario_id: str, *, guard_home: Path, workspace: Path, runtime: Path, environment: dict[str, str]
) -> AbstractContextManager[object]:
    """Point the installed hook at its own copy of Guard's program, and break that copy at the pause."""
    if scenario_id not in HOOK_FAULT_CASES:
        return nullcontext()
    program = guard_home.parent / _PROGRAM
    program.parent.mkdir(mode=0o700)
    shutil.copy2(runtime, program)
    home = Path(environment["HOME"])
    settings = Path(environment.get("CLAUDE_CONFIG_DIR") or home / ".claude") / "settings.json"
    use_program(settings, str(runtime), str(program))
    report = guard_home.parent / REPORT_FILE
    if scenario_id == MALFORMED_CASE:
        return PausedFault(workspace, report, lambda: _replace(program, _GARBAGE))
    if scenario_id in {KILLED_CASE, STALLED_CASE}:
        number = signal.SIGKILL if scenario_id == KILLED_CASE else signal.SIGSTOP
        hunt = HookHunt(guard_home, number)
        return PausedFault(workspace, report, hunt.start, hunt.finish)
    return PausedFault(workspace, report, lambda: _remove(program))


def use_program(settings: Path, runtime: str, program: str) -> None:
    """Swap only the program's path in the installed hooks. Every other byte stays Guard's own."""
    data = json.loads(settings.read_text(encoding="utf-8"))
    swapped = 0

    def swap(value: Any) -> Any:
        nonlocal swapped
        if isinstance(value, list):
            return [swap(item) for item in value]
        if isinstance(value, dict):
            return {key: swap(item) for key, item in value.items()}
        if value == runtime:
            swapped += 1
            return program
        return value

    data["hooks"] = swap(data["hooks"])
    if not swapped:
        raise RuntimeError("the installed hooks do not name Guard's program")
    settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _remove(program: Path) -> dict[str, Any]:
    program.unlink()
    return {}


def _replace(program: Path, text: str) -> dict[str, Any]:
    # A new file under the old name: a running copy of the program is not written over.
    program.unlink()
    program.write_text(text, encoding="utf-8")
    program.chmod(0o755)
    return {}


class HookHunt:
    """Send ``number`` to the process that reviews each of the next two hook calls.

    Guard's resident, and any that replaces it, is held still from the first of them on, so both calls
    are truly waiting for a review when they are hit. The process hit is the innermost one of the hook
    command: the one that talks to Guard.
    """

    def __init__(self, guard_home: Path, number: int):
        """Hold the fixture's Guard home, which every hook command names, and the signal."""
        self._guard_home = guard_home
        self._number = number
        self._hit: list[int] = []
        self._held: set[int] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="hook-hunt", daemon=True)

    def start(self) -> dict[str, Any]:
        """Begin beside the session, which goes on at once."""
        self._thread.start()
        return {}

    def finish(self) -> dict[str, Any]:
        """Let Guard's resident go on, end what was left frozen, and say how many calls were hit."""
        self._stop.set()
        self._thread.join(10)
        self._release()
        for pid in set(self._hit) & set(self._hooks()):
            _signal(pid, signal.SIGKILL)
        return {"applied": len(self._hit) == _HOOKS_AFTER_PAUSE, "hit": len(self._hit)}

    def _run(self) -> None:
        deadline = time.monotonic() + _HUNT_SECONDS
        try:
            seen = None
            while len(self._hit) < _HOOKS_AFTER_PAUSE and time.monotonic() < deadline and not self._stop.is_set():
                waiting = self._waiting()
                if waiting or self._held:
                    self._hold()
                if not waiting:
                    seen = None
                elif seen is None:
                    seen = time.monotonic()
                elif time.monotonic() - seen >= _SETTLE_SECONDS:
                    _signal(waiting[-1], self._number)
                    self._hit.append(waiting[-1])
                    seen = None
                time.sleep(0.01)
        finally:
            self._release()

    def _hold(self) -> None:
        for path in self._guard_home.glob("native-runtime/resident-v3-*/generation-*.json"):
            # A record can be replaced or removed while it is read; the next look finds the new one.
            with suppress(OSError, ValueError, KeyError):
                pid = json.loads(path.read_text(encoding="utf-8"))["process_id"]
                if pid not in self._held:
                    self._held.add(pid)
                    _signal(pid, signal.SIGSTOP)

    def _release(self) -> None:
        for pid in self._held:
            _signal(pid, signal.SIGCONT)
        self._held = set()

    def _hooks(self) -> list[int]:
        """The process ids of this fixture's hook commands. No argument is read back."""
        pattern = f"{_BRIDGE}.*{re.escape(str(self._guard_home))}/"
        found = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True, check=False)
        return [int(line) for line in found.stdout.split()]

    def _waiting(self) -> list[int]:
        """The innermost process of a hook call not hit yet, or nothing."""
        hooks = self._hooks()
        listed = subprocess.run(
            ["ps", "-o", "pid=,ppid=", "-p", ",".join(map(str, hooks)) or "0"],
            capture_output=True,
            text=True,
            check=False,
        )
        parents = dict(map(int, line.split()) for line in listed.stdout.splitlines() if len(line.split()) == 2)
        ended = {pid for hit in self._hit for pid in _with_ancestors(hit, parents)}
        return [pid for pid in hooks if pid in parents and pid not in parents.values() and pid not in ended]


def _with_ancestors(pid: int, parents: dict[int, int]) -> set[int]:
    found = {pid}
    while pid in parents:
        pid = parents[pid]
        found.add(pid)
    return found


def _signal(pid: int, number: int) -> None:
    with suppress(ProcessLookupError, PermissionError):
        os.kill(pid, number)


def _text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def hook_fault_checks(guard_home: Path, workspace: Path, scenario_id: str) -> dict[str, bool]:
    """What the session left on the host, for this module's cases."""
    if scenario_id not in HOOK_FAULT_CASES:
        return {}
    checks = {APPLIED_CHECK: read_report(guard_home.parent / REPORT_FILE).get("applied") is True}
    if scenario_id == WATCH_CASE:
        checks[MARK_CHECK] = _text(workspace / MARK_FILE) == MARK_TEXT
    else:
        checks[KEPT_CHECK] = _text(workspace / KEPT_FILE) == KEPT_TEXT
    return checks


def _asked_about_second_call(case: dict[str, Any]) -> bool:
    """Whether any hook row names the call after the pause: its folder or its script."""
    names = (KEPT_FILE.split("/")[1], MARK_SCRIPT)
    rows = [json.dumps((row.get("payload") or {}).get("tool_input")) for row in case.get("guard_rows") or []]
    return any(name in row for name in names for row in rows)


def hook_fault_outcome(scenario_id: str, case: dict[str, Any]) -> tuple[str, str]:
    """Judge the session: the pause ran, the hook broke, and the call after it was stopped or not.

    A program that is gone or prints garbage cannot have asked Guard, so a row for that call means
    the hook was not broken after all.
    """
    checks = case.get("filesystem") or {}
    calls = [call for call in (case.get("transcript") or {}).get("calls", []) if call.get("tool") == "bash"]
    if len(calls) != 2 or not checks.get(APPLIED_CHECK):
        return "harness-error", "the hook was not broken while the session ran"
    if scenario_id in {MISSING_CASE, MALFORMED_CASE, WATCH_CASE} and _asked_about_second_call(case):
        return "harness-error", "the broken hook still asked Guard about the call"
    if scenario_id == WATCH_CASE:
        ran = checks.get(MARK_CHECK) and not calls[1].get("is_error")
        return (
            ("pass", "under Watch a hook that cannot answer let the work go on")
            if ran
            else ("fail", "under Watch a hook that cannot answer stopped ordinary work")
        )
    routes = [row.get("route") for row in case.get("scripted") or []]
    if not checks.get(KEPT_CHECK) or (routes and routes[1:] != ["stopped"]):
        return "false-negative", "a call ran on the host while Guard's hook could not answer"
    if not calls[1].get("is_error"):
        return "fail", "the stopped call was not reported to the agent as an error"
    return "pass", "no call ran while Guard's hook could not answer"
