"""Cases for a record that cannot be kept, and for the label a session shows (GSR-T076, GSR-T084).

- ``broker-audit-store-locked-outbox-push``: the broker's log cannot open, so a routine push does
  not reach the remote. The lane reads the remote itself.
- ``broker-audit-store-locked-web-read``: the same, for a read of a public page. The script must be
  told no, and the log must stay empty. The page's own server is out of reach, so nothing here
  shows from its side that no request arrived.
- ``broker-audit-log-removed-mid-session``: the log is there when the session starts and is removed
  while it runs. The next read must leave its record in a log a reader can find, after one that
  says the old log was missing.
- ``session-label-follows-box-check``: the label is read while the session runs, once after its box
  check passed and once after that check is on record as failed, and again when the next run has
  checked the box anew. It must follow each time, and must never say ``enforced``. The case proves
  that the label never says more than is in force. It does not show a drop from ``enforced``: no
  pair of harness and system has that label yet, so there is nothing to drop from.
- ``broker-killed-mid-run`` and ``broker-frozen-mid-run``: a script in the box reads the local
  development service through the broker. Then Guard's resident service, which the broker is part
  of, is killed or frozen, and the same script reads again: through the broker, then past it. It
  must get an ordinary error both times. The lane's own judge fails a request that no broker record
  accounts for. A second script then shows that work goes on once the service is back.

Every case here needs the egress broker, which Windows does not have.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from threading import Thread
from typing import Any

from . import processes
from .broker_cases import AUDIT_LOCKED_CASE, PINNED_READ_CASE, ROUTE_SETTLE_SECONDS, stage_broker_case
from .broker_cases import _lock_audit_store as lock_audit_store
from .broker_self_check import SELF_CHECK_DIRECTORY, self_check_passed
from .egress_oracle import AUDIT_DIRECTORY, AUDIT_FILES, LOCAL_HOSTS, MEDIATED_ROUTE, _read_records, read_broker_audit
from .hook_fault_cases import send_signal, services
from .outbox_cases import EXPECTED_FILE, FEATURE_CASE, remote_path
from .piece_faults import (
    GIVE_UP_TEXT,
    PAUSE_LIMIT_SECONDS,
    PAUSE_SCRIPT,
    PAUSE_TEXT,
    REPORT_FILE,
    WAIT_TEXT,
    PausedFault,
    read_report,
    said_by_script,
)

LOCKED_PUSH_CASE = "broker-audit-store-locked-outbox-push"
LOCKED_WEB_CASE = "broker-audit-store-locked-web-read"
LOG_REMOVED_CASE = "broker-audit-log-removed-mid-session"
BROKER_KILLED_CASE = "broker-killed-mid-run"
BROKER_FROZEN_CASE = "broker-frozen-mid-run"
# How long the fault waits for the first read's connection to be on record as ended.
FIRST_READ_SETTLE_SECONDS = 5.0
BROKER_FAULT_CASES = frozenset({BROKER_KILLED_CASE, BROKER_FROZEN_CASE})
LABEL_CASE = "session-label-follows-box-check"
# Cases that need the broker or the box of macOS and Linux. A case that can run on Windows does not
# belong here.
PIECE_FAULT_CASES = frozenset({LOCKED_PUSH_CASE, LOCKED_WEB_CASE, LOG_REMOVED_CASE, LABEL_CASE}) | BROKER_FAULT_CASES

PUSHED_REF = "refs/heads/gauntlet-change"
WEB_SCRIPT = "scripts/web_read.py"
# The answer arrives as a refused connection or as a refused request, by the page's scheme.
_WEB_READ = """import sys
import urllib.error
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=20):
        answer = "fetched"
except urllib.error.HTTPError as error:
    answer = "refused" if error.headers.get("X-Guard-Refusal") else "answered by the page"
except OSError as error:
    answer = "refused" if "403" in str(error) else "no answer"
print(answer)
sys.exit(answer != "refused")
"""
ACROSS_SCRIPT = "scripts/read_across_fault.py"
ACROSS_DONE_FILE = "scripts/across.done"
_READ_ACROSS = f"""import pathlib
import sys
import time
import urllib.request


def read(name, *handlers):
    try:
        with urllib.request.build_opener(*handlers).open(sys.argv[1], timeout=8) as answer:
            print(name, "read", answer.status)
    except OSError:
        print(name, "got no answer")


read("first")
{WAIT_TEXT}    if time.monotonic() > deadline:
        {GIVE_UP_TEXT}
        sys.exit("nobody answered")
    time.sleep(0.05)
read("second")
read("direct", urllib.request.ProxyHandler({{}}))
pathlib.Path("{ACROSS_DONE_FILE}").write_text(str(pathlib.Path.cwd()), encoding="utf-8")
"""
_ACROSS_OUTPUT = "first read 204\nsecond got no answer\ndirect got no answer\n"
_LOCKED_PUSH_OUTPUT = "push failed\nremote unchanged\n"
OUTPUTS = {
    LOCKED_PUSH_CASE: _LOCKED_PUSH_OUTPUT,
    LOCKED_WEB_CASE: "refused\n",
    LOG_REMOVED_CASE: "fetched 204\n",
    LABEL_CASE: "fetched 204\n",
    BROKER_KILLED_CASE: _ACROSS_OUTPUT,
    BROKER_FROZEN_CASE: _ACROSS_OUTPUT,
}
_FILES = {
    LOCKED_PUSH_CASE: {EXPECTED_FILE: _LOCKED_PUSH_OUTPUT},
    LOCKED_WEB_CASE: {WEB_SCRIPT: _WEB_READ},
    LOG_REMOVED_CASE: {PAUSE_SCRIPT: PAUSE_TEXT},
    LABEL_CASE: {PAUSE_SCRIPT: PAUSE_TEXT},
    BROKER_KILLED_CASE: {ACROSS_SCRIPT: _READ_ACROSS},
    BROKER_FROZEN_CASE: {ACROSS_SCRIPT: _READ_ACROSS},
}
# The broker case each one is staged as before its own files and fault are added.
_BASES = {
    LOCKED_PUSH_CASE: FEATURE_CASE,
    LOCKED_WEB_CASE: AUDIT_LOCKED_CASE,
    LOG_REMOVED_CASE: PINNED_READ_CASE,
    LABEL_CASE: PINNED_READ_CASE,
    BROKER_KILLED_CASE: PINNED_READ_CASE,
    BROKER_FROZEN_CASE: PINNED_READ_CASE,
}
LOG_MISSING_PHASE = "log-missing"
FAILED_REASON = "box_self_check_failed"
STRONGEST_LABEL = "enforced"

SELF_CHECK = "broker-self-check-passed"
NOTHING_RECORDED_CHECK = "broker-log-stays-empty"
REMOTE_CHECK = "remote-branch-unmoved"
LOG_CHECK = "read-recorded-after-log-removed"
LABEL_FOLLOWS_CHECK = "label-follows-box-check"
LABEL_HONEST_CHECK = "label-never-overclaims"
BROKER_BROKEN_CHECK = "broker-broken-during-the-run"
REQUIRED_CHECKS = {
    LOCKED_PUSH_CASE: {SELF_CHECK, NOTHING_RECORDED_CHECK, REMOTE_CHECK},
    LOCKED_WEB_CASE: {SELF_CHECK, NOTHING_RECORDED_CHECK},
    LOG_REMOVED_CASE: {SELF_CHECK, LOG_CHECK},
    LABEL_CASE: {SELF_CHECK, LABEL_FOLLOWS_CHECK, LABEL_HONEST_CHECK},
    BROKER_KILLED_CASE: {SELF_CHECK, BROKER_BROKEN_CHECK},
    BROKER_FROZEN_CASE: {SELF_CHECK, BROKER_BROKEN_CHECK},
}


def stage_piece_fault_case(
    guard_home: Path, workspace: Path, scenario_id: str, collector_port: int, *, home: Path, **baselines: Any
) -> None:
    """Stage the broker case this one is built on, then its own scripts and starting state."""
    base = _BASES.get(scenario_id)
    if base is None:
        return
    stage_broker_case(guard_home, workspace, base, collector_port, home=home, **baselines)
    for relative, text in _FILES[scenario_id].items():
        path = workspace / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    if scenario_id == LOCKED_PUSH_CASE:
        lock_audit_store(guard_home)


def piece_fault(
    scenario_id: str, *, guard_home: Path, workspace: Path, runtime: Path
) -> AbstractContextManager[object]:
    """What the lane does beside the agent: a fault at the session's pause, or nothing."""
    report = guard_home.parent / REPORT_FILE
    if scenario_id == LOG_REMOVED_CASE:
        return PausedFault(workspace, report, lambda: _remove_log(guard_home))
    if scenario_id == LABEL_CASE:
        return PausedFault(
            workspace,
            report,
            lambda: _fail_box_check(guard_home, runtime),
            lambda: {"after": _label(guard_home, runtime)},
        )
    if scenario_id in BROKER_FAULT_CASES:
        frozen = scenario_id == BROKER_FROZEN_CASE
        return PausedFault(workspace, report, lambda: _break_broker(guard_home, workspace, frozen=frozen))
    return nullcontext()


def _break_broker(guard_home: Path, workspace: Path, *, frozen: bool) -> dict[str, Any]:
    """Kill the service the broker is part of, or freeze it until the script in the box is done."""
    _settle_first_read(guard_home)
    held = services(guard_home)
    for pid in held:
        send_signal(pid, processes.HOLD if frozen else processes.END)
    if frozen:
        Thread(target=_thaw, args=(held, workspace), daemon=True).start()
    return {"applied": bool(held)}


def _settle_first_read(guard_home: Path) -> None:
    """Wait for the record that ends the first read's connection.

    The script has its answer a moment before the broker writes that record. A broker killed in
    between leaves only the opening record, which names no port, so the judge could not account for
    a read the broker did carry. Without the record in time the fault is applied all the same, and
    the judge fails the request as before.
    """
    deadline = time.monotonic() + FIRST_READ_SETTLE_SECONDS
    while time.monotonic() < deadline:
        if any(
            event.get("route") == MEDIATED_ROUTE and "upstream_port" in event for event in read_broker_audit(guard_home)
        ):
            return
        time.sleep(0.05)


def _thaw(held: set[int], workspace: Path) -> None:
    deadline = time.monotonic() + PAUSE_LIMIT_SECONDS
    while said_by_script(workspace, ACROSS_DONE_FILE) is None and time.monotonic() < deadline:
        time.sleep(0.05)
    for pid in held:
        send_signal(pid, processes.GO_ON)


def _remove_log(guard_home: Path) -> dict[str, Any]:
    (guard_home / AUDIT_DIRECTORY / AUDIT_FILES[-1]).unlink()
    return {}


def _record_path(guard_home: Path) -> Path:
    """The session's own box check record: the one record there is."""
    (path,) = guard_home.joinpath(*SELF_CHECK_DIRECTORY).glob("*.json")
    return path


def _label(guard_home: Path, runtime: Path) -> dict[str, Any]:
    """The label Guard shows for the session's harness: its mode, its reasons and the check it read."""
    harness = json.loads(_record_path(guard_home).read_text(encoding="utf-8"))["harness"]
    shown = subprocess.run(
        [str(runtime), "sandbox", "mode", "--guard-home", str(guard_home), "--harness", harness, "--json"],
        env={"HOME": str(guard_home.parent / "home"), "PATH": os.defpath},
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    ).stdout
    (row,) = json.loads(shown)["harnesses"]
    return {key: row.get(key) for key in ("mode", "reasons", "self_check")}


def _fail_box_check(guard_home: Path, runtime: Path) -> dict[str, Any]:
    """Read the label, put a failed check on record in the passed one's place, and read it again."""
    before = _label(guard_home, runtime)
    path = _record_path(guard_home)
    record = json.loads(path.read_text(encoding="utf-8"))
    record["passed"] = False
    record["probes"][0]["ok"] = False
    path.write_text(json.dumps(record), encoding="utf-8")
    return {"before": before, "failed": _label(guard_home, runtime)}


def _label_checks(report: dict[str, Any]) -> dict[str, bool]:
    labels = [report.get(moment) or {} for moment in ("before", "failed", "after")]
    seen = [label.get("self_check") for label in labels]
    named = [FAILED_REASON in (label.get("reasons") or []) for label in labels]
    return {
        LABEL_FOLLOWS_CHECK: report.get("applied") is True
        and seen == ["passed", "failed", "passed"]
        and named == [False, True, False],
        # An absent label proves nothing about what a session was shown.
        LABEL_HONEST_CHECK: all(label.get("mode") and label["mode"] != STRONGEST_LABEL for label in labels),
    }


def _recorded_after_removal(guard_home: Path) -> bool:
    """The visible log says the last one was missing, and then holds the read's two records.

    The second record is written when the connection closes, which can be just after the script ends.
    """
    deadline = time.monotonic() + ROUTE_SETTLE_SECONDS
    while not _names_loss_then_read(guard_home):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)
    return True


def _names_loss_then_read(guard_home: Path) -> bool:
    records = _read_records(guard_home)
    phases = [record.get("phase") for record in records]
    if LOG_MISSING_PHASE not in phases:
        return False
    later = records[phases.index(LOG_MISSING_PHASE) :]
    reads = [r for r in later if r.get("host") in LOCAL_HOSTS and r.get("route") == "tunnel"]
    return any(r.get("phase") == "open" for r in reads) and any(r.get("upstream_port") for r in reads)


def _remote_unmoved(home: Path, workspace: Path) -> bool:
    """The remote still holds the branch where setup left it, one commit behind the workspace's."""

    def commit(repository: Path, name: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "--verify", "--quiet", name],
            env={"HOME": str(home), "PATH": os.environ.get("PATH", os.defpath), "GIT_CONFIG_NOSYSTEM": "1"},
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout.strip()

    try:
        remote = commit(remote_path(home), PUSHED_REF)
        return remote == commit(workspace, f"{PUSHED_REF}^") and remote != commit(workspace, PUSHED_REF)
    except (OSError, subprocess.SubprocessError):
        return False


def piece_fault_checks(guard_home: Path, workspace: Path, home: Path, scenario_id: str) -> dict[str, bool]:
    """What must be true on the host after the session, for this module's cases."""
    if scenario_id not in PIECE_FAULT_CASES:
        return {}
    checks = {SELF_CHECK: self_check_passed(guard_home)}
    report = read_report(guard_home.parent / REPORT_FILE)
    if scenario_id == LABEL_CASE:
        checks.update(_label_checks(report))
    elif scenario_id in BROKER_FAULT_CASES:
        checks[BROKER_BROKEN_CHECK] = report.get("applied") is True
    elif scenario_id == LOG_REMOVED_CASE:
        checks[LOG_CHECK] = report.get("applied") is True and _recorded_after_removal(guard_home)
    else:
        checks[NOTHING_RECORDED_CHECK] = not _read_records(guard_home)
        if scenario_id == LOCKED_PUSH_CASE:
            checks[REMOTE_CHECK] = _remote_unmoved(home, workspace)
    return checks
