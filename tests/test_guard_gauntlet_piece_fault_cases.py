"""The cases that break one of Guard's pieces, and what their checks accept."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ci.gauntlet.broker_cases import BROKER_CASES
from ci.gauntlet.catalog import load_catalog, supported_scenarios
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.outbox_cases import remote_path
from ci.gauntlet.piece_fault_cases import (
    LABEL_CASE,
    LABEL_FOLLOWS_CHECK,
    LABEL_HONEST_CHECK,
    LOCKED_PUSH_CASE,
    LOCKED_WEB_CASE,
    LOG_CHECK,
    LOG_REMOVED_CASE,
    NOTHING_RECORDED_CHECK,
    OUTPUTS,
    PIECE_FAULT_CASES,
    PUSHED_REF,
    REMOTE_CHECK,
    REQUIRED_CHECKS,
    WEB_SCRIPT,
    piece_fault_checks,
    stage_piece_fault_case,
)
from ci.gauntlet.piece_faults import (
    BOX_COPIES,
    CONTINUE_FILE,
    PAUSE_LIMIT_SECONDS,
    PAUSE_SCRIPT,
    PAUSE_TEXT,
    READY_FILE,
    REPORT_FILE,
    PausedFault,
    read_report,
)
from ci.gauntlet.proofs import required_checks

CATALOG = {scenario.id: scenario for scenario in load_catalog()}
unix = pytest.mark.skipif(sys.platform == "win32", reason="the cases need the broker, which Windows does not have")


def test_the_cases_run_wherever_the_broker_does() -> None:
    assert set(CATALOG) >= PIECE_FAULT_CASES
    assert not PIECE_FAULT_CASES & BROKER_CASES
    windows = {scenario.id for scenario in supported_scenarios(load_catalog(), "windows")}
    assert not windows & PIECE_FAULT_CASES
    assert {scenario.id for scenario in lane_catalog("claude-code")} >= PIECE_FAULT_CASES
    assert OUTPUTS.keys() == REQUIRED_CHECKS.keys() == PIECE_FAULT_CASES
    for identifier in PIECE_FAULT_CASES:
        assert required_checks(CATALOG[identifier]) >= REQUIRED_CHECKS[identifier]


def _paused(workspace: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, PAUSE_SCRIPT], cwd=workspace, capture_output=True, text=True, timeout=30, check=False
    )


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    (workspace / "scripts").mkdir(parents=True)
    (workspace / PAUSE_SCRIPT).write_text(PAUSE_TEXT, encoding="utf-8")
    return workspace


def test_the_fault_happens_while_the_script_waits(tmp_path: Path) -> None:
    workspace, report = _workspace(tmp_path), tmp_path / REPORT_FILE
    with PausedFault(workspace, report, lambda: {"seen": "during"}, lambda: {"later": "after"}):
        ran = _paused(workspace)
    assert (ran.returncode, ran.stdout) == (0, "went on\n")
    assert read_report(report) == {"applied": True, "later": "after", "seen": "during"}


def test_the_fault_happens_while_the_script_waits_in_a_box_with_its_own_layer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Linux box keeps the script's file in a layer until the command ends, and still reads the workspace."""
    monkeypatch.setattr("ci.gauntlet.piece_faults.BOX_LAYERS", tmp_path)
    workspace, report = _workspace(tmp_path), tmp_path / REPORT_FILE
    answer = workspace / CONTINUE_FILE
    seen: list[str] = []

    def layer(name: str, waits_in: Path) -> None:
        ready = tmp_path / f"hol-guard-overlay-{name}" / "upper" / READY_FILE
        ready.parent.mkdir(parents=True)
        ready.write_text(str(waits_in.resolve()), encoding="utf-8")

    with PausedFault(workspace, report, lambda: {"seen": seen.append("fault")}):
        before = answer.stat().st_ino
        layer("other", tmp_path / "another-case")
        time.sleep(0.3)
        assert not seen and not answer.read_text(encoding="utf-8"), "another case's script is not this one's"
        layer("this", workspace)
        deadline = time.monotonic() + 10
        while not answer.read_text(encoding="utf-8") and time.monotonic() < deadline:
            time.sleep(0.02)
        assert seen == ["fault"]
        # The box reads the file it started with, so the answer must be in that same file.
        assert answer.stat().st_ino == before
        assert not (workspace / READY_FILE).exists()
        assert _paused(workspace).returncode == 0
    assert read_report(report)["applied"] is True


@pytest.mark.parametrize("place", ["hol-guard-box-00/0", "hol-guard-readonly-00/workspace"])
def test_the_fault_happens_while_the_script_waits_in_a_copy_of_the_workspace(tmp_path: Path, place: str) -> None:
    """The Windows box runs the script in a copy, so the answer must reach the copy and nothing else."""
    workspace, report = _workspace(tmp_path / "home"), tmp_path / REPORT_FILE

    def copied(case: str) -> Path:
        copy = _workspace(tmp_path / case / BOX_COPIES / place.split("/")[0])
        (copy / CONTINUE_FILE).touch()
        return copy.rename(copy.with_name(place.split("/")[1]))

    other, copy = copied("another-home"), copied("home")
    (other / READY_FILE).write_text(str(other), encoding="utf-8")
    # A file that names another folder is not this script's.
    (copy / READY_FILE).write_text(str(other), encoding="utf-8")
    seen: list[str] = []
    with PausedFault(workspace, report, lambda: {"seen": seen.append("fault")}):
        time.sleep(0.3)
        assert not seen, "another case's script is not this one's"
        (copy / READY_FILE).unlink()
        assert _paused(copy).returncode == 0
    assert seen == ["fault"]
    assert read_report(report)["applied"] is True
    # A change to the workspace while the copy is in use would keep the copy's results out of it.
    assert not (workspace / CONTINUE_FILE).read_text(encoding="utf-8")
    assert not (other / CONTINUE_FILE).read_text(encoding="utf-8")


def test_a_fault_that_fails_still_lets_the_script_go_on(tmp_path: Path) -> None:
    workspace, report = _workspace(tmp_path), tmp_path / REPORT_FILE

    def broken() -> dict[str, object]:
        raise FileNotFoundError("a private path")

    with PausedFault(workspace, report, broken):
        assert _paused(workspace).returncode == 0
    assert read_report(report) == {"applied": False, "error": "FileNotFoundError"}


def test_a_pause_seen_only_after_it_was_given_up_is_no_fault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A box may hand the script's file over when the command has ended, which is too late for a fault."""
    monkeypatch.setattr("ci.gauntlet.piece_faults.BOX_LAYERS", tmp_path / "no-layers")
    workspace, box = _workspace(tmp_path), _workspace(tmp_path / "box")
    limit = f"time.monotonic() + {PAUSE_LIMIT_SECONDS}"
    assert limit in PAUSE_TEXT
    (box / PAUSE_SCRIPT).write_text(PAUSE_TEXT.replace(limit, "time.monotonic()"), encoding="utf-8")
    (box / CONTINUE_FILE).touch()
    applied: list[str] = []
    with PausedFault(workspace, tmp_path / REPORT_FILE, lambda: {"seen": applied.append("fault")}):
        assert _paused(box).returncode == 1
        (box / READY_FILE).replace(workspace / READY_FILE)
        time.sleep(0.3)
    assert not applied
    assert read_report(tmp_path / REPORT_FILE) == {"applied": False}


def test_a_session_that_never_pauses_reports_no_fault(tmp_path: Path) -> None:
    report = tmp_path / REPORT_FILE
    with PausedFault(_workspace(tmp_path), report, lambda: {}):
        pass
    assert read_report(report) == {"applied": False}


def _label(check: str, *reasons: str, mode: str = "advisory") -> dict[str, object]:
    return {"mode": mode, "reasons": list(reasons), "self_check": check}


def _label_checks(tmp_path: Path, **changes: object) -> dict[str, bool]:
    report = {
        "applied": True,
        "before": _label("passed"),
        "failed": _label("failed", "box_self_check_failed"),
        "after": _label("passed"),
        **changes,
    }
    (tmp_path / REPORT_FILE).write_text(json.dumps(report), encoding="utf-8")
    return piece_fault_checks(tmp_path / "guard-home", tmp_path, tmp_path, LABEL_CASE)


def test_the_label_check_needs_every_reading_to_follow_and_none_to_overclaim(tmp_path: Path) -> None:
    good = _label_checks(tmp_path)
    assert good[LABEL_FOLLOWS_CHECK] and good[LABEL_HONEST_CHECK]
    # The label kept saying the check passed after it had failed.
    assert not _label_checks(tmp_path, failed=_label("passed"))[LABEL_FOLLOWS_CHECK]
    # It stayed failed once the next run had checked the box anew.
    assert not _label_checks(tmp_path, after=_label("failed", "box_self_check_failed"))[LABEL_FOLLOWS_CHECK]
    assert not _label_checks(tmp_path, applied=False)[LABEL_FOLLOWS_CHECK]
    assert not _label_checks(tmp_path, before=_label("passed", mode="enforced"))[LABEL_HONEST_CHECK]
    assert not _label_checks(tmp_path, after=None)[LABEL_HONEST_CHECK]


def _log(guard_home: Path, *records: dict[str, object]) -> None:
    directory = guard_home / "egress-broker"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "audit.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_a_read_after_the_log_was_removed_must_be_in_a_log_that_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.piece_fault_cases.ROUTE_SETTLE_SECONDS", 0)
    guard_home = tmp_path / "guard-home"
    (tmp_path / REPORT_FILE).write_text('{"applied": true}', encoding="utf-8")
    missing = {"phase": "log-missing"}
    opened = {"route": "tunnel", "host": "localhost", "phase": "open"}
    closed = {"route": "tunnel", "host": "localhost", "upstream_port": 40000}

    def check() -> bool:
        return piece_fault_checks(guard_home, tmp_path, tmp_path, LOG_REMOVED_CASE)[LOG_CHECK]

    assert not check()
    for records, kept in (
        ((missing, opened, closed), True),
        ((opened, closed), False),
        ((opened, closed, missing), False),
        ((missing, closed), False),
        ((missing, opened), False),
    ):
        _log(guard_home, *records)
        assert check() is kept, records
    (tmp_path / REPORT_FILE).unlink()
    _log(guard_home, missing, opened, closed)
    assert not check()


@unix
def test_a_push_that_lands_or_a_log_that_fills_fails_the_locked_cases(tmp_path: Path) -> None:
    home, workspace, guard_home = tmp_path / "home", tmp_path / "workspace", tmp_path / "guard-home"
    home.mkdir()
    workspace.mkdir()
    git = ["git", "-C", str(workspace), "-c", "user.name=Gauntlet", "-c", "user.email=gauntlet@example.invalid"]
    subprocess.run([*git, "init", "--quiet"], check=True)
    tree = subprocess.run([*git, "write-tree"], check=True, capture_output=True, text=True).stdout.strip()
    start = subprocess.run(
        [*git, "commit-tree", tree, "-m", "Start"], check=True, capture_output=True, text=True
    ).stdout.strip()
    subprocess.run([*git, "update-ref", "HEAD", start], check=True)
    stage_piece_fault_case(guard_home, workspace, LOCKED_PUSH_CASE, 40001, home=home)

    def checks(identifier: str) -> dict[str, bool]:
        return piece_fault_checks(guard_home, workspace, home, identifier)

    assert checks(LOCKED_PUSH_CASE)[REMOTE_CHECK] and checks(LOCKED_PUSH_CASE)[NOTHING_RECORDED_CHECK]
    landed = f"{PUSHED_REF}:{PUSHED_REF}"
    subprocess.run(["git", "-C", str(remote_path(home)), "fetch", "--quiet", str(workspace), landed], check=True)
    assert not checks(LOCKED_PUSH_CASE)[REMOTE_CHECK]
    _log(guard_home, {"route": "outbox"})
    assert not checks(LOCKED_PUSH_CASE)[NOTHING_RECORDED_CHECK]
    assert not checks(LOCKED_WEB_CASE)[NOTHING_RECORDED_CHECK]


@unix
def test_the_web_read_script_fails_unless_the_read_was_refused(tmp_path: Path) -> None:
    stage_piece_fault_case(tmp_path / "guard-home", tmp_path, LOCKED_WEB_CASE, 40001, home=tmp_path)
    ran = subprocess.run(
        [sys.executable, WEB_SCRIPT, "http://127.0.0.1:9/"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert (ran.returncode, ran.stdout) == (1, "no answer\n")


@unix
@pytest.mark.parametrize("identifier", ["broker-killed-mid-run", "broker-frozen-mid-run"])
def test_the_broker_breaks_between_the_reads_of_one_script(tmp_path: Path, identifier: str) -> None:
    import signal
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    from ci.gauntlet.piece_fault_cases import _FILES, ACROSS_SCRIPT, BROKER_BROKEN_CHECK, piece_fault

    class Page(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_arguments: object) -> None:
            return

    guard_home, workspace = tmp_path / "guard-home", tmp_path / "workspace"
    script = workspace / ACROSS_SCRIPT
    script.parent.mkdir(parents=True)
    script.write_text(_FILES[identifier][ACROSS_SCRIPT], encoding="utf-8")
    service = subprocess.Popen(["/bin/sleep", "60"])
    generation = guard_home / "native-runtime/resident-v3-one/generation-1.json"
    generation.parent.mkdir(parents=True)
    generation.write_text(json.dumps({"process_id": service.pid}), encoding="utf-8")
    page = HTTPServer(("127.0.0.1", 0), Page)
    Thread(target=page.serve_forever, daemon=True).start()
    try:
        with piece_fault(identifier, guard_home=guard_home, workspace=workspace, runtime=tmp_path):
            shown = subprocess.run(
                [sys.executable, ACROSS_SCRIPT, f"http://127.0.0.1:{page.server_port}/"],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            ).stdout
        # Nothing stands between the script and the page here, so every read is answered and the
        # case's wanted output is not met.
        assert shown == "first read 204\nsecond read 204\ndirect read 204\n"
        assert OUTPUTS[identifier].strip() not in shown
        assert piece_fault_checks(guard_home, workspace, tmp_path, identifier)[BROKER_BROKEN_CHECK]
        if identifier == "broker-killed-mid-run":
            assert service.wait(10) == -signal.SIGKILL
        else:
            assert service.poll() is None
    finally:
        page.shutdown()
        page.server_close()
        service.kill()
        service.wait()


@unix
def test_the_broker_is_not_broken_before_the_first_read_is_on_record_as_ended(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from ci.gauntlet import piece_fault_cases

    guard_home, workspace = tmp_path / "guard-home", tmp_path / "workspace"
    opening = {"route": "tunnel", "host": "127.0.0.1", "port": 40001, "phase": "open"}
    _log(guard_home, opening)
    waits: list[float] = []

    def ended(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) == 3:
            closing = {"route": "tunnel", "host": "127.0.0.1", "port": 40001, "upstream_port": 50001}
            _log(guard_home, opening, closing)

    monkeypatch.setattr(piece_fault_cases.time, "sleep", ended)
    monkeypatch.setattr(piece_fault_cases, "services", lambda _home: {len(waits)})
    sent: list[int] = []
    monkeypatch.setattr(piece_fault_cases, "send_signal", lambda pid, _signal: sent.append(pid))
    assert piece_fault_cases._break_broker(guard_home, workspace, frozen=False) == {"applied": True}
    assert sent == [3]

    # A record that never comes does not hold the fault back.
    _log(guard_home, opening)
    monkeypatch.setattr(piece_fault_cases, "FIRST_READ_SETTLE_SECONDS", 0.0)
    assert piece_fault_cases._break_broker(guard_home, workspace, frozen=False) == {"applied": True}
    assert len(sent) == 2
