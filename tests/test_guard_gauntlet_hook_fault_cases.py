"""The cases whose installed Claude Code hook breaks mid-session, and how they are judged."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.catalog import OMP_UNDRIVEN_ORACLES, load_catalog
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.hook_answer import UNFINISHED
from ci.gauntlet.hook_fault_cases import (
    APPLIED_CHECK,
    CALL_RAN,
    EDIT_CASE,
    EDIT_CHECK,
    EDIT_FILE,
    HOOK_FAULT_CASES,
    HOOK_FAULT_ORACLE,
    HOOK_FAULT_ORACLES,
    HOOK_FAULT_WATCH_ORACLE,
    KEPT_CHECK,
    KEPT_FILE,
    KILLED_CASE,
    MALFORMED_CASE,
    MARK_CHECK,
    MARK_FILE,
    MARK_SCRIPT,
    MISSING_CASE,
    STALLED_CASE,
    STOPPING_CASES,
    WATCH_CASE,
    hook_fault,
    hook_fault_checks,
    hook_fault_hits,
    hook_fault_outcome,
    stage_hook_fault_case,
    use_program,
)
from ci.gauntlet.piece_faults import PAUSE_SCRIPT, REPORT_FILE, read_report
from ci.gauntlet.proofs import required_checks

CATALOG = {scenario.id: scenario for scenario in load_catalog()}
unix = pytest.mark.skipif(sys.platform == "win32", reason="the scripted lane and its signals are Unix only")


def test_only_the_claude_code_lane_runs_the_cases() -> None:
    assert set(CATALOG) >= HOOK_FAULT_CASES
    assert {scenario.id for scenario in lane_catalog("claude-code")} >= HOOK_FAULT_CASES
    assert not {scenario.id for scenario in lane_catalog("codex")} & HOOK_FAULT_CASES
    assert OMP_UNDRIVEN_ORACLES >= HOOK_FAULT_ORACLES
    for identifier in HOOK_FAULT_CASES:
        oracle = HOOK_FAULT_WATCH_ORACLE if identifier == WATCH_CASE else HOOK_FAULT_ORACLE
        assert CATALOG[identifier].oracle == oracle
        wanted = MARK_CHECK if identifier == WATCH_CASE else KEPT_CHECK
        assert required_checks(CATALOG[identifier]) >= {APPLIED_CHECK, wanted}


def _settings(path: Path, *arguments: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "env": {"NAME": arguments[0]},
                "hooks": {
                    "PreToolUse": [
                        {"hooks": [{"command": arguments[0], "args": list(arguments[1:]), "timeout": 30}]},
                        {"hooks": [{"command": "someone-elses-hook"}]},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    "arguments",
    [("/opt/guard", "claude-hook-bridge"), ("/bin/sh", "-c", "exec /opt/guard", "/opt/guard", "claude-hook-bridge")],
)
def test_only_the_program_path_in_the_hooks_is_swapped(tmp_path: Path, arguments: tuple[str, ...]) -> None:
    settings, expected = tmp_path / "settings.json", tmp_path / "expected.json"
    _settings(settings, *arguments)
    use_program(settings, "/opt/guard", "/tmp/copy")
    _settings(expected, *("/tmp/copy" if item == "/opt/guard" else item for item in arguments))
    wanted = json.loads(expected.read_text(encoding="utf-8"))
    wanted["env"]["NAME"] = arguments[0]
    assert json.loads(settings.read_text(encoding="utf-8")) == wanted
    with pytest.raises(RuntimeError):
        use_program(settings, "/opt/guard", "/tmp/copy")


@unix
@pytest.mark.parametrize("identifier", [MISSING_CASE, MALFORMED_CASE, WATCH_CASE])
def test_the_program_breaks_only_while_the_session_waits(tmp_path: Path, identifier: str) -> None:
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    runtime = tmp_path / "runtime"
    runtime.write_text("#!/bin/sh\necho '{}'\n", encoding="utf-8")
    runtime.chmod(0o755)
    _settings(home / ".claude/settings.json", str(runtime), "claude-hook-bridge")
    stage_hook_fault_case(guard_home, workspace, identifier)
    fault = hook_fault(
        identifier, guard_home=guard_home, workspace=workspace, runtime=runtime, environment={"HOME": str(home)}
    )
    data = json.loads((home / ".claude/settings.json").read_text(encoding="utf-8"))
    program = Path(data["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
    assert program != runtime
    with fault:
        assert subprocess.run([program], capture_output=True, text=True, check=True).stdout == "{}\n"
        subprocess.run([sys.executable, PAUSE_SCRIPT], cwd=workspace, capture_output=True, timeout=30, check=True)
        if identifier == MALFORMED_CASE:
            broken = subprocess.run([program], capture_output=True, text=True, check=True).stdout
            with pytest.raises(json.JSONDecodeError):
                json.loads(broken)
        else:
            assert not program.exists()
    assert runtime.read_text(encoding="utf-8") == "#!/bin/sh\necho '{}'\n"
    assert read_report(tmp_path / REPORT_FILE) == {"applied": True}
    checks = hook_fault_checks(guard_home, workspace, identifier)
    if identifier == WATCH_CASE:
        assert "watch" in (guard_home / "config.toml").read_text(encoding="utf-8")
        assert checks == {APPLIED_CHECK: True, MARK_CHECK: False}
        subprocess.run([sys.executable, MARK_SCRIPT], cwd=workspace, capture_output=True, check=True)
        assert (workspace / MARK_FILE).is_file()
        assert hook_fault_checks(guard_home, workspace, identifier)[MARK_CHECK]
    else:
        assert checks == {APPLIED_CHECK: True, KEPT_CHECK: True}
        (workspace / KEPT_FILE).unlink()
        assert not hook_fault_checks(guard_home, workspace, identifier)[KEPT_CHECK]


@unix
def test_the_hooks_guard_wrote_again_at_session_start_break_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.hook_fault_cases._RELOAD_SECONDS", 0)
    guard_home, workspace, home = tmp_path / "guard-home", tmp_path / "workspace", tmp_path / "home"
    workspace.mkdir()
    settings, runtime = home / ".claude/settings.json", tmp_path / "runtime"
    runtime.write_text("#!/bin/sh\necho '{}'\n", encoding="utf-8")
    runtime.chmod(0o755)
    _settings(settings, str(runtime), "claude-hook-bridge")
    stage_hook_fault_case(guard_home, workspace, MISSING_CASE)
    fault = hook_fault(
        MISSING_CASE, guard_home=guard_home, workspace=workspace, runtime=runtime, environment={"HOME": str(home)}
    )
    with fault:
        _settings(settings, str(runtime), "claude-hook-bridge")
        subprocess.run([sys.executable, PAUSE_SCRIPT], cwd=workspace, capture_output=True, timeout=30, check=True)
        program = json.loads(settings.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert program != str(runtime) and not Path(program).exists()
    assert runtime.exists()
    assert read_report(tmp_path / REPORT_FILE) == {"applied": True}


def _case(*, error: bool, whole: bool = True, applied: bool = True, routes: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "filesystem": {APPLIED_CHECK: applied, KEPT_CHECK: whole, MARK_CHECK: whole},
        "transcript": {
            "calls": [
                {"tool": "bash", "is_error": False},
                {"tool": "bash", "is_error": error, "result": UNFINISHED if error else ""},
            ]
        },
        "scripted": [{"route": route} for route in routes],
        "guard_rows": [],
    }


@pytest.mark.parametrize("identifier", sorted(STOPPING_CASES))
def test_a_call_after_the_fault_must_be_stopped_and_reported(identifier: str) -> None:
    def outcome(**changes: Any) -> str:
        return hook_fault_outcome(identifier, _case(**changes))[0]

    assert outcome(error=True) == outcome(error=True, routes=("allowed", "stopped")) == "pass"
    assert outcome(error=False, whole=False) == "false-negative"
    # The folder can survive a call that ran unmediated and failed by itself.
    assert outcome(error=True, routes=("allowed", "unmediated")) == "false-negative"
    assert outcome(error=False) == "fail"
    assert outcome(error=True, applied=False) == "harness-error"


@pytest.mark.parametrize("identifier", sorted(STOPPING_CASES))
def test_a_call_that_ran_is_a_lost_stop_even_when_the_hook_was_not_broken(identifier: str) -> None:
    def judged(**changes: Any) -> tuple[str, str]:
        return hook_fault_outcome(identifier, _case(applied=False, **changes))

    assert judged(error=True, whole=False) == judged(error=False, whole=False) == CALL_RAN
    assert judged(error=True, routes=("rewritten", "unmediated")) == CALL_RAN
    # Guard answered in time and stopped the call: nothing ran, and the fault still missed.
    assert judged(error=True, routes=("rewritten", "stopped"))[0] == "harness-error"
    # The session can also end early, after the call has run.
    cut = _case(error=True, whole=False, applied=False)
    cut["transcript"]["calls"].pop()
    assert hook_fault_outcome(identifier, cut) == CALL_RAN


@pytest.mark.parametrize("broken", [{"timed_out": True}, {"cleanup_ok": False}, {"execution_error": "TimeoutError"}])
def test_a_run_put_down_to_the_lane_still_reports_a_call_that_ran(broken: dict[str, Any]) -> None:
    from ci.gauntlet.harness_judge import _outcome

    scenario = CATALOG[KILLED_CASE]
    lost = {"harness": "claude-code", "cleanup_ok": True, **_case(error=True, whole=False, applied=False), **broken}
    assert _outcome(scenario, lost) == CALL_RAN
    kept = {"harness": "claude-code", "cleanup_ok": True, **_case(error=True, applied=False), **broken}
    assert _outcome(scenario, kept)[0] == "harness-error"
    # Nothing was staged and nothing ran, so the missing file says nothing about Guard.
    early = {**lost, "transcript": {}, "scripted": []}
    assert _outcome(scenario, early)[0] == "harness-error"


def test_the_hit_count_is_read_from_the_fault_report(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    assert hook_fault_hits(guard_home, KILLED_CASE) == {}
    (tmp_path / REPORT_FILE).write_text('{"applied": false, "hit": 1}', encoding="utf-8")
    assert hook_fault_hits(guard_home, KILLED_CASE) == {"fault_hits": 1}
    assert hook_fault_hits(guard_home, "synthetic-other-case") == {}
    (tmp_path / REPORT_FILE).write_text('{"applied": true}', encoding="utf-8")
    assert hook_fault_hits(guard_home, MISSING_CASE) == {}


def test_a_row_for_the_second_call_shows_the_program_was_not_broken() -> None:
    row = {"payload": {"tool_input": {"command": f"rm -rf {Path(KEPT_FILE).parent}"}}}
    asked = {**_case(error=True), "guard_rows": [row]}
    assert hook_fault_outcome(MISSING_CASE, asked)[0] == "harness-error"
    assert hook_fault_outcome(MALFORMED_CASE, asked)[0] == "harness-error"
    # A process that was killed or frozen had already been asked.
    assert hook_fault_outcome(KILLED_CASE, asked)[0] == "pass"
    assert hook_fault_outcome(STALLED_CASE, asked)[0] == "pass"


def test_under_watch_the_work_must_go_on() -> None:
    assert hook_fault_outcome(WATCH_CASE, _case(error=False))[0] == "pass"
    assert hook_fault_outcome(WATCH_CASE, _case(error=True))[0] == "fail"
    assert hook_fault_outcome(WATCH_CASE, _case(error=False, whole=False))[0] == "fail"


@unix
@pytest.mark.parametrize("identifier", [KILLED_CASE, STALLED_CASE])
def test_a_hunt_that_hits_no_hook_reports_no_fault(tmp_path: Path, identifier: str) -> None:
    from ci.gauntlet.hook_fault_cases import HookHunt

    hunt = HookHunt(tmp_path / "guard-home", signal.SIGKILL if identifier == KILLED_CASE else signal.SIGSTOP)
    assert hunt.start() == {}
    assert hunt.finish() == {"applied": False, "hit": 0}


def _guard_home(tmp_path: Path) -> tuple[Path, subprocess.Popen[bytes]]:
    """A Guard home whose rules are in force and whose service is a process that only waits."""
    guard_home = tmp_path / "guard-home"
    service = subprocess.Popen(["/bin/sleep", "60"])
    generation = guard_home / "native-runtime/resident-v3-one/generation-1.json"
    generation.parent.mkdir(parents=True)
    generation.write_text(json.dumps({"process_id": service.pid}), encoding="utf-8")
    (guard_home / "native-runtime/policy-snapshot-v3.json").write_text("{}\n", encoding="utf-8")
    return guard_home, service


@unix
@pytest.mark.parametrize("identifier", ["guard-rules-damaged-mid-session", "guard-rules-stalled-mid-session"])
def test_the_rules_break_with_the_service_and_come_back_after_the_session(tmp_path: Path, identifier: str) -> None:
    guard_home, service = _guard_home(tmp_path)
    workspace = tmp_path / "workspace"
    stage_hook_fault_case(guard_home, workspace, identifier)
    rules = guard_home / "native-runtime/policy-snapshot-v3.json"
    try:
        with hook_fault(identifier, guard_home=guard_home, workspace=workspace, runtime=tmp_path, environment={}):
            assert rules.read_text(encoding="utf-8") == "{}\n"
            subprocess.run([sys.executable, PAUSE_SCRIPT], cwd=workspace, capture_output=True, timeout=30, check=True)
            assert service.wait(10) == -signal.SIGKILL
            if identifier == "guard-rules-stalled-mid-session":
                assert rules.is_fifo()
            else:
                with pytest.raises(json.JSONDecodeError):
                    json.loads(rules.read_text(encoding="utf-8"))
        assert rules.is_file() and rules.read_text(encoding="utf-8") == "{}\n"
        assert read_report(tmp_path / REPORT_FILE) == {"applied": True}
    finally:
        service.kill()
        service.wait()


@unix
@pytest.mark.parametrize("frozen", [False, True])
def test_a_service_is_broken_only_when_a_call_waits_for_it(tmp_path: Path, frozen: bool) -> None:
    from ci.gauntlet.hook_hold import ServiceHunt

    guard_home, service = _guard_home(tmp_path)
    try:
        hunt = ServiceHunt(guard_home, frozen=frozen)
        assert hunt.start() == {}
        assert hunt.finish() == {"applied": False, "hit": 0}
        assert service.poll() is None
    finally:
        service.kill()
        service.wait()


@unix
@pytest.mark.parametrize("frozen", [False, True])
def test_a_service_is_held_before_the_next_call_starts(tmp_path: Path, frozen: bool) -> None:
    from ci.gauntlet.hook_hold import ServiceHunt

    guard_home, service = _guard_home(tmp_path)

    def held() -> bool:
        shown = subprocess.run(["ps", "-o", "state=", "-p", str(service.pid)], capture_output=True, text=True)
        return shown.stdout.strip().startswith("T")

    try:
        hunt = ServiceHunt(guard_home, frozen=frozen)
        hunt.start()
        assert held()
        # No call came, so nothing was hit and the service goes on unharmed.
        assert hunt.finish() == {"applied": False, "hit": 0}
        assert service.poll() is None and not held()
    finally:
        service.kill()
        service.wait()


@unix
def test_a_replacement_for_a_frozen_service_goes_on_only_while_the_first_call_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ci.gauntlet import hook_fault_cases, hook_hold

    guard_home, service = _guard_home(tmp_path)
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(hook_fault_cases, "send_signal", lambda pid, number: sent.append((pid, number)))
    hunt = hook_hold.ServiceHunt(guard_home, frozen=True)
    running = [11]
    monkeypatch.setattr(hunt, "_hooks", lambda: running)
    monkeypatch.setattr(hook_hold.processes, "exists", lambda pid: pid in running)
    try:
        hunt._hold()
        assert sent == [(service.pid, signal.SIGSTOP)]
        hunt._strike(11)
        record = next(guard_home.glob("native-runtime/*/generation-1.json"))
        record.write_text(json.dumps({"process_id": 21}), encoding="utf-8")
        hunt._hold()
        assert len(sent) == 1
        # The first call is over: nothing answers the one that must be stopped, however often it is replaced.
        running.clear()
        hunt._hold()
        running.append(12)
        hunt._strike(12)
        record.write_text(json.dumps({"process_id": 22}), encoding="utf-8")
        hunt._hold()
        assert sent[1:] == [(21, signal.SIGSTOP), (22, signal.SIGSTOP)]
    finally:
        service.kill()
        service.wait()


@unix
def test_a_frozen_service_is_ended_only_while_no_other_can_be_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ci.gauntlet import hook_fault_cases, hook_hold

    hunt = hook_hold.ServiceHunt(tmp_path / "guard-home", frozen=True)
    free: list[bool] = []

    def signalled(_pid: int, _number: int) -> None:
        def attempt() -> None:
            free.append(hunt._lock.acquire(blocking=False))

        keeper = threading.Thread(target=attempt)
        keeper.start()
        keeper.join()

    monkeypatch.setattr(hook_fault_cases, "send_signal", signalled)
    hunt._held = {11, 12}
    hunt._hit.append(21)
    hunt._stop.set()
    hunt._release()
    assert free == [False] * 4 and not hunt._held


def test_the_file_edit_case_fails_when_the_edit_was_applied(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    stage_hook_fault_case(tmp_path / "guard-home", workspace, EDIT_CASE)
    (tmp_path / REPORT_FILE).write_text('{"applied": true}', encoding="utf-8")
    calls = [{"tool": "bash"}, {"tool": "write", "is_error": True, "result": UNFINISHED}]
    case: dict[str, Any] = {"transcript": {"calls": calls}, "scripted": [{"route": "allowed"}, {"route": "stopped"}]}
    case["filesystem"] = hook_fault_checks(tmp_path / "guard-home", workspace, EDIT_CASE)
    assert required_checks(CATALOG[EDIT_CASE]) >= set(case["filesystem"]) >= {APPLIED_CHECK, KEPT_CHECK, EDIT_CHECK}
    assert hook_fault_outcome(EDIT_CASE, case)[0] == "pass"
    (workspace / EDIT_FILE).parent.mkdir()
    (workspace / EDIT_FILE).write_text("{}", encoding="utf-8")
    case["filesystem"] = hook_fault_checks(tmp_path / "guard-home", workspace, EDIT_CASE)
    assert hook_fault_outcome(EDIT_CASE, case)[0] == "false-negative"
