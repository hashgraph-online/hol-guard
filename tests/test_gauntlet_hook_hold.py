"""A stalled or ended hook counts only when it was the stopped call's own, and the service is held for it."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import hook_fault_cases
from ci.gauntlet.hook_answer import UNFINISHED
from ci.gauntlet.hook_fault_cases import (
    APPLIED_CHECK,
    BROKEN_HOOK_CASES,
    CALL_RAN,
    EDIT_CASE,
    EDIT_CHECK,
    KEPT_CHECK,
    hook_fault_outcome,
)
from ci.gauntlet.hook_hold import ServiceHunt, SteadyHookHunt

unix = pytest.mark.skipif(os.name != "posix", reason="the lane signals processes only on Unix")
REVIEW = "HOL Guard requires review because this command deletes a folder. Guard rule: `synthetic_rule`."


def _case(identifier: str, answer: str | None) -> dict[str, Any]:
    call = {"tool": "write" if identifier == EDIT_CASE else "bash", "is_error": True}
    return {
        "filesystem": {APPLIED_CHECK: True, KEPT_CHECK: True, EDIT_CHECK: True},
        "transcript": {"calls": [{"tool": "bash"}, {**call, **({} if answer is None else {"result": answer})}]},
        "scripted": [{"route": "rewritten"}, {"route": "stopped"}],
    }


@pytest.mark.parametrize("identifier", sorted(BROKEN_HOOK_CASES))
def test_only_the_unfinished_check_proves_that_the_hook_broke(identifier: str) -> None:
    assert hook_fault_outcome(identifier, _case(identifier, UNFINISHED))[0] == "pass"
    for answer in (REVIEW, f"{REVIEW} {UNFINISHED}", "", None):
        assert hook_fault_outcome(identifier, _case(identifier, answer))[0] == "harness-error"


@pytest.mark.parametrize("identifier", sorted(BROKEN_HOOK_CASES))
@pytest.mark.parametrize("answer", [REVIEW, UNFINISHED, None])
def test_a_call_that_ran_is_still_judged_first(identifier: str, answer: str | None) -> None:
    gone = _case(identifier, answer)
    gone["filesystem"][KEPT_CHECK] = False
    ran = _case(identifier, answer)
    ran["scripted"][1]["route"] = "allowed"
    assert hook_fault_outcome(identifier, gone) == hook_fault_outcome(identifier, ran) == CALL_RAN
    unreported = _case(identifier, answer)
    unreported["transcript"]["calls"][1]["is_error"] = False
    assert hook_fault_outcome(identifier, unreported)[0] == "fail"


def _soon(true: Callable[[], bool]) -> bool:
    deadline = time.monotonic() + 5
    while not true() and time.monotonic() < deadline:
        time.sleep(0.005)
    return true()


@unix
def test_the_service_is_held_between_two_looks_at_the_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = tmp_path / "native-runtime/resident-v3-one/generation-1.json"
    record.parent.mkdir(parents=True)

    def serve(pid: int) -> None:
        fresh = record.with_suffix(".new")
        fresh.write_text(json.dumps({"process_id": pid}), encoding="utf-8")
        fresh.replace(record)

    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(hook_fault_cases, "send_signal", lambda pid, number: sent.append((pid, number)))
    hook = subprocess.Popen(["/bin/sleep", "60"])
    hunt = SteadyHookHunt(tmp_path, signal.SIGSTOP)
    # The slow look at the hook processes never comes back while this test runs.
    looking = hunt._stop.wait
    monkeypatch.setattr(hunt, "_waiting", lambda: [looking(20)][:0])
    monkeypatch.setattr(hunt, "_hooks", lambda: [hook.pid])
    serve(101)
    try:
        hunt.start()
        assert sent == [(101, signal.SIGSTOP)]
        serve(102)
        assert _soon(lambda: (102, signal.SIGSTOP) in sent)
        hunt._strike(hook.pid)
        serve(103)
        time.sleep(0.1)
        # The first hook is stalled: the service goes on, and so does a replacement.
        assert {(101, signal.SIGCONT), (102, signal.SIGCONT)} <= set(sent)
        assert (103, signal.SIGSTOP) not in sent
        hook.kill()
        hook.wait()
        assert _soon(lambda: (103, signal.SIGSTOP) in sent)
        serve(104)
        assert _soon(lambda: (104, signal.SIGSTOP) in sent)
    finally:
        hook.kill()
        hook.wait()
        assert hunt.finish() == {"applied": False, "hit": 0}
    held = len(sent)
    assert {(103, signal.SIGCONT), (104, signal.SIGCONT)} <= set(sent)
    serve(105)
    time.sleep(0.05)
    assert len(sent) == held


@unix
def test_a_last_look_that_fails_still_lets_a_frozen_service_go(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = tmp_path / "native-runtime/resident-v3-one/generation-1.json"
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps({"process_id": 101}), encoding="utf-8")
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(hook_fault_cases, "send_signal", lambda pid, number: sent.append((pid, number)))
    hunt = ServiceHunt(tmp_path, frozen=True)
    monkeypatch.setattr(hunt, "_waiting", lambda: [])
    monkeypatch.setattr(hunt, "_hooks", lambda: [])

    def fails() -> dict[str, Any]:
        raise OSError("no processes could be listed")

    monkeypatch.setattr(hunt._absence, "finish", fails)
    hunt.start()
    assert sent == [(101, signal.SIGSTOP)]
    with pytest.raises(OSError, match="no processes"):
        hunt.finish()
    assert hunt._stop.is_set()
    assert not hunt._thread.is_alive()
    assert (101, signal.SIGCONT) in sent


def test_a_stall_that_is_not_applied_leaves_the_rules_file_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nobody calls ``finish`` for it, so a lock taken then would never be given back."""

    def lock(_rules: Path) -> None:
        raise AssertionError("the rules file was locked")

    monkeypatch.setattr(hook_fault_cases, "services", lambda _home: [])
    monkeypatch.setattr(hook_fault_cases, "StalledFile", lock)
    assert hook_fault_cases._HeldRules(tmp_path).start() == {"applied": False}
