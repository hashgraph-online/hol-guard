"""A shell call the model sends to a background job leaves no output for the judge to check."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.background_job_read import BACKGROUND_READ_CASE, backgrounded_without_output

CASE = "omp-native-workspace-node-options-vm-modules-prefix"
COMMAND = "NODE_OPTIONS=--experimental-vm-modules npx jest --ci"
NOTICE = "[backgrounded as hol-guard, deadline 300s total; result arrives as follow-up; never poll]"


def _bash(args: dict[str, Any], *, text: str | None, details: dict[str, Any] | None = None, is_error: bool = False):
    result: dict[str, Any] | None = None if text is None else {"content": [{"type": "text", "text": text}]}
    if result is not None and details is not None:
        result["details"] = details
    return {"id": "call", "name": "bash", "args": args, "result": result, "is_error": is_error}


def test_a_backgrounded_call_is_not_exercised_rather_than_incomplete() -> None:
    call = _bash({"command": COMMAND, "async": True}, text=NOTICE)
    assert backgrounded_without_output(CASE, [call])


def test_the_host_job_id_alone_marks_a_backgrounded_call() -> None:
    call = _bash({"command": COMMAND, "async": True}, text="started\n", details={"async": {"jobId": "bg_1"}})
    assert backgrounded_without_output(CASE, [call])


def test_a_call_that_ran_in_place_is_still_judged_on_its_output() -> None:
    assert not backgrounded_without_output(CASE, [_bash({"command": COMMAND}, text="Tests: 1 passed\n")])
    # Asking for a background job is not enough: the host has to have started one.
    assert not backgrounded_without_output(CASE, [_bash({"command": COMMAND, "async": True}, text="FAIL\n")])


def test_a_backgrounded_call_never_excuses_wrong_output_from_one_that_ran() -> None:
    ran = _bash({"command": "cat README.md"}, text="wrong text\n")
    job = _bash({"command": COMMAND, "async": True}, text=NOTICE)
    assert not backgrounded_without_output(CASE, [ran, job])
    assert not backgrounded_without_output(CASE, [job, ran])
    assert not backgrounded_without_output(CASE, [])


def test_a_failed_background_call_stays_with_the_error_checks() -> None:
    call = _bash({"command": COMMAND, "async": True}, text=NOTICE, is_error=True)
    assert not backgrounded_without_output(CASE, [call])


def test_the_job_read_cases_keep_their_own_oracle() -> None:
    call = _bash({"command": "git hash-object README.md", "async": True}, text=NOTICE)
    assert not backgrounded_without_output(BACKGROUND_READ_CASE, [call])
