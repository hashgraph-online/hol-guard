"""Early-started jobs wait for the evaluators and never run without them."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from scripts.ci import wait_for_run_job as waiter
from scripts.ci.wait_for_pytest_shards import ShardWaitError, TransientApiError

ROOT = Path(__file__).resolve().parents[1]
_NAME = "native-command-evaluators"
_LIST = "/repos/owner/repo/actions/runs/7/attempts/2/jobs?per_page=30&page="
_JOB = "/repos/owner/repo/actions/jobs/50"


def _job(status: str, conclusion: str | None = None) -> dict[str, object]:
    return {"id": 50, "name": _NAME, "status": status, "conclusion": conclusion}


def _listing(*jobs: dict[str, object]) -> dict[str, object]:
    return {"jobs": list(jobs)}


def _wait(
    replies: list[object], *, timeout_seconds: float = 2700.0, step: str | None = None
) -> tuple[list[str], float]:
    """Play the replies in order, repeating the last one, on a fake clock."""
    now = [0.0]
    calls: list[str] = []

    def fetch(path: str, _timeout: float) -> object:
        reply = replies[min(len(calls), len(replies) - 1)]
        calls.append(path)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def sleep(seconds: float) -> None:
        now[0] += seconds

    waiter.wait_for_job(
        "owner/repo",
        7,
        2,
        _NAME,
        step=step,
        fetch_json=fetch,
        timeout_seconds=timeout_seconds,
        clock=lambda: now[0],
        sleep=sleep,
        log=lambda _message: None,
    )
    return calls, now[0]


def test_returns_after_success_and_polls_only_the_one_job() -> None:
    calls, waited = _wait(
        [_listing(), _listing(_job("queued")), _job("in_progress"), _job("completed", "success")],
    )
    assert calls == [_LIST + "1", _LIST + "1", _JOB, _JOB]
    assert waited == 30


def test_finds_a_job_on_a_later_page() -> None:
    others: list[dict[str, object]] = [{"id": index, "name": f"other-{index}"} for index in range(30)]
    calls, waited = _wait([_listing(*others), _listing(_job("completed", "success"))])
    assert calls == [_LIST + "1", _LIST + "2"]
    assert waited == 0


def test_sends_no_request_after_the_deadline() -> None:
    now = [0.0]
    limits: list[float] = []

    def slow_page(_path: str, timeout: float) -> object:
        limits.append(timeout)
        now[0] += timeout
        return _listing(*({"id": n + 1, "name": f"other-{n}"} for n in range(30)))

    with pytest.raises(waiter.JobWaitError, match="Timed out"):
        waiter.wait_for_job(
            "owner/repo",
            7,
            2,
            _NAME,
            fetch_json=slow_page,
            timeout_seconds=40,
            clock=lambda: now[0],
            sleep=lambda _seconds: None,
            log=lambda _message: None,
        )
    assert limits == [15.0, 15.0, 10.0]
    assert now[0] == 40


def test_any_other_ending_fails_at_once() -> None:
    for conclusion in ("failure", "cancelled", "skipped", "timed_out", None):
        with pytest.raises(waiter.JobWaitError, match=_NAME):
            _wait([_listing(_job("in_progress")), _job("completed", conclusion), AssertionError("polled again")])


def _running(step: str, conclusion: str | None, *, job: str = "in_progress") -> dict[str, object]:
    status = "in_progress" if conclusion is None else "completed"
    steps = [{"name": "Checkout", "status": "completed", "conclusion": "success"}]
    steps.append({"name": step, "status": status, "conclusion": conclusion})
    return dict(_job(job, None if job != "completed" else "failure"), steps=steps)


def test_returns_after_one_step_while_the_job_still_runs() -> None:
    calls, waited = _wait(
        [_listing(_job("queued")), _running("Upload", None), _running("Upload", "success")], step="Upload"
    )
    assert calls == [_LIST + "1", _JOB, _JOB]
    assert waited == 20
    # A later failure of the job does not take back what the step uploaded.
    _wait([_listing(_running("Upload", "success", job="completed"))], step="Upload")


def test_a_step_that_cannot_succeed_ends_the_wait_at_once() -> None:
    for reply in (
        _running("Upload", "failure"),
        _running("Upload", "skipped"),
        _running("Another", "success", job="completed"),
        _job("completed", "cancelled"),
    ):
        with pytest.raises(waiter.JobWaitError, match="Upload"):
            _wait([_listing(_job("queued")), reply, AssertionError("polled again")], step="Upload")


def test_survives_short_api_outages_but_not_a_lasting_one() -> None:
    outage = [TransientApiError("GitHub jobs API returned HTTP 502")] * 9
    calls, waited = _wait([*outage, _listing(_job("in_progress")), *outage, _job("completed", "success")])
    assert len(calls) == 20
    # The first nine failures are three tries of one page in each of three rounds.
    assert waited == sum(10 * n for n in (1, 2, 3)) + 10 + sum(min(10 * n, 60) for n in range(1, 10))
    with pytest.raises(waiter.JobWaitError, match="failed 10 times in a row"):
        _wait([ShardWaitError("GitHub jobs API returned HTTP 403")])


def test_never_accepts_a_reply_about_another_job() -> None:
    other = dict(_job("completed", "success"), name="quality")
    with pytest.raises(waiter.JobWaitError, match="another job"):
        _wait([_listing(_job("in_progress")), other])


def test_stops_at_the_time_limit() -> None:
    with pytest.raises(waiter.JobWaitError, match="Timed out"):
        _wait([_listing(_job("in_progress")), _job("in_progress")], timeout_seconds=60)


def test_main_rejects_a_missing_run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("GITHUB_RUN_ID", "")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    assert waiter.main([_NAME, "--timeout-seconds", "60"]) == 1
    assert "GITHUB_RUN_ID" in capsys.readouterr().err


def test_early_jobs_wait_before_they_read_the_evaluators() -> None:
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    assert jobs[_NAME].get("name", _NAME) == _NAME
    waiting = {
        name: job
        for name, job in jobs.items()
        if any("scripts.ci.wait_for_run_job" in step.get("run", "") for step in job.get("steps", []))
    }
    assert set(waiting) == {"pytest-shard-plan", "dashboard-integration-wheel"}
    for name, job in waiting.items():
        # The wait only ends well for a run that builds the evaluators.
        assert job["needs"] == jobs[_NAME]["needs"] == "plan", name
        assert job["if"] == jobs[_NAME]["if"], name
        steps = job["steps"]
        wait = next(i for i, step in enumerate(steps) if "wait_for_run_job" in step.get("run", ""))
        downloads = [i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/download-artifact@")]
        projections = [i for i, step in enumerate(steps) if "restore-command-projections" in step.get("uses", "")]
        assert downloads and all(wait < i for i in [*downloads, *projections]), name
        assert "if" not in steps[wait] and "continue-on-error" not in steps[wait]
        run = steps[wait]["run"].split()
        assert run[run.index("scripts.ci.wait_for_run_job") + 1] == _NAME
        limit = float(run[run.index("--timeout-seconds") + 1])
        assert job["timeout-minutes"] * 60 >= limit + 8 * 60
        assert limit > jobs[_NAME]["timeout-minutes"] * 60
    # The coverage shards and the final check still need the evaluators' own result.
    for name in ("coverage", "required"):
        assert _NAME in jobs[name]["needs"]
