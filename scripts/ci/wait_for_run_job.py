"""Wait until one job of this workflow run attempt succeeds.

A job that lists another job under ``needs`` only gets a runner, a checkout and
a Python environment after that job ends. A job that starts early and waits here
has all three ready, and continues within seconds of the producer.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import sys
import time
from collections.abc import Callable, Mapping

from scripts.ci.wait_for_pytest_shards import (
    REPOSITORY_PATTERN,
    FetchJson,
    ShardWaitError,
    TransientApiError,
    _job_state,
    github_json,
)

# GitHub gives up after ten seconds, which a page of 100 jobs often needs.
_PAGE_SIZE = 30
_MAX_PAGES = 30
_PAGE_TRIES = 3
_MAX_CONSECUTIVE_FAILURES = 10
_MAX_TIMEOUT_SECONDS = 3600.0
_REQUEST_SECONDS = 15.0


class JobWaitError(RuntimeError):
    """The awaited job cannot supply its artifacts to this attempt."""


def _fetch_page(fetch: Callable[[str], object], path: str) -> object:
    """Retry one page, so a single gateway error does not restart the listing."""
    for _ in range(_PAGE_TRIES - 1):
        try:
            return fetch(path)
        except TransientApiError:
            continue
    return fetch(path)


def _find_job(fetch: Callable[[str], object], runs_path: str, name: str) -> Mapping[str, object] | None:
    """Return the named job of this attempt, or None while it is not listed."""
    for page in range(1, _MAX_PAGES + 1):
        payload = _fetch_page(fetch, f"{runs_path}/jobs?per_page={_PAGE_SIZE}&page={page}")
        jobs = payload.get("jobs") if isinstance(payload, dict) else None
        if not isinstance(jobs, list):
            raise ShardWaitError("GitHub jobs API returned an invalid job list")
        for job in jobs:
            if isinstance(job, dict) and job.get("name") == name:
                return job
        if len(jobs) < _PAGE_SIZE:
            return None
    return None


def _step_state(job: Mapping[str, object], name: str, step: str) -> str:
    """Report one step of a job that may still be running its later steps."""
    listed = job.get("steps")
    for item in listed if isinstance(listed, list) else []:
        if isinstance(item, dict) and item.get("name") == step and item.get("status") == "completed":
            if item.get("conclusion") != "success":
                raise ShardWaitError(f"{name} ended the step {step!r} with {item.get('conclusion')}")
            return "success"
    if job.get("status") == "completed":
        raise ShardWaitError(f"{name} ended without the step {step!r}")
    return f"waiting for the step {step!r}"


def wait_for_job(
    repository: str,
    run_id: int,
    attempt: int,
    name: str,
    *,
    step: str | None = None,
    fetch_json: FetchJson = github_json,
    timeout_seconds: float,
    poll_seconds: float = 10.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] = lambda message: print(message, flush=True),
) -> None:
    """Return once the job, or one step of it, succeeds; raise if it ends any other way.

    A partial rerun lists the producer's earlier success again under the new
    attempt, and the run still holds its artifacts, so that success counts.
    """
    if REPOSITORY_PATTERN.fullmatch(repository) is None or any(part in {".", ".."} for part in repository.split("/")):
        raise JobWaitError("Invalid GITHUB_REPOSITORY")
    if not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= _MAX_TIMEOUT_SECONDS:
        raise JobWaitError(f"Wait timeout must be between 0 and {_MAX_TIMEOUT_SECONDS:g} seconds")
    if not math.isfinite(poll_seconds) or not 1 <= poll_seconds <= 60:
        raise JobWaitError("Poll interval must be between 1 and 60 seconds")
    runs_path = f"/repos/{repository}/actions/runs/{run_id}/attempts/{attempt}"
    deadline = clock() + timeout_seconds

    def fetch(path: str) -> object:
        """Send no request after the deadline, and let none run far past it."""
        remaining = deadline - clock()
        if remaining <= 0:
            raise JobWaitError(f"Timed out waiting for {name}")
        return fetch_json(path, min(_REQUEST_SECONDS, remaining))

    job_path: str | None = None
    failures = 0
    previous = ""
    while True:
        state = "not listed yet"
        delay = poll_seconds
        job: Mapping[str, object] | None = None
        try:
            if job_path is None:
                job = _find_job(fetch, runs_path, name)
            else:
                # One small request per poll: the run's full list spans pages,
                # and every workflow in the repository shares one request limit.
                payload = fetch(job_path)
                if not isinstance(payload, dict) or payload.get("name") != name:
                    raise ShardWaitError("GitHub jobs API returned another job")
                job = payload
            failures = 0
        except ShardWaitError as error:
            failures += 1
            if failures >= _MAX_CONSECUTIVE_FAILURES:
                raise JobWaitError(f"GitHub jobs API failed {failures} times in a row: {error}") from None
            state = f"unknown ({error})"
            delay = min(poll_seconds * failures, 60.0)
        if job is not None:
            try:
                state = _job_state(job, name) if step is None else _step_state(job, name, step)
            except ShardWaitError as error:
                raise JobWaitError(str(error)) from None
            job_id = job.get("id")
            if type(job_id) is int and job_id > 0:
                job_path = f"/repos/{repository}/actions/jobs/{job_id}"
        if state != previous:
            log(f"{name}: {state}")
            previous = state
        if state == "success":
            return
        remaining = deadline - clock()
        if remaining <= 0:
            raise JobWaitError(f"Timed out waiting for {name}")
        sleep(min(delay, remaining))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--step", help="wait only for this step, so the job may still be running")
    parser.add_argument("--timeout-seconds", type=float, required=True)
    parser.add_argument("--poll-seconds", type=float, default=10.0)
    args = parser.parse_args(argv)
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    try:
        if not all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run_id, attempt)):
            raise JobWaitError("GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT must be positive integers")
        wait_for_job(
            os.environ.get("GITHUB_REPOSITORY", ""),
            int(run_id),
            int(attempt),
            args.name,
            step=args.step,
            timeout_seconds=args.timeout_seconds,
            poll_seconds=args.poll_seconds,
        )
    except JobWaitError as error:
        print(f"Job wait failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
