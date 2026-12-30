"""Keep partitioned coverage complete, source-bound and lossless when merged."""

from __future__ import annotations

import copy
import shutil
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from scripts.ci import rust_coverage_reports as reports

SOURCE = "a" * 40
RUN_ID = 7


def _api_fixture(attempt=1):
    run = {
        "id": RUN_ID,
        "run_attempt": attempt,
        "head_sha": SOURCE,
        "path": ".github/workflows/ci.yml",
        "repository": {"full_name": "example/repo"},
    }
    jobs = [
        {
            "id": 10 + index,
            "name": f"Rust coverage ({partition})",
            "run_id": RUN_ID,
            "run_attempt": attempt,
            "head_sha": SOURCE,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-01-01T00:00:00Z" if attempt == 1 else "2026-01-01T00:00:04Z",
            "started_at": "2026-01-01T00:00:01Z",
            "completed_at": "2026-01-01T00:00:03Z",
        }
        for index, partition in enumerate(reports.PARTITIONS)
    ]
    artifacts = [
        {
            "id": 20 + index,
            "name": f"rust-coverage-1-{partition}",
            "expired": False,
            "workflow_run": {"id": RUN_ID, "head_sha": SOURCE},
            "digest": "sha256:" + "b" * 64,
            "size_in_bytes": 128,
            "created_at": "2026-01-01T00:00:02Z",
        }
        for index, partition in enumerate(reports.PARTITIONS)
    ]

    def fetch(path, timeout):
        if "/jobs?" in path:
            selected = copy.deepcopy(jobs)
            if "/attempts/1/" in path:
                for job in selected:
                    job.update(run_attempt=1, created_at="2026-01-01T00:00:00Z")
            return {"total_count": len(selected), "jobs": selected}
        if "/artifacts?" in path:
            return {"total_count": len(artifacts), "artifacts": artifacts}
        assert path.endswith(f"/runs/{RUN_ID}")
        return run

    return run, jobs, artifacts, fetch


@pytest.mark.parametrize("attempt", [1, 2])
def test_selection_binds_every_current_or_proven_inherited_execution(attempt):
    _, _, _, fetch = _api_fixture(attempt)
    result = reports.select("example/repo", RUN_ID, attempt, fetch=fetch)
    assert result["source_sha"] == SOURCE
    assert [part["partition"] for part in result["partitions"]] == list(reports.PARTITIONS)
    assert [part["attempt"] for part in result["partitions"]] == [1] * len(reports.PARTITIONS)
    assert [part["artifact_id"] for part in result["partitions"]] == list(range(20, 20 + len(reports.PARTITIONS)))


def test_selector_only_retries_transient_inventory_not_tests():
    _, _, _, fetch = _api_fixture()
    calls = []
    sleeps = []

    def eventual(path, timeout):
        calls.append(path)
        if len(calls) == 1:
            raise reports.api.TransientApiError("temporary failure")
        return fetch(path, timeout)

    result = reports.select_with_retries("example/repo", RUN_ID, 1, fetch=eventual, sleep=sleeps.append)
    assert len(result["partitions"]) == len(reports.PARTITIONS)
    assert sleeps == [1]


@pytest.mark.parametrize("partition", reports.PARTITIONS)
def test_failed_latest_producer_is_not_retried_or_replaced_by_earlier_success(partition):
    _, jobs, _, fetch = _api_fixture(2)
    next(job for job in jobs if job["name"] == f"Rust coverage ({partition})")["conclusion"] = "failure"
    with pytest.raises(ValueError, match="did not succeed"):
        reports.select_with_retries(
            "example/repo", RUN_ID, 2, fetch=fetch, sleep=lambda _: pytest.fail("Failed tests were retried")
        )


def test_workflow_and_report_selector_require_both_runtime_halves():
    workflow = yaml.safe_load((Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text())
    matrix = workflow["jobs"]["sonar-rust-coverage"]["strategy"]["matrix"]["partition"]
    assert tuple(matrix) == reports.PARTITIONS == ("core", "command", "runtime-1", "runtime-2")


@pytest.mark.parametrize(
    "invalid",
    [
        "failure",
        "missing-job",
        "duplicate-job",
        "wrong-source",
        "missing-artifact",
        "duplicate-artifact",
        "expired",
        "wrong-run",
        "old-upload",
        "missing-digest",
    ],
)
def test_failed_missing_or_unbound_producers_cannot_qualify(invalid):
    run, jobs, artifacts, fetch = _api_fixture(2)
    if invalid == "failure":
        jobs[0]["conclusion"] = "failure"
    elif invalid == "missing-job":
        jobs.pop()
    elif invalid == "duplicate-job":
        jobs.append({**jobs[0], "id": 99})
    elif invalid == "wrong-source":
        run["head_sha"] = "c" * 40
    elif invalid == "missing-artifact":
        artifacts.pop()
    elif invalid == "duplicate-artifact":
        artifacts.append({**artifacts[0], "id": 99})
    elif invalid == "expired":
        artifacts[0]["expired"] = True
    elif invalid == "wrong-run":
        artifacts[0]["workflow_run"]["id"] = 8
    elif invalid == "old-upload":
        artifacts[0]["created_at"] = "2025-12-31T23:00:00Z"
    else:
        artifacts[0].pop("digest")
    with pytest.raises(ValueError):
        reports.select("example/repo", RUN_ID, 2, fetch=fetch)


def _trace(source: Path, count: int) -> str:
    return (
        f"TN:\nSF:{source}\nFN:1,f\nFNDA:{count},f\nFNF:1\nFNH:1\n"
        f"DA:1,{count}\nLF:1\nLH:1\nBRDA:1,0,0,{count}\nBRF:1\nBRH:1\nend_of_record\n"
    )


@pytest.fixture
def downloads(tmp_path, monkeypatch):
    monkeypatch.setattr(reports, "identity", lambda: {"schema": reports.SCHEMA, "source_sha": SOURCE, "run_id": RUN_ID})
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    directory = tmp_path / "downloads"
    directory.mkdir()
    source = tmp_path / "lib.rs"
    source.write_text("fn f() {}\n")
    _, _, _, fetch = _api_fixture()
    selection = reports.select("example/repo", RUN_ID, 1, fetch=fetch)
    for index, part in enumerate(selection["partitions"], start=1):
        parent = directory / part["name"]
        parent.mkdir()
        (parent / reports.REPORT).write_text(_trace(source, index))
        reports.bind(part["partition"], parent)
    return selection, directory, tmp_path / "output.info"


@pytest.mark.parametrize("invalid", ["missing", "extra", "stale-source", "bad-hash", "empty", "linked", "duplicate"])
def test_merge_rejects_incomplete_tampered_or_stale_reports(downloads, invalid, monkeypatch):
    selection, directory, output = downloads
    part = selection["partitions"][0]
    parent = directory / part["name"]
    report = parent / reports.REPORT
    if invalid == "missing":
        report.unlink()
    elif invalid == "extra":
        (directory / "unselected").mkdir()
    elif invalid == "stale-source":
        selection["source_sha"] = "c" * 40
    elif invalid == "bad-hash":
        report.write_text(report.read_text().replace("DA:1,1", "DA:1,9"))
    elif invalid == "empty":
        report.write_text("")
    elif invalid == "linked":
        target = directory / "linked.info"
        report.rename(target)
        report.symlink_to(target)
    else:
        selection["partitions"][1] = copy.deepcopy(part)
    monkeypatch.setattr(reports.subprocess, "run", lambda *_a, **_kw: pytest.fail("Unverified coverage reached LCOV"))
    with pytest.raises(ValueError):
        reports.merge(selection, directory, output)


def test_merge_preserves_standard_lcov_branch_processing_and_propagates_failure(downloads, monkeypatch):
    selection, directory, output = downloads
    output.write_text("stale report\n")

    def fail(arguments, *, check):
        assert arguments[0:2] == ["lcov", "--branch-coverage"]
        assert arguments.count("--add-tracefile") == len(reports.PARTITIONS)
        assert check is True
        assert not output.exists()
        raise subprocess.CalledProcessError(3, arguments)

    monkeypatch.setattr(reports.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        reports.merge(selection, directory, output)


@pytest.mark.skipif(shutil.which("lcov") is None, reason="Executed by the Sonar merge step after provisioning LCOV")
def test_real_lcov_merges_line_function_and_branch_counters_losslessly(downloads):
    selection, directory, output = downloads
    reports.merge(selection, directory, output)
    lines = set(output.read_text().splitlines())
    total = sum(range(1, len(reports.PARTITIONS) + 1))
    assert {
        f"DA:1,{total}",
        f"FNDA:{total},f",
        f"BRDA:1,0,0,{total}",
        "LF:1",
        "LH:1",
        "FNF:1",
        "FNH:1",
        "BRF:1",
        "BRH:1",
    } <= lines


def _report(path: Path, size: int) -> Path:
    path.write_text("SF:src/lib.rs\nDA:1,1\n", encoding="utf-8")
    with path.open("r+b") as stream:
        stream.truncate(size)
    return path


def test_a_merged_report_of_the_whole_source_is_accepted(tmp_path):
    reports.validate_report(_report(tmp_path / "whole.info", 80 * 1024 * 1024))


def test_a_report_without_a_sane_size_is_refused(tmp_path):
    with pytest.raises(ValueError, match="bounded regular report"):
        reports.validate_report(_report(tmp_path / "huge.info", reports.MAX_REPORT_BYTES))


def _many_attempt_jobs(*, jobs_timeout=reports.JOBS_TIMEOUT_SECONDS):
    """A 326-job inventory with three actual producer attempts, as in partial retry CI."""
    run, jobs, artifacts, _ = _api_fixture(3)
    old_start = "2026-01-01T00:00:01Z"
    old_end = "2026-01-01T00:00:03Z"
    retry_start = "2026-01-01T00:00:11Z"
    retry_end = "2026-01-01T00:00:13Z"
    # Coverage runtime-1 failed in attempt 1 and succeeded in attempt 2.
    runtime = reports.PARTITIONS.index("runtime-1")
    artifacts[runtime].update(name="rust-coverage-2-runtime-1", created_at="2026-01-01T00:00:12Z")
    inventories = {}
    for attempt in (1, 2, 3):
        rows = [{"id": attempt * 1000 + index, "name": "ordinary job"} for index in range(326)]
        for index, offset in enumerate((1, 80, 200, 325)):
            job = {
                **jobs[index],
                "id": rows[offset]["id"],
                "run_attempt": attempt,
                "created_at": f"2026-01-01T00:00:{(attempt - 1) * 10:02d}Z",
                "started_at": old_start,
                "completed_at": old_end,
                "conclusion": "success",
            }
            if index == runtime:
                if attempt == 1:
                    job["conclusion"] = "failure"
                else:
                    job.update(started_at=retry_start, completed_at=retry_end)
            rows[offset] = job
        inventories[attempt] = rows

    calls = []

    def fetch(path, timeout):
        target = urlsplit(path)
        if target.path.endswith("/jobs"):
            assert timeout == jobs_timeout
            attempt = int(target.path.split("/")[-2])
            query = parse_qs(target.query)
            page_size, page = int(query["per_page"][0]), int(query["page"][0])
            calls.append((attempt, page, page_size))
            rows = inventories[attempt]
            return {"total_count": len(rows), "jobs": copy.deepcopy(rows[(page - 1) * page_size : page * page_size])}
        assert timeout == 10.0
        if target.path.endswith("/artifacts"):
            assert parse_qs(target.query) == {"per_page": ["100"], "page": ["1"]}
            return {"total_count": len(artifacts), "artifacts": artifacts}
        return run

    return run, inventories, artifacts, fetch, calls


def test_rust_selector_smaller_pages_keep_complete_partial_rerun_provenance():
    _, _, _, fetch, calls = _many_attempt_jobs()
    selected = reports.select("example/repo", RUN_ID, 3, fetch=fetch)
    assert [row["attempt"] for row in selected["partitions"]] == [1, 1, 2, 1]
    assert [row["artifact_id"] for row in selected["partitions"]] == [20, 21, 22, 23]
    assert calls == [
        (attempt, page, reports.JOBS_PAGE_SIZE)
        for attempt in (3, 2, 1)
        for page in range(1, (326 + reports.JOBS_PAGE_SIZE - 1) // reports.JOBS_PAGE_SIZE + 1)
    ]


def test_python_selector_page_size_remains_default():
    _, _, _, fetch, calls = _many_attempt_jobs(jobs_timeout=10.0)
    jobs = reports.provenance._pages(f"/repos/example/repo/runs/{RUN_ID}/attempts/3/jobs", "jobs", fetch)
    assert len(jobs) == 326
    assert calls == [(3, page, 100) for page in (1, 2, 3, 4)]


@pytest.mark.parametrize("invalid", ["duplicate", "incomplete", "changed-total", "oversized-page", "over-limit"])
def test_rust_smaller_jobs_pages_fail_closed_on_invalid_inventory(invalid):
    _, _, _, fetch, _ = _many_attempt_jobs()
    first_id = None

    def altered(path, timeout):
        nonlocal first_id
        response = fetch(path, timeout)
        if "/attempts/3/jobs?" not in path:
            return response
        page = int(parse_qs(urlsplit(path).query)["page"][0])
        if page == 1:
            first_id = response["jobs"][0]["id"]
            if invalid == "over-limit":
                response["total_count"] = 1001
            elif invalid == "oversized-page":
                response["jobs"].append({"id": 999999, "name": "overflow"})
        elif page == 2:
            if invalid == "duplicate":
                response["jobs"][0]["id"] = first_id
            elif invalid == "incomplete":
                response["jobs"].pop()
            elif invalid == "changed-total":
                response["total_count"] += 1
        return response

    with pytest.raises(ValueError):
        reports.select("example/repo", RUN_ID, 3, fetch=altered)


def test_rust_smaller_jobs_pages_retry_complete_snapshot_after_transient_later_page():
    _, _, _, fetch, calls = _many_attempt_jobs()
    sleeps = []
    failed = False

    def transient(path, timeout):
        nonlocal failed
        response = fetch(path, timeout)
        if not failed and "/attempts/3/jobs?" in path and path.endswith("page=2"):
            failed = True
            raise reports.api.TransientApiError("synthetic transport failure")
        return response

    result = reports.select_with_retries("example/repo", RUN_ID, 3, fetch=transient, sleep=sleeps.append)
    assert [row["attempt"] for row in result["partitions"]] == [1, 1, 2, 1]
    assert sleeps == [1]
    assert calls[:3] == [(3, 1, reports.JOBS_PAGE_SIZE), (3, 2, reports.JOBS_PAGE_SIZE), (3, 1, reports.JOBS_PAGE_SIZE)]


def test_smaller_pages_keep_exact_1000_job_bound():
    calls = []

    def fetch(path, timeout):
        query = parse_qs(urlsplit(path).query)
        page_size, page = int(query["per_page"][0]), int(query["page"][0])
        calls.append(page)
        rows = [{"id": index} for index in range((page - 1) * page_size + 1, min(page * page_size, 1000) + 1)]
        return {"total_count": 1000, "jobs": rows}

    jobs = reports.provenance._pages("/jobs", "jobs", fetch, page_size=30)
    assert len(jobs) == 1000
    assert calls == list(range(1, 35))


def test_rust_selector_deadline_caps_later_job_page_timeout(monkeypatch):
    monkeypatch.setattr(reports, "SELECTION_TIMEOUT_SECONDS", 25.0)
    _, _, _, fixture, _ = _many_attempt_jobs()
    now = [0.0]
    calls = []

    def fetch(path, timeout):
        calls.append((path, timeout))
        if "/jobs?" not in path:
            now[0] += 4
            return fixture(path, 10.0)
        if path.endswith("page=1"):
            now[0] += 19
            return fixture(path, reports.JOBS_TIMEOUT_SECONDS)
        now[0] += timeout
        return fixture(path, reports.JOBS_TIMEOUT_SECONDS)

    with pytest.raises(reports.api.ShardWaitError, match="Timed out selecting complete Rust coverage"):
        reports.select_with_retries(
            "example/repo",
            RUN_ID,
            3,
            fetch=fetch,
            clock=lambda: now[0],
            sleep=lambda _: pytest.fail("Deadline failure must not retry"),
        )
    assert [timeout for _, timeout in calls] == [10.0, 20.0, 2.0]


def test_rust_selector_retries_share_one_selection_deadline(monkeypatch):
    monkeypatch.setattr(reports, "SELECTION_TIMEOUT_SECONDS", 25.0)
    _, _, _, fixture, _ = _many_attempt_jobs()
    now = [0.0]
    calls = []
    sleeps = []

    def fetch(path, timeout):
        calls.append(timeout)
        if "/jobs?" in path:
            now[0] += timeout
            raise reports.api.TransientApiError("synthetic timeout")
        now[0] += timeout if len(calls) > 1 else 1
        return fixture(path, 10.0)

    def sleep(delay):
        sleeps.append(delay)
        now[0] += delay

    with pytest.raises(reports.api.ShardWaitError, match="Timed out selecting complete Rust coverage"):
        reports.select_with_retries("example/repo", RUN_ID, 3, fetch=fetch, sleep=sleep, clock=lambda: now[0])
    assert calls == [10.0, 20.0, 3.0]
    assert sleeps == [1]


def test_rust_selector_retains_four_bounded_transient_attempts():
    calls = []
    sleeps = []

    def fail(path, timeout):
        calls.append((path, timeout))
        raise reports.api.TransientApiError("synthetic transport failure")

    with pytest.raises(reports.api.TransientApiError):
        reports.select_with_retries("example/repo", RUN_ID, 3, fetch=fail, sleep=sleeps.append, clock=lambda: 0.0)
    assert len(calls) == 4
    assert sleeps == [1, 2, 4]
