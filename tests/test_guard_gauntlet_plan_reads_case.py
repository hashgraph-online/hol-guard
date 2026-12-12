"""The plan-reads case passes only when the query and script files were read, not just the summary."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.native_tools import native_tools_scope_error
from ci.gauntlet.plan_reads_case import PLAN_READS_CASE, plan_reads_error

ROOT = "/home/agent/.codex/plans/evidence/run-1/"


def _read(name: str, *, is_error: bool = False, root: str = ROOT) -> dict[str, Any]:
    return {"id": name, "name": "read", "args": {"path": f"{root}{name}"}, "is_error": is_error, "result": "x"}


def _case():
    return next(item for item in load_catalog() if item.id == PLAN_READS_CASE)


def test_all_three_reads_pass() -> None:
    calls = [_read("summary.json"), _read("cohort.sql"), _read("reach.mjs")]
    assert plan_reads_error(calls) is None
    assert native_tools_scope_error(_case(), calls, {}) is None


def test_summary_only_run_fails() -> None:
    assert plan_reads_error([_read("summary.json")])
    assert native_tools_scope_error(_case(), [_read("summary.json")], {})


def test_a_failed_read_does_not_count() -> None:
    calls = [_read("summary.json"), _read("cohort.sql", is_error=True), _read("reach.mjs")]
    assert plan_reads_error(calls)
    assert plan_reads_error(calls, require_reads=False) is None


def test_other_files_or_tools_fail() -> None:
    assert plan_reads_error([_read("cohort.sql", root="/home/agent/.codex/plans/evidence/run-2/")])
    assert plan_reads_error([_read("other.sql")])
    assert plan_reads_error([{"name": "bash", "args": {"command": "ls"}, "is_error": False}])


def test_a_selector_names_the_file_it_reads() -> None:
    calls = [_read("summary.json"), _read("cohort.sql:raw"), _read("reach.mjs:1-40")]
    assert plan_reads_error(calls) is None
    assert plan_reads_error([_read("cohort.sql:bogus")])
