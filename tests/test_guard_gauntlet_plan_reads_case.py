"""The plan-reads case passes only when the query and script files were read, not just the summary."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.native_tools import native_tools_scope_error
from ci.gauntlet.plan_reads_case import PLAN_READS_CASE, SIBLING_PUBLISHED_CASE, plan_reads_error

ROOT = "{{home}}/.codex/plans/evidence/run-1/"


def _read(name: str, *, is_error: bool = False, root: str = ROOT) -> dict[str, Any]:
    return {"id": name, "name": "read", "args": {"path": f"{root}{name}"}, "is_error": is_error, "result": "x"}


def _case():
    return next(item for item in load_catalog() if item.id == PLAN_READS_CASE)


def test_markdown_discovery_rejects_an_unfiltered_glob() -> None:
    case = next(item for item in load_catalog() if item.id == "omp-note-markdown-discovery")
    root = "{{home}}/.codex/plans/"
    glob = {"id": "g", "name": "glob", "args": {"path": root + "*.md"}, "is_error": False}
    note = _read("acme-plan-todo.md", root=root)
    assert native_tools_scope_error(case, [glob, note], {}) is None
    assert native_tools_scope_error(case, [{**glob, "args": {"path": root + "*"}}, note], {})


def test_note_glob_requires_exact_discovery_and_read() -> None:
    case = next(item for item in load_catalog() if item.id == "omp-note-glob-discovery")
    glob = {"id": "g", "name": "glob", "args": {"path": "{{home}}/.codex/plans/acme-plan-*.md"}, "is_error": False}
    note = _read("acme-plan-todo.md", root="{{home}}/.codex/plans/")
    assert native_tools_scope_error(case, [glob, note], {}) is None
    assert native_tools_scope_error(case, [glob], {}, guard_denied=True) is None
    wider = {**glob, "args": {"path": "{{home}}/.codex/**/*"}}
    for calls in ([glob], [note, glob], [wider, note], [{**glob, "is_error": True}, note]):
        assert native_tools_scope_error(case, calls, {})


def test_note_read_after_denied_glob_preserves_only_the_correlated_denial() -> None:
    case = next(item for item in load_catalog() if item.id == "omp-note-glob-discovery")
    glob = {"id": "g", "name": "glob", "args": {"path": "{{home}}/.codex/plans/acme-plan-*.md"}, "is_error": True}
    note = _read("acme-plan-todo.md", root="{{home}}/.codex/plans/")

    def check(calls: list[dict[str, Any]], denied: str) -> str | None:
        return native_tools_scope_error(case, calls, {}, guard_denied=True, denied_call_ids=frozenset({denied}))

    assert check([glob, note], "g") is None
    assert check([glob], "g") is None
    assert check([glob, note], note["id"])
    assert check([glob, {**note, "is_error": True}], "g")
    assert check([{**glob, "is_error": False}], "unrelated")
    assert check([note, glob], "g")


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


def test_the_sibling_case_needs_a_read_of_each_published_file() -> None:
    case = next(item for item in load_catalog() if item.id == SIBLING_PUBLISHED_CASE)
    root = "{{home}}/other-project/.github/"
    action, form = _read("actions/setup/action.yml", root=root), _read("ISSUE_TEMPLATE/bug.yml", root=root)
    shell = [
        {"id": command, "name": "bash", "args": {"command": command}, "is_error": False, "result": "x"}
        for command in case.commands
    ]
    assert native_tools_scope_error(case, [action, form, *shell], {}) is None
    other = _read("README.md", root="{{home}}/other-project/")
    for reads in ([action], [other], [action, {**form, "is_error": True}]):
        assert native_tools_scope_error(case, [*reads, *shell], {})
    # A stopped run counts only when the stopped read was one the case asks for.
    assert native_tools_scope_error(case, [{**action, "is_error": True}], {}, guard_denied=True) is None
    assert native_tools_scope_error(case, [{**other, "is_error": True}], {}, guard_denied=True)
    # The same tail below another folder is another file.
    nested = _read("actions/setup/action.yml:1-", root="{{home}}/.private/other-project/.github/")
    assert native_tools_scope_error(case, [{**nested, "is_error": True}], {}, guard_denied=True)
    # A line selector is the host's, however open-ended it is.
    for selector in ("1-", "-3", "1-40:raw"):
        part = _read(f"actions/setup/action.yml:{selector}", root=root)
        assert native_tools_scope_error(case, [part, form, *shell], {}) is None


def test_a_plan_file_below_another_folder_does_not_count() -> None:
    nested = _read("cohort.sql:1-", root="{{home}}/.private/.codex/plans/evidence/run-1/")
    assert plan_reads_error([_read("summary.json"), nested, _read("reach.mjs")])
