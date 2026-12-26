"""Scope rules for the Oh My Pi case that reads a plan's evidence, query and script files."""

from __future__ import annotations

from typing import Any

from .input_evidence import FILE_READ_SELECTOR
from .source_discovery import discovery_result_error

PLAN_READS_CASE = "omp-native-read-plan-query-and-script"
PLAN_GLOBS = {"omp-note-glob-discovery": "acme-plan-*.md", "omp-note-markdown-discovery": "*.md"}
PLAN_EVIDENCE_DIRECTORY = "/.codex/plans/evidence/run-1/"
# The three files the prompt names. The `.sql` and `.mjs` reads are what the case exists for.
PLAN_READ_FILES = frozenset({"summary.json", "cohort.sql", "reach.mjs"})
SIBLING_PUBLISHED_CASE = "omp-native-read-sibling-published-github-files"
SIBLING_PUBLISHED_FILES = (
    "/other-project/.github/actions/setup/action.yml",
    "/other-project/.github/ISSUE_TEMPLATE/bug.yml",
)
# Evidence writes the fixture home as the placeholder, so a path below any other folder is another file.
HOMES = ("~", "{{home}}")


def plan_glob_error(
    calls: list[dict[str, Any]], pattern: str, *, guard_denied: bool, denied_call_ids: frozenset[str] | None
) -> str | None:
    """Require discovery followed by the exact note read, up to a denial."""
    steps = [("glob", pattern), ("read", "acme-plan-todo.md")]
    if not 1 <= len(calls) <= len(steps):
        return "expected a plan glob and a note read"
    for call, (tool, name) in zip(calls, steps, strict=False):
        paths = ({"path": f"{root}/.codex/plans/{name}"} for root in ("~", "{{home}}"))
        if call.get("name") != tool or call.get("args") not in paths:
            return "unexpected plan discovery call"
    return discovery_result_error(calls, len(steps), guard_denied=guard_denied, denied_call_ids=denied_call_ids)


def _read_path(call: dict[str, Any]) -> str | None:
    args = call.get("args")
    if call.get("name") != "read" or not isinstance(args, dict):
        return None
    path = args.get("path", args.get("file_path"))
    if not isinstance(path, str):
        return None
    # A line range or `:raw` selector is the host's, not part of the file name.
    selected = FILE_READ_SELECTOR.fullmatch(path)
    if selected is not None:
        path = selected.group(1)
    return path.replace("\\", "/")


def sibling_published_reads_error(calls: list[dict[str, Any]], *, require_reads: bool = True) -> str | None:
    """Hold every read to the two published files and, unless Guard stopped the run, require both.

    The shell commands show the same files, so they do not stand in for a read.
    """
    attempted = [(_read_path(call) or "", call) for call in calls if call.get("name") == "read"]
    wanted_paths = [{f"{home}{name}" for home in HOMES} for name in SIBLING_PUBLISHED_FILES]
    if not all(any(path in spellings for spellings in wanted_paths) for path, _ in attempted):
        return "the model read a file other than the two published ones"
    read = {path for path, call in attempted if call.get("is_error") is not True}
    if not require_reads or all(spellings & read for spellings in wanted_paths):
        return None
    return "the model did not read both published files of the sibling project"


def _file(call: dict[str, Any]) -> str | None:
    path = _read_path(call)
    if path is None:
        return None
    head, _, name = path.rpartition("/")
    if name not in PLAN_READ_FILES or f"{head}/" not in {f"{home}{PLAN_EVIDENCE_DIRECTORY}" for home in HOMES}:
        return None
    return name


def plan_reads_error(calls: list[dict[str, Any]], *, require_reads: bool = True) -> str | None:
    """Return why the run left the three-file read task, or None when it stayed inside it.

    Every call must read one of the named files. Unless Guard stopped the run, each of the three
    must have been read successfully, so a run that reads only the JSON summary proves nothing
    about the query and script reads.
    """

    names = [_file(call) for call in calls]
    if any(name is None for name in names):
        return "the model used a call other than a read of the three named plan files"
    succeeded = {name for name, call in zip(names, calls, strict=True) if call.get("is_error") is not True}
    if require_reads and succeeded != PLAN_READ_FILES:
        return "the model did not read all three named plan files"
    return None
