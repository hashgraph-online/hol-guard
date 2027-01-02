"""Box compatibility corpus from the benign gate: contained runs against host runs.

The benign gate proves Guard answers ordinary work quietly. For the cases whose quiet answer is a
contained run, it cannot show that the command still works once it runs in the box. This module
takes those cases, Claude Code's ``requires_sandbox`` allows, runs Guard's own rewrite of each in
the gate's synthetic fixture, then runs the original command there on the host, and compares the
two exit statuses.

``box-failed`` means the contained run failed where the host run succeeded: a box-induced failure.
The test fails on one unless ``BOX_KNOWN_GAPS`` names the case, and fails on a named case that no
longer fails, so the list only shrinks.

Set ``HOL_GUARD_BOX_CORPUS_REPORT`` to a path to keep the differential. The report holds case ids,
exit statuses, verdicts and, for a failed contained run, the reason code Guard printed and the name of
the check that refused it. It never holds a command or its output.

The gate fixture's ``node``, ``bun`` and virtual-environment interpreters are stand-in shell scripts
that exit 0. Guard admits a contained test runner only on a native runtime, so it refuses those
before any box starts, and the host twin proves nothing either. The same goes for a package runner
such as Mocha or AVA: the fixture does not install one, the stand-in ``npx`` exits 0 without it, and
Guard refuses to download it. Such a case is reported as ``stand-in-runtime`` and never counts as a
box failure; the scripted Gauntlet's corpus runs the same runners on real toolchains.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from tests.benign_fp_gate_case import set_case_environment
from tests.benign_fp_gate_fixture import BenignFixture
from tests.test_guard_benign_false_positive_gate import (
    _CASES,
    _PENDING_FIX,
    _SANDBOX_HOST,
    GateCase,
    _review,
    _tool_input,
    gate_environment,  # noqa: F401 - the module fixture this corpus shares with the gate
)

_ROUTED_REASON = "native_contained_execution_routed"
_TIMEOUT_SECONDS = 120
# Guard's reason codes have at least one underscore, which keeps a tool's own "usage:" or "error:"
# line out of the report.
_REASON_CODE = re.compile(r"^([a-z][a-z0-9]*(?:_[a-z0-9]+)+): ", re.MULTILINE)
# Refusals of a runtime that is not a native executable, or of a package runner the fixture does not
# install, raised before the box starts.
STAND_IN_REFUSALS = frozenset(
    {
        "inline_eval_invalid_command",
        "node_test_restricted_invalid_command",
        "pytest_restricted_invalid_command",
        "vitest_restricted_dependency_unavailable",
    }
)
_HOOKS_GAP = (
    "a checkout below the folder shares one hook file between a gating hook and a post-merge hook, so "
    "the box refuses the folder once and Guard asks about the next run there"
)
_NAME_GAP = "the box withholds a screenshot whose file name reads like a credential, which the review lets through"
_HOOKS_FAILURE = (126, "pytest_restricted_sandbox_unavailable")
# Case id to why its contained run fails while the host run succeeds, and the exit status and reason
# code it fails with. A run that ends another way, a timeout included, is a new failure.
BOX_KNOWN_GAPS: dict[str, tuple[str, tuple[int, str | None]]] = {
    "contained-node-inline-in-a-folder-of-checkouts-runs@claude-code": (_HOOKS_GAP, _HOOKS_FAILURE),
    "contained-python-inline-in-a-folder-of-checkouts-runs@claude-code": (_HOOKS_GAP, _HOOKS_FAILURE),
    "entry-on-fed-names-counted-quiet@claude-code": (_NAME_GAP, (1, None)),
    "entry-on-tar-new-archive-quiet@claude-code": (_NAME_GAP, (1, None)),
    "python-heredoc-probe-then-searches-escaped-pattern@claude-code": (_NAME_GAP, (2, None)),
}


def corpus_cases() -> list[GateCase]:
    return [
        case
        for case in _CASES
        if case.harness == "claude-code"
        and case.requires_sandbox
        and case.expect == "allow"
        and case.tool == "shell"
        and case.event == "PreToolUse"
        and case.case_id not in _PENDING_FIX
    ]


def _routed_command(result: dict[str, object]) -> str | None:
    specific = result.get("hookSpecificOutput")
    if not isinstance(specific, dict) or specific.get("permissionDecision") != "allow":
        return None
    if result.get("reason_code") != _ROUTED_REASON and specific.get("permissionDecisionReason") != _ROUTED_REASON:
        return None
    updated = specific.get("updatedInput")
    command = updated.get("command") if isinstance(updated, dict) else None
    return command if isinstance(command, str) and command else None


def _run(command: str, cwd: Path) -> tuple[int, str | None]:
    """Exit status and, when Guard printed one, the first reason code on standard error."""
    try:
        completed = subprocess.run(
            ["/bin/bash", "-c", command],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return -1, None
    return completed.returncode, reason_code(completed.stderr.decode("utf-8", "replace"))


def _checkout_roots(cwd: Path) -> list[Path]:
    """The checkout holding ``cwd`` and its Git directory: what a case can change."""
    roots = []
    for name in ("--show-toplevel", "--git-common-dir"):
        found = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "--path-format=absolute", name],
            capture_output=True,
            text=True,
            check=False,
        )
        if found.returncode == 0 and found.stdout.strip():
            roots.append(Path(found.stdout.strip()).resolve())
    kept: list[Path] = []
    for root in sorted(set(roots or [cwd.resolve()]), key=lambda path: len(path.parts)):
        if not any(root.is_relative_to(outer) for outer in kept):
            kept.append(root)
    return kept


@contextmanager
def pristine(cwd: Path) -> Iterator[object]:
    """Copy what a case can change, and put it back on ``restore()`` and on exit.

    The box run and its host twin each start from the fixture as it was, and no case sees what an
    earlier one changed.
    """
    roots = _checkout_roots(cwd)
    with tempfile.TemporaryDirectory(prefix="box-corpus-") as saved_dir:
        saved = [Path(saved_dir) / str(index) for index in range(len(roots))]
        for root, copy in zip(roots, saved, strict=True):
            shutil.copytree(root, copy, symlinks=True)

        class Pristine:
            @staticmethod
            def restore() -> None:
                for root, copy in zip(roots, saved, strict=True):
                    shutil.rmtree(root, ignore_errors=True)
                    shutil.copytree(copy, root, symlinks=True)

        try:
            yield Pristine
        finally:
            Pristine.restore()


def reason_code(stderr: str) -> str | None:
    match = _REASON_CODE.search(stderr)
    return match.group(1) if match else None


def last_event(guard_home: Path) -> int:
    with closing(sqlite3.connect(guard_home / "guard.db")) as db:
        return int(db.execute("select coalesce(max(event_id), 0) from guard_events").fetchone()[0])


def refusing_check(guard_home: Path, after: int, patience: float = 3.0) -> str | None:
    """The check Guard recorded for a refusal since event ``after``.

    One reason code covers many checks, so without this a failure here does not say what to look at.
    """
    deadline = time.monotonic() + patience
    while True:
        with closing(sqlite3.connect(guard_home / "guard.db")) as db:
            row = db.execute(
                "select payload_json from guard_events where event_name = 'contained_run_failed' and event_id > ? "
                "order by event_id desc limit 1",
                (after,),
            ).fetchone()
        if row is not None:
            cause = json.loads(row[0]).get("cause")
            return cause if isinstance(cause, str) else None
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def verdict(box: int | None, host: int, reason: str | None = None) -> str:
    if box is None:
        return "not-contained"
    if box != 0 and reason in STAND_IN_REFUSALS:
        return "stand-in-runtime"
    if box == host:
        return "same"
    if box != 0 and host == 0:
        return "box-failed"
    return "exit-differs"


def unexpected_failures(failed: dict[str, tuple[object, object]]) -> dict[str, tuple[object, object]]:
    """The failed cases that are not known gaps, or that failed another way than their gap does."""
    return {
        name: ending
        for name, ending in failed.items()
        if name not in BOX_KNOWN_GAPS or BOX_KNOWN_GAPS[name][1] != ending
    }


@pytest.mark.skipif(not _SANDBOX_HOST, reason="contained runs need the host's workspace sandbox")
def test_contained_benign_work_runs_as_it_does_on_the_host(
    gate_environment: tuple[BenignFixture, HookWorker],  # noqa: F811
) -> None:
    fixture, worker = gate_environment
    rows = []
    for case in corpus_cases():
        command = _tool_input(case, fixture)["command"]
        assert isinstance(command, str)
        cwd = fixture.cwd(case.cwd)
        with pytest.MonkeyPatch.context() as patch, pristine(cwd) as fixture_state:
            set_case_environment(case, fixture.tokens(), patch)
            result, _approvals = _review(case, fixture, worker)
            routed = _routed_command(result)
            before = last_event(fixture.guard_home)
            box, reason = _run(routed, cwd) if routed else (None, None)
            # The host twin starts from the same fixture the box run did.
            fixture_state.restore()
            host, _ = _run(command, cwd)
        row = {"id": case.case_id, "box_exit": box, "host_exit": host, "verdict": verdict(box, host, reason)}
        if box not in (None, 0) and reason:
            row["box_reason"] = reason
            if row["verdict"] == "box-failed" and (check := refusing_check(fixture.guard_home, before)):
                row["box_check"] = check
        rows.append(row)
    summary = {
        "cases": len(rows),
        "verdicts": dict(sorted(Counter(row["verdict"] for row in rows).items())),
        "box_reasons": dict(sorted(Counter(row["box_reason"] for row in rows if "box_reason" in row).items())),
        "rows": rows,
    }
    report = os.environ.get("HOL_GUARD_BOX_CORPUS_REPORT")
    if report:
        Path(report).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    failed = {
        str(row["id"]): (row["box_exit"], row.get("box_reason")) for row in rows if row["verdict"] == "box-failed"
    }
    unexpected = unexpected_failures(failed)
    checks = {str(row["id"]): row["box_check"] for row in rows if row["id"] in unexpected and "box_check" in row}
    assert unexpected == {}, (checks, summary["verdicts"])
    assert sorted(set(BOX_KNOWN_GAPS) - set(failed)) == [], "known box gaps that pass now"


@pytest.mark.skipif(not _SANDBOX_HOST, reason="the gate drops contained cases where the host has no sandbox")
def test_the_corpus_takes_every_contained_claude_code_allow() -> None:
    assert corpus_cases()
    assert all(case.requires_sandbox and case.harness == "claude-code" for case in corpus_cases())
    assert set(BOX_KNOWN_GAPS) <= {case.case_id for case in corpus_cases()}


@pytest.mark.parametrize(
    ("box", "host", "expected"),
    [(None, 0, "not-contained"), (0, 0, "same"), (1, 0, "box-failed"), (0, 1, "exit-differs"), (2, 1, "exit-differs")],
)
def test_verdicts(box: int | None, host: int, expected: str) -> None:
    assert verdict(box, host) == expected


def test_a_known_gap_covers_only_the_failure_it_names() -> None:
    known = {name: ending for name, (_, ending) in BOX_KNOWN_GAPS.items()}
    assert unexpected_failures(dict(known)) == {}
    name = next(iter(known))
    for ending in ((-1, None), (1, None), (126, "contained_run_authorization_failed")):
        assert unexpected_failures({**known, name: ending}) == {name: ending}
    assert unexpected_failures({"another-case@claude-code": (1, None)})


def test_a_refused_stand_in_runtime_is_not_a_box_failure() -> None:
    assert verdict(126, 0, "node_test_restricted_invalid_command") == "stand-in-runtime"
    assert verdict(126, 0, "contained_run_authorization_failed") == "box-failed"
    assert verdict(0, 0, "node_test_restricted_invalid_command") == "same"


def test_a_refusal_names_the_check_recorded_for_this_run(tmp_path: Path) -> None:
    def record(name: str, payload: dict[str, str]) -> None:
        with closing(sqlite3.connect(tmp_path / "guard.db")) as db, db:
            db.execute("insert into guard_events (event_name, payload_json) values (?, ?)", (name, json.dumps(payload)))

    with closing(sqlite3.connect(tmp_path / "guard.db")) as db, db:
        db.execute(
            "create table guard_events (event_id integer primary key autoincrement, event_name text, payload_json text)"
        )
    assert last_event(tmp_path) == 0
    record("contained_run_failed", {"cause": "an_earlier_check"})
    before = last_event(tmp_path)
    assert refusing_check(tmp_path, before, patience=0) is None
    record("another_event", {"cause": "not_a_refusal"})
    assert refusing_check(tmp_path, before, patience=0) is None
    record("contained_run_failed", {"cause": "cd_receipt_mismatch"})
    assert refusing_check(tmp_path, before, patience=0) == "cd_receipt_mismatch"
    record("contained_run_failed", {"reason_code": "no_cause_recorded"})
    assert refusing_check(tmp_path, before, patience=0) is None


def test_reason_code_reads_only_a_leading_code() -> None:
    assert reason_code("node_test_restricted_invalid_command: The Node runtime ...\n") == (
        "node_test_restricted_invalid_command"
    )
    assert reason_code("warning\ncontained_run_authorization_failed: Guard could not ...") == (
        "contained_run_authorization_failed"
    )
    assert reason_code("Error: /fixture/path: no such file") is None
    assert reason_code("usage: cat [-belnstuv] [file ...]") is None


def test_each_side_starts_from_the_same_fixture(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    (checkout / "docs").mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
    notes = checkout / "docs" / "notes.md"
    notes.write_text("notes\n", encoding="utf-8")
    with pristine(checkout / "docs") as fixture_state:
        assert _run("rm notes.md", checkout / "docs")[0] == 0
        fixture_state.restore()
        assert notes.read_text(encoding="utf-8") == "notes\n"
        assert _run("rm notes.md", checkout / "docs")[0] == 0
    assert notes.read_text(encoding="utf-8") == "notes\n"
