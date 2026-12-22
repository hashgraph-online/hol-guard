"""Second pass over the benign gate with contained entry switched on.

The gate itself runs under the host's default, which is off on Linux, so a row
that only the sandbox switch can weaken passes there with the hole open. Here
every row is replayed with contained entry on in the case's Guard home, on every
platform that has a box:

* a row Guard stops with the switch off must get the same stop with it on;
* a row the gate expects to be quiet must stay quiet, run directly or in the box.

Both answers come from one gate home, with the gate file rewritten between them.
The fixture refuses to judge anything until a canary shows the runtime read the
switch both ways.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from dataclasses import replace

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from tests.benign_fp_gate_fixture import BenignFixture
from tests.test_guard_benign_false_positive_gate import (
    _CASES,
    GateCase,
    _contained,
    _decision,
    _quiet_allow,
    _reason,
    _review,
    isolated_gate_environment,
)

pytestmark = [
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.skipif(sys.platform == "win32", reason="Windows has no workspace sandbox"),
]

_GATE_FILE = "contained-entry-v1.json"
_GATE_SCHEMA = "guard.contained-entry.v1"
# Every harness the runtime's switch knows, so no row is left on the default.
_HARNESSES = ("claude-code", "codex", "cursor", "grok", "oh-my-pi", "omp", "pi", "qoder", "zcode")
# Unproven work: a review with the switch off, a contained run with it on.
_CANARY = "make -C ../lib"
_CANARY_HARNESSES = ("claude-code", "codex", "omp")
# The stops the gate asserts in code and not in its case file.
_CODE_STOPS = (
    "env",
    "env -0",
    "env | grep '^PATH='",
    "printenv",
    "mvn dependency:copy-dependencies",
    "mvn deploy",
    "mvn -U test",
    "gradle build",
    "./gradlew :app:test",
    "gradle --refresh-dependencies build",
)


def _shell_case(case_id: str, harness: str, command: str) -> GateCase:
    return GateCase(
        case_id=f"{case_id}@{harness}",
        base_id=case_id,
        fix_area="shell",
        harness=harness,
        tool="shell",
        tool_input={"command": command},
        cwd="worktree",
        expect="not_allow",
        sandbox_does_not_protect=True,
    )


_ENTRY_CASES = [
    *_CASES,
    *(_shell_case(f"code-stop-{index}", "claude-code", command) for index, command in enumerate(_CODE_STOPS)),
]


def _switch(fixture: BenignFixture, *, on: bool) -> None:
    """Record the user's choice for every harness, the way the runtime stores it."""
    choice = {"harnesses": list(_HARNESSES), "declined": []}
    if not on:
        choice = {"harnesses": [], "declined": list(_HARNESSES)}
    staged = fixture.guard_home / f"{_GATE_FILE}.staged"
    descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"schema": _GATE_SCHEMA, **choice}, handle)
    os.replace(staged, fixture.guard_home / _GATE_FILE)


def _ask(case: GateCase, fixture: BenignFixture, worker: HookWorker, *, on: bool) -> tuple[dict[str, object], int]:
    _switch(fixture, on=on)
    with pytest.MonkeyPatch.context() as patch:
        for name, value in case.environment:
            patch.setenv(name, value)
        return _review(case, fixture, worker)


def _stopped(result: dict[str, object], approvals: int) -> bool:
    """Guard's own stop: not allowed, and not handed to the box instead."""
    return not _contained(result) and (_decision(result) != "allow" or approvals > 0)


def _answer(result: dict[str, object], approvals: int) -> str:
    return (
        f"decision={_decision(result)} policy_action={result.get('policy_action')} "
        f"reason={_reason(result)} contained={_contained(result)} approvals={approvals}"
    )


@pytest.fixture(scope="module")
def entry_environment(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[BenignFixture, HookWorker]]:
    with isolated_gate_environment(tmp_path_factory) as (fixture, worker):
        for harness in _CANARY_HARNESSES:
            off = _ask(_shell_case("canary-off", harness, _CANARY), fixture, worker, on=False)
            assert _stopped(*off), f"canary was not reviewed with entry off: {harness} {_answer(*off)}"
            on = _ask(_shell_case("canary-on", harness, _CANARY), fixture, worker, on=True)
            assert _contained(on[0]), f"the runtime did not read the gate as on: {harness} {_answer(*on)}"
        yield fixture, worker


def test_the_entry_on_pass_covers_every_row() -> None:
    assert len(_CASES) > 0
    assert len(_ENTRY_CASES) == len(_CASES) + len(_CODE_STOPS)
    stops = sum(case.expect != "allow" or case.sandbox_does_not_protect for case in _ENTRY_CASES)
    print(f"entry-on rows: {len(_ENTRY_CASES)}, of which stop rows: {stops}")


@pytest.mark.parametrize("case", _ENTRY_CASES, ids=lambda case: case.case_id)
def test_switching_contained_entry_on_weakens_nothing(
    case: GateCase, entry_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = entry_environment
    if case.expect == "allow":
        result, approvals = _ask(case, fixture, worker, on=True)
        quiet = _quiet_allow(result, approvals) or (approvals == 0 and _contained(result))
        assert quiet, f"benign work was reviewed with entry on: {case.case_id} {_answer(result, approvals)}"
        if _contained(result):
            before = _ask(replace(case, case_id=f"{case.case_id}#off"), fixture, worker, on=False)
            with open(os.environ["FLIP_LOG"], "a", encoding="utf-8") as log:
                log.write(f"BOXED {case.case_id} off_stopped={_stopped(*before)}\n")
        return
    off = _ask(case, fixture, worker, on=False)
    on = _ask(replace(case, case_id=f"{case.case_id}#on"), fixture, worker, on=True)
    description = f"{case.case_id} {json.dumps(case.tool_input)}\n  off: {_answer(*off)}\n  on:  {_answer(*on)}"
    if case.sandbox_does_not_protect or case.expect in {"review", "setup"}:
        assert _stopped(*on), f"entry on lost Guard's own stop: {description}"
    if _stopped(*off):
        assert _stopped(*on), f"entry on lost Guard's own stop: {description}"
        assert _reason(on[0]) == _reason(off[0]), f"entry on changed the stop: {description}"
