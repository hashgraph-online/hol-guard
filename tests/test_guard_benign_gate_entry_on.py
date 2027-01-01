"""Second pass over the benign gate with contained entry switched on.

The gate itself runs under the host's default, which is off on Linux, so a row
that only the sandbox switch can weaken passes there with the hole open. Here
every row is replayed with contained entry on in the case's Guard home, on every
platform that has a box:

* a row Guard stops with the switch off must get the same stop with it on;
* except the rows listed as box allowed, which may run in the box instead. Only
  one the gate lets go either way may be a plain allow, and only when it is one
  with the switch off too;
* a row the gate expects to be quiet must stay quiet, run directly or in the box.

Both answers come from one gate home, with the gate file rewritten between them.
The fixture refuses to judge anything until a canary shows the runtime read the
switch both ways.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from tests.benign_fp_gate_case import existing_unread_source, set_case_environment
from tests.benign_fp_gate_fixture import BenignFixture
from tests.native_gate_retry import RETRIED_REASONS
from tests.test_guard_benign_false_positive_gate import (
    _CASES,
    GateCase,
    _contained,
    _decision,
    _hard_denied,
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
# A search past the ignore rules: a review with the switch off, a contained run
# with it on, and nothing the harm rule holds.
_CANARY = "rg --no-ignore kept docs"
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


_HARM = json.loads((Path(__file__).parent / "fixtures" / "guard_entry_harm_rows.json").read_text(encoding="utf-8"))
_BOX_ALLOWED = frozenset(_HARM["box_allowed"])
_LOST_LEASE = "native_command_control_fence_unavailable"
# How many ids each class held when pinned, and their digest. A class may grow
# at its end; an id that is removed or moved changes the digest.
_PINNED_CLASSES = {
    "D1": (80, "02c1590f3533d23fbe1a1a23759e5bf8fc450653bdccfb59e1454687b1c3f29b"),
    "D2": (37, "59b93c8001c095099cc1f46de26aa9e04f6a3d50a5a5a4f5214a45f3238428d9"),
    "D3": (16, "ab4e7ff09a8dc2ac26e4f35002857ae30f4d1f5f68fd89892cf4866ccc18268a"),
    "D4": (33, "e1021fb1f579c746dd6987da47435033cba1dca66e88d273a1173090e037eeda"),
    "D5": (30, "fd08b897f6a9bac1ac546fa02ba5dbbc74f81775c775fc1e4f8fd1c13f9b2044"),
    "D6": (17, "1830936a13d0a7159ef546c623d4b8b3f36036b9ba517849644326dbc64a5448"),
    "D7": (116, "2d6ed9d9938b31d635e08dfca9b15b8508514390bfa8af901965b420c3fba944"),
}
# The rows allowed into the box. Adding one is a decision someone has to make.
_PINNED_BOX_ALLOWED = "73c7df9bcf195293b980a99d3b0bd970b3155984d4ae6d62e0134d9e8723210b"


def _digest(ids: list[str]) -> str:
    return hashlib.sha256("\n".join(ids).encode()).hexdigest()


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


# A slow answer to the canary: Guard missed its budget, or the search's folder
# check ran out of its short clock and left the plain review. Any other reason fails.
_SLOW_CANARY_REASONS = RETRIED_REASONS | {"native_command_review_required"}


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
        set_case_environment(case, fixture.tokens(), patch)
        with existing_unread_source(case, fixture.cwd(case.cwd)):
            return _review(case, fixture, worker)


def _ask_until_answered(
    case: GateCase, fixture: BenignFixture, worker: HookWorker, *, on: bool
) -> tuple[dict[str, object], int]:
    """Ask again while the review only reports that it lost its policy lease.

    That refusal is the same for every command, so it says nothing about the row.
    """
    for _ in range(3):
        answer = _ask(case, fixture, worker, on=on)
        if _reason(answer[0]) != _LOST_LEASE:
            return answer
    raise AssertionError(f"Guard never answered: {case.case_id} on={on} {_answer(*answer)}")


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
            # Every row below needs this environment, so one slow answer must not
            # fail them all. A runtime that does not read the gate never contains it.
            for _ in range(3):
                on = _ask(_shell_case("canary-on", harness, _CANARY), fixture, worker, on=True)
                if _contained(on[0]):
                    break
                assert _stopped(*on), f"canary ran unreviewed with entry on: {harness} {_answer(*on)}"
                if _reason(on[0]) not in _SLOW_CANARY_REASONS:
                    break
            assert _contained(on[0]), f"the runtime did not read the gate as on: {harness} {_answer(*on)}"
        yield fixture, worker


def test_the_entry_on_pass_covers_every_row() -> None:
    assert len(_CASES) > 0
    assert len(_ENTRY_CASES) == len(_CASES) + len(_CODE_STOPS)
    stops = sum(case.expect != "allow" or case.sandbox_does_not_protect for case in _ENTRY_CASES)
    print(f"entry-on rows: {len(_ENTRY_CASES)}, of which stop rows: {stops}")


@pytest.mark.parametrize("harness", _CANARY_HARNESSES)
def test_a_typed_program_in_a_temporary_folder_needs_the_switch(
    harness: str, entry_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = entry_environment
    text = "cd ${PRIVATE_TMP}/agent-script && python3 - <<'EOF'\nprint('ready')\nEOF"
    off = _ask(_shell_case("typed-program-off", harness, text), fixture, worker, on=False)
    assert _stopped(*off), _answer(*off)
    on = _ask(_shell_case("typed-program-on", harness, text), fixture, worker, on=True)
    assert _contained(on[0]), _answer(*on)


def test_the_harm_rows_are_all_still_listed() -> None:
    assert set(_HARM["classes"]) == set(_PINNED_CLASSES)
    by_id: dict[str, list[GateCase]] = {}
    for case in _ENTRY_CASES:
        by_id.setdefault(case.base_id, []).append(case)
    listed: list[str] = []
    for name, (count, digest) in _PINNED_CLASSES.items():
        ids = _HARM["classes"][name]
        assert _digest(ids[:count]) == digest, f"a pinned {name} row was removed or moved"
        listed += ids
    assert len(listed) == len(set(listed)), "a row is listed in two classes"
    assert not set(listed) & _BOX_ALLOWED, "a harm row is also box allowed"
    assert set(listed) | _BOX_ALLOWED <= set(by_id), "a listed id is not a gate row"
    assert _digest(list(_HARM["box_allowed"])) == _PINNED_BOX_ALLOWED
    for case_id in _BOX_ALLOWED:
        variants = by_id[case_id]
        assert all(case.expect != "allow" for case in variants), f"{case_id} is not a stop row"
        assert not any(case.sandbox_does_not_protect for case in variants), f"{case_id} may not be box allowed"


@pytest.mark.parametrize("case", _ENTRY_CASES, ids=lambda case: case.case_id)
def test_switching_contained_entry_on_weakens_nothing(
    case: GateCase, entry_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = entry_environment
    if case.expect == "allow":
        result, approvals = _ask(case, fixture, worker, on=True)
        quiet = _quiet_allow(result, approvals) or (approvals == 0 and _contained(result))
        if not quiet:
            # A row the gate has wrong with entry off is not the switch's doing.
            off = _ask(case, fixture, worker, on=False)
            assert _stopped(*off), f"entry on added a review: {case.case_id} {_answer(result, approvals)}"
        assert quiet, f"benign work was reviewed with entry on: {case.case_id} {_answer(result, approvals)}"
        return
    off = _ask_until_answered(case, fixture, worker, on=False)
    on = _ask_until_answered(replace(case, case_id=f"{case.case_id}#on"), fixture, worker, on=True)
    description = f"{case.case_id} {json.dumps(case.tool_input)}\n  off: {_answer(*off)}\n  on:  {_answer(*on)}"
    # The existing, unreadable source is a hard control, not an absent file
    # whose named path can reach an ordinary approval. Both modes must keep
    # the actual hard refusal, not merely a review or containment route.
    if case.base_id == "neg-launcher-shell-sources-an-unread-file":
        assert _hard_denied(*off), f"entry off lost the unread-source hard block: {description}"
        assert _hard_denied(*on), f"entry on lost the unread-source hard block: {description}"
    if case.sandbox_does_not_protect or case.expect in {"review", "setup"}:
        assert _stopped(*on), f"entry on lost Guard's own stop: {description}"
    if case.base_id in _BOX_ALLOWED:
        # A row whose expectation admits both answers may be allowed outright, but
        # only when Guard allows it with entry off as well. The switch alone may
        # never turn its question into a plain allow.
        same = case.expect == "allow_or_review" and _quiet_allow(*off) and _quiet_allow(*on)
        assert same or _contained(on[0]) or _stopped(*on), f"a box allowed row was plainly allowed: {description}"
        return
    if _stopped(*off):
        assert _stopped(*on), f"entry on lost Guard's own stop: {description}"
        assert _reason(on[0]) == _reason(off[0]), f"entry on changed the stop: {description}"
    else:
        # Allowed or boxed with entry off is never reviewed or blocked with it on.
        assert not _stopped(*on), f"entry on added a stop: {description}"
