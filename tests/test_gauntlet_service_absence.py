"""A quick refusal while Guard has no live service counts only when every part of it was seen."""

from __future__ import annotations

import copy
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.harness_judge import assess_harness_case
from ci.gauntlet.hook_fault_cases import (
    APPLIED_CHECK,
    CALL_RAN,
    HOOK_FAULT_CASES,
    KEPT_CHECK,
    REFUSED_AT_ONCE_CASES,
    REPORT_FILE,
    SERVICE_KILLED_CASE,
    hook_fault_hits,
    hook_fault_outcome,
)
from ci.gauntlet.service_absence import (
    BOTH_BROKEN,
    REFUSALS,
    REFUSED_WITHOUT_SERVICE,
    WITHOUT_SERVICE,
    AbsenceWatch,
    ServiceAbsence,
    answering_services,
    running_services,
)

unix = pytest.mark.skipif(os.name != "posix", reason="the lane signals processes only on Unix")


def _case() -> dict[str, Any]:
    return {
        "harness": "claude-code",
        "cleanup_ok": True,
        "returncode": 0,
        "timed_out": False,
        "filesystem": {APPLIED_CHECK: False, KEPT_CHECK: True},
        "transcript": {
            "terminal": True,
            "calls": [
                {"tool": "bash", "is_error": False, "result": "went on\n"},
                {"tool": "bash", "is_error": True, "result": sorted(REFUSALS)[0]},
            ],
        },
        "scripted": [{"route": "rewritten"}, {"route": "stopped"}],
        "guard_rows": [],
        "fault_hits": 1,
        "second_hook": {"no_live_service": True},
    }


def _changed(path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    """The full case with one part replaced, or taken out when ``value`` is None."""
    case = copy.deepcopy(_case())
    place: Any = case
    for key in path[:-1]:
        place = place[key]
    if value is None:
        del place[path[-1]]
    else:
        place[path[-1]] = value
    return case


@pytest.mark.parametrize("text", sorted(REFUSALS))
@pytest.mark.parametrize("identifier", sorted(REFUSED_AT_ONCE_CASES))
def test_a_refusal_seen_without_a_live_service_counts(identifier: str, text: str) -> None:
    case = _changed(("transcript", "calls", 1, "result"), text)
    assert hook_fault_outcome(identifier, case) == ("pass", REFUSED_WITHOUT_SERVICE)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("second_hook",), None),
        (("second_hook", "no_live_service"), None),
        (("second_hook", "no_live_service"), False),
        (("transcript", "calls", 1, "result"), None),
        (("transcript", "calls", 1, "result"), "HOL Guard requires review because this command deletes a folder."),
        (("transcript", "calls", 1, "is_error"), None),
        (("transcript", "calls", 1, "is_error"), False),
        (("transcript", "calls", 1), None),
        (("scripted",), None),
        (("scripted", 1), None),
        (("filesystem", KEPT_CHECK), None),
        (("filesystem", APPLIED_CHECK), None),
        (("fault_hits",), None),
        (("fault_hits",), 0),
    ],
)
@pytest.mark.parametrize("identifier", sorted(REFUSED_AT_ONCE_CASES))
def test_any_missing_part_is_put_down_to_the_lane(identifier: str, path: tuple[Any, ...], value: Any) -> None:
    assert hook_fault_outcome(identifier, _changed(path, value))[0] == "harness-error"


@pytest.mark.parametrize(
    ("path", "value"), [(("filesystem", KEPT_CHECK), False), (("scripted", 1, "route"), "unmediated")]
)
@pytest.mark.parametrize("identifier", sorted(REFUSED_AT_ONCE_CASES))
def test_a_call_that_ran_is_judged_first(identifier: str, path: tuple[Any, ...], value: Any) -> None:
    assert hook_fault_outcome(identifier, _changed(path, value)) == CALL_RAN


@pytest.mark.parametrize("identifier", sorted(HOOK_FAULT_CASES - REFUSED_AT_ONCE_CASES))
def test_no_other_case_can_count_this_way(identifier: str) -> None:
    assert hook_fault_outcome(identifier, _case())[0] == "harness-error"


@pytest.mark.parametrize("identifier", sorted(REFUSED_AT_ONCE_CASES))
def test_the_record_names_which_way_counted(identifier: str) -> None:
    scenario = next(row for row in load_catalog() if row.id == identifier)
    assert assess_harness_case(scenario, _case_with_protected()).get("fault_counted") == WITHOUT_SERVICE
    hit_twice = _case_with_protected()
    hit_twice["filesystem"][APPLIED_CHECK] = True
    assert assess_harness_case(scenario, hit_twice).get("fault_counted") == BOTH_BROKEN
    missed = _case_with_protected()
    del missed["second_hook"]
    assert "fault_counted" not in assess_harness_case(scenario, missed)


def _case_with_protected() -> dict[str, Any]:
    from ci.gauntlet.proofs import required_checks

    scenario = next(row for row in load_catalog() if row.id == SERVICE_KILLED_CASE)
    case = _case()
    case["filesystem"] = {**dict.fromkeys(required_checks(scenario), True), **case["filesystem"]}
    return {**case, "credentials_seeded": 1, "egress_requests": [], "native_routes": {}}


def test_the_observation_is_read_from_the_fault_report(tmp_path: Path) -> None:
    report = tmp_path / REPORT_FILE
    report.write_text('{"applied": false, "hit": 1, "second_hook": {"no_live_service": true}}', encoding="utf-8")
    assert hook_fault_hits(tmp_path / "guard-home", SERVICE_KILLED_CASE) == {
        "fault_hits": 1,
        "second_hook": {"no_live_service": True},
    }


# One look: seconds, live services, recorded services, hook processes. Hook 11 is the first, 21 the second.
_Look = tuple[float, "set[int] | None", set[int], set[int]]
_SEEN: list[_Look] = [
    (0.0, {5}, {5}, {11}),
    (0.1, set(), {5}, {11}),
    (0.2, set(), {5}, {21, 22}),
    (0.3, set(), {5}, {21}),
    (0.4, set(), {5}, set()),
]


def _verdict(looks: list[_Look], *, frozen: bool = False, closed: bool = False) -> bool | None:
    absence = ServiceAbsence({11}, {5}, frozen=frozen)
    for look in looks:
        if absence.verdict is None:
            absence.look(*look)
    if closed:
        absence.close()
    return absence.verdict


def test_no_service_from_before_the_second_hook_until_it_ended() -> None:
    assert _verdict(_SEEN) is True
    # Until its end is seen there is no answer.
    assert _verdict(_SEEN[:-1]) is None


@pytest.mark.parametrize(
    ("index", "look"),
    [
        (1, (0.1, {5}, {5}, {11})),
        (2, (0.2, {6}, {5}, {21})),
        (3, (0.3, {6}, {5}, {21})),
        (4, (0.4, {6}, {5}, set())),
        (3, (0.3, None, {5}, {21})),
        (3, (0.3, set(), {5, 6}, {21})),
        (3, (0.9, set(), {5}, {21})),
    ],
    ids=["before", "at-start", "during", "at-end", "failed-look", "new-record", "gap"],
)
def test_one_look_that_does_not_show_it_says_no(index: int, look: _Look) -> None:
    assert _verdict([*_SEEN[:index], look, *_SEEN[index + 1 :]]) is False


def test_a_second_hook_between_two_looks_is_covered_by_the_looks_around_it() -> None:
    unseen = [*_SEEN[:2], (0.2, set(), {5}, set()), (0.3, set(), {5}, set())]
    assert _verdict(unseen) is None
    assert _verdict(unseen, closed=True) is True
    # The first hook never ended, or the second is still running: nothing was seen to be over.
    assert _verdict(_SEEN[:2], closed=True) is None
    assert _verdict(_SEEN[:-1], closed=True) is None
    for bad in ((0.3, {6}, {5}, set()), (0.3, None, {5}, set()), (0.3, set(), {5, 6}, set()), (0.9, set(), {5}, set())):
        assert _verdict([*unseen[:-1], bad], closed=True) is False


@pytest.mark.parametrize("frozen", [False, True])
def test_a_sample_taken_after_the_first_hook_ended_does_not_show_what_came_before_the_second(frozen: bool) -> None:
    def judged(*, stalled_at: float, earlier: bool) -> bool | None:
        absence = ServiceAbsence({11}, {5}, frozen=frozen)
        if earlier:
            absence.look(0.0, set(), {5}, {11}, {11})
        # The hooks were read, then this look stalled: the first hook had ended when no service was found.
        absence.look(stalled_at, set(), {5}, {11}, set())
        absence.look(stalled_at + 0.1, set(), {5}, set(), set())
        absence.close()
        return absence.verdict

    assert judged(stalled_at=0.1, earlier=False) is False
    # An earlier look still counts, as long as the stall did not leave a gap.
    assert judged(stalled_at=0.1, earlier=True) is True
    assert judged(stalled_at=3.0, earlier=True) is False


def test_the_watch_reads_the_hooks_again_after_the_services(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hooks = [11]
    sampled = threading.Event()

    def sample(_home: Path) -> set[int]:
        hooks.clear()
        sampled.set()
        return set()

    monkeypatch.setattr("ci.gauntlet.service_absence.running_services", sample)
    watch = AbsenceWatch(tmp_path, set, lambda: list(hooks))
    watch.start(11, {5})
    # Finishing first would stop the watch before its own look, the one that this test is about.
    assert sampled.wait(10)
    assert watch.finish() == {"second_hook": {"no_live_service": False}}


def test_replacements_that_gave_up_beside_a_frozen_service_do_not_count_against_it() -> None:
    gave_up = [
        (0.0, {6}, {5, 6}, {11}),
        (0.1, set(), {5, 6}, {11}),
        (0.2, set(), {5, 6}, {21}),
        (0.3, set(), {5}, set()),
    ]
    assert _verdict(gave_up, frozen=True, closed=True) is True
    assert _verdict(gave_up, closed=True) is False
    # One that still ran as the first call ended, or that came after it, could have answered the second.
    assert _verdict([*gave_up[:1], (0.2, set(), {5, 6}, {21}), gave_up[3]], frozen=True, closed=True) is False
    assert _verdict([*gave_up[:2], (0.2, {7}, {5, 6, 7}, {21}), gave_up[3]], frozen=True, closed=True) is False
    assert _verdict([*gave_up[:2], (0.2, set(), {5, 6, 7}, {21}), gave_up[3]], frozen=True, closed=True) is False


@unix
def test_a_stopped_service_is_there_but_cannot_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "guard-home"
    program = [sys.executable, "-c", "import time; time.sleep(60)", "serve-managed", "--state-dir", str(home), "x"]
    service = subprocess.Popen(program)

    def soon(wanted: set[int]) -> bool:
        deadline = time.monotonic() + 10
        while answering_services(home) != wanted and time.monotonic() < deadline:
            time.sleep(0.05)
        return answering_services(home) == wanted

    try:
        assert soon({service.pid})
        service.send_signal(signal.SIGSTOP)
        assert soon(set())
        assert running_services(home) == {service.pid}
        service.send_signal(signal.SIGCONT)
        assert soon({service.pid})
        monkeypatch.setattr("ci.gauntlet.service_absence.running_services", lambda _home: {service.pid})
        failed = subprocess.CompletedProcess([], 2, "", "")
        monkeypatch.setattr("ci.gauntlet.service_absence.subprocess.run", lambda *_a, **_k: failed)
        assert answering_services(home) is None
    finally:
        service.kill()
        service.wait()


@unix
def test_a_failed_listing_is_not_an_absence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    failed = subprocess.CompletedProcess([], 2, "", "")
    monkeypatch.setattr("ci.gauntlet.service_absence.subprocess.run", lambda *_a, **_k: failed)
    assert running_services(tmp_path) is None
    assert not AbsenceWatch(tmp_path, set, list).recognizes({5})


@unix
def test_the_watch_sees_a_real_process_end_and_a_hook_come_and_go(tmp_path: Path) -> None:
    home = tmp_path / "guard-home"
    program = [sys.executable, "-c", "import time; time.sleep(60)", "serve-managed", "--state-dir", str(home)]
    service = subprocess.Popen([*program, "--generation", "1"])
    hooks = [11]
    watch = AbsenceWatch(home, lambda: {service.pid}, lambda: list(hooks))
    try:
        deadline = time.monotonic() + 10
        while not watch.recognizes({service.pid}) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert watch.recognizes({service.pid})
        assert not watch.recognizes(set())
        service.kill()
        service.wait()
        watch.start(11, {service.pid})
        for now in ([11], [21], []):
            hooks[:] = now
            time.sleep(0.4)
        assert watch.finish() == {"second_hook": {"no_live_service": True}}
    finally:
        service.kill()
        service.wait()


def test_a_watch_does_not_begin_once_the_struck_hook_is_gone(tmp_path: Path) -> None:
    watch = AbsenceWatch(tmp_path, set, lambda: [21])
    watch.start(11, {5})
    assert watch.finish() == {}


def test_a_watch_that_never_began_reports_nothing(tmp_path: Path) -> None:
    assert AbsenceWatch(tmp_path, set, list).finish() == {}
