"""A publisher loads one native plan and applies it to fresh observations."""

import time

import pytest

from codex_plugin_scanner.guard import native_policy_publisher_transitions as transitions


def test_native_plan_is_shared_without_caching_observations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transitions, "_loaded", None)
    assert transitions.publisher_transitions(deadline=time.monotonic() - 1) is None
    plan = transitions.publisher_transitions()
    assert plan is not None
    monkeypatch.setattr(transitions, "runtime_answer", lambda *_a, **_kw: pytest.fail("reloaded"))
    assert transitions.publisher_transitions() is plan
    assert plan.wake[False, True, True, True] == "retry"
    assert plan.wake[True, True, True, True] == "renewal"
    assert plan.wake[False, False, True, True] == "poll"
    assert plan.tick[True, True, False, False] == "renew"
    assert plan.tick[True, False, True, False] == "wait"
    assert plan.tick[False, False, False, True] == "publish"
    assert plan.registration[False, True, False] == "publish"
    assert plan.registration[False, True, True] == "reuse"
    assert plan.cache[True, True, False] == "invalidate"
    assert plan.cache[False, True, True] == "invalidate"
    assert plan.monitor[True, True, False, True] == "skip"


def test_invalid_frames_cannot_poison_later_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transitions, "_loaded", None)
    real = transitions.runtime_answer
    calls = []

    def transport(feature, command, request, **options):
        assert options["allow_bundled_helper"] is True
        reply = real(feature, command, request, **options)
        assert reply is not None
        calls.append(command)
        if len(calls) == 1:
            reply["cache"][0] = reply["cache"][1]
        elif len(calls) == 2:
            reply["registration"][0][1] = "reuse"
        return reply

    monkeypatch.setattr(transitions, "runtime_answer", transport)
    for _ in range(2):
        assert transitions.publisher_transitions() is None
        assert transitions.loaded_transitions() is None
    assert transitions.publisher_transitions() is not None
    assert len(calls) == 3


def test_a_slow_machine_gets_seconds_to_load_the_plan_but_never_past_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(transitions, "_loaded", None)
    given = []

    def busy(*_arguments: object, deadline: float, **_options: object) -> None:
        given.append(deadline - time.monotonic())

    monkeypatch.setattr(transitions, "runtime_answer", busy)
    assert transitions.publisher_transitions() is None
    assert transitions.publisher_transitions(deadline=time.monotonic() + 0.2) is None
    assert 2.5 < given[0] <= 5.0
    assert given[1] <= 0.2
