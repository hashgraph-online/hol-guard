"""The mid-run switch to the open-weight fallback when the provider is failing a run."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.qualify import attempt_argv
from ci.gauntlet.qualify_route import Route
from ci.gauntlet.route_breaker import RouteBreaker

PRIMARY = {"identity": "primary"}
FALLBACK = {"identity": "fallback"}


def _result(outcome: str) -> dict:
    return {"assessment": {"outcome": outcome}}


def _breaker(window: int = 4, **kwargs) -> tuple[RouteBreaker, list[int]]:
    started: list[int] = []

    def start():
        started.append(1)
        return FALLBACK, lambda: None

    return RouteBreaker(
        PRIMARY, health=lambda: None, start_fallback=start, fallback_name="m/d", window=window, **kwargs
    ), started


def test_mostly_inference_errors_moves_later_cases_to_the_fallback() -> None:
    breaker, started = _breaker()
    for outcome in ("pass", "inference-error", "inference-error", "pass"):
        breaker.observe(_result(outcome))
    assert breaker.provider is PRIMARY and not started
    breaker.observe(_result("inference-error"))  # window: ie, ie, pass, ie
    assert breaker.provider is FALLBACK and started == [1]
    assert breaker.swap["to"] == "m/d" and breaker.swap["after_attempts"] == 5
    for _ in range(8):
        breaker.observe(_result("inference-error"))
    assert started == [1], "the switch is one-way and happens once"


def test_product_failures_and_harness_errors_never_move_the_run() -> None:
    breaker, started = _breaker()
    for outcome in ("fail", "harness-error", "fail", "harness-error", "inference-error", "fail"):
        breaker.observe(_result(outcome))
    assert breaker.provider is PRIMARY and not started and breaker.swap is None


def test_no_fallback_means_no_switch() -> None:
    breaker = RouteBreaker(PRIMARY, health=lambda: None, start_fallback=None, window=2)
    for _ in range(4):
        breaker.observe(_result("inference-error"))
    assert breaker.provider is PRIMARY and breaker.swap is None


def test_a_fallback_that_fails_to_start_keeps_the_primary_and_is_recorded() -> None:
    def start():
        raise RuntimeError("adapter did not start")

    breaker = RouteBreaker(PRIMARY, health=lambda: None, start_fallback=start, fallback_name="m/d", window=1)
    breaker.observe(_result("inference-error"))
    assert breaker.provider is PRIMARY
    assert breaker.swap["error"] == "adapter did not start"


def test_a_dead_primary_moves_the_run_instead_of_stopping_it() -> None:
    breaker = RouteBreaker(
        PRIMARY, health=lambda: "adapter exited", start_fallback=lambda: (FALLBACK, lambda: None), fallback_name="m/d"
    )
    assert breaker.health() is None
    assert breaker.provider is FALLBACK and breaker.swap["reason"].startswith("primary route stopped")
    assert breaker.health() is None


def test_a_dead_primary_without_a_fallback_still_stops_the_run() -> None:
    breaker = RouteBreaker(PRIMARY, health=lambda: "adapter exited", start_fallback=None)
    assert breaker.health() == "adapter exited"


def test_qualify_hands_the_fallback_to_the_run_and_keeps_later_rounds_on_it() -> None:
    route = Route(None, "medium", "mistral/devstral-latest")
    argv = attempt_argv(
        python=Path("py"),
        effort=route.effort,
        native_route=route.native_route,
        sdk_root=Path("sdk"),
        jobs=8,
        case_retries=2,
        host_slots=8,
        max_load=16.0,
        max_load_wait=180.0,
        sha="a" * 40,
        candidate_sha=None,
        evidence=Path("e"),
        work_root=Path("w"),
        timeout=300,
        max_rounds=32,
        fallback_route=route.fallback,
    )
    assert argv[argv.index("--fallback-route") + 1] == "mistral/devstral-latest"
    route.during_round({"to": "mistral/devstral-latest", "reason": "9 of the last 16"}, 1)
    assert route.name == "mistral/devstral-latest" and route.fallback is None
    assert route.swaps[0]["before_attempt"] == 1


def test_a_failed_switch_leaves_qualify_on_the_primary() -> None:
    route = Route(None, "medium", "mistral/devstral-latest")
    route.during_round({"to": "mistral/devstral-latest", "error": "did not start"}, 1)
    assert route.fallback == "mistral/devstral-latest" and not route.swaps


@pytest.mark.parametrize("jobs", [1, 4])
def test_the_retry_after_a_provider_failure_runs_on_the_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jobs: int
) -> None:
    from ci.gauntlet import parallel as scheduler
    from ci.gauntlet import runner
    from ci.gauntlet.catalog import load_catalog

    from .test_guard_gauntlet_parallel import _fake_environment, _fake_result, _no_sleep

    _fake_environment(monkeypatch)
    case_id = load_catalog()[0].id
    providers: list[str] = []

    def result(public: Path, provider: dict[str, Any]) -> dict[str, Any]:
        providers.append(provider["identity"])
        case = _fake_result(case_id, public)
        if provider is PRIMARY:
            case["assessment"] = {"outcome": "inference-error", "reason": "provider round failed", "tool_calls": 0}
        return case

    def fake_run_case(scenario: Any, *, public: Path, provider: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        return result(public, provider)

    class Handle:
        def __init__(self, scenario_id: str, spec: dict[str, Any], _workdir: Path, **_kw: Any):
            self.result = result(Path(spec["public"]), spec["provider"])

        def poll(self) -> int | None:
            return 0

        def collect(self) -> dict[str, Any]:
            return self.result

        def terminate(self) -> None: ...

        def kill(self) -> None: ...

    monkeypatch.setattr(runner, "run_case", fake_run_case)
    monkeypatch.setattr(runner, "SubprocessCaseWorker", Handle)
    monkeypatch.setattr(runner, "stale_gaps", lambda _report: [])
    monkeypatch.setattr(scheduler.time, "sleep", _no_sleep)
    breaker = RouteBreaker(
        PRIMARY, health=lambda: None, start_fallback=lambda: (FALLBACK, None), fallback_name="m/d", window=1
    )
    report = runner.run_suite(
        expected_source_sha="a" * 40,
        output=tmp_path / "evidence",
        provider=PRIMARY,
        work_root=tmp_path / "work",
        selected_ids=[case_id],
        jobs=jobs,
        case_retries=1,
        breaker=breaker,
    )
    assert providers == ["primary", "fallback"]
    assert [row["outcome"] for row in report["cases"]] == ["pass"]
    assert report["route_swap"]["to"] == "m/d"


def test_a_fallback_that_cannot_answer_keeps_the_run_on_the_primary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import contextlib
    from types import SimpleNamespace

    from ci.gauntlet import __main__ as cli
    from ci.gauntlet import lane_preflight, luna_route

    def down(*_a: Any, **_kw: Any) -> dict[str, Any]:
        raise RuntimeError("fallback provider is signed out")

    monkeypatch.setattr(lane_preflight, "check_lane", down)
    monkeypatch.setattr(luna_route, "sdk_root_for", lambda *_a: tmp_path)
    started: list[int] = []
    monkeypatch.setattr(luna_route, "NativeLunaRoute", lambda **_kw: started.append(1))
    args = SimpleNamespace(
        fallback_route="mistral/devstral-latest",
        reasoning_effort="medium",
        omp=None,
        sdk_root=None,
        max_inference_rounds=32,
        timeout=300,
    )
    with contextlib.ExitStack() as stack:
        breaker = cli._route_breaker(args, stack, PRIMARY, lambda: None, None)
        breaker._window = 1
        breaker._recent = __import__("collections").deque(maxlen=1)
        breaker.observe(_result("inference-error"))
    assert breaker.provider is PRIMARY and not started
    assert breaker.swap["error"] == "fallback provider is signed out"
