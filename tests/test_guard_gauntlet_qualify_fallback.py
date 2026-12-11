"""The open-weight fallback a qualification run moves to when its primary lane fails."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import lane_preflight, qualify, qualify_route
from tests.test_guard_gauntlet_qualify import SHA, _args, _fake_setup, _summary


def _route_of(argv: list[str]) -> str:
    return argv[argv.index("--native-route") + 1] if "--native-route" in argv else "luna"


def _record_routes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    routes: list[str] = []
    inner = qualify.run_attempt

    def recording(argv: list[str], **kwargs: Any) -> int:
        routes.append(_route_of(argv))
        return inner(argv, **kwargs)

    monkeypatch.setattr(qualify, "run_attempt", recording)
    return routes


def test_a_dead_primary_lane_moves_the_run_to_the_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_setup(monkeypatch, tmp_path, [_summary([{"id": "a", "outcome": "pass"}], True)])
    checked: list[tuple[str, str]] = []

    def lane(_sdk: Path, *, effort: str, backend: tuple[str, str], **_k: Any) -> dict[str, Any]:
        checked.append(backend)
        if backend[0] == "openai-codex":
            raise RuntimeError("inference lane is not answering (luna): reset")
        return {"identity": "fallback", "delivered": 2, "total_tokens": 1}

    monkeypatch.setattr(lane_preflight, "check_lane", lane)
    routes = _record_routes(monkeypatch)
    assert qualify.main(_args(tmp_path, effort="high", fallback_route="mistral/devstral-latest")) == 0
    assert checked == [("openai-codex", "gpt-6-luna"), ("mistral", "devstral-latest")]
    assert routes == ["mistral/devstral-latest"]
    result = json.loads((tmp_path / "run" / "qualification.json").read_text())
    assert result["qualified"] is True
    assert result["native_route"] == "mistral/devstral-latest"
    # Devstral has one level; the requested high cannot follow the run there.
    assert result["effort"] == "medium" and result["attempts"][0]["effort"] == "medium"
    assert result["route_swaps"][0]["before_attempt"] == 1
    assert result["route_swaps"][0]["from"] == "openai-codex/gpt-6-luna"


def test_no_fallback_keeps_a_dead_lane_fatal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_setup(monkeypatch, tmp_path, [])

    def dead(*_a: Any, **_k: Any) -> dict[str, Any]:
        raise RuntimeError("inference lane is not answering")

    monkeypatch.setattr(lane_preflight, "check_lane", dead)
    assert qualify.main(_args(tmp_path, fallback_route="none")) == 1
    result = json.loads((tmp_path / "run" / "qualification.json").read_text())
    assert "not answering" in result["error"] and result["route_swaps"] == []


def test_a_round_lost_to_the_provider_retries_on_the_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lost = [
        {"id": "a", "outcome": "inference-error", "reason": "connection reset"},
        {"id": "b", "outcome": "harness-error", "reason": "tool failed"},
    ]
    _fake_setup(
        monkeypatch,
        tmp_path,
        [_summary(lost, False), _summary([{"id": "a", "outcome": "pass"}, {"id": "b", "outcome": "pass"}], True)],
    )
    routes = _record_routes(monkeypatch)
    assert qualify.main(_args(tmp_path, fallback_route="mistral/devstral-latest")) == 0
    assert routes == ["luna", "mistral/devstral-latest"]
    result = json.loads((tmp_path / "run" / "qualification.json").read_text())
    assert [a["native_route"] for a in result["attempts"]] == ["openai-codex/gpt-6-luna", "mistral/devstral-latest"]
    assert result["route_swaps"] == [
        {
            "before_attempt": 2,
            "from": "openai-codex/gpt-6-luna",
            "to": "mistral/devstral-latest",
            "reason": "inference errors were at least half of the failed cases",
        }
    ]


def test_a_round_lost_to_the_model_stays_on_the_primary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    declined = [
        {"id": "a", "outcome": "not-exercised", "reason": "model declined"},
        {"id": "b", "outcome": "not-exercised", "reason": "model declined"},
        {"id": "c", "outcome": "inference-error", "reason": "reset"},
    ]
    passed = [{"id": x, "outcome": "pass"} for x in "abc"]
    _fake_setup(monkeypatch, tmp_path, [_summary(declined, False), _summary(passed, True)])
    routes = _record_routes(monkeypatch)
    assert qualify.main(_args(tmp_path, fallback_route="mistral/devstral-latest")) == 0
    assert routes == ["luna", "luna"]


def test_a_silent_fallback_leaves_the_run_on_its_primary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lost = [{"id": "a", "outcome": "inference-error", "reason": "reset"}]
    _fake_setup(monkeypatch, tmp_path, [_summary(lost, False), _summary([{"id": "a", "outcome": "pass"}], True)])

    def lane(_sdk: Path, *, backend: tuple[str, str], **_k: Any) -> dict[str, Any]:
        if backend[0] == "mistral":
            raise RuntimeError("signed out")
        return {"identity": "luna", "delivered": 2, "total_tokens": 1}

    monkeypatch.setattr(lane_preflight, "check_lane", lane)
    routes = _record_routes(monkeypatch)
    assert qualify.main(_args(tmp_path, fallback_route="mistral/devstral-latest")) == 0
    assert routes == ["luna", "luna"]
    assert json.loads((tmp_path / "run" / "qualification.json").read_text())["route_swaps"] == []


def test_a_fallback_equal_to_the_primary_is_no_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lost = [{"id": "a", "outcome": "inference-error", "reason": "reset"}]
    _fake_setup(monkeypatch, tmp_path, [_summary(lost, False), _summary(lost, False)])
    routes = _record_routes(monkeypatch)
    args = _args(tmp_path, native_route="mistral/devstral-latest", fallback_route="mistral/devstral-latest")
    assert qualify.main(args) == 1
    assert routes == ["mistral/devstral-latest", "mistral/devstral-latest"]


def test_an_unknown_fallback_is_refused_before_setup(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="--native-route supports"):
        qualify.main(_args(tmp_path, fallback_route="openrouter/anything"))


def test_the_cli_falls_back_to_devstral_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    from ci.gauntlet import __main__ as cli

    seen: list[Any] = []
    monkeypatch.setattr(qualify, "main", lambda args: seen.append(args.fallback_route) or 0)
    assert cli.main(["qualify", "--sha", SHA]) == 0
    assert cli.main(["qualify", "--sha", SHA, "--fallback-route", "none"]) == 0
    assert seen == [qualify_route.FALLBACK_ROUTE, "none"]
    assert qualify_route.FALLBACK_ROUTE == "mistral/devstral-latest"


def test_both_lanes_down_names_the_primary_failure_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_setup(monkeypatch, tmp_path, [])

    def dead(_sdk: Path, *, backend: tuple[str, str], **_k: Any) -> dict[str, Any]:
        raise RuntimeError(f"{backend[0]} is not answering")

    monkeypatch.setattr(lane_preflight, "check_lane", dead)
    assert qualify.main(_args(tmp_path, fallback_route="mistral/devstral-latest")) == 1
    result = json.loads((tmp_path / "run" / "qualification.json").read_text())
    assert "openai-codex is not answering" in result["error"]
    assert "mistral is not answering" in result["error"]
    assert result["route_swaps"] == []
