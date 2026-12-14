"""The local release planner never invents versions or spends extra network probes."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import cast

import pytest

from codex_plugin_scanner.guard.cli import update_release_candidates as releases
from codex_plugin_scanner.guard.mdm import runtime_request

_SCHEMA = "guard.update-release-candidate-plan.v1"
_PAYLOAD: dict[str, object] = {
    "releases": {
        "7.0a1": [{"yanked": None, "url": "https://example.test/not-sent.whl"}],
        "6.0": [{"yanked": False}],
    }
}


def test_native_candidate_plan_transmits_only_ordered_release_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def runtime(feature: str, command: str, request: Callable[[], str | None], **_kwargs: object) -> dict[str, object]:
        assert feature == "native-update-release-candidate-plan-v1"
        assert command == "update-release-candidate-plan"
        raw = request()
        assert raw is not None
        assert "example.test" not in raw
        wire = json.loads(raw)
        assert wire["input"] == {
            "kind": "published",
            "include_stable": True,
            "include_alpha": True,
            "releases": [["7.0a1", [False]], ["6.0", [False]]],
        }
        assert wire["goal"] == {"kind": "first_live", "lookups": 1}
        return {
            "schema": _SCHEMA,
            "result": "plan",
            "steps": [
                {"label": "7.0a1", "check_liveness": True},
                {"label": "6.0", "check_liveness": False},
            ],
        }

    def is_live(label: str) -> bool:
        seen.append(label)
        return False

    monkeypatch.setattr(runtime_request, "runtime_answer", runtime)
    assert releases.newest_live_pypi_version(_PAYLOAD, alpha_is_live=is_live, max_lookups=1) == "6.0"
    assert seen == ["7.0a1"]


@pytest.mark.parametrize(
    "steps",
    [
        [{"label": "out-of-scope", "check_liveness": False}],
        [{"label": "7.0a1", "check_liveness": True}] * 2,
        [{"label": "6.0", "check_liveness": False}, {"label": "7.0a1", "check_liveness": True}],
    ],
)
def test_invalid_native_plan_cannot_trigger_external_confirmation(
    steps: list[dict[str, object]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def runtime(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {"schema": _SCHEMA, "result": "plan", "steps": steps}

    def unexpected(_label: str) -> bool:
        pytest.fail("invalid plan called the externally supplied liveness check")

    monkeypatch.setattr(runtime_request, "runtime_answer", runtime)
    with pytest.raises(RuntimeError, match="could not verify"):
        _ = releases.newest_live_pypi_version(_PAYLOAD, alpha_is_live=unexpected, max_lookups=1)


def test_known_selected_runtime_failure_is_not_silently_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    def runtime(*_args: object, **kwargs: object) -> None:
        cast("Callable[[], None]", kwargs["on_dispatch"])()
        return None

    monkeypatch.setattr(runtime_request, "runtime_answer", runtime)
    with pytest.raises(RuntimeError, match="could not verify"):
        _ = releases.newest_pypi_version(_PAYLOAD, include_stable=True, include_alpha=False)


def test_matching_runtime_preserves_candidate_selection_and_stops_at_stable(monkeypatch: pytest.MonkeyPatch) -> None:
    if not runtime_request.runtime_offers("native-update-release-candidate-plan-v1"):
        pytest.skip("the matching update plan runtime is not installed")
    probes: list[str] = []

    def is_live(label: str) -> bool:
        probes.append(label)
        return False

    def cannot_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the matching runtime used the legacy release ranking")

    monkeypatch.setattr(releases, "_pypi_candidates", cannot_fallback)
    monkeypatch.setattr(releases, "_legacy_first_live", cannot_fallback)
    payload = {"releases": {"7.0a1": [{}], "6.0.0": [{}], "6.0": [{}], "5.0a1": [{}]}}
    assert releases.newest_pypi_version(payload, include_stable=True, include_alpha=False) == "6.0.0"
    assert releases.newest_live_pypi_version(payload, alpha_is_live=is_live) == "6.0.0"
    assert probes == ["7.0a1"]
    probes.clear()
    assert releases.live_release_candidates(["7.0a1", "6.0.0", "6.0", "5.0a1"], alpha_is_live=is_live) == [
        "6.0.0",
        "6.0",
    ]
    assert probes == ["7.0a1", "5.0a1"]


def test_version_wider_than_native_numeric_range_keeps_original_order(monkeypatch: pytest.MonkeyPatch) -> None:
    def cannot_dispatch(*_args: object, **_kwargs: object) -> None:
        pytest.fail("unrepresentable version crossed the native request boundary")

    monkeypatch.setattr(runtime_request, "runtime_answer", cannot_dispatch)
    wide = "18446744073709551616.0"
    payload: dict[str, object] = {"releases": {wide: [{}], "9.1": [{}]}}
    assert releases.newest_pypi_version(payload, include_stable=True, include_alpha=False) == wide
    assert releases.live_release_candidates(["9.1", wide], alpha_is_live=lambda _label: False) == [wide, "9.1"]


@pytest.mark.parametrize(
    ("episode", "label", "check"),
    [("live", "7.0a1", False), ("stable", "7.0a1", False), ("live", "8.0a1", True)],
)
def test_native_reply_cannot_admit_an_unconfirmed_or_yanked_release(
    episode: str, label: str, check: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = {"releases": {"7.0a1": [{"yanked": False}], "8.0a1": [{"yanked": True}], "6.0": [{}]}}
    monkeypatch.setattr(
        runtime_request,
        "runtime_answer",
        lambda *_args, **_kwargs: {
            "schema": _SCHEMA,
            "result": "plan",
            "steps": [{"label": label, "check_liveness": check}],
        },
    )

    def unexpected(_label: str) -> bool:
        pytest.fail("an inadmissible release should not use a tag check")

    with pytest.raises(releases.CandidatePlanUnavailableError):
        if episode == "stable":
            _ = releases.newest_pypi_version(payload, include_stable=True, include_alpha=False)
        else:
            _ = releases.newest_live_pypi_version(payload, alpha_is_live=unexpected)


def test_explicit_reply_checks_the_comparable_version_not_the_display_label(monkeypatch: pytest.MonkeyPatch) -> None:
    from packaging.version import Version

    monkeypatch.setattr(
        runtime_request,
        "runtime_answer",
        lambda *_args, **_kwargs: {
            "schema": _SCHEMA,
            "result": "plan",
            "steps": [{"label": "display name", "check_liveness": False}],
        },
    )
    with pytest.raises(releases.CandidatePlanUnavailableError):
        _ = releases.select_live_release([(Version("7a1"), "display name")], alpha_is_live=lambda _label: False)


def test_unicode_local_release_keeps_packaging_compatibility(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("PEP 440 input with an incompatible Unicode local segment reached Rust")

    monkeypatch.setattr(runtime_request, "runtime_answer", unexpected)
    label = "2.0+\N{KELVIN SIGN}"
    published = {"releases": {label: [{}], "1.0": [{}]}}
    assert releases.newest_live_pypi_version(published, alpha_is_live=lambda _: False, max_lookups=1) == label


def test_legacy_plans_share_order_budget_and_first_stable_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    labels = ["6.0.0", "5.0a1", "8.0a1", "6.0", "9.0a1", "7.0a1", "4.0"]
    payload = {"releases": {label: [{}] for label in labels}}
    probes: list[str] = []

    def not_live(label: str) -> bool:
        probes.append(label)
        return False

    overview = releases.published_release_overview(payload)
    assert (overview.newest_stable, overview.newest_alpha) == ("6.0.0", "9.0a1")
    assert overview.newest_live(not_live) == "6.0.0"
    assert probes == ["9.0a1", "8.0a1", "7.0a1"]

    probes.clear()
    assert releases.newest_live_pypi_version(payload, alpha_is_live=not_live, max_lookups=2) == "6.0.0"
    assert probes == ["9.0a1", "8.0a1"]

    probes.clear()
    assert releases.live_release_candidates(labels, alpha_is_live=not_live, max_lookups=4) == ["6.0.0", "6.0", "4.0"]
    assert probes == ["9.0a1", "8.0a1", "7.0a1", "5.0a1"]

    probes.clear()
    assert releases.live_release_candidates(labels, alpha_is_live=not_live, max_lookups=-1) == ["6.0.0", "6.0", "4.0"]
    assert not probes
