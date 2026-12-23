"""Release-channel selection regressions for Guard updates."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.cli import update_commands


def test_alpha_channel_selects_newer_stable_release(monkeypatch: pytest.MonkeyPatch) -> None:
    reserved_calls: list[str | None] = []
    monkeypatch.setattr(update_commands, "_latest_version_from_pypi", lambda: "3.0.20")
    monkeypatch.setattr(
        update_commands,
        "_newest_reserved_alpha_version",
        lambda *, latest_pypi: reserved_calls.append(latest_pypi) or "3.0.1a3",
    )
    monkeypatch.setattr(
        update_commands,
        "_last_pypi_payload",
        {
            "releases": {
                "3.0.1a2": [{"yanked": False}],
                "3.0.20": [{"yanked": False}],
            }
        },
    )

    assert update_commands._latest_alpha_version_from_pypi("3.0.11") == "3.0.20"
    payload = update_commands._version_check_payload("3.0.11", include_alpha=True)

    assert payload["release_channel"] == "alpha"
    assert payload["status"] == "stale"
    assert payload["latest_version"] == "3.0.20"
    assert payload["update_available"] is True
    assert payload["reserved_alpha_version"] == "3.0.1a3"
    assert reserved_calls == ["3.0.1a2"]


def test_stable_python_fallback_excludes_prereleases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_commands, "_latest_version_from_pypi", lambda: "3.0.20")
    monkeypatch.setattr(update_commands, "_runtime_python_version", lambda: "3.12.0")
    monkeypatch.setattr(
        update_commands,
        "_last_pypi_payload",
        {
            "releases": {
                "3.0.18": [{"yanked": False, "requires_python": ">=3.10"}],
                "3.0.19rc1": [{"yanked": False, "requires_python": ">=3.10"}],
                "3.0.20": [{"yanked": False, "requires_python": ">=3.13"}],
            }
        },
    )

    payload = update_commands._version_check_payload("3.0.11")

    assert payload["status"] == "stale"
    assert payload["latest_version"] == "3.0.18"
    assert payload["pypi_latest_version"] == "3.0.20"
    assert payload["pypi_latest_python_incompatible"] is True


def test_unavailable_native_plan_has_no_installable_candidate_or_stale_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.cli.update_release_candidates import (
        PLAN_UNAVAILABLE_REASON,
        CandidatePlanUnavailableError,
    )

    def failed(*_args: object, **_kwargs: object) -> str:
        raise CandidatePlanUnavailableError("synthetic planner stopped")

    monkeypatch.setattr(update_commands, "_latest_version_from_pypi", failed)
    status = update_commands._version_check_payload("3.0.11")
    assert status["status"] == "unavailable"
    assert status["reason_code"] == PLAN_UNAVAILABLE_REASON
    assert status["latest_version"] is None and status["update_available"] is None
    initial = {"latest_version": "3.0.20", "update_available": True, "status": "stale"}
    combined = update_commands._merge_version_checks(initial, status, "3.0.11")
    assert combined == {**status, "attempted_latest_version": "3.0.20"}
    unchanged: dict[str, object] = {
        "current_version": "3.0.11",
        "resulting_version": "3.0.11",
        "version_check": combined,
        "return_code": 0,
    }
    assert update_commands._success_status(unchanged) == "stale"
    assert not update_commands._is_stale_install(unchanged)
    assert update_commands._should_publish_runtime_digest({**unchanged, "status": "stale"})
    message = update_commands._success_message(
        status="stale", current_version="3.0.11", resulting_version="3.0.11", version_check=combined
    )
    assert "3.0.11" in message and "3.0.20" in message and "could not be rechecked" in message


def test_desktop_status_cannot_offer_candidate_after_bound_plan_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.cli import update_desktop_apply
    from codex_plugin_scanner.guard.cli.update_release_candidates import (
        PLAN_UNAVAILABLE_REASON,
        CandidatePlanUnavailableError,
    )

    def failed(*_args: object, **_kwargs: object) -> list[str]:
        raise CandidatePlanUnavailableError("synthetic planner stopped")

    def unexpected(_name: str) -> bool:
        pytest.fail("a rejected planner must not consult release liveness")

    monkeypatch.setattr(update_desktop_apply.releases, "live_release_candidates", failed)
    status = update_desktop_apply.refine_desktop_version_check(
        "3.0.11",
        {"source": "pypi", "status": "stale", "latest_version": "3.0.20a1", "update_available": True},
        candidates=["3.0.20a1"],
        include_alpha=True,
        alpha_is_live=unexpected,
    )
    assert status["reason_code"] == PLAN_UNAVAILABLE_REASON
    assert status["latest_version"] is None and status["update_available"] is None


def test_unverified_candidate_cannot_reach_installer_planning(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard.cli.update_release_candidates import (
        PLAN_UNAVAILABLE_REASON,
        CandidatePlanUnavailableError,
    )
    from codex_plugin_scanner.guard.cli.update_subprocess import InstalledDistribution

    def failed(*_args: object, **_kwargs: object) -> str:
        raise CandidatePlanUnavailableError("synthetic planner stopped")

    def cannot_plan(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("an unverifiable release candidate reached installer planning")

    context = SimpleNamespace(
        source=SimpleNamespace(public_name="pypi"),
        query_distribution=lambda: InstalledDistribution(name="hol-guard", version="3.0.11", root=tmp_path),
    )
    monkeypatch.setattr(update_commands, "_is_desktop_managed_runtime", lambda: False)
    monkeypatch.setattr(update_commands, "_installer_kind", lambda: "pip")
    monkeypatch.setattr(update_commands, "load_managed_policy", lambda: SimpleNamespace(status="absent", policy=None))
    monkeypatch.setattr(update_commands, "build_trusted_update_context", lambda **_kwargs: context)
    monkeypatch.setattr(update_commands, "_trusted_update_public_payload", lambda _context: {})
    monkeypatch.setattr(update_commands, "_latest_version_from_pypi", failed)
    monkeypatch.setattr(update_commands, "_should_upgrade_from_pypi", cannot_plan)
    payload, code = update_commands.run_guard_update(dry_run=True, guard_home=tmp_path)
    assert code == 1
    assert payload["status"] == "blocked" and payload["changed"] is False
    assert payload["reason_code"] == PLAN_UNAVAILABLE_REASON
