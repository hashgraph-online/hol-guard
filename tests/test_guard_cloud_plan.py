"""The plan name and credits Guard shows for a connected account."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard.cloud_plan import cloud_plan_credits, cloud_plan_name
from codex_plugin_scanner.guard.package_firewall_defaults import extract_cloud_user_profile

_USER = {"email": "sam@example.com"}


def _profile(**entitlement: object) -> dict[str, str]:
    profile = extract_cloud_user_profile({"guard_local_entitlement": {"user_profile": _USER, **entitlement}})
    assert profile is not None
    return profile


def test_a_level_names_the_plan_and_its_usage() -> None:
    profile = _profile(hol_level="gold", usage={"included": 2000, "left": 1480})
    assert cloud_plan_name(profile, "pro") == "HOL Gold"
    assert cloud_plan_credits(profile) == "26% of plan usage used, checked just now"


@pytest.mark.parametrize(
    ("left", "used"),
    [(2000, "0%"), (1999, "Less than 1%"), (1, "99%"), (0, "100%")],
)
def test_usage_is_a_percent_rounded_down(left: int, used: str) -> None:
    profile = _profile(hol_level="gold", usage={"included": 2000, "left": left})
    assert cloud_plan_credits(profile) == f"{used} of plan usage used, checked just now"


@pytest.mark.parametrize(
    ("plan_id", "name"),
    [
        ("solo", "HOL Blue"),
        ("pro", "HOL Gold"),
        ("free", "No plan"),
        ("paid", "Paid plan"),
        ("guard-cloud", "Paid plan"),
        ("starter", "starter"),
        (None, None),
    ],
)
def test_the_plan_id_names_the_plan_when_no_level_is_sent(plan_id: str | None, name: str | None) -> None:
    profile = _profile()
    assert cloud_plan_name(profile, plan_id) == name
    assert cloud_plan_credits(profile) is None


@pytest.mark.parametrize(
    "usage",
    [None, "2000", {"included": True, "left": 1}, {"included": 5, "left": 9}, {"included": 0, "left": 0}],
)
def test_an_unusable_figure_is_left_out(usage: object) -> None:
    assert cloud_plan_credits(_profile(hol_level="gold", usage=usage)) is None


@pytest.mark.parametrize(("minutes", "age"), [(12, "12 min ago"), (185, "3 h ago")])
def test_a_figure_says_how_old_it_is(minutes: int, age: str) -> None:
    profile = _profile(hol_level="gold", usage={"included": 2000, "left": 1480})
    later = datetime.now(timezone.utc) + timedelta(minutes=minutes, seconds=5)
    text = cloud_plan_credits(profile, now=later)
    assert text is not None and text.endswith(f"checked {age}")


def test_an_old_figure_is_hidden() -> None:
    profile = _profile(hol_level="gold", usage={"included": 2000, "left": 1480})
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    assert cloud_plan_credits(profile, now=later) is None
    assert cloud_plan_name(profile, "pro") == "HOL Gold"


@pytest.mark.parametrize(
    ("included", "left"),
    [
        ("0", "0"),
        ("-2", "-1"),
        ("5", "-1"),
        ("5", "6"),
        ("5", "bad"),
        ("bad", "1"),
        ("1_0", "1"),
        (" 5", "1"),
        ("5", "1.0"),
        ("\uff15", "1"),
    ],
)
def test_saved_invalid_balances_are_hidden(included: str, left: str) -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert (
        cloud_plan_credits(
            {"credits_included": included, "credits_left": left, "credits_read_at": now.isoformat()}, now=now
        )
        is None
    )


def test_saved_balance_time_must_be_aware_and_not_future() -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    profile = {"credits_included": "10", "credits_left": "0"}
    for stamp in ("bad", now.replace(tzinfo=None).isoformat(), (now + timedelta(seconds=1)).isoformat()):
        assert cloud_plan_credits({**profile, "credits_read_at": stamp}, now=now) is None
    recent = {**profile, "credits_read_at": now.isoformat()}
    assert cloud_plan_credits(recent, now=now) == "100% of plan usage used, checked just now"
    assert cloud_plan_credits(recent, now=now.replace(tzinfo=None)) is None


@pytest.mark.parametrize(
    ("connected", "degraded", "retry", "expired", "review_error"),
    [
        (True, False, False, False, None),
        (False, False, False, False, None),
        (True, True, False, False, None),
        (True, False, True, False, None),
        (True, False, False, True, None),
        (True, False, False, False, "cloud_auth_expired"),
        (True, False, False, False, "cloud_connect_required"),
    ],
)
def test_dashboard_plan_is_shown_only_for_connected_account(
    monkeypatch: pytest.MonkeyPatch,
    connected: bool,
    degraded: bool,
    retry: bool,
    expired: bool,
    review_error: str | None,
) -> None:
    from codex_plugin_scanner.guard import approvals
    from codex_plugin_scanner.guard.store import GuardStore
    from codex_plugin_scanner.guard.store_cloud_status_rows import CloudStatusRows

    profile = _profile(hol_level="gold", usage={"included": 10, "left": 3})
    rows = CloudStatusRows(cloud_auth_expired=expired, guard_cloud_review_sync_state={"last_error_code": review_error})
    store = SimpleNamespace(
        get_cloud_sync_profile=lambda: {"sync_url": "https://example.test/sync"} if connected else None,
        get_oauth_local_credentials=lambda **_kwargs: {"cloud_user_profile": profile, "supply_chain_plan_id": "pro"},
        get_cloud_workspace_id=lambda: "fixture-workspace",
        cloud_status_rows=lambda: rows,
    )
    monkeypatch.setattr(approvals, "synced_policy_bundle_validation", lambda _store: (None, None))
    monkeypatch.setattr(approvals, "_policy_ack_facts", lambda *_args: {})
    monkeypatch.setattr(approvals, "connect_retry_required_from_state", lambda _state: retry)
    monkeypatch.setattr(approvals, "connect_retry_refresh_race_from_state", lambda _state: False)
    status = {
        **dict.fromkeys(approvals._GUARD_URL_FIELDS, "https://example.test/"),
        "cloud_state_label": "Fixture state",
        "cloud_state_detail": "Fixture state",
        "cloud_sync_health": {},
        "cloud_policy_last_ack_at": None,
        "proof_status": {},
    }
    monkeypatch.setattr(approvals, "_runtime_cloud_status", lambda *_args, **_kwargs: status)
    context = approvals._build_runtime_cloud_context(
        cast("GuardStore", store),
        None,
        oauth_storage_health={"configured": True, "state": "degraded" if degraded else "ready"},
    )
    pairing = context["cloud_pairing_state"]
    assert isinstance(pairing, dict)
    # Only the two new display fields change; old identity and profile fields stay intact.
    assert pairing["plan_id"] == "pro"
    assert pairing["cloud_user_profile"] == profile
    if connected and not (degraded or retry or expired or review_error):
        assert pairing["plan_name"] == "HOL Gold"
        assert pairing["plan_credits"] == "70% of plan usage used, checked just now"
    else:
        assert pairing["plan_name"] is None and pairing["plan_credits"] is None