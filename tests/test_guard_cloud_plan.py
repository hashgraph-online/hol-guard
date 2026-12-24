"""The plan name and credits Guard shows for a connected account."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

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
