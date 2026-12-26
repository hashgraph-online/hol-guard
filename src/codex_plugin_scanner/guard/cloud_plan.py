"""The plan name and usage Guard shows for a connected account.

Display only. What Guard may do is decided from ``supply_chain_plan_id``.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

_LEVEL_NAMES = {
    "none": "No plan",
    "blue": "HOL Blue",
    "gold": "HOL Gold",
    "gold_plus": "HOL Gold+",
    "enterprise": "Enterprise",
}
# Guard Cloud sends these ids when it does not send a level.
_LEVEL_FOR_PLAN_ID = {
    "free": "none",
    "solo": "blue",
    "pro": "gold",
    "team": "gold",
    "enterprise": "enterprise",
}
# Older connections can still hold one of these, which do not say which plan was bought.
_UNSPECIFIC_PAID_PLAN_IDS = frozenset({"premium", "paid", "guard-cloud"})
# The balance is only read when the account's access is renewed, so it carries its
# age, and an old one is hidden.
_CREDITS_MAX_AGE = timedelta(days=1)


def extract_cloud_plan(entitlement: Mapping[str, object], *, now: datetime | None = None) -> dict[str, str]:
    """Return the level and included credits as strings, leaving out anything unusable."""
    plan: dict[str, str] = {}
    level = entitlement.get("hol_level")
    if isinstance(level, str) and level in _LEVEL_NAMES:
        plan["hol_level"] = level
    usage = entitlement.get("usage")
    if isinstance(usage, Mapping):
        included, left = usage.get("included"), usage.get("left")
        if type(included) is int and type(left) is int and 0 <= left <= included and included > 0:
            plan["credits_included"] = str(included)
            plan["credits_left"] = str(left)
            plan["credits_read_at"] = (now or datetime.now(timezone.utc)).isoformat()
    return plan


def cloud_plan_name(profile: object, plan_id: object) -> str | None:
    """Name the plan, from the level when Guard Cloud sent one and the plan id otherwise."""
    level = profile.get("hol_level") if isinstance(profile, Mapping) else None
    if isinstance(level, str) and level in _LEVEL_NAMES:
        return _LEVEL_NAMES[level]
    saved_id = plan_id.strip() if isinstance(plan_id, str) else ""
    if saved_id.lower() in _UNSPECIFIC_PAID_PLAN_IDS:
        return "Paid plan"
    level = _LEVEL_FOR_PLAN_ID.get(saved_id.lower())
    return _LEVEL_NAMES[level] if level is not None else saved_id or None


def cloud_plan_credits(profile: object, *, now: datetime | None = None) -> str | None:
    """Say what percent of the plan's usage is used, if the figure is recent.

    The plan's own amount is never shown, on any HOL screen.
    """
    if not isinstance(profile, Mapping):
        return None
    try:
        included_text, left_text = str(profile["credits_included"]), str(profile["credits_left"])
        if not all(value.isascii() and value.isdecimal() for value in (included_text, left_text)):
            return None
        included, left = int(included_text), int(left_text)
        read_at = datetime.fromisoformat(str(profile["credits_read_at"]))
    except (KeyError, ValueError):
        return None
    # Saved metadata can outlive its original validation. Never present an
    # impossible balance or a timestamp from the future as a fresh reading.
    if read_at.tzinfo is None or not (included > 0 and 0 <= left <= included):
        return None
    current = now or datetime.now(timezone.utc)
    if current.utcoffset() is None:
        return None
    age = current - read_at
    if not timedelta(0) <= age <= _CREDITS_MAX_AGE:
        return None
    return f"{_used_text(included, left)} of plan usage used, checked {_age_text(age)}"


def _used_text(included: int, left: int) -> str:
    """Round down, so Guard never says more was used than really was."""
    used = included - left
    if included <= 0 or used <= 0:
        return "0%"
    percent = used * 100 // included
    return f"{percent}%" if percent >= 1 else "Less than 1%"


def _age_text(age: timedelta) -> str:
    minutes = int(age.total_seconds() // 60)
    if minutes < 1:
        return "just now"
    return f"{minutes} min ago" if minutes < 60 else f"{minutes // 60} h ago"
