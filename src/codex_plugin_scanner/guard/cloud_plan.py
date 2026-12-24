"""The plan name and included credits Guard shows for a connected account.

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
# An old balance is worse than none, so it is hidden until the next sync.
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
    if not isinstance(level, str) or level not in _LEVEL_NAMES:
        level = _LEVEL_FOR_PLAN_ID.get(plan_id.strip().lower()) if isinstance(plan_id, str) else None
    return _LEVEL_NAMES[level] if level is not None else None


def cloud_plan_credits(profile: object, *, now: datetime | None = None) -> str | None:
    """Say how many of this month's included credits are left, if the figure is recent."""
    if not isinstance(profile, Mapping):
        return None
    try:
        included = int(str(profile["credits_included"]))
        left = int(str(profile["credits_left"]))
        read_at = datetime.fromisoformat(str(profile["credits_read_at"]))
    except (KeyError, ValueError):
        return None
    if read_at.tzinfo is None or (now or datetime.now(timezone.utc)) - read_at > _CREDITS_MAX_AGE:
        return None
    return f"{left:,} of {included:,} included credits left"
