"""Lifetime limits for evidence produced by the scanner."""

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

EVIDENCE_TTL_DAYS = {"static": 30, "behavior": 7, "remote": 1}


def resolve_evidence_max_age_hours(overrides: Mapping[str, int] | None = None) -> dict[str, int]:
    limits = {kind: days * 24 for kind, days in EVIDENCE_TTL_DAYS.items()}
    for kind, hours in (overrides or {}).items():
        ceiling = limits.get(kind)
        if ceiling is None:
            raise ValueError("Evidence kind must be static, behavior, or remote.")
        if type(hours) is not int or not 1 <= hours <= ceiling:
            raise ValueError(f"Evidence age for {kind} must be a whole number between 1 and {ceiling} hours.")
        limits[kind] = hours
    return limits


def parse_timestamp(value: str) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=timezone.utc)


def evidence_expiry(collected_at: datetime | None, max_age_hours: int) -> str | None:
    if collected_at is None:
        return None
    expiry = collected_at + timedelta(hours=max_age_hours)
    return expiry.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def evidence_freshness(expires_at: str | None, *, now: datetime) -> str:
    if expires_at is None:
        return "unknown"
    expiry = parse_timestamp(expires_at)
    if expiry is None:
        return "unknown"
    return "fresh" if expiry > now else "stale"
