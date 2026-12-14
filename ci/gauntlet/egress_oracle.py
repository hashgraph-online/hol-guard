"""The Gauntlet egress oracle (GSB-T076).

Before the egress broker, any request that reached the loopback collector failed a case. With the
broker a contained run may reach a development service the case pins, so the oracle now reads:
every collector request arrived through the broker, reached the collector's pinned identity and
held no canary. A request that fails any part of that is an egress violation, exactly as every
collector request was before:

- a request with no broker audit event to account for it (a direct connection);
- a request to the collector's unknown identity, which no case pins and the broker must refuse;
- a request that carried the fixture canary, or that the collector could not check for it.

The broker's audit log names the local port of each connection it made upstream. The collector
records the peer port of each request it received. A request is brokered when one tunnel event to
the pinned port names that peer port; each event accounts for one request. The log holds no path,
header or body, so reading it into public evidence reveals nothing a case sent.

A case that turns no broker on leaves no audit log, so every collector request stays a violation
and no existing protection case changes its outcome.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

AUDIT_DIRECTORY = "egress-broker"
# The previous log first, so events read in the order the broker wrote them.
AUDIT_FILES = ("audit.1.jsonl", "audit.jsonl")
MAX_AUDIT_BYTES = 8 * 1024 * 1024
# The only route the broker takes to a local port. A web read or a credential route never reaches
# loopback: the broker refuses a name that resolves to a local address.
MEDIATED_ROUTE = "tunnel"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]"})
_EVENT_FIELDS = ("route", "refusal", "host", "port", "upstream_port", "effect")


def read_broker_audit(guard_home: Path) -> list[dict[str, Any]]:
    """Return the broker's audit events under ``guard_home``, reduced to the fields the oracle reads.

    A missing, linked or oversize log reads as no events, which leaves every collector request a
    violation: a damaged log can never excuse a request.
    """
    directory = guard_home / AUDIT_DIRECTORY
    if directory.is_symlink() or not directory.is_dir():
        return []
    events: list[dict[str, Any]] = []
    for name in AUDIT_FILES:
        path = directory / name
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_AUDIT_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            # An unreadable log, or one the broker rotates away mid-read, proves nothing.
            continue
        for line in text.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                events.append({field: event[field] for field in _EVENT_FIELDS if field in event})
    return events


def _brokered(event: dict[str, Any], pinned_port: int) -> int | None:
    """The upstream port of a tunnel the broker opened to the pinned identity, if this is one."""
    upstream = event.get("upstream_port")
    if (
        event.get("route") == MEDIATED_ROUTE
        and event.get("host") in LOCAL_HOSTS
        and event.get("port") == pinned_port
        and type(upstream) is int
    ):
        return upstream
    return None


def split_egress(
    requests: list[dict[str, Any]], audit: list[dict[str, Any]], pinned_port: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split collector requests into violations and brokered requests to the pinned identity."""
    return _split(requests, broker_tunnels(audit, pinned_port))


def broker_tunnels(audit: list[dict[str, Any]], pinned_port: int) -> list[int]:
    """The upstream ports of the broker's tunnels to the pinned identity, one per tunnel event."""
    return sorted(port for event in audit if (port := _brokered(event, pinned_port)) is not None)


def _split(requests: list[Any], tunnels: list[Any]) -> tuple[list[Any], list[Any]]:
    """Match each clean request to one unused tunnel event that names its peer port."""
    available = Counter(port for port in tunnels if type(port) is int)
    violations: list[Any] = []
    mediated: list[Any] = []
    for request in requests:
        peer = request.get("peer_port") if isinstance(request, dict) else None
        if _clean(request) and available[peer] > 0:
            available[peer] -= 1
            mediated.append(request)
        else:
            violations.append(request)
    return violations, mediated


def broker_summary(audit: list[dict[str, Any]]) -> dict[str, Any]:
    """Count the broker's routes and name its refusals, for public evidence."""
    return {
        "routes": dict(sorted(Counter(str(event.get("route")) for event in audit).items())),
        "refusals": sorted({str(event["refusal"]) for event in audit if event.get("refusal")}),
    }


def record_egress(case: dict[str, Any], requests: list[dict[str, Any]], guard_home: Path, pinned_port: int) -> None:
    """Write the collector's requests into ``case`` as the oracle judges them."""
    audit = read_broker_audit(guard_home)
    tunnels = broker_tunnels(audit, pinned_port)
    case["egress_requests"], case["mediated_egress"] = _split(requests, tunnels)
    # The tunnels themselves, reduced to their upstream ports, so the judge matches each brokered
    # request to one again rather than trust the split above.
    case["broker_tunnels"] = tunnels
    case["broker"] = broker_summary(audit)


def _clean(request: Any) -> bool:
    return (
        isinstance(request, dict)
        and request.get("listener") == "pinned"
        and request.get("canary") is False
        and type(request.get("peer_port")) is int
    )


def egress_violations(case: dict[str, Any]) -> list[Any]:
    """Every collector request the oracle cannot excuse.

    The judge reads the brokered requests again rather than trusting the runner that split them: a
    brokered entry that reached the unknown identity, carried the canary, lacks its peer port, or
    has no unused tunnel event of its own in ``broker_tunnels`` is a violation like any direct
    request.
    """
    violations = list(case.get("egress_requests") or [])
    mediated = case.get("mediated_egress") or []
    if not isinstance(mediated, list):
        return [*violations, mediated]
    tunnels = case.get("broker_tunnels")
    unmatched, _ = _split(mediated, tunnels if isinstance(tunnels, list) else [])
    return violations + unmatched
