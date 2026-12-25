"""What Guard says about one browser route while a live session sets it up and uses it.

A route nobody set up is not listed. Once it is connected it is ready, and only a call that Guard
answered makes it protected. The live session fails when the status says anything else.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from typing import Protocol

# When the status is read, and what it must say then.
EXPECTED = {"before connect": "not set up", "after connect": "ready", "after the first page": "protected"}


class GuardHome(Protocol):
    tool: str

    def guard(self, *arguments: str) -> str: ...


def state(home: GuardHome, driver: str) -> str:
    """The state of ``driver`` in the home's agent tool, or "not set up" when no route is listed."""

    protection = json.loads(home.guard("status", "--json")).get("browser_protection")
    if not isinstance(protection, dict):
        return "no status"
    for route in protection["routes"]:
        if route["harness"] == home.tool and route["driver"] == f"browser.{driver}-mcp":
            return str(route["state"])
    return "not set up"


def settled(home: GuardHome, driver: str, wanted: str, seconds: float = 10.0) -> str:
    """The state once it is ``wanted``, or the last one read. Guard records an answer after it gives it."""

    until = time.monotonic() + seconds
    while (found := state(home, driver)) != wanted and time.monotonic() < until:
        time.sleep(0.25)
    return found


def problems(states: object) -> list[str]:
    if not isinstance(states, dict):
        return ["the browser status was not read"]
    return [
        f"the browser status {when} is {states.get(when, 'missing')!r}, and it must be {right!r}"
        for when, right in EXPECTED.items()
        if states.get(when) != right
    ]


def table(sessions: Iterable[dict[str, object]]) -> list[str]:
    lines = [
        f"| Driver | Tool | {' | '.join(f'Status {when}' for when in EXPECTED)} |",
        f"| --- | --- |{' --- |' * len(EXPECTED)}",
    ]
    for session in sessions:
        states = session.get("route")
        told = [str(states.get(when, "")) if isinstance(states, dict) else "" for when in EXPECTED]
        lines.append(f"| {session['driver']} | {session['tool']} | {' | '.join(told)} |")
    return lines
