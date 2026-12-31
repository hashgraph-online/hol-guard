#!/usr/bin/env python3
"""One browser call of the scripted agent, with the person answering the cards it raises."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from browser_fixture_person import Person
from browser_lane_home import _SETTINGS, Answer, Lane, server_entry
from browser_lane_start import fetched, installed, relayed_package

# How long a stopped call may take to put its card in the queue.
_CARD_SECONDS = 10.0
# The call, then once more for each card it raised: a page can move on to a second question.
_TRIES = 3

ALLOW = "Allow once"
REFUSE = "Keep blocked|Don't allow"


@dataclass
class Outcome:
    """What one call came to: the last answer the agent got, and the cards on the way."""

    answer: Answer
    asks: list[dict[str, object]] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def went(self) -> bool:
        return self.answer.went

    def classes(self) -> list[str]:
        return [str(ask["class"]) for ask in self.asks]


@dataclass
class Bench:
    """The agent's lane, the person, and where card pictures go."""

    lane: Lane
    person: Person
    pictures: Path

    def connect(self, *, relayed: bool = False) -> None:
        """The person opens the link Guard printed and presses Connect; then the agent starts.

        With ``relayed`` the person runs the install again first, as the guide says, so Guard's
        relay starts the driver.
        """

        self.person.open(self.lane.connect_link())
        self.person.press("Connect.*")
        self.person.wait_for("What Guard changed|Connected")
        if relayed:
            again = ("install", self.lane.tool, "--workspace", str(self.lane.workspace), "--json")
            installed(lambda: self.lane.guard(*again))
            settings = self.lane.home / _SETTINGS[self.lane.tool]
            _, entry = server_entry(self.lane.tool, self.lane.driver, settings)
            fetched(relayed_package(entry), self.lane.env, self.lane.workspace)
        self.lane.start_agent()

    def restart(self) -> None:
        """The agent's person starts its browser server again, in the same home."""

        self.lane.close_agent()
        self.lane.start_agent()

    def answer(self, ask: dict[str, object], allow: bool, picture: str | None) -> list[str]:
        """The person opens the ask's card, and presses one of its buttons."""

        address, _, sign_in = self.lane.dashboard_url().partition("#")
        root = "/".join(address.split("/")[:3])
        self.person.open(f"{root}/requests/{ask['request_id']}#{sign_in}")
        self.person.wait_for(f'button "({ALLOW}|{REFUSE})"')
        saved = self.person.shoot(self.pictures, picture) if picture else []
        self.person.press(ALLOW if allow else REFUSE)
        self._settled(str(ask["request_id"]))
        return saved

    def _settled(self, request_id: str) -> None:
        deadline = time.monotonic() + _CARD_SECONDS
        while any(ask["request_id"] == request_id for ask in self.lane.asks()):
            if time.monotonic() >= deadline:
                raise RuntimeError("the card was answered but still waits in the queue")
            time.sleep(0.2)

    def attempt(
        self,
        tool: str,
        arguments: dict[str, object],
        allow: Callable[[dict[str, object]], bool],
        *,
        picture: str | None = None,
    ) -> Outcome:
        """One call. ``allow`` decides each card. An allowed call that had to stop is made again.

        The call runs beside the person because Codex keeps it open until the card is answered.
        """

        began = time.monotonic()
        outcome = Outcome(Answer(False, ""))
        known = {str(ask["request_id"]) for ask in self.lane.asks()}
        for _ in range(_TRIES):
            allowed = self._once(outcome, known, tool, arguments, allow, picture)
            if outcome.went or not allowed:
                break
        outcome.seconds = round(time.monotonic() - began, 2)
        return outcome

    def _once(
        self,
        outcome: Outcome,
        known: set[str],
        tool: str,
        arguments: dict[str, object],
        allow: Callable[[dict[str, object]], bool],
        picture: str | None,
    ) -> bool:
        """Make the call and answer its cards; whether every card, and at least one, was allowed."""

        allowed: list[bool] = []

        def settle(asks: list[dict[str, object]]) -> None:
            for ask in asks:
                known.add(str(ask["request_id"]))
                number = len(outcome.asks) + 1
                name = f"{picture}-{number}" if picture and number > 1 else picture
                outcome.asks.append(ask)
                yes = allow(ask)
                outcome.screenshots += self.answer(ask, yes, name)
                allowed.append(yes)

        with ThreadPoolExecutor(1) as agent:
            call = agent.submit(self.lane.agent_call, tool, arguments)
            while not call.done():
                settle(self.lane.wait_for_asks(known, 0))
                time.sleep(0.1)
            outcome.answer = call.result()
        if not outcome.went and not allowed:
            settle(self.lane.wait_for_asks(known, _CARD_SECONDS))
        return bool(allowed) and all(allowed)
