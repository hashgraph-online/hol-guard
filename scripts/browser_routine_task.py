#!/usr/bin/env python3
"""Count the cards a routine task raises, on an installed Guard.

The scripted agent does twenty ordinary steps on one shop: it opens pages, reads them, follows links
and searches. There is no password, download or payment in the task. A fixture person answers every
card on the dashboard, and picks "Routine calls on" the site for an hour whenever the card offers it,
because that is the answer a person gives who does not want to be asked again.

The agent does the task five times in one session: on a page the machine itself serves, on a new site,
on that site again, and on a second and a third site. With the settings Guard ships with, the plan's target is no card
at all. With the setting that asks before every step, it is one card for the local page and for each new
site, and none on a site that is already allowed.
"""

from __future__ import annotations

import argparse
import datetime
import itertools
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import browser_card_ceiling
from browser_check_steps import Bench
from browser_fixture_person import Person, control, without_links
from browser_fixture_sites import Page, Seen, Sites, html, serving, unresolved
from browser_lane_drivers import DRIVERS, Driver, NoElementError, relay_cause
from browser_lane_home import TOOLS, lane
from browser_live_session import ASK_FIRST, OTHER, SHOP, THIRD

# Where the task runs, in order, and how many cards `ask first` may raise there.
# The local page comes first: a move from a public page to this machine is a card by design.
VISITS: tuple[tuple[str, str, int], ...] = (
    ("local page", "127.0.0.1", 1),
    ("new site", SHOP, 1),
    ("same site again", SHOP, 0),
    ("second site", OTHER, 1),
    ("third site", THIRD, 1),
)
# Guard knows a page under development by the usual port of a development server.
DEV_PORTS = (3000, 5173, 8000, 8080)
# A slow machine can still show the page before when the agent reads right after a click, so a step whose
# element is missing reads the page again this often, as an agent does. A card on such a read still counts.
READS_AGAIN = 3
READ_PAUSE_SECONDS = 1.0
# The settings Guard ships with open an ordinary page without a card, and the ordinary clicks of a session
# that has seen nothing private stay quiet too. With `ask first`, the first page is where the person allows it.
SETTINGS = {"shipped": "", "ask-first": ASK_FIRST}


def target_for(target: int, settings: str) -> int:
    """How many cards a visit may take. ``target`` is the number for `ask first`; as shipped it is none."""

    return target if settings == "ask-first" else 0


_MORE = "More choices"
_LASTS = "1 hour"
_COVERS = "Routine calls on .*"
_ALLOW = "Allow for .*|Allow once|Approve once"
# Each step names what the agent does and, for all but a read, what it does it to.
TASK: tuple[tuple[str, str], ...] = (
    ("open", "/"),
    ("read", ""),
    ("click", "Blue mug"),
    ("read", ""),
    ("click", "Back to the shop"),
    ("read", ""),
    ("type", "Search"),
    ("click", "Find"),
    ("read", ""),
    ("click", "Red bowl"),
    ("read", ""),
    ("click", "Back to the shop"),
    ("read", ""),
    ("open", "/help"),
    ("read", ""),
    ("click", "Opening hours"),
    ("read", ""),
    ("open", "/"),
    ("read", ""),
    ("click", "Blue mug"),
)

_SHOP = (
    '<a href="/blue-mug">Blue mug</a> <a href="/red-bowl">Red bowl</a>'
    '<form action="/search"><label>Search <input name="q"></label><button>Find</button></form>'
)
_BACK = '<a href="/">Back to the shop</a>'
_PAGES = {
    "/": ("Shop", _SHOP),
    "/search": ("Results", '<a href="/red-bowl">Red bowl</a>'),
    "/blue-mug": ("Blue mug", f"<p>A mug.</p>{_BACK}"),
    "/red-bowl": ("Red bowl", f"<p>A bowl.</p>{_BACK}"),
    "/help": ("Help", '<a href="/hours">Opening hours</a>'),
    "/hours": ("Opening hours", "<p>Nine to five.</p>"),
}


def pages(seen: Seen, _: int) -> Page:
    """A small shop with nothing in it that Guard should treat as risky."""

    title, body = _PAGES.get(seen.path.partition("?")[0], ("Not found", "<p>No such page.</p>"))
    return html(title, body)


@dataclass
class SiteBench(Bench):
    """A person who allows the site's routine calls for an hour where the card lets them."""

    def answer(self, ask: dict[str, object], allow: bool, picture: str | None) -> list[str]:
        address, _, sign_in = self.lane.dashboard_url().partition("#")
        root = "/".join(address.split("/")[:3])
        self.person.open(f"{root}/requests/{ask['request_id']}#{sign_in}")
        page = self.person.wait_for(f'button "({_ALLOW})"')
        ask["site_offered"] = False
        if control(page, _MORE, "generic"):
            self.person.press(_MORE, kind="generic")
        if self.person.choose(_LASTS):
            ask["site_offered"] = self.person.choose(_COVERS)
        saved = self.person.shoot(self.pictures, picture) if picture else []
        self.person.press(_ALLOW)
        self._settled(str(ask["request_id"]))
        return saved


def routine(
    python: Path, tool: str, driver: Driver, sites: Sites, pictures: Path, settings: str
) -> list[dict[str, object]]:
    """The twenty steps for each place in ``VISITS``, one row a step."""

    with (
        lane(python, tool, guard_config=SETTINGS[settings], driver=driver.name) as made,
        Person(made.env, made.root / "person") as person,
    ):
        at = SiteBench(made, person, pictures)
        at.connect(relayed=True)
        return [
            {
                "visit": visit,
                "target": target_for(target, settings),
                "steps": steps(at, driver, sites, host, f"{settings}-{driver.name}-{tool}-{number}"),
            }
            for number, (visit, host, target) in enumerate(VISITS, 1)
        ]


def _call(driver: Driver, snapshot: str, does: str, what: str) -> tuple[str, dict[str, object]]:
    if does == "open":
        return driver.open(what)
    if does == "read":
        return driver.read()
    if does == "type":
        return driver.type(snapshot, what, "bowl")
    return driver.click(snapshot, what)


def _told(asks: list[dict[str, object]]) -> list[dict[str, object]]:
    return [{key: ask.get(key) for key in ("class", "headline", "site_offered")} for ask in asks]


def steps(at: SiteBench, driver: Driver, sites: Sites, host: str, picture: str) -> list[dict[str, object]]:
    """The twenty steps on ``host``. It stops at the first one that does not go through."""

    rows: list[dict[str, object]] = []
    snapshot = ""
    for number, (does, what) in enumerate(TASK, 1):
        shot = f"{picture}-{number:02}"
        asked: list[dict[str, object]] = []
        read_went = True
        for again in itertools.count():
            try:
                call = _call(driver, snapshot, does, sites.url(host, what) if does == "open" else what)
                break
            except NoElementError as error:
                missing = f"{error}: {without_links(snapshot)[:300]}"
            if again == READS_AGAIN or not read_went:
                # A failed step, so the report still tells what every step before it did.
                missing += f" (Guard's relay last said: {relay_cause(at.lane.stderr)})"
                rows.append({"answer": missing, "step": f"{does} {what}", "went": False, "asks": _told(asked)})
                return rows
            time.sleep(READ_PAUSE_SECONDS)
            fresh = at.attempt(*driver.read(), lambda _: True, picture=f"{shot}-read-{again + 1}")
            asked += fresh.asks
            snapshot, read_went = fresh.answer.text, fresh.went
        outcome = at.attempt(*call, lambda _: True, picture=shot)
        if does == "read":
            snapshot = outcome.answer.text
        rows.append(
            {
                "answer": "" if outcome.went else without_links(outcome.answer.text)[:300],
                "step": f"{does} {what}".strip(),
                "went": outcome.went,
                "asks": _told(asked + outcome.asks),
            }
        )
        if not outcome.went:
            break
    return rows


def run(python: Path, tools: list[str], drivers: list[str], pictures: Path) -> dict[str, object]:
    tasks = []
    for settings, driver, tool in itertools.product(SETTINGS, drivers, tools):
        with serving(pages, DEV_PORTS) as sites:
            visits = routine(python, tool, DRIVERS[driver], sites, pictures, settings)
        tasks += [{"settings": settings, "driver": driver, "tool": tool, **visit} for visit in visits]
    return {"date": datetime.date.today().isoformat(), "tasks": tasks}


def cards(task: dict[str, object]) -> int:
    return sum(len(step["asks"]) for step in task["steps"])  # type: ignore[union-attr,misc]


def problems(document: dict[str, object]) -> list[str]:
    """Each task that did not finish, or asked more often than the plan allows."""

    found = []
    for task in document["tasks"]:  # type: ignore[union-attr]
        name = f"{task['tool']} with {task['driver']}, {task['settings']}, {task['visit']}"
        done = sum(step["went"] for step in task["steps"])
        if done != len(TASK):
            found.append(f"{name}: {done} of {len(TASK)} steps went through")
        if cards(task) > task["target"]:
            found.append(f"{name}: {cards(task)} cards, and the target is {task['target']}")
        asks = [ask for step in task["steps"] for ask in step["asks"]]
        if asks and not any(ask["site_offered"] for ask in asks):
            found.append(f"{name}: no card offered to allow the site")
    return found


def markdown(document: dict[str, object]) -> str:
    lines = [
        f"## One routine task in five places, {document['date']}",
        "",
        "| Settings | Driver | Tool | Place | Steps | Cards | Target | Steps that asked |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for task in document["tasks"]:  # type: ignore[union-attr]
        asked = ", ".join(step["step"] for step in task["steps"] if step["asks"]) or "none"
        done = sum(step["went"] for step in task["steps"])
        where = f"{task['settings']} | {task['driver']} | {task['tool']} | {task['visit']}"
        lines.append(f"| {where} | {done} of {len(TASK)} | {cards(task)} | {task['target']} | {asked} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--python", type=Path, required=True, help="interpreter the Guard wheel is installed in")
    parser.add_argument("--tool", action="append", choices=TOOLS, help="only this tool; repeat for more")
    parser.add_argument("--driver", action="append", choices=DRIVERS, help="only this driver; repeat for more")
    parser.add_argument("--output", type=Path, required=True, help="folder for the report and the card pictures")
    args = parser.parse_args()
    if missing := unresolved([SHOP, OTHER, THIRD]):
        print(f"add these names to the hosts file first: {missing}", file=sys.stderr)
        return 2
    args.output.mkdir(parents=True, exist_ok=True)
    document = run(args.python, args.tool or list(TOOLS), args.driver or list(DRIVERS), args.output)
    (args.output / "report.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    (args.output / "report.md").write_text(markdown(document), encoding="utf-8")
    ceiling = browser_card_ceiling.load()
    found = problems(document) + browser_card_ceiling.routine_over(document["tasks"], cards, ceiling)  # type: ignore[arg-type]
    for problem in found:
        print(f"routine task failure: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
