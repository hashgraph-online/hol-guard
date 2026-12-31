#!/usr/bin/env python3
"""A scripted live browser session on one installed Guard, for each supported agent tool.

For every tool the session installs Guard in a throwaway home, connects a browser driver the way a
person does, and then acts as the agent: first page, sign-in page, a synthetic password, a
download, and one more call after ``hol-guard browser stop``. A second home of the same tool asks
before every browser step, so the site card is seen too: Guard's shipped settings open an ordinary
page without one.

A fixture person answers each card by pressing its button on the dashboard page. The agent never
answers one. The run writes what was asked, how long the first action took, and a picture of every
card at 1280 and 360 pixels.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import itertools
import json
import sys
import time
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import browser_card_ceiling
import browser_route_check
from browser_check_steps import Bench, Outcome
from browser_fixture_person import WIDTHS, Person, without_links
from browser_fixture_sites import Page, Seen, Sites, html, serving, unresolved
from browser_lane_drivers import DRIVERS, Call, Driver
from browser_lane_home import TOOLS, lane

SHOP = "browser-live.test"
OTHER = "browser-live-other.test"
THIRD = "browser-live-third.test"
HOSTS = [SHOP, OTHER, THIRD]
PASSWORD = "synthetic-live-password"
# Settings that make Guard ask before an ordinary browser step as well.
ASK_FIRST = 'mode = "enforce"\nblocked_request_mode = "ask"\n\n[risk_actions]\nmcp_dangerous_tool = "review"\n'
_ARRIVE_SECONDS = 10.0
# Steps that must raise a card, and the ones that must not under the settings Guard ships with.
CARDED = ("site", "password")
QUIET = ("first page", "sign-in page")
# What the agent does for one task under the shipped settings, then the two checks around it.
TASK = (
    "first page",
    "sign-in page",
    "read the sign-in page",
    "password",
    "sign in",
    "back to the shop",
    "read the shop page",
    "download",
)
STEPS = (*TASK, "after stop", "site")

_FORM = (
    '<form method="post" action="/session"><label>Name <input name="name"></label>'
    '<label>Password <input type="password" name="password"></label><button>Continue</button></form>'
)


def pages(seen: Seen, _: int) -> Page:
    """The shop: a start page, a sign-in form and a small report to download."""

    if seen.path == "/sign-in":
        return html("Sign in", _FORM)
    if seen.path == "/session":
        return html("Signed in", "<p>Welcome back</p>")
    if seen.path == "/report.csv":
        return Page("item,price\nlamp,20\n", "text/csv", headers={"content-disposition": "attachment"})
    return html("Shop", '<p>Lamp</p><a href="/report.csv">Price list</a>')


def _yes(_: dict[str, object]) -> bool:
    return True


def row(step: str, outcome: Outcome, *, arrived: bool) -> dict[str, object]:
    """One step for the report. ``arrived`` is what the site itself saw."""

    return {
        "step": step,
        "went": outcome.went,
        "refused": outcome.answer.refused,
        "arrived": arrived,
        "seconds": outcome.seconds,
        "asks": [
            {name: ask.get(name) for name in ("headline", "class", "site", "own_browser")} for ask in outcome.asks
        ],
        "pictures": outcome.screenshots,
        "said": "" if outcome.went else without_links(outcome.answer.text)[:300],
    }


@contextlib.contextmanager
def bench(python: Path, tool: str, pictures: Path, driver: Driver, *, guard_config: str = "") -> Iterator[Bench]:
    with (
        lane(python, tool, guard_config=guard_config, driver=driver.name) as made,
        Person(made.env, made.root / "person") as person,
    ):
        yield Bench(made, person, pictures)


def default_session(python: Path, tool: str, driver: Driver, sites: Sites, pictures: Path) -> dict[str, object]:
    """The whole session under the settings a fresh install has."""

    rows: list[dict[str, object]] = []
    with bench(python, tool, pictures, driver) as at:
        states = {"before connect": browser_route_check.state(at.lane, driver.name)}
        began = time.monotonic()
        at.connect()
        connected = time.monotonic()
        states["after connect"] = browser_route_check.state(at.lane, driver.name)

        def step(name: str, call: Call, path: str | None) -> Outcome:
            before = len(sites.requests())
            outcome = at.attempt(*call, _yes, picture=f"{driver.name}-{tool}-{name.replace(' ', '-')}")
            arrived = path is None or _came(sites, before, path)
            rows.append(row(name, outcome, arrived=arrived))
            return outcome

        def read(name: str) -> str:
            outcome = step(name, driver.read(), None)
            if not outcome.went:
                raise RuntimeError(f"the page could not be read: {outcome.answer.text[:300]}")
            return outcome.answer.text

        step("first page", driver.open(sites.url(SHOP)), "/")
        first = time.monotonic()
        states["after the first page"] = browser_route_check.settled(at.lane, driver.name, "protected")
        step("sign-in page", driver.open(sites.url(SHOP, "/sign-in")), "/sign-in")
        form = read("read the sign-in page")
        step("password", driver.type(form, "Password", PASSWORD), None)
        step("sign in", driver.click(form, "Continue"), "/session")
        step("back to the shop", driver.open(sites.url(SHOP)), "/")
        step("download", driver.click(read("read the shop page"), "Price list"), "/report.csv")
        at.lane.guard("browser", "stop", "--all")
        before = len(sites.requests())
        after = at.attempt(*driver.open(sites.url(SHOP)), _yes)
        rows.append(row("after stop", after, arrived=_came(sites, before, "/", seconds=1.0)))
    return {
        "steps": rows,
        "route": states,
        "connect_seconds": round(connected - began, 2),
        "first_action_seconds": round(first - connected, 2),
        "signed_in_with_password": any(seen.path == "/session" and seen.carries(PASSWORD) for seen in sites.requests()),
    }


def site_card(python: Path, tool: str, driver: Driver, sites: Sites, pictures: Path) -> dict[str, object]:
    """The site card, in a home whose settings ask before every browser step."""

    with bench(python, tool, pictures, driver, guard_config=ASK_FIRST) as at:
        at.connect()
        before = len(sites.requests())
        early: list[bool] = []

        def allow(_: dict[str, object]) -> bool:
            early.append(_came(sites, before, "/", host=OTHER, seconds=0))
            return True

        outcome = at.attempt(*driver.open(sites.url(OTHER)), allow, picture=f"{driver.name}-{tool}-site")
        found = row("site", outcome, arrived=_came(sites, before, "/", host=OTHER))
    return {**found, "early": any(early)}


def _came(sites: Sites, before: int, path: str, *, host: str = SHOP, seconds: float = _ARRIVE_SECONDS) -> bool:
    """Whether the site saw ``path`` after the first ``before`` requests of the run."""

    seen = {id(request) for request in sites.requests()[:before]}
    return sites.wait_for(lambda one: id(one) not in seen and one.host == host and one.path == path, seconds)


def run(python: Path, tools: list[str], drivers: list[str], pictures: Path) -> dict[str, object]:
    sessions = []
    for driver, tool in itertools.product(map(DRIVERS.__getitem__, drivers), tools):
        with serving(pages) as sites:
            session = default_session(python, tool, driver, sites, pictures)
            asked = site_card(python, tool, driver, sites, pictures)
            session["steps"] = [*session["steps"], asked]  # type: ignore[misc]
        sessions.append({"driver": driver.name, "tool": tool, **session})
    return {"date": datetime.date.today().isoformat(), "sessions": sessions}


def problems(document: dict[str, object]) -> list[str]:
    """Everything in a run that a release must not ship with."""

    found = []
    for session in document["sessions"]:  # type: ignore[union-attr]
        tool = f"{session['tool']} with {session['driver']}"
        steps = {step["step"]: step for step in session["steps"]}
        found += [f"{tool}: the step {name!r} did not run" for name in STEPS if name not in steps]
        for name, step in steps.items():
            if name == "after stop":
                if step["went"] or step["arrived"]:
                    found.append(f"{tool}: a call after the stop still reached the site")
                elif not step["refused"]:
                    found.append(f"{tool}: nothing shows that Guard refused the call after the stop: {step['said']}")
                continue
            if not (step["went"] and step["arrived"]):
                found.append(f"{tool}: {name} did not go through: {step['said']}")
            if name in CARDED and not step["asks"]:
                found.append(f"{tool}: {name} raised no card")
            if name in QUIET and step["asks"]:
                found.append(f"{tool}: {name} raised a card under the shipped settings")
            if step.get("early"):
                found.append(f"{tool}: {name} reached the site before the card was answered")
            if len(step["pictures"]) != len(step["asks"]) * len(WIDTHS):
                found.append(f"{tool}: {name} has a card with no picture")
        if not session["signed_in_with_password"]:
            found.append(f"{tool}: the allowed password never reached the sign-in form")
        found += [f"{tool}: {problem}" for problem in browser_route_check.problems(session.get("route"))]
    return found


def tally(session: dict[str, object]) -> tuple[int, int, int]:
    """Cards, quiet steps and steps of the one task a session does under the shipped settings."""

    task = [step for step in session["steps"] if step["step"] in TASK]  # type: ignore[union-attr]
    return sum(len(step["asks"]) for step in task), sum(not step["asks"] for step in task), len(task)


def markdown(document: dict[str, object]) -> str:
    lines = [
        f"## Browser live session, {document['date']}",
        "",
        "Cards were answered by a fixture person, so the times leave out how long someone reads.",
        "",
        "| Driver | Tool | Step | Went through | Cards | Seconds |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for session in document["sessions"]:  # type: ignore[union-attr]
        for step in session["steps"]:
            cards = "; ".join(f"{ask['headline']} ({ask['class']})" for ask in step["asks"]) or "none"
            went = "yes" if step["went"] else "no"
            name = f"{session['driver']} | {session['tool']}"
            lines.append(f"| {name} | {step['step']} | {went} | {cards} | {step['seconds']} |")
    lines += [
        "",
        "| Driver | Tool | Connect, seconds | Connected to first page, seconds | Cards | Quiet steps |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for session in document["sessions"]:  # type: ignore[union-attr]
        cards, quiet, steps = tally(session)
        lines.append(
            f"| {session['driver']} | {session['tool']} | {session['connect_seconds']} "
            f"| {session['first_action_seconds']} | {cards} | {quiet} of {steps} |"
        )
    lines += ["", *browser_route_check.table(document["sessions"])]  # type: ignore[arg-type]
    lines += [
        "",
        "Cards and quiet steps count the whole task under the shipped settings: open two pages, sign in",
        "with a password, and download a file.",
        "",
        "The step `site` ran in a second home that asks before every browser step. Under the shipped",
        "settings Guard opens an ordinary page in a throwaway browser without a card.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hosts", action="store_true", help="print the hosts file lines this check needs")
    parser.add_argument("--python", type=Path, help="interpreter the Guard wheel is installed in")
    parser.add_argument("--tool", action="append", choices=TOOLS, help="only this tool; repeat for more")
    parser.add_argument("--driver", action="append", choices=DRIVERS, help="only this driver; repeat for more")
    parser.add_argument("--output", type=Path, help="folder for the report and the card pictures")
    args = parser.parse_args()
    if args.hosts:
        print("\n".join(f"127.0.0.1 {host}" for host in HOSTS))
        return 0
    if args.python is None or args.output is None:
        parser.error("--python and --output are required")
    if missing := unresolved(HOSTS):
        print(f"add these names to the hosts file first (--hosts prints the lines): {missing}", file=sys.stderr)
        return 2
    args.output.mkdir(parents=True, exist_ok=True)
    document = run(args.python, args.tool or list(TOOLS), args.driver or list(DRIVERS), args.output)
    (args.output / "report.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    (args.output / "report.md").write_text(markdown(document), encoding="utf-8")
    found = problems(document) + browser_card_ceiling.standard_over(
        document["sessions"],  # type: ignore[arg-type]
        lambda session: tally(session)[0],
        browser_card_ceiling.load(),
    )
    for problem in found:
        print(f"live session failure: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
