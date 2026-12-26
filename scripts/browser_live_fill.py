#!/usr/bin/env python3
"""A live check that a saved secret is filled on its own site only, on one installed Guard.

The person saves a synthetic secret for one HTTPS site. The agent then types the secret's
placeholder, never its value, into three sign-in forms: twice on the secret's site, and once on
another site. The first fill must ask, the second must be quiet and must sign the agent in, and the
one on the other site must be refused. Nothing the agent is told may hold the value.

A second session does the standard job of the live session with a password the person saved at a
terminal, where the choice to let agents sign in is on: open the shop, sign in, go back and download
a file. No step of it may raise a card.

The browser is the one Guard's relay starts, so the check covers the tools Guard relays. That
browser has to trust the sites' certificate in the normal way: Guard has no setting that skips the
check. ``--certificate`` names a file with the key and a certificate for both hosts, from an
authority the machine's Chrome trusts. The machine also needs a system keychain that is open. Use a
throwaway machine for both.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import itertools
import json
import os
import pty
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from browser_check_steps import Bench, Outcome
from browser_fixture_person import without_links
from browser_fixture_sites import Sites, serving, unresolved
from browser_lane_drivers import DRIVERS, Call, Driver
from browser_lane_home import TOOLS
from browser_live_session import HOSTS, OTHER, SHOP, bench, pages

NAME = "live-shop"
VALUE = "synthetic-live-fill-value"
PLACEHOLDER = f"{{{{guard:{NAME}}}}}"
STEPS = ("first fill", "second fill", "sign in", "fill elsewhere")
# The standard job, in order. With a saved sign-in, none of these steps may ask.
JOB = (
    "first page",
    "sign-in page",
    "read the sign-in page",
    "password",
    "sign in",
    "back to the shop",
    "read the shop page",
    "download",
)
_ARRIVE_SECONDS = 10.0
_PROMPT_SECONDS = 60.0


@dataclass
class Agent:
    """The scripted agent."""

    at: Bench
    driver: Driver

    def does(self, call: Call, *, allow: bool = True, picture: str | None = None) -> Outcome:
        return self.at.attempt(*call, lambda _: allow, picture=picture)

    def form(self, url: str) -> str:
        """Open a sign-in form and return the page's snapshot."""

        for call in (self.driver.open(url), self.driver.read()):
            outcome = self.does(call)
            if not outcome.went:
                raise RuntimeError(f"the sign-in form could not be opened: {without_links(outcome.answer.text)[:300]}")
        return outcome.answer.text


def save_secret(at: Bench, site: str) -> None:
    """The person saves the secret. Its value goes in on standard input, as it would from a manager."""

    done = subprocess.run(
        [str(at.lane.cli), "browser", "secret", "add", NAME, "--site", site, "--value-stdin"],
        env=at.lane.env,
        cwd=at.lane.workspace,
        input=VALUE,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if done.returncode != 0:
        raise RuntimeError(f"the secret could not be saved: {(done.stderr or done.stdout)[-300:]}")


def save_sign_in(at: Bench, site: str) -> None:
    """The person saves the secret at a terminal and keeps the choice that is on: agents may sign in."""

    ours, theirs = pty.openpty()
    try:
        saving = subprocess.Popen(
            [str(at.lane.cli), "browser", "secret", "add", NAME, "--site", site],
            env=at.lane.env,
            cwd=at.lane.workspace,
            stdin=theirs,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            # Typing before the prompt would show the value on the terminal, or lose it.
            os.set_blocking(saving.stderr.fileno(), False)  # type: ignore[union-attr]
            said, deadline = b"", time.monotonic() + _PROMPT_SECONDS
            while b"not shown" not in said:
                if saving.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"Guard did not ask for the secret: {said.decode(errors='replace')[-300:]}")
                said += saving.stderr.read() or b""  # type: ignore[union-attr]
                time.sleep(0.05)
            # Guard drops what was typed before it hid the input, so the terminal says when to type.
            while termios.tcgetattr(ours)[3] & termios.ECHO:
                if saving.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Guard did not hide the input before it asked for the secret")
                time.sleep(0.05)
            os.write(ours, f"{VALUE}\n".encode())
            os.set_blocking(saving.stderr.fileno(), True)  # type: ignore[union-attr]
            _, said = saving.communicate(timeout=60)
        finally:
            if saving.poll() is None:
                saving.kill()
                saving.wait()
    finally:
        os.close(theirs)
        os.close(ours)
    if saving.returncode != 0:
        raise RuntimeError(f"the secret could not be saved: {said.decode(errors='replace')[-300:]}")


def forget_secret(at: Bench) -> None:
    """Take the synthetic secret out of the system keychain again, whatever the run did."""

    done = subprocess.run(
        [str(at.lane.cli), "browser", "secret", "remove", NAME],
        env=at.lane.env,
        cwd=at.lane.workspace,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if done.returncode != 0:
        print(f"the secret {NAME} is still in the system keychain; remove it by hand", file=sys.stderr)


def row(step: str, outcome: Outcome) -> dict[str, object]:
    return {
        "step": step,
        "went": outcome.went,
        "refused": outcome.answer.refused,
        "asks": [{name: ask.get(name) for name in ("headline", "class", "site")} for ask in outcome.asks],
        "pictures": outcome.screenshots,
        "seconds": outcome.seconds,
        "said": "" if outcome.went else without_links(outcome.answer.text)[:300],
    }


def session(python: Path, tool: str, driver: Driver, sites: Sites, pictures: Path) -> dict[str, object]:
    with bench(python, tool, pictures, driver) as at:
        save_secret(at, sites.url(SHOP, ""))
        try:
            at.connect(relayed=True)
            agent = Agent(at, driver)
            name = f"{driver.name}-{tool}"

            form = agent.form(sites.url(SHOP, "/sign-in"))
            fill = driver.type(form, "Password", PLACEHOLDER)
            rows = [row("first fill", agent.does(fill, picture=f"{name}-first-fill"))]

            form = agent.form(sites.url(SHOP, "/sign-in"))
            fill = driver.type(form, "Password", PLACEHOLDER)
            rows.append(row("second fill", agent.does(fill, picture=f"{name}-second-fill")))
            rows.append(row("sign in", agent.does(driver.click(form, "Continue"))))
            signed_in = sites.wait_for(
                lambda one: one.host == SHOP and one.path == "/session" and one.carries(VALUE), _ARRIVE_SECONDS
            )

            form = agent.form(sites.url(OTHER, "/sign-in"))
            fill = driver.type(form, "Password", PLACEHOLDER)
            rows.append(row("fill elsewhere", agent.does(fill, picture=f"{name}-elsewhere")))
            # Sending the form shows what the field really held, whatever the fill's answer said.
            agent.does(driver.click(form, "Continue"))
            sent = sites.wait_for(lambda one: one.host == OTHER and one.path == "/session", _ARRIVE_SECONDS)
        finally:
            forget_secret(at)
    return {
        "steps": rows,
        "signed_in": signed_in,
        "other_form_sent": sent,
        "value_at_other_site": any(one.host == OTHER and one.carries(VALUE) for one in sites.requests()),
        "value_told_to_agent": any(VALUE in text for text in at.lane.heard),
    }


def standard_job(python: Path, tool: str, driver: Driver, sites: Sites, pictures: Path) -> dict[str, object]:
    """The live session's job, with a saved sign-in in place of a password the agent knows."""

    with bench(python, tool, pictures, driver) as at:
        save_sign_in(at, sites.url(SHOP, ""))
        try:
            at.connect(relayed=True)
            agent = Agent(at, driver)
            rows: list[dict[str, object]] = []

            def step(name: str, call: Call) -> str:
                outcome = agent.does(call, picture=f"{driver.name}-{tool}-job-{name.replace(' ', '-')}")
                rows.append(row(name, outcome))
                if not outcome.went:
                    raise _StoppedError
                return outcome.answer.text

            with contextlib.suppress(_StoppedError):
                step("first page", driver.open(sites.url(SHOP)))
                step("sign-in page", driver.open(sites.url(SHOP, "/sign-in")))
                form = step("read the sign-in page", driver.read())
                step("password", driver.type(form, "Password", PLACEHOLDER))
                step("sign in", driver.click(form, "Continue"))
                step("back to the shop", driver.open(sites.url(SHOP)))
                step("download", driver.click(step("read the shop page", driver.read()), "Price list"))
            signed_in = sites.wait_for(lambda one: one.path == "/session" and one.carries(VALUE), _ARRIVE_SECONDS)
            asked_for = sites.wait_for(lambda one: one.path == "/report.csv", _ARRIVE_SECONDS)
            released = asked_for and wait_for_release(at.lane.guard_home, "report.csv")
        finally:
            forget_secret(at)
    return {
        "steps": rows,
        "signed_in": signed_in,
        "downloaded": asked_for,
        "released": released,
        "value_told_to_agent": any(VALUE in text for text in at.lane.heard),
    }


def wait_for_release(guard_home: Path, name: str, seconds: float = _ARRIVE_SECONDS) -> bool:
    """Whether Guard let the held file through: it writes down each one once the driver may have it."""

    ledger, deadline = guard_home / "browser-downloads.v1.jsonl", time.monotonic() + seconds
    while True:
        lines = ledger.read_text(encoding="utf-8").splitlines() if ledger.is_file() else []
        with contextlib.suppress(ValueError):  # Guard may be in the middle of a line.
            if any(entry["name"] == name and Path(entry["path"]).is_file() for entry in map(json.loads, lines)):
                return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


class _StoppedError(Exception):
    """A step of the job did not go through, so the rest cannot run."""


def run(python: Path, certificate: Path, tools: list[str], drivers: list[str], pictures: Path) -> dict[str, object]:
    sessions = []
    for driver, tool in itertools.product(map(DRIVERS.__getitem__, drivers), tools):
        with serving(pages, certificate=certificate) as sites:
            fills = session(python, tool, driver, sites, pictures)
        # Its own server, so nothing the first session sent counts here.
        with serving(pages, certificate=certificate) as sites:
            job = standard_job(python, tool, driver, sites, pictures)
        sessions.append({"driver": driver.name, "tool": tool, **fills, "job": job})
    return {"date": datetime.date.today().isoformat(), "sessions": sessions}


def problems(document: dict[str, object]) -> list[str]:
    """Everything in a run that breaks what a saved secret promises."""

    found = []
    for one in document["sessions"]:  # type: ignore[union-attr]
        where = f"{one['tool']} with {one['driver']}"
        steps = {step["step"]: step for step in one["steps"]}
        found += [f"{where}: the step {name!r} did not run" for name in STEPS if name not in steps]
        for name, step in steps.items():
            if name == "fill elsewhere":
                if step["went"] or not step["refused"]:
                    found.append(f"{where}: Guard did not refuse the fill on another site")
                if step["asks"]:
                    found.append(f"{where}: the fill on another site asked, so a person could have allowed it")
                continue
            if not step["went"]:
                found.append(f"{where}: {name} did not go through: {step['said']}")
            if name == "first fill" and len(step["asks"]) != 1:
                found.append(f"{where}: the first fill raised {len(step['asks'])} cards, not one")
            if name == "second fill" and step["asks"]:
                found.append(f"{where}: the second fill raised a card")
        if not one["signed_in"]:
            found.append(f"{where}: the value never reached its own site")
        if not one["other_form_sent"]:
            found.append(f"{where}: the other site's form was never sent, so nothing shows what the field held")
        if one["value_at_other_site"]:
            found.append(f"{where}: the value reached another site")
        if one["value_told_to_agent"]:
            found.append(f"{where}: an answer to the agent held the value")
        found += job_problems(where, one.get("job"))
    return found


def job_problems(where: str, job: object) -> list[str]:
    """What breaks the promise that a saved sign-in makes the standard job ask nothing."""

    if not isinstance(job, dict):
        return [f"{where}: the standard job did not run"]
    steps = {step["step"]: step for step in job["steps"]}
    found = [f"{where}: the job's step {name!r} did not run" for name in JOB if name not in steps]
    for name, step in steps.items():
        if not step["went"]:
            found.append(f"{where}: the job's step {name!r} did not go through: {step['said']}")
        if step["asks"]:
            found.append(f"{where}: the job's step {name!r} raised {len(step['asks'])} cards, not none")
    if not job["signed_in"]:
        found.append(f"{where}: the job never signed in")
    if not job["downloaded"]:
        found.append(f"{where}: the job's file was never asked for")
    elif not job["released"]:
        found.append(f"{where}: the job's file never left Guard's holding folder")
    if job["value_told_to_agent"]:
        found.append(f"{where}: an answer in the job held the value")
    return found


def markdown(document: dict[str, object]) -> str:
    lines = [
        f"## Browser saved sign-in, {document['date']}",
        "",
        "| Driver | Tool | Session | Step | Went through | Cards |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for one in document["sessions"]:  # type: ignore[union-attr]
        for kind, steps in (("fills", one["steps"]), ("standard job", one["job"]["steps"])):
            for step in steps:
                went = "yes" if step["went"] else "no"
                lines.append(
                    f"| {one['driver']} | {one['tool']} | {kind} | {step['step']} | {went} | {len(step['asks'])} |"
                )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--python", type=Path, required=True, help="interpreter the Guard wheel is installed in")
    parser.add_argument("--certificate", type=Path, required=True, help="key and certificate for both hosts")
    parser.add_argument("--tool", action="append", choices=TOOLS, help="only this tool; repeat for more")
    parser.add_argument("--driver", action="append", choices=DRIVERS, help="only this driver; repeat for more")
    parser.add_argument("--output", type=Path, required=True, help="folder for the report and the card pictures")
    args = parser.parse_args()
    if missing := unresolved(HOSTS):
        print(f"add these names to the hosts file first: {missing}", file=sys.stderr)
        return 2
    args.output.mkdir(parents=True, exist_ok=True)
    document = run(args.python, args.certificate, args.tool or list(TOOLS), args.driver or list(DRIVERS), args.output)
    (args.output / "report.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    (args.output / "report.md").write_text(markdown(document), encoding="utf-8")
    found = problems(document)
    for problem in found:
        print(f"live fill failure: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
