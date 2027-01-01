#!/usr/bin/env python3
"""How each browser driver Guard connects names the steps of the live session."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

Call = tuple[str, dict[str, object]]


class NoElementError(RuntimeError):
    """The page the agent last read does not show the element it wants."""


@dataclass(frozen=True)
class Driver:
    """One driver: the name ``hol-guard browser connect`` takes, its tools and its page snapshots."""

    name: str
    open_tool: str
    read_tool: str
    type_tool: str
    click_tool: str
    # The arguments that point at an element and carry the text, and how a snapshot marks an element.
    target: str
    text: str
    element: str
    # Playwright also wants the element in words.
    described: bool = False
    # Arguments every call carries. The DevTools driver numbers its tabs from 1.
    always: dict[str, object] = field(default_factory=dict)
    # What the lane adds when it starts the driver, because it has no display. The settings the
    # connect page wrote, which Guard reads, stay as they are.
    unseen: tuple[str, ...] = ()

    def open(self, url: str) -> Call:
        return self.open_tool, {**self.always, "url": url}

    def read(self) -> Call:
        return self.read_tool, dict(self.always)

    def type(self, snapshot: str, name: str, text: str) -> Call:
        return self.type_tool, {**self._at(snapshot, name), self.text: text}

    def click(self, snapshot: str, name: str) -> Call:
        return self.click_tool, self._at(snapshot, name)

    def ref(self, snapshot: str, name: str) -> str:
        """The reference of the element a page snapshot shows under ``name``."""

        for line in snapshot.splitlines():
            found = re.search(self.element, line)
            # The DevTools driver keeps the space a label ends with, which no person sees.
            if found and found["name"].strip() == name:
                return found["ref"]
        raise NoElementError(f"the page has no element named {name!r}")

    def _at(self, snapshot: str, name: str) -> dict[str, object]:
        words = {"element": name} if self.described else {}
        return {**self.always, **words, self.target: self.ref(snapshot, name)}


_NAME = r'"(?P<name>(?:[^"\\]|\\.)*)"'
PLAYWRIGHT = Driver(
    name="playwright",
    open_tool="browser_navigate",
    read_tool="browser_snapshot",
    type_tool="browser_type",
    click_tool="browser_click",
    target="target",
    text="text",
    element=_NAME + r".*\[ref=(?P<ref>[A-Za-z0-9]+)\]",
    described=True,
)
CHROME_DEVTOOLS = Driver(
    name="chrome-devtools",
    open_tool="navigate_page",
    read_tool="take_snapshot",
    type_tool="fill",
    click_tool="click",
    target="uid",
    text="value",
    # A label and its field share a name; only the control can be typed in or clicked.
    element=r"uid=(?P<ref>[0-9_]+) (?:textbox|button|link) " + _NAME,
    always={"pageId": 1},
    unseen=("--headless",),
)
DRIVERS = {driver.name: driver for driver in (PLAYWRIGHT, CHROME_DEVTOOLS)}


def relay_cause(log: Path) -> str:
    """Why the relay last had no decision: the fixed code it writes to its own error output."""

    try:
        written = log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "not written"
    causes = re.findall(r"^hol-guard mcp-relay: no native decision: ([a-z0-9_]{1,64})\r?$", written, re.MULTILINE)
    return causes[-1] if causes else "not named"
