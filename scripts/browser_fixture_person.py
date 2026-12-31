#!/usr/bin/env python3
"""The person in the browser release checks: a second browser that reads and answers Guard's cards.

It is an ordinary driver started by the script, outside Guard and outside the agent's session, so
every answer is a press on the real dashboard page. The scripted agent has no way to reach it.
"""

from __future__ import annotations

import base64
import re
import sys
import time
from pathlib import Path
from types import TracebackType

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bench_browser_relay import PLAYWRIGHT, start
from browser_lane_windows import program
from warm_path_probes import _ProxySession

WIDTHS = (1280, 360)
_PAGE_SECONDS = 30.0


class Person:
    def __init__(self, env: dict[str, str], folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        argv = ["npx", "-y", PLAYWRIGHT, "--isolated", "--headless", "--output-dir", str(folder)]
        self._session = _ProxySession(program(argv, env), env, folder, folder / "person.stderr")
        self._next = 1
        start(self._session)

    def __enter__(self) -> Person:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> None:
        self._session.close()

    def _call(self, tool: str, arguments: dict[str, object]) -> list[dict[str, object]]:
        self._next += 1
        request = {"jsonrpc": "2.0", "id": self._next, "method": "tools/call"}
        _, answer = self._session.request({**request, "params": {"name": tool, "arguments": arguments}})
        result = answer.get("result")
        content = result.get("content") if isinstance(result, dict) else None
        items = [item for item in content if isinstance(item, dict)] if isinstance(content, list) else []
        if not isinstance(result, dict) or result.get("isError"):
            said = " ".join(str(item.get("text", "")) for item in items)
            raise RuntimeError(f"the person's {tool} failed: {without_links(said)[:300]}")
        return items

    def open(self, address: str) -> None:
        # A page that only differs after the # is not loaded again, so leave it first.
        self._call("browser_navigate", {"url": "about:blank"})
        self._call("browser_navigate", {"url": address})

    def page(self) -> str:
        return "\n".join(str(item.get("text", "")) for item in self._call("browser_snapshot", {}))

    def wait_for(self, pattern: str, seconds: float = _PAGE_SECONDS) -> str:
        """The page once a line of it matches ``pattern``."""

        deadline = time.monotonic() + seconds
        while True:
            page = self.page()
            if re.search(pattern, page, re.MULTILINE):
                return page
            if time.monotonic() >= deadline:
                raise RuntimeError(f"the dashboard never showed {pattern!r}: {outline(page)}")
            time.sleep(0.3)

    def press(self, name: str, *, kind: str = "button") -> None:
        """Press the control whose name matches ``name``, once it can be pressed."""

        deadline = time.monotonic() + _PAGE_SECONDS
        while True:
            page = self.page()
            target = control(page, name, kind)
            if target is not None:
                self._call("browser_click", {"element": name, "target": target})
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"no {kind} named {name!r} to press: {outline(page)}")
            time.sleep(0.3)

    def choose(self, name: str) -> bool:
        """Press the label of the radio button whose name matches ``name``, or say there is none.

        The dashboard hides the button itself, so a person presses the label around it.
        """

        label = label_of(self.page(), name)
        if label is None:
            return False
        self._call("browser_click", {"element": name, "target": label})
        return True

    def shoot(self, folder: Path, name: str) -> list[str]:
        """The page at each width, as files in ``folder``."""

        saved = []
        for width in WIDTHS:
            self._call("browser_resize", {"width": width, "height": 900})
            time.sleep(0.4)
            image = next(
                (
                    str(item["data"])
                    for item in self._call("browser_take_screenshot", {"type": "png", "fullPage": True})
                    if item.get("type") == "image"
                ),
                None,
            )
            if image is None:
                raise RuntimeError("the screenshot came back without a picture")
            path = folder / f"{name}-{width}.png"
            path.write_bytes(base64.b64decode(image))
            saved.append(path.name)
        self._call("browser_resize", {"width": WIDTHS[0], "height": 900})
        return saved


def outline(page: str) -> str:
    """The headings, buttons and texts of a page snapshot, for the report of a failed step."""

    part = re.compile(r"- (heading|button|alert|status|paragraph)\b")
    told = [line.strip() for line in page.splitlines() if part.search(line)]
    return without_links("\n".join(told))[:8000]


def control(page: str, name: str, kind: str) -> str | None:
    """The reference of an enabled ``kind`` whose whole name matches ``name`` in a page snapshot."""

    for line in page.splitlines():
        found = re.search(rf'- {kind} "((?:[^"\\]|\\.)*)"(.*)$', line)
        if found is None or "[disabled]" in found.group(2):
            continue
        ref = re.search(r"\[ref=([A-Za-z0-9]+)\]", found.group(2))
        if ref and re.fullmatch(name, found.group(1)):
            return ref.group(1)
    return None


def label_of(page: str, name: str) -> str | None:
    """The reference of the element around the enabled radio button that ``name`` matches."""

    around: list[tuple[int, str]] = []
    for line in page.splitlines():
        depth = len(line) - len(line.lstrip())
        ref = re.search(r"\[ref=([A-Za-z0-9]+)\]", line)
        if ref is None:
            continue
        around = [(at, held) for at, held in around if at < depth]
        if around and control(line, name, "radio"):
            return around[-1][1]
        around.append((depth, ref.group(1)))
    return None


def without_links(text: str) -> str:
    """``text`` without what a dashboard link signs its holder in with: its fragment, and a request's code."""

    text = re.sub(r"(/requests/)[^\s)\]\"']+", r"\1...", text)
    return re.sub(r"#[^\s)\]\"']+", "#...", text)
