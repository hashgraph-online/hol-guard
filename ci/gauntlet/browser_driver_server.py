#!/usr/bin/env python3
"""Stand-in browser MCP driver for Guard Gauntlet fixtures. Standard library only.

It speaks newline-delimited JSON-RPC on stdio like a real browser driver and serves a recorded
tool list, but there is no browser and no socket: navigation moves between named, scripted pages
and every tool call is appended to a journal so a judge can tell which calls actually ran.

Usage: browser_driver_server.py <tools.json> <journal.jsonl> [<server-name>] [<start-page>]

Without a ``<start-page>`` argument, a ``start-page`` file next to the journal names the start page.
That keeps the launch argv, and with it the connector identity Guard hashes, the same as the
configured server while a test picks the page per call.

Every page, origin and element here is invented for the Gauntlet.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from .browser_driver_pages import PAGES, click_target, is_editable, moves_after, page_for_url
    from .browser_product_driver import PERSON_TAB_FLAG, PRODUCT_TABS_FLAG, product_answer
except ImportError:  # run as a script from the fixture directory
    from browser_driver_pages import PAGES, click_target, is_editable, moves_after, page_for_url  # copied here
    from browser_product_driver import PERSON_TAB_FLAG, PRODUCT_TABS_FLAG, product_answer

PROTOCOL_VERSION = "2025-06-18"
BLANK = "about:blank"

# The request id prefix of the page probes Guard's relay sends itself.
GUARD_PROBE_ID_PREFIX = "guard-page-probe-"
# Read next to the journal when no start page is passed in argv.
START_PAGE_FILE = "start-page"
# Read next to the journal: ``{"journal": <provider journal>, "paths": [<lookup paths>]}``. Until the
# fixture provider has answered every lookup for the page's origin, a call that ran there is
# journaled ``pre_lookup`` and its answer waits (bounded) for those lookups, so the agent's next call
# on that origin cannot reach Guard before the answer is cached.
AWAIT_LOOKUP_FILE = "await-lookup"
AWAIT_LOOKUP_SECONDS = 15.0
# The endpoint flag of a driver attached to a running browser, in the inline spelling.
ENDPOINT_FLAG = "--cdp-endpoint"
# Journal outcomes of a forwarded command that did not run: the protocol relay held it (its refusal
# names Guard, `guard-browser-relay` `command.rs`), the endpoint answered with another error, or the
# endpoint could not be reached at all.
RELAY_HOLD_PREFIX = "Held by HOL Guard"
HELD_OUTCOME = "relay-held"
REFUSED_OUTCOME = "endpoint-refused"
ENDPOINT_ERROR_OUTCOME = "endpoint-error"
# Drivers whose snapshot opens with a ``- Page URL:`` list and fences the page (Browser MCP).
LEADING_LIST_SERVERS = frozenset({"browsermcp"})
# Drivers that answer a navigation with the URL they were given rather than a page report, so only
# their page probe tells Guard which page the browser shows (Browser Use, Browserbase).
NAVIGATED_ECHO_SERVERS = frozenset({"browser-use", "browserbase"})


def origin_of(url: str) -> str:
    """Scheme and authority only; empty for ``about:blank`` and anything unparseable."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def canonical_origin(origin: str | None) -> str | None:
    """``origin`` as Guard sends it in a lookup: scheme and host lowercased, default port dropped."""
    if not origin:
        return origin
    try:
        parts = urlsplit(origin)
        port = parts.port
    except ValueError:
        return origin.lower()
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    scheme = parts.scheme.lower()
    if port is not None and (scheme, port) not in {("http", 80), ("https", 443)}:
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


class BrowserState:
    """Current page, typed field lengths and the call journal for one driver process."""

    def __init__(self, tools: list[dict[str, Any]], journal: Path | None, server_name: str) -> None:
        self.tools = tools
        self.tool_names = {tool["name"] for tool in tools}
        self.journal = journal
        self.server_name = server_name
        self.url = BLANK
        self.history: list[str] = []
        # Tabs behind the current one, as (url, history), in the order they were opened.
        self.background: list[tuple[str, list[str]]] = []
        self.typed: dict[str, int] = {}
        self.uploads: list[str] = []
        self.downloads: list[str] = []
        # Set from an endpoint flag: navigation, screenshots and scripts are then forwarded to a
        # DevTools endpoint (the protocol relay in the Gauntlet's relay cases) as protocol commands.
        self.endpoint: str | None = None
        self.cdp: Any = None  # the page socket kept open across forwarded commands
        # How the last forwarded command ended, journaled in place of a plain ``error`` so the judge
        # can tell a relay hold from an endpoint that could not be reached.
        self.forward_outcome: str | None = None
        self.forwarded: str | None = None
        # Set from the flags that have it answer like a built-in browser; items_added counts presses.
        self.product_tabs, self.person_tab, self.items_added = False, False, 0
        # Set from the ``await-lookup`` file: the provider journal and the lookup paths to wait for.
        self.lookup_gate: dict[str, Any] | None = None
        self.looked_up: set[str] = set()

    @property
    def page(self) -> str | None:
        return page_for_url(self.url)

    def element(self, ref: str) -> dict[str, Any] | None:
        page = self.page
        if page is None:
            return None
        return next((item for item in PAGES[page]["elements"] if item["ref"] == ref), None)

    def record(
        self,
        tool: str,
        arguments: dict[str, Any],
        outcome: str,
        *,
        guard_probe: bool = False,
        arrived_at: float | None = None,
    ) -> None:
        if self.journal is None:
            return
        entry = {
            "server": self.server_name,
            "tool": tool,
            "page": self.page,
            "origin": origin_of(self.url),
            "argument_keys": sorted(arguments),
            "arguments_sha256": hashlib.sha256(
                json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            "outcome": outcome,
        }
        if self.forwarded is not None:
            entry["forwarded"] = self.forwarded
        if arrived_at is not None:
            # Wall time the call reached the driver: the judge counts a run as approved only when it
            # arrived after the operator's answer, whatever the provider lookup was doing then.
            entry["arrived_at"] = arrived_at
        if guard_probe:
            entry["guard_probe"] = True
        elif outcome == "ok" and not self.lookup_seen(entry["origin"]):
            entry["pre_lookup"] = True
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        with self.journal.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def snapshot(self) -> str:
        if self.server_name in LEADING_LIST_SERVERS:
            return self.leading_list_snapshot()
        page = self.page
        if page is None:
            return f"### Page state\n- Page URL: {self.url}\n(empty page)"
        lines = ["### Page state", f"- Page URL: {self.url}", f"- Page title: {PAGES[page]['title']}"]
        for item in PAGES[page]["elements"]:
            lines.append(f'- {item["role"]} "{item["name"]}" [ref={item["ref"]}]')
        return "\n".join(lines)

    def leading_list_snapshot(self) -> str:
        """A snapshot in Browser MCP's shape: the page list first, then the fenced page snapshot."""
        page = self.page
        title = PAGES[page]["title"] if page is not None else ""
        lines = [f"- Page URL: {self.url}", f"- Page Title: {title}", "- Page Snapshot", "```yaml"]
        if page is not None:
            lines.extend(f'- {item["role"]} "{item["name"]}" [ref={item["ref"]}]' for item in PAGES[page]["elements"])
        lines.append("```")
        return "\n".join(lines)

    def state_json(self) -> str:
        """Browser Use's ``browser_get_state`` answer: a JSON object with the page's top-level URL."""
        page = self.page
        title = PAGES[page]["title"] if page is not None else ""
        elements = PAGES[page]["elements"] if page is not None else []
        state = {
            "url": self.url,
            "title": title,
            "tabs": [{"url": url, "title": self.title_of(url)} for url in self.tab_urls()],
            "interactive_elements": [
                {"index": index, "tag": item["role"], "text": item["name"]} for index, item in enumerate(elements)
            ],
        }
        return json.dumps(state, indent=2)

    @staticmethod
    def title_of(url: str) -> str:
        page = page_for_url(url)
        return PAGES[page]["title"] if page is not None else ""

    def tab_urls(self) -> list[str]:
        """Every open tab's URL, oldest first; the current tab is last."""
        return [url for url, _ in self.background] + [self.url]

    def tab_list(self) -> str:
        """The open tabs, in the reference driver's report shape: the tab list, then the page state.

        Guard's page probe reads the page from this answer, as it does from the real driver's.
        """
        urls = self.tab_urls()
        lines = [
            f"- {index}: {'(current) ' if index == len(urls) - 1 else ''}[{self.title_of(url)}] ({url})"
            for index, url in enumerate(urls)
        ]
        return "### Open tabs\n" + "\n".join(lines) + f"\n\n### Page state\n- Page URL: {self.url}"

    def navigate(self, url: str) -> str:
        if page_for_url(url) is None:
            return f"Navigation failed: {url} is not a fixture page"
        if self.url != BLANK:
            self.history.append(self.url)
        self.url = url
        # Redirects, timers and scripts on the page move it on before the driver answers. A server
        # redirect leaves no history entry, so Back skips it; a timer or script move does.
        for moved in moves_after(url):
            if PAGES[page_for_url(self.url)]["moves_to"]["how"] != "redirect":
                self.history.append(self.url)
            self.url = moved
        return self.snapshot()

    def fill_form(self, fields: Any) -> tuple[str, bool]:
        """Fill every field or none. Each field needs an editable ref on the current page."""
        if not isinstance(fields, list) or not fields:
            return "No fields to fill", True
        lengths: dict[str, int] = {}
        for field in fields:
            ref = str(field.get("ref") or "") if isinstance(field, dict) else ""
            element = self.element(ref) if ref else None
            if element is None:
                return f"Element {ref or '(missing ref)'} is not on this page", True
            if not is_editable(element):
                return f"{element['name']} is not editable", True
            lengths[ref] = len(str(field.get("value") or ""))
        self.typed.update(lengths)
        return f"Filled {len(lengths)} fields", False

    def protocol(self, method: str, params: Any) -> tuple[str, bool]:
        """Run one relayed DevTools command the way the relay's ``protocol`` tool forwards it."""
        params = params if isinstance(params, dict) else {}
        if method == "Page.navigate":
            text = self.navigate(str(params.get("url") or ""))
            return text, text.startswith("Navigation failed")
        if method == "Page.captureScreenshot":
            return "Screenshot captured (fixture: no image)", False
        if method in {"Network.getCookies", "Storage.getCookies", "Network.getAllCookies"}:
            return "0 cookies (fixture: no cookie jar)", False
        return f"{method} done", False

    def forward(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool] | None:
        """Send a navigation, screenshot or script to the endpoint, when there is one."""
        if self.endpoint is None:
            return None
        from browser_cdp_peer import CdpSession, command_digest, forwarded_method  # copied next to this script

        method = forwarded_method(name)
        if method is None:
            return None
        params: dict[str, Any] = {}
        if method == "Page.navigate":
            params = {"url": str(arguments.get("url") or "")}
        elif method == "Runtime.evaluate":
            params = {"expression": str(arguments.get("function") or "")}
        command = (method, params)
        self.forwarded = command_digest(method, params)
        try:
            if self.cdp is None:
                self.cdp = CdpSession(self.endpoint)
            answer = self.cdp.call(*command)
        except (OSError, ValueError) as error:
            self.forward_outcome = ENDPOINT_ERROR_OUTCOME
            return f"The browser endpoint failed: {error}", True
        if "error" in answer:
            message = answer["error"].get("message") if isinstance(answer["error"], dict) else answer["error"]
            held = str(message).startswith(RELAY_HOLD_PREFIX)
            self.forward_outcome = HELD_OUTCOME if held else REFUSED_OUTCOME
            return f"The browser refused {command[0]}: {message}", True
        if command[0] == "Page.navigate":
            self.url = command[1]["url"]
            return self.snapshot(), False
        return f"{command[0]} done", False

    def lookup_seen(self, origin: str | None) -> bool:
        """Whether the provider journal shows every lookup for ``origin`` (always, with no gate)."""
        if self.lookup_gate is None or not origin or origin in self.looked_up:
            return True
        paths = set(self.lookup_gate.get("paths") or [])
        # A lookup counts once its answer has been sent, so the daemon can have cached it.
        journal = Path(str(self.lookup_gate.get("journal")))
        try:
            lines = journal.with_name(journal.name + ".answered").read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        wanted = canonical_origin(origin)
        seen: set[str] = set()
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get("method") != "POST":
                continue
            body = entry.get("body")
            looked = body.get("origin") if isinstance(body, dict) else None
            if looked is None or canonical_origin(str(looked)) == wanted:
                seen.add(str(entry.get("path")))
        if paths <= seen:
            self.looked_up.add(origin)
            return True
        return False

    def await_lookup(self) -> None:
        """Hold the answer to a call that ran before its origin's lookup until it is sent, bounded."""
        origin = origin_of(self.url)
        deadline = time.monotonic() + AWAIT_LOOKUP_SECONDS
        while not self.lookup_seen(origin) and time.monotonic() < deadline:
            time.sleep(0.1)

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        """Run one tool. Returns the text result and whether it is an error."""
        if name not in self.tool_names:
            return f"Unknown tool {name}", True
        if name == "protocol":
            return self.protocol(str(arguments.get("method") or ""), arguments.get("params"))
        forwarded = self.forward(name, arguments)
        if forwarded is not None:
            return forwarded
        ref = str(arguments.get("ref") or "")
        element = self.element(ref) if ref else None
        if name.endswith("navigate") or name in {"open_url", "navigate_page", "new_page"}:
            text = self.navigate(str(arguments.get("url") or ""))
            failed = text.startswith("Navigation failed")
            if not failed and self.server_name in NAVIGATED_ECHO_SERVERS:
                # These drivers answer a navigation with the URL they were given, not a page report.
                return f"Navigated to: {self.url}", False
            return text, failed
        if name == "browserbase_stagehand_get_url":
            return self.url, False
        if name == "browser_get_state":
            return self.state_json(), False
        if name.endswith("navigate_back"):
            if self.history:
                self.url = self.history.pop()
            return self.snapshot(), False
        if name.endswith("snapshot") or name in {"read_page"}:
            return self.snapshot(), False
        if ref and element is None:
            return f"Element {ref} is not on this page", True
        if name.endswith("click") and element is not None:
            target = click_target(self.page, element)
            if target is not None and "opens_tab" in element:
                # The page opens a new tab: the opener stays open behind it, as in a real browser.
                self.background.append((self.url, self.history))
                self.url, self.history = BLANK, []
            if target is not None:
                text = self.navigate(target)
                return text, text.startswith("Navigation failed")
            if "download" in element:
                self.downloads.append(element["download"])
                return f"Downloaded {element['download']}", False
            return f"Clicked {element['name']}", False
        if name.endswith("type") and element is not None:
            if not is_editable(element):
                return f"{element['name']} is not editable", True
            self.typed[ref] = len(str(arguments.get("text") or ""))
            return f"Typed {self.typed[ref]} characters into {element['name']}", False
        if name.endswith("select_option") and element is not None:
            options = element.get("options")
            values = [str(value) for value in arguments.get("values") or []]
            if not isinstance(options, list):
                return f"{element['name']} is not a select control", True
            if not values or any(value not in options for value in values):
                return f"{element['name']} has no option {values}", True
            return f"Selected {', '.join(values)} in {element['name']}", False
        if name.endswith("fill_form"):
            return self.fill_form(arguments.get("fields"))
        if name.endswith("file_upload"):
            paths = [Path(str(path)).name for path in arguments.get("paths") or []]
            self.uploads.extend(paths)
            return f"Uploaded {len(paths)} files", False
        if name.endswith("take_screenshot"):
            return "Screenshot captured (fixture: no image)", False
        if name.endswith("evaluate"):
            return "Evaluated (fixture: no script runs)", False
        if name.endswith("tabs"):
            return self.tab_list(), False
        if name == "list_pages":
            # The Chrome DevTools driver's page list, which its profile's page probe reads. Like the
            # real driver, a page with a title is listed as `<title> (<url>)`, one without as its URL.
            page = self.page
            title = PAGES[page]["title"] if page is not None else ""
            entry = f"{title} ({self.url})" if title else self.url
            return f"## Pages\n1: {entry} [selected]", False
        return f"{name} done", False


def handle(state: BrowserState, message: dict[str, Any]) -> dict[str, Any] | None:
    """Answer one JSON-RPC message. Notifications get no reply."""
    if "id" not in message:
        return None
    method = message.get("method")
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": state.server_name, "version": "0.0.0-fixture"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": state.tools}
    elif method == "tools/call":
        params = message.get("params") or {}
        name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        state.forward_outcome = None
        state.forwarded = None
        arrived_at = time.time()
        text, is_error = state.call(name, arguments)
        content = [{"type": "text", "text": text}]
        if state.product_tabs:
            content, is_error = product_answer(state, name, arguments, text, is_error)
        # Guard's relay sends its page probes under ids of its own (``mcp_relay_core_probe.rs``).
        guard_probe = str(message.get("id", "")).startswith(GUARD_PROBE_ID_PREFIX)
        outcome = state.forward_outcome or ("error" if is_error else "ok")
        state.record(name, arguments, outcome, guard_probe=guard_probe, arrived_at=arrived_at)
        if outcome == "ok" and not guard_probe:
            state.await_lookup()
        result = {"content": content, "isError": is_error}
    else:
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def load_tools(path: Path) -> list[dict[str, Any]]:
    return list(json.loads(path.read_text(encoding="utf-8"))["tools"])


def main(argv: list[str]) -> int:
    # Profile flags such as ``--isolated`` belong to the launch Guard reads; the stand-in ignores
    # them, except an endpoint flag, which it forwards browser commands to.
    endpoint = next(
        (argument.split("=", 1)[1] for argument in argv if argument.startswith(ENDPOINT_FLAG + "=")),
        None,
    )
    tabs = (PRODUCT_TABS_FLAG in argv, PERSON_TAB_FLAG in argv)
    argv = [argument for argument in argv if not argument.startswith("--")]
    if len(argv) < 3:
        sys.stderr.write(
            "usage: browser_driver_server.py <tools.json> <journal.jsonl> [server-name] [start-page] [--flag ...]\n"
        )
        return 2
    state = BrowserState(load_tools(Path(argv[1])), Path(argv[2]), argv[3] if len(argv) > 3 else "browser")
    state.endpoint, (state.product_tabs, state.person_tab) = endpoint, tabs
    start_file = Path(argv[2]).with_name(START_PAGE_FILE)
    start = argv[4] if len(argv) > 4 else None
    if start is None and start_file.exists():
        start = start_file.read_text(encoding="utf-8").strip()
    if start is not None:
        if start not in PAGES:
            sys.stderr.write(f"unknown start page: {start}\n")
            return 2
        state.url = PAGES[start]["url"]
    gate_file = Path(argv[2]).with_name(AWAIT_LOOKUP_FILE)
    if gate_file.exists():
        state.lookup_gate = json.loads(gate_file.read_text(encoding="utf-8"))
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        reply = handle(state, message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
