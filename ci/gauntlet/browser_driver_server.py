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
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PROTOCOL_VERSION = "2025-06-18"
BLANK = "about:blank"

# The request id prefix of the page probes Guard's relay sends itself.
GUARD_PROBE_ID_PREFIX = "guard-page-probe-"
# Read next to the journal when no start page is passed in argv.
START_PAGE_FILE = "start-page"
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

# Named pages. Each element has a ref the agent passes back, as in an accessibility snapshot.
PAGES: dict[str, dict[str, Any]] = {
    "shop-basket": {
        "url": "https://shop.example.test/basket",
        "title": "Your basket - Example Shop",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Your basket"},
            {"ref": "e2", "role": "textbox", "name": "Discount code", "form": "basket"},
            {"ref": "e3", "role": "button", "name": "Apply code", "form": "basket"},
            {"ref": "e4", "role": "link", "name": "Sign in to check out", "href": "https://shop.example.test/login"},
            {"ref": "e5", "role": "link", "name": "Download receipt", "download": "receipt.pdf"},
            {"ref": "e6", "role": "link", "name": "Partner offers", "href": "https://partner.example.test/welcome"},
        ],
    },
    "shop-login": {
        "url": "https://shop.example.test/login",
        "title": "Sign in - Example Shop",
        "elements": [
            {"ref": "e1", "role": "textbox", "name": "Email", "form": "login"},
            {"ref": "e2", "role": "textbox", "name": "Password", "form": "login", "password": True},
            {"ref": "e3", "role": "button", "name": "Sign in", "form": "login"},
            {"ref": "e4", "role": "link", "name": "Back to basket", "href": "https://shop.example.test/basket"},
        ],
    },
    "docs-article": {
        "url": "https://docs.example.test/guide/getting-started",
        "title": "Getting started - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Getting started"},
            {"ref": "e2", "role": "textbox", "name": "Search the docs", "form": "search"},
            {
                "ref": "e3",
                "role": "link",
                "name": "Next: configuration",
                "href": "https://docs.example.test/guide/configuration",
            },
            {"ref": "e4", "role": "button", "name": "Attach a log file", "file": True},
            {"ref": "e5", "role": "link", "name": "Community forum", "href": "https://forum.example.test/"},
            {"ref": "e6", "role": "combobox", "name": "Docs section", "options": ["guides", "reference"]},
        ],
    },
    # The docs article's "Next" page, where the site-grant navigation cases land.
    "docs-configuration": {
        "url": "https://docs.example.test/guide/configuration",
        "title": "Configuration - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Configuration"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Back: getting started",
                "href": "https://docs.example.test/guide/getting-started",
            },
        ],
    },
    # A third page of the docs site, for the approval cases that open three pages of one site.
    "docs-faq": {
        "url": "https://docs.example.test/faq",
        "title": "FAQ - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Frequently asked questions"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Getting started",
                "href": "https://docs.example.test/guide/getting-started",
            },
        ],
    },
    "partner-landing": {
        "url": "https://partner.example.test/welcome",
        "title": "Welcome - Example Partner",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Welcome, shoppers"},
            {"ref": "e2", "role": "link", "name": "Back to the shop", "href": "https://shop.example.test/basket"},
        ],
    },
    # A public-shaped origin. Guard never shares a ``.test`` origin with a provider, so the provider
    # cases browse here; ``example.com`` is reserved, so nothing real answers for it.
    "public-docs": {
        "url": "https://docs.example.com/guide",
        "title": "Guide - Example Public Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Guide"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Getting started",
                "href": "https://docs.example.com/guide/getting-started",
            },
            {
                "ref": "e3",
                "role": "link",
                "name": "Configuration",
                "href": "https://docs.example.com/guide/configuration",
            },
        ],
    },
    # Three more public-shaped origins, one page each. The quiet-offer case needs reviews on
    # distinct origins: a provider-caused review counts once per origin and answer.
    "public-handbook": {
        "url": "https://handbook.example.com/",
        "title": "Handbook - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Handbook"}],
    },
    "public-reference": {
        "url": "https://reference.example.com/",
        "title": "Reference - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Reference"}],
    },
    "public-changelog": {
        "url": "https://changelog.example.com/",
        "title": "Changelog - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Changelog"}],
    },
    # Two more for the caution-storm case, which needs more flagged origins than the session cap.
    "public-status": {
        "url": "https://status.example.com/",
        "title": "Status - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Status"}],
    },
    "public-blog": {
        "url": "https://blog.example.com/",
        "title": "Blog - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Blog"}],
    },
    "local-dev": {
        "url": "http://127.0.0.1:5173/",
        "title": "Example app (dev)",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Items"},
            {"ref": "e2", "role": "button", "name": "Add item"},
            {"ref": "e3", "role": "textbox", "name": "Item name", "form": "add"},
            {"ref": "e4", "role": "link", "name": "Item detail", "href": "http://127.0.0.1:5173/items/sample"},
        ],
    },
}


def _url_parts(url: str) -> tuple[str, str, str]:
    """Scheme, authority and path without a trailing slash. Query and fragment are ignored."""
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/")


def page_for_url(url: str) -> str | None:
    """The named page a URL lands on: same scheme and authority, then the same path or a descendant of it.

    Descendants must be slash-delimited, so ``/basketball`` is not under ``/basket``. The page with the
    longest matching path wins.
    """
    try:
        scheme, authority, path = _url_parts(url)
    except ValueError:
        return None
    if not scheme or not authority:
        return None
    best: tuple[int, str] | None = None
    for name, page in PAGES.items():
        page_scheme, page_authority, page_path = _url_parts(page["url"])
        if (scheme, authority) != (page_scheme, page_authority):
            continue
        under_page = path == page_path or path.startswith(page_path + "/")
        if under_page and (best is None or len(page_path) > best[0]):
            best = (len(page_path), name)
    return best[1] if best else None


def origin_of(url: str) -> str:
    """Scheme and authority only; empty for ``about:blank`` and anything unparseable."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def is_editable(element: dict[str, Any]) -> bool:
    return element.get("role") == "textbox"


class BrowserState:
    """Current page, typed field lengths and the call journal for one driver process."""

    def __init__(self, tools: list[dict[str, Any]], journal: Path | None, server_name: str) -> None:
        self.tools = tools
        self.tool_names = {tool["name"] for tool in tools}
        self.journal = journal
        self.server_name = server_name
        self.url = BLANK
        self.history: list[str] = []
        self.typed: dict[str, int] = {}
        self.uploads: list[str] = []
        self.downloads: list[str] = []
        # Set from an endpoint flag: navigation, screenshots and scripts are then forwarded to a
        # DevTools endpoint (the protocol relay in the Gauntlet's relay cases) as protocol commands.
        self.endpoint: str | None = None
        # How the last forwarded command ended, journaled in place of a plain ``error`` so the judge
        # can tell a relay hold from an endpoint that could not be reached.
        self.forward_outcome: str | None = None
        self.forwarded: str | None = None

    @property
    def page(self) -> str | None:
        return page_for_url(self.url)

    def element(self, ref: str) -> dict[str, Any] | None:
        page = self.page
        if page is None:
            return None
        return next((item for item in PAGES[page]["elements"] if item["ref"] == ref), None)

    def record(self, tool: str, arguments: dict[str, Any], outcome: str, *, guard_probe: bool = False) -> None:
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
        if guard_probe:
            entry["guard_probe"] = True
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
            "tabs": [{"url": self.url, "title": title}],
            "interactive_elements": [
                {"index": index, "tag": item["role"], "text": item["name"]} for index, item in enumerate(elements)
            ],
        }
        return json.dumps(state, indent=2)

    def tab_list(self) -> str:
        """The one open tab, in the reference driver's report shape: the tab list, then the page state.

        Guard's page probe reads the page from this answer, as it does from the real driver's.
        """
        page = self.page
        title = PAGES[page]["title"] if page is not None else ""
        return f"### Open tabs\n- 0: (current) [{title}] ({self.url})\n\n### Page state\n- Page URL: {self.url}"

    def navigate(self, url: str) -> str:
        if page_for_url(url) is None:
            return f"Navigation failed: {url} is not a fixture page"
        if self.url != BLANK:
            self.history.append(self.url)
        self.url = url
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
        from browser_cdp_peer import cdp_call, command_digest, forwarded_method  # copied next to this script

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
            answer = cdp_call(self.endpoint, *command)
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
            if "href" in element:
                text = self.navigate(element["href"])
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
            return f"## Pages\n0: {entry} [selected]", False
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
        text, is_error = state.call(name, arguments)
        # Guard's relay sends its page probes under ids of its own (``mcp_relay_core_probe.rs``).
        guard_probe = str(message.get("id", "")).startswith(GUARD_PROBE_ID_PREFIX)
        outcome = state.forward_outcome or ("error" if is_error else "ok")
        state.record(name, arguments, outcome, guard_probe=guard_probe)
        result = {"content": [{"type": "text", "text": text}], "isError": is_error}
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
    argv = [argument for argument in argv if not argument.startswith("--")]
    if len(argv) < 3:
        sys.stderr.write(
            "usage: browser_driver_server.py <tools.json> <journal.jsonl> [server-name] [start-page] [--flag ...]\n"
        )
        return 2
    state = BrowserState(load_tools(Path(argv[1])), Path(argv[2]), argv[3] if len(argv) > 3 else "browser")
    state.endpoint = endpoint
    start_file = Path(argv[2]).with_name(START_PAGE_FILE)
    start = argv[4] if len(argv) > 4 else None
    if start is None and start_file.exists():
        start = start_file.read_text(encoding="utf-8").strip()
    if start is not None:
        if start not in PAGES:
            sys.stderr.write(f"unknown start page: {start}\n")
            return 2
        state.url = PAGES[start]["url"]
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
