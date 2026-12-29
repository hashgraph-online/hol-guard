"""Hook rows in state ``product-opened-site`` (SBP-T036): the page the agent opened itself.

Claude Code's two built-in browsers ask the person about a site before they open it, and end nearly
every result with their own list of tabs. Such a row first sends the hook calls of an earlier
``navigate`` in a session of its own, before and after it ran, and the measured call follows them.
The row says what the product answered, so a row can also describe a page that moved away, another
tab, or a page whose text imitates the list.

The public Playwright driver starts a browser of its own and names the page it ended on in its own
section of an answer. Such a row uses the driver that the fixture home declares, and sends the
driver's calls and answers instead. ``tabs`` then holds the one page the driver ended on.

``relay`` runs that driver behind Guard's own relay, as an installed Guard sets it up, with the relay
and the hook already paired. The hook then leaves an ordinary click to the relay, which sees the page.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_direct_route

PRODUCT_OPENED_SITE = "product-opened-site"
_FIELDS = {"state", "open", "tabs", "text", "mode", "elements", "relay", "background"}
_TAB = "7"
PLAYWRIGHT = "mcp__playwright__"
_BROWSERS = ("mcp__Claude_Browser__", "mcp__claude-in-chrome__", PLAYWRIGHT)


@dataclass(frozen=True)
class OpenedPage:
    """What the session did before the row's own call."""

    # The address the agent opened.
    open: str
    # The tabs the product listed after it, as (id, address). The opened page alone by default.
    tabs: tuple[tuple[str, str], ...]
    # The page's own text in that answer.
    text: str
    # The mode Claude Code ran in: in ``bypassPermissions`` the product asks the person nothing.
    mode: str
    # The elements a ``find`` call listed on the page afterwards, or nothing.
    elements: str
    # Whether the driver runs behind Guard's relay, already paired with this session.
    relay: bool
    # Whether the fast hook lane stays silent, as when it cannot answer in time.
    background: bool


def opened_page(entry: dict[str, object]) -> OpenedPage | None:
    """The row's ``browser_session``, or None for a row without one."""
    raw = entry.get("browser_session")
    if raw is None:
        return None
    assert isinstance(raw, dict) and set(raw) <= _FIELDS and raw.get("state") == PRODUCT_OPENED_SITE, entry["id"]
    assert str(entry["tool"]).startswith(_BROWSERS), entry["id"]
    relay = raw.get("relay", False)
    background = raw.get("background", False)
    assert isinstance(background, bool) and (relay or not background), entry["id"]
    assert isinstance(relay, bool) and (not relay or str(entry["tool"]).startswith(PLAYWRIGHT)), entry["id"]
    address = str(raw["open"])
    tabs = tuple((str(tab), str(page)) for tab, page in raw.get("tabs", [[_TAB, address]]))
    return OpenedPage(
        open=address,
        tabs=tabs,
        text=str(raw.get("text", "Opened the page.")),
        mode=str(raw.get("mode", "default")),
        elements=str(raw.get("elements", "")),
        relay=relay,
        background=background,
    )


@contextmanager
def relay_launch(page: OpenedPage | None, home: Path, guard_home: Path) -> Iterator[None]:
    """Declare the driver behind this runtime's relay while a ``relay`` row runs."""
    if page is None or not page.relay:
        yield
        return
    config = home / ".claude.json"
    plain = config.read_text(encoding="utf-8")
    declared = json.loads(plain)
    server = declared["mcpServers"]["playwright"]
    proxy = ["mcp-relay", "python3", "-m", "codex_plugin_scanner.cli", "guard", "claude-code-mcp-proxy"]
    proxy += ["--guard-home", str(guard_home), "--server-name", "playwright", "--config-path", str(config)]
    proxy += ["--command", server["command"], *(f"--arg={word}" for word in server["args"])]
    declared["mcpServers"]["playwright"] = {"command": os.environ["HOL_GUARD_NATIVE_BINARY"], "args": proxy}
    config.write_text(json.dumps(declared), encoding="utf-8")
    try:
        with pytest.MonkeyPatch.context() as patch:
            if page.background:
                # The fast lane has no answer, so the worker's own review decides every call.
                patch.setattr(native_hook_direct_route, "native_hook_direct", lambda **_: None)
            yield
    finally:
        config.write_text(plain, encoding="utf-8")


def _left_a_handoff(database: Path) -> bool:
    with closing(sqlite3.connect(database)) as connection:
        named = "select 1 from sqlite_master where type = 'table' and name = 'guard_relay_session_handoffs'"
        if connection.execute(named).fetchone() is None:
            return False
        left = "select 1 from guard_relay_session_handoffs where expires_unix > ?"
        return connection.execute(left, (int(time.time()),)).fetchone() is not None


def _pair_relay(database: Path) -> None:
    """Stand in for the relay's half of pairing: it takes the handoff the hook left for the first call.

    Only the hook writes a handoff, so a hook that stops leaving one fails the row here.
    """
    with closing(sqlite3.connect(database)) as connection, connection:
        now = int(time.time())
        handed = connection.execute(
            "select session_ref_digest, server_identity_hash from guard_relay_session_handoffs where expires_unix > ?",
            (now,),
        ).fetchall()
        assert len(handed) == 1, f"the hook left {len(handed)} handoffs for the relay, not one"
        connection.execute(
            "insert or replace into guard_relay_session_pairs "
            "(relay_session, session_ref_digest, server_identity_hash, expires_unix) values (?, ?, ?, ?)",
            ("relay-gate", *handed[0], now + 600),
        )


def _answer(page: OpenedPage, text: str) -> list[dict[str, str]]:
    listed = "\n".join(f'  • tabId {tab}: "Example" ("{address}")' for tab, address in page.tabs)
    block = f"Tab Context:\n- Executed on tabId: {_TAB}\n- Available tabs:\n{listed}"
    return [{"type": "text", "text": text}, {"type": "text", "text": block}]


def _driver_answer(page: OpenedPage) -> list[dict[str, str]]:
    ended_on = page.tabs[0][1]
    text = f"{page.text}\n### Page state\n- Page URL: {ended_on}\n- Page Title: Example"
    return [{"type": "text", "text": text}]


def open_first(
    page: OpenedPage,
    tool: str,
    payload: dict[str, object],
    session: str,
    send: Callable[[dict[str, object]], object],
    database: Path,
) -> dict[str, object]:
    """Send the row's earlier calls through ``send`` and return its own call in the same session."""
    server = tool.rsplit("__", 1)[0]
    own = {**payload, "session_id": session, "permission_mode": page.mode}
    driver = tool.startswith(PLAYWRIGHT)
    steps: list[tuple[str, dict[str, str], str]] = [("navigate", {"url": page.open, "tabId": _TAB}, page.text)]
    if driver:
        steps = [("browser_navigate", {"url": page.open}, page.text)]
    if page.elements:
        steps.append(("find", {"query": "controls", "tabId": _TAB}, page.elements))
    for name, arguments, text in steps:
        call = {**own, "tool_name": f"{server}__{name}", "tool_input": arguments, "tool_call_id": f"{session}-{name}"}
        send({**call, "hook_event_name": "PreToolUse"})
        if page.relay:
            if not _left_a_handoff(database):
                # A loaded machine can answer the opening without the native store in time. Like an
                # agent, open the page once more; a hook that never leaves a handoff still fails.
                send({**call, "hook_event_name": "PreToolUse"})
            _pair_relay(database)
        answer = _driver_answer(page) if driver else _answer(page, text)
        send({**call, "hook_event_name": "PostToolUse", "tool_response": answer})
    return own
