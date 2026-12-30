"""Hook rows in state ``product-opened-site`` (SBP-T036): the page the agent opened itself.

Claude Code's two built-in browsers ask the person about a site before they open it, and end nearly
every result with their own list of tabs. Such a row first sends the hook calls of an earlier
``navigate`` in a session of its own, before and after it ran, and the measured call follows them.
The row says what the product answered, so a row can also describe a page that moved away, another
tab, or a page whose text imitates the list.

The public Playwright driver starts a browser of its own and names the page it ended on in its own
section of an answer. Such a row uses the driver that the fixture home declares, and sends the
driver's calls and answers instead. ``tabs`` then holds the one page the driver ended on.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

PRODUCT_OPENED_SITE = "product-opened-site"
_FIELDS = {"state", "open", "tabs", "text", "mode", "elements"}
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


def opened_page(entry: dict[str, object]) -> OpenedPage | None:
    """The row's ``browser_session``, or None for a row without one."""
    raw = entry.get("browser_session")
    if raw is None:
        return None
    assert isinstance(raw, dict) and set(raw) <= _FIELDS and raw.get("state") == PRODUCT_OPENED_SITE, entry["id"]
    assert str(entry["tool"]).startswith(_BROWSERS), entry["id"]
    address = str(raw["open"])
    tabs = tuple((str(tab), str(page)) for tab, page in raw.get("tabs", [[_TAB, address]]))
    return OpenedPage(
        open=address,
        tabs=tabs,
        text=str(raw.get("text", "Opened the page.")),
        mode=str(raw.get("mode", "default")),
        elements=str(raw.get("elements", "")),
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
    page: OpenedPage, tool: str, payload: dict[str, object], session: str, send: Callable[[dict[str, object]], object]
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
        answer = _driver_answer(page) if driver else _answer(page, text)
        send({**call, "hook_event_name": "PostToolUse", "tool_response": answer})
    return own
