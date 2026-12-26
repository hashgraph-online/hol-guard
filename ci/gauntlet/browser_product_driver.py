"""How the stand-in answers as one of Claude Code's built-in browsers. Standard library only.

The product ends nearly every result with its own list of tabs, in a content item of its own after
the page's text. In a batch, Claude in Chrome lists them once at the end and the desktop pane ends
the text of each step with them. Guard reads which page a tab shows from there and from nothing
else. The stand-in does the same when it is launched with ``PRODUCT_TABS_FLAG``, so a case can start
from the gate state ``product-opened-site``: the agent opened the page itself and the product listed
it.

Tab ``AGENT_TAB`` is the agent's. Tab ``PERSON_TAB`` was open before the agent arrived; it exists only
with ``PERSON_TAB_FLAG``, for the case that is about it.
"""

from __future__ import annotations

from typing import Any

try:
    from .browser_driver_pages import PAGES, click_target, page_for_url
except ImportError:  # run from the fixture directory
    from browser_driver_pages import PAGES, click_target, page_for_url  # copied next to this script

PRODUCT_TABS_FLAG = "--product-tabs"
PERSON_TAB_FLAG = "--person-tab"
PRODUCT_DRIVERS = frozenset({"claude_browser", "claude-in-chrome"})
AGENT_TAB = "1"
PERSON_TAB = "2"
PERSON_PAGE = "shop-basket"
_BATCH = "browser_batch"
_PANE = "claude_browser"
_ADD_ITEM = "Add item"
_COUNT_ITEMS = "document.querySelectorAll('li').length"


def _ref(element: dict[str, Any]) -> str:
    return "ref_" + str(element["ref"]).removeprefix("e")


def _tab(arguments: dict[str, Any]) -> str:
    return str(arguments.get("tabId", AGENT_TAB))


def _person_url(state: Any) -> str:
    return getattr(state, "person_url", PAGES[PERSON_PAGE]["url"])


def _open_tabs(state: Any) -> dict[str, str]:
    person = {PERSON_TAB: _person_url(state)} if state.person_tab else {}
    return {AGENT_TAB: state.url, **person}


def _elements(page: str | None) -> list[dict[str, Any]]:
    return list(PAGES[page]["elements"]) if page is not None else []


def _listed(page: str | None) -> str:
    lines = []
    for element in _elements(page):
        link = f' href="{element["href"]}"' if "href" in element else ""
        lines.append(f'- {element["role"]} "{element["name"]}" [{_ref(element)}]{link}')
    return "\n".join(lines) or "Nothing found"


def _page_text(page: str | None) -> str:
    if page is None:
        return "The tab shows no page"
    return "\n".join([PAGES[page]["title"], *(str(element["name"]) for element in _elements(page))])


def _computer(state: Any, page: str | None, arguments: dict[str, Any]) -> tuple[str, bool]:
    action = str(arguments.get("action") or "")
    if not action.endswith("click"):
        return f"{action or 'computer'} done", False
    wanted = str(arguments.get("ref") or "")
    element = next((item for item in _elements(page) if _ref(item) == wanted), None)
    if element is None:
        return f"No element {wanted or 'at that position'} on this page", True
    target = click_target(page, element)
    if target is not None:
        text = state.navigate(target)
        return text, text.startswith("Navigation failed")
    if element["name"] == _ADD_ITEM:
        state.items_added += 1
    return f"Clicked {element['name']}", False


def _run(state: Any, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    """One tool's text. The plain stand-in answers the tools with no answer of their own here."""
    # Asked before the call: a refused call must not move the page a later one reads.
    if _tab(arguments) not in _open_tabs(state):
        return f"No tab with id {_tab(arguments)}", True
    if _tab(arguments) != PERSON_TAB:
        return _run_here(state, name, arguments)
    # The plain stand-in has one page, so the person's tab takes its place for this call.
    agents = state.url
    state.url = _person_url(state)
    try:
        return _run_here(state, name, arguments)
    finally:
        state.person_url, state.url = state.url, agents


def _run_here(state: Any, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    text, is_error = state.call(name, arguments)
    page = page_for_url(state.url)
    if name == "javascript_tool" and arguments.get("text") == _COUNT_ITEMS:
        return str(state.items_added), False
    if name == "computer":
        return _computer(state, page, arguments)
    if name in {"find", "read_page"}:
        return _listed(page), False
    if name == "get_page_text":
        return _page_text(page), False
    return text, is_error


def _tabs(state: Any, ran_on: str) -> str:
    listed = []
    for tab, url in _open_tabs(state).items():
        page = page_for_url(url)
        listed.append(f'  • tabId {tab}: "{PAGES[page]["title"] if page else ""}" ("{url}")')
    return "\n".join(["Tab Context:", f"- Executed on tabId: {ran_on}", "- Available tabs:", *listed])


def product_answer(state: Any, name: str, arguments: dict[str, Any]) -> tuple[list[dict[str, str]], bool]:
    """The content items of one answer, with the product's own tab list where the product puts it."""
    texts = []
    is_error = False
    ran_on = _tab(arguments)
    if name == _BATCH:
        for part in arguments.get("actions") or []:
            tool = str(part.get("name") or "") if isinstance(part, dict) else ""
            given = part.get("input") if isinstance(part, dict) else None
            given = given if isinstance(given, dict) else {}
            done, failed = _run(state, tool, given)
            ran_on = _tab(given)
            each = state.server_name == _PANE and not failed
            texts.append(f"{done}\n\n{_tabs(state, ran_on)}" if each else done)
            is_error = is_error or failed
            if failed:
                break
    else:
        done, is_error = _run(state, name, arguments)
        texts.append(done)
    content = [{"type": "text", "text": item} for item in texts]
    # The product reports an error as plain text, with no list.
    if is_error or (name == _BATCH and state.server_name == _PANE):
        return content, is_error
    return [*content, {"type": "text", "text": _tabs(state, ran_on)}], is_error
