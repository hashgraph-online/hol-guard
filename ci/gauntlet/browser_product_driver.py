"""How the stand-in answers as one of Claude Code's built-in browsers. Standard library only.

The product ends nearly every result with its own list of tabs, in a content item of its own after
the page's text. Guard reads which page a tab shows from that item and from nothing else. The
stand-in does the same when it is launched with ``PRODUCT_TABS_FLAG``, so a case can start from the
gate state ``product-opened-site``: the agent opened the page itself and the product listed it.

Tab ``AGENT_TAB`` is the agent's. Tab ``PERSON_TAB`` was open before the agent arrived.
"""

from __future__ import annotations

from typing import Any

try:
    from .browser_driver_pages import PAGES, click_target, page_for_url
except ImportError:  # run from the fixture directory
    from browser_driver_pages import PAGES, click_target, page_for_url  # copied next to this script

PRODUCT_TABS_FLAG = "--product-tabs"
PRODUCT_DRIVERS = frozenset({"claude_browser", "claude-in-chrome"})
AGENT_TAB = "1"
PERSON_TAB = "2"
PERSON_PAGE = "shop-basket"
_BATCH = "browser_batch"


def _ref(element: dict[str, Any]) -> str:
    return "ref_" + str(element["ref"]).removeprefix("e")


def _shown(state: Any, arguments: dict[str, Any]) -> str | None:
    """The page name behind the tab a call names, or the agent's tab when it names none."""
    return PERSON_PAGE if str(arguments.get("tabId", AGENT_TAB)) == PERSON_TAB else page_for_url(state.url)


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
    return f"Clicked {element['name']}", False


def _run(state: Any, name: str, arguments: dict[str, Any], text: str, is_error: bool) -> tuple[str, bool]:
    """One tool's text. ``text`` is what the plain stand-in answered, kept for the other tools."""
    page = _shown(state, arguments)
    if name == "computer":
        return _computer(state, page, arguments)
    if name in {"find", "read_page"}:
        return _listed(page), False
    if name == "get_page_text":
        return _page_text(page), False
    return text, is_error


def _tabs(state: Any) -> str:
    listed = []
    for tab, url in ((AGENT_TAB, state.url), (PERSON_TAB, PAGES[PERSON_PAGE]["url"])):
        page = page_for_url(url)
        listed.append(f'  • tabId {tab}: "{PAGES[page]["title"] if page else ""}" ("{url}")')
    return "\n".join(["Tab Context:", f"- Executed on tabId: {AGENT_TAB}", "- Available tabs:", *listed])


def product_answer(
    state: Any, name: str, arguments: dict[str, Any], text: str, is_error: bool
) -> tuple[list[dict[str, str]], bool]:
    """The content items of one answer, with the product's own tab list last."""
    texts = []
    if name == _BATCH:
        for part in arguments.get("actions") or []:
            tool = str(part.get("name") or "") if isinstance(part, dict) else ""
            given = part.get("input") if isinstance(part, dict) else None
            given = given if isinstance(given, dict) else {}
            done, failed = _run(state, tool, given, *state.call(tool, given))
            texts.append(done)
            is_error = is_error or failed
            if failed:
                break
    else:
        done, is_error = _run(state, name, arguments, text, is_error)
        texts.append(done)
    content = [{"type": "text", "text": item} for item in texts]
    # The product reports an error as plain text, with no list.
    return (content if is_error else [*content, {"type": "text", "text": _tabs(state)}]), is_error
