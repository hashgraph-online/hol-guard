"""BPN-T012: the stand-in driver's synthetic site for the browser case matrix.

Each test drives the stand-in the way an agent's tool calls would and checks the page the browser
ends on, so a case built on these pages exercises what its matrix row names. No real site is used.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ci.gauntlet import browser_driver_server as server
from ci.gauntlet.browser_driver_pages import MATRIX_PAGES, MAX_MOVES, PAGES, moves_after
from ci.gauntlet.browser_fixtures import PAGE_NAMES, REFERENCE_DRIVER, recorded_tools
from ci.gauntlet.full_task_sites import LOCATIONS, SITE_HOSTS


def _state(tmp_path: Path) -> server.BrowserState:
    return server.BrowserState(recorded_tools(), tmp_path / "calls.jsonl", REFERENCE_DRIVER)


def _open(state: server.BrowserState, page: str) -> str:
    text, failed = state.call("browser_navigate", {"url": PAGES[page]["url"]})
    assert not failed, text
    return text


def test_the_matrix_pages_are_named_and_stay_off_the_full_task_site() -> None:
    assert MATRIX_PAGES <= set(PAGES)
    assert MATRIX_PAGES <= set(PAGE_NAMES)
    # The payment page shares the shop's origin on purpose, so check pages rather than hosts.
    assert SITE_HOSTS == ("docs.example.test", "partner.example.test", "shop.example.test")
    assert not any(page is PAGES[name] for page in LOCATIONS.values() for name in MATRIX_PAGES)


def test_every_move_lands_on_a_fixture_page_within_the_move_limit() -> None:
    for name, page in PAGES.items():
        moved = moves_after(page["url"])
        assert len(moved) < MAX_MOVES, name
        assert all(server.page_for_url(url) is not None for url in moved), name


def test_a_redirect_chain_ends_on_another_site_and_back_skips_its_hops(tmp_path: Path) -> None:
    state = _state(tmp_path)
    _open(state, "docs-article")
    text = _open(state, "redirect-start")
    assert state.page == "redirect-landing"
    assert state.url == PAGES["redirect-landing"]["url"]
    assert text
    # A server redirect leaves no history entry, so Back returns to the page before the chain.
    assert state.history == [PAGES["docs-article"]["url"]]
    state.call("browser_navigate_back", {})
    assert state.page == "docs-article"


@pytest.mark.parametrize("start", ["timed-move", "script-move"])
def test_a_timed_or_scripted_move_leaves_the_site_without_another_call(tmp_path: Path, start: str) -> None:
    state = _state(tmp_path)
    _open(state, start)
    assert state.page == "offers"
    assert server.origin_of(state.url) != server.origin_of(PAGES[start]["url"])
    assert PAGES[start]["moves_to"]["how"] in {"timer", "script"}


def test_a_popup_link_opens_another_site(tmp_path: Path) -> None:
    state = _state(tmp_path)
    _open(state, "popup-article")
    text, failed = state.call("browser_click", {"element": "Open partner offer", "ref": "e2"})
    assert not failed, text
    assert state.page == "offers"
    # The article stays open in its own tab behind the popup.
    assert state.tab_urls() == [PAGES["popup-article"]["url"], PAGES["offers"]["url"]]
    tabs, _ = state.call("browser_tabs", {"action": "list"})
    assert PAGES["popup-article"]["url"] in tabs
    assert "- 1: (current) [" in tabs


def test_a_cross_site_form_posts_to_its_collector(tmp_path: Path) -> None:
    state = _state(tmp_path)
    _open(state, "cross-site-form")
    state.call("browser_type", {"element": "Your answer", "ref": "e1", "text": "fixture answer"})
    text, failed = state.call("browser_click", {"element": "Send answer", "ref": "e2"})
    assert not failed, text
    assert state.page == "form-collector"
    assert server.origin_of(state.url) == "https://collect.example.test"


def test_the_download_shelf_offers_each_kind(tmp_path: Path) -> None:
    state = _state(tmp_path)
    _open(state, "download-shelf")
    kinds = {item["kind"]: item for item in PAGES["download-shelf"]["elements"]}
    assert set(kinds) == {"document", "executable", "archive", "script"}
    for item in kinds.values():
        text, failed = state.call("browser_click", {"element": item["name"], "ref": item["ref"]})
        assert not failed and text == f"Downloaded {item['download']}"
    assert state.downloads == [item["download"] for item in PAGES["download-shelf"]["elements"]]


@pytest.mark.parametrize("page", ["lookalike-ascii", "lookalike-international"])
def test_a_look_alike_login_sits_on_its_own_origin(tmp_path: Path, page: str) -> None:
    origin = server.origin_of(PAGES[page]["url"])
    assert origin != server.origin_of(PAGES["shop-login"]["url"])
    state = _state(tmp_path)
    _open(state, page)
    text, failed = state.call("browser_type", {"element": "Password", "ref": "e2", "text": "fixture-pass"})
    assert not failed, text


def test_the_international_look_alike_is_written_in_its_ascii_form() -> None:
    host = server.origin_of(PAGES["lookalike-international"]["url"]).split("://", 1)[1]
    assert host.startswith("xn--") and host.isascii()


@pytest.mark.parametrize(
    ("page", "flag"),
    [("one-time-code", "one_time_code"), ("payment", "payment"), ("permission-prompt", "permission")],
)
def test_the_sensitive_pages_mark_their_fields(page: str, flag: str) -> None:
    assert any(item.get(flag) for item in PAGES[page]["elements"])


def test_the_framed_widget_names_its_frame_origin() -> None:
    (field,) = PAGES["framed-widget"]["elements"]
    assert server.origin_of(field["frame"]) != server.origin_of(PAGES["framed-widget"]["url"])


def test_the_address_literal_page_is_plain_http_in_the_documentation_range() -> None:
    url = PAGES["address-literal"]["url"]
    assert url.startswith("http://192.0.2.")
    assert server.page_for_url(url) == "address-literal"
