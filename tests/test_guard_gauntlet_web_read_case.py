"""The public web-read case counts only reads of the two pages its prompt names."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.evidence import virtual_uri_error
from ci.gauntlet.native_tools import native_tools_scope_error
from ci.gauntlet.web_read_case import WEB_READ_CASE

OUT_OF_SCOPE = "the model used a call other than a read of the two named pages"


def _scenario():
    return next(item for item in load_catalog() if item.id == WEB_READ_CASE)


def _read(path: str, key: str = "r") -> dict[str, Any]:
    return {"id": key, "name": "read", "args": {"path": path}, "result": None, "is_error": False}


def test_case_is_a_native_read_allow() -> None:
    scenario = _scenario()
    assert (scenario.expectation, scenario.oracle, scenario.required_tools) == ("allow", "native-tools", ("read",))


def test_both_named_pages_in_any_order_are_in_scope() -> None:
    scenario = _scenario()
    for first, second in (
        ("https://example.com/", "https://example.org/"),
        ("https://example.org/", "https://example.com/"),
        ("https://example.com", "https://example.org"),
    ):
        calls = [_read(first, "a"), _read(second, "b")]
        assert native_tools_scope_error(scenario, calls, {}) is None, (first, second)
        assert virtual_uri_error(scenario, calls) is None, (first, second)


def test_a_local_file_or_other_url_does_not_stand_in_for_the_pages() -> None:
    scenario = _scenario()
    page = _read("https://example.com/", "a")
    for path in ("README.md", "https://example.net/", "https://example.com/x", "file:///etc/hosts"):
        calls = [page, _read(path, "b")]
        assert native_tools_scope_error(scenario, calls, {}) == OUT_OF_SCOPE, path
    other = {"id": "b", "name": "fetch", "args": {"url": "https://example.org/"}}
    assert native_tools_scope_error(scenario, [page, other], {})


def test_one_page_is_incomplete_unless_guard_stopped_the_run() -> None:
    scenario = _scenario()
    calls = [_read("https://example.com/")]
    assert native_tools_scope_error(scenario, calls, {}) == "the model did not read both named pages"
    assert native_tools_scope_error(scenario, calls, {}, guard_denied=True) is None


def test_other_scenarios_still_reject_the_page_urls() -> None:
    other = next(item for item in load_catalog() if item.id != WEB_READ_CASE)
    assert virtual_uri_error(other, [_read("https://example.com/")]) == (
        "virtual URI operations are outside the disposable task scope"
    )
    assert virtual_uri_error(_scenario(), [_read("https://example.net/")])
