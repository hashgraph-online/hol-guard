"""The live session's check of what Guard says about a browser route."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_route_check as check
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


class _Home:
    tool = "codex"

    def __init__(self, protection: object) -> None:
        self.protection = protection

    def guard(self, *arguments: str) -> str:
        assert arguments == ("status", "--json")
        return json.dumps({"browser_protection": self.protection})


def _route(state: str, harness: str = "codex", driver: str = "browser.playwright-mcp") -> dict[str, str]:
    return {"harness": harness, "driver": driver, "state": state}


@pytest.mark.parametrize(
    ("protection", "expected"),
    [
        ({"routes": [_route("ready")]}, "ready"),
        ({"routes": [_route("protected", harness="cursor")]}, "not set up"),
        ({"routes": [_route("protected", driver="browser.chrome-devtools-mcp")]}, "not set up"),
        ({"routes": []}, "not set up"),
        (None, "no status"),
    ],
)
def test_the_state_is_the_one_of_this_tool_and_driver(protection: object, expected: str) -> None:
    assert check.state(_Home(protection), "playwright") == expected


def test_a_route_that_goes_from_not_set_up_to_protected_passes() -> None:
    assert check.problems(dict(check.EXPECTED)) == []


@pytest.mark.parametrize(
    ("when", "said"),
    [("before connect", "protected"), ("after connect", "protected"), ("after the first page", "ready")],
)
def test_a_status_that_promises_too_much_or_too_little_fails(when: str, said: str) -> None:
    found = check.problems({**check.EXPECTED, when: said})
    assert len(found) == 1
    assert when in found[0]


def test_a_session_without_a_status_fails() -> None:
    assert check.problems(None) == ["the browser status was not read"]
