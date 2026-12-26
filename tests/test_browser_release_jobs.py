"""The live session and the routine job of the browser release checks: what passes and what fails."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_lane_home as home
    import browser_live_session as live
    import browser_route_check
    import browser_routine_task as routine
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


# The live session.


def _live_run(step: str | None = None, **changes: object) -> dict[str, object]:
    ask = {"headline": "Codex wants to act", "class": "strict"}
    rows = []
    for name in live.STEPS:
        carded = name in live.CARDED
        row = {"step": name, "went": name != "after stop", "arrived": name != "after stop", "seconds": 1.0, "said": ""}
        row["refused"] = name == "after stop"
        rows.append({**row, "asks": [ask] if carded else [], "pictures": ["a.png", "b.png"] if carded else []})
        if name == step:
            rows[-1].update(changes)
    session = {"driver": "playwright", "tool": "codex", "steps": rows, "connect_seconds": 1, "first_action_seconds": 1}
    session["route"] = dict(browser_route_check.EXPECTED)
    return {"date": "2026-01-01", "sessions": [{**session, "signed_in_with_password": True}]}


def test_a_whole_live_session_passes() -> None:
    assert live.problems(_live_run()) == []


@pytest.mark.parametrize(
    ("step", "changes", "expected"),
    [
        ("after stop", {"went": True}, "a call after the stop still reached the site"),
        ("after stop", {"arrived": True}, "a call after the stop still reached the site"),
        ("after stop", {"refused": False}, "nothing shows that Guard refused the call after the stop"),
        ("download", {"went": False}, "download did not go through"),
        ("password", {"asks": [], "pictures": []}, "password raised no card"),
        ("site", {"early": True}, "reached the site before the card was answered"),
        ("first page", {"asks": [{}], "pictures": ["a", "b"]}, "raised a card under the shipped settings"),
        ("password", {"pictures": ["a.png"]}, "has a card with no picture"),
    ],
)
def test_a_broken_live_session_fails(step: str, changes: dict[str, object], expected: str) -> None:
    found = live.problems(_live_run(step, **changes))
    assert len(found) == 1
    assert expected in found[0]


def _routine_run(
    cards: int = 1, offered: bool = True, done: int = len(routine.TASK), target: int = 1, tool: str = "t"
) -> dict[str, object]:
    ask = {"class": "routine", "headline": "Codex wants to open a page", "site_offered": offered}
    steps = [{"step": f"step {number}", "went": True, "asks": []} for number in range(done)]
    for step in steps[:cards]:
        step["asks"] = [ask]
    task = {"settings": "shipped", "driver": "d", "tool": tool, "visit": "new site", "target": target, "steps": steps}
    return {"date": "2026-01-01", "tasks": [task]}


def test_a_routine_task_with_one_site_card_passes() -> None:
    assert routine.problems(_routine_run()) == []
    assert routine.problems(_routine_run(cards=0)) == []
    assert f"| {len(routine.TASK)} of {len(routine.TASK)} | 1 | 1 | step 0 |" in routine.markdown(_routine_run())


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"cards": 2}, "2 cards, and the target is 1"),
        ({"target": 0}, "1 cards, and the target is 0"),
        ({"offered": False}, "no card offered to allow the site"),
        ({"done": 3}, "3 of 20 steps went through"),
    ],
)
def test_a_routine_task_that_nags_or_stops_fails(changes: dict[str, int], expected: str) -> None:
    found = routine.problems(_routine_run(**changes))
    assert len(found) == 1
    assert expected in found[0]


@pytest.mark.parametrize("tool", home.TOOLS)
def test_every_tool_is_held_to_the_same_target(tool: str) -> None:
    document = _routine_run(cards=8, tool=tool)
    found = routine.problems(document)
    assert len(found) == 1
    assert found[0].startswith(f"{tool} with d, shipped, new site: 8 cards")
    assert "| 8 | 1 |" in routine.markdown(document)


def test_only_the_setting_that_always_asks_allows_a_card() -> None:
    targets = {(name, mode): routine.target_for(n, mode) for name, _, n in routine.VISITS for mode in routine.SETTINGS}
    assert {targets[name, "shipped"] for name, _, _ in routine.VISITS} == {0}
    assert targets["local page", "ask-first"] == 1
    assert targets["new site", "ask-first"] == 1
    assert targets["same site again", "ask-first"] == 0


def test_every_routine_step_has_a_page_to_act_on() -> None:
    assert len(routine.TASK) == 20
    for does, what in routine.TASK:
        if does == "open":
            assert what in routine._PAGES
        elif does != "read":
            assert any(what in body for _, body in routine._PAGES.values())


def test_a_live_report_counts_the_cards_of_the_task_only() -> None:
    session = _live_run()["sessions"][0]  # type: ignore[index]
    assert live.tally(session) == (1, 7, 8)
    # A card on a read between two steps is work the person did, so it counts too.
    asks = next(step["asks"] for step in session["steps"] if step["asks"])
    read = next(step for step in session["steps"] if step["step"] == "read the shop page")
    carded = [{**step, "asks": asks} if step is read else step for step in session["steps"]]
    assert live.tally({**session, "steps": carded}) == (2, 6, 8)
    assert "| playwright | codex | 1 | 1 | 1 | 7 of 8 |" in live.markdown(_live_run())
