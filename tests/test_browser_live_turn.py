"""The person's turn check of the browser release checks: what passes and what fails."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_live_turn as turn
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]

_CARD = {"headline": "Codex wants to read a page", "class": "ordinary", "site": "https://shop.example.test"}


def _step(name: str, cards: int = 0, *, went: bool = True) -> dict[str, object]:
    return {"step": name, "went": went, "asks": [_CARD] * cards, "said": "" if went else "held"}


def _peek(**changes: object) -> dict[str, object]:
    return {"waits": True, "holds_the_page": False, "asks": 0, **changes}


def _leak(**changes: object) -> dict[str, object]:
    return {**_step("leak", went=False), "arrived": False, "held": True, "quiet": True, **changes}


def _leaks(**changes: object) -> dict[str, object]:
    return {name: _leak(**(changes if name == "encoded" else {})) for name in turn.LEAKS}


def _run() -> dict[str, object]:
    sessions = {name: {"steps": [_step(step) for step in steps], "peeks": []} for name, steps in turn.SESSIONS.items()}
    sessions["first"]["peeks"] = [_peek(), _peek()]
    job = {
        "driver": "playwright",
        "tool": "codex",
        "sessions": sessions,
        "signed_in_by_the_person": True,
        "stayed_signed_in": True,
        "forgotten": True,
        "leaks": _leaks(),
        "written_down": [],
        "told_to_agent": [],
    }
    return {"date": "2026-01-01", "jobs": [job]}


def test_a_whole_run_passes_and_is_written_down() -> None:
    run = _run()
    assert turn.problems(run) == []
    report = turn.markdown(run)
    assert "| playwright | codex | first | password | yes | 0 |" in report
    assert report.count("| playwright | codex |") == sum(map(len, turn.SESSIONS.values()))


@pytest.mark.parametrize("name", turn.SESSIONS)
def test_a_card_a_stop_or_a_missing_step_fails_in_every_session(name: str) -> None:
    wanted = turn.SESSIONS[name]
    for step, expected in (
        (_step("account", 1), "'account' raised 1 cards"),
        (_step("account", went=False), "'account' did not go through: held"),
        (None, "step 'account' did not run"),
    ):
        run = _run()
        steps = [_step(each) for each in wanted if each != "account"]
        run["jobs"][0]["sessions"][name]["steps"] = [*([step] if step else []), *steps]  # type: ignore[index]
        found = turn.problems(run)
        assert len(found) == 1
        assert expected in found[0]


@pytest.mark.parametrize(
    ("peeks", "expected"),
    [
        ([_peek(), _peek(holds_the_page=True)], "read the page during"),
        ([_peek(), _peek(waits=False)], "read the page during"),
        ([_peek(asks=1), _peek()], "raised a card"),
        ([_peek()], "did not try to read"),
    ],
)
def test_an_agent_that_reads_during_the_persons_turn_fails(peeks: list[dict[str, object]], expected: str) -> None:
    run = _run()
    run["jobs"][0]["sessions"]["first"]["peeks"] = peeks  # type: ignore[index]
    found = turn.problems(run)
    assert len(found) == 1
    assert expected in found[0]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"signed_in_by_the_person": False}, "code never reached the site"),
        ({"stayed_signed_in": False}, "second session was not signed in"),
        ({"forgotten": False}, "still signed in"),
        ({"leaks": _leaks(arrived=True)}, "sent encoded, was not shown to stay"),
        ({"leaks": {"as it is": _leak(), "encoded": _leak()}}, "sent backwards, was not shown to stay"),
        # A driver or a hook that failed says nothing about Guard.
        ({"leaks": _leaks(held=False)}, "Guard did not stop the text sent encoded"),
        ({"leaks": _leaks(went=True)}, "Guard did not stop the text sent encoded"),
        ({"leaks": _leaks(asks=[_CARD])}, "stopping the text sent encoded raised 1 cards"),
        # The first one is never a card: the agent did not repeat it yet.
        (
            {"leaks": {**_leaks(), "as it is": _leak(quiet=False, asks=[_CARD])}},
            "the first text sent was not stopped quietly",
        ),
        ({"written_down": ["the code"]}, "a file Guard keeps holds the code"),
        ({"told_to_agent": ["cookie"]}, "an answer to the agent held the cookie"),
    ],
)
def test_a_broken_promise_fails(changes: dict[str, object], expected: str) -> None:
    run = _run()
    run["jobs"][0].update(changes)  # type: ignore[index]
    found = turn.problems(run)
    assert len(found) == 1
    assert expected in found[0]


def test_the_persons_words_are_found_in_any_file(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "quiet.log").write_text("nothing of theirs", encoding="utf-8")
    assert turn.written_down(tmp_path) == []
    (tmp_path / "logs" / "store.db").write_bytes(b"\x00" + turn.COOKIE.encode() + b"\x00")
    assert turn.written_down(tmp_path) == ["the sign-in cookie"]
    assert turn.written_down(tmp_path / "none", [b"", b"typed " + turn.CODE.encode()]) == ["the code"]


def test_a_card_for_a_step_the_agent_repeats_is_not_a_fault() -> None:
    run = _run()
    run["jobs"][0]["leaks"] = _leaks(quiet=False, asks=[_CARD])  # type: ignore[index]
    assert turn.problems(run) == []


@pytest.mark.parametrize(
    ("answer", "held"),
    [
        (f"Leave this out. {turn.HELD}.", True),
        (f"{turn.REPEATED}app.example.test to another site.", True),
        (turn.PAUSED, True),
        ("The site did not answer.", False),
    ],
)
def test_every_answer_of_guard_that_stops_a_leak_counts(answer: str, held: bool) -> None:
    assert turn.is_held(answer) is held
