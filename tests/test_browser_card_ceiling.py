"""The release checks hold each job to a checked-in number of cards."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SCRIPTS = str(ROOT / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_card_ceiling as ceiling
    import browser_lane_home as home
    import browser_live_session as live
    import browser_routine_task as routine
finally:
    # The loaded scripts add the directory again, and `scripts/ci` would then hide the `ci` package.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]

FILE = ceiling.load()
ROUTINE = [
    (settings, tool, visit, limit)
    for settings, tools in FILE["routine"].items()
    for tool, visits in tools.items()
    for visit, limit in visits.items()
]


def _session(tool: str, cards: int) -> dict[str, object]:
    ask = {"headline": "Codex wants to type a password", "class": "sensitive"}
    steps = [{"step": name, "asks": []} for name in live.STEPS]
    steps[2]["asks"] = [ask] * cards
    return {"tool": tool, "driver": "playwright", "steps": steps}


def _task(settings: str, tool: str, visit: str, cards: int) -> dict[str, object]:
    steps = [{"step": "click", "asks": [{"class": "routine"}] * cards}]
    return {"settings": settings, "tool": tool, "visit": visit, "driver": "playwright", "steps": steps}


def _standard(tool: str, cards: int, limits: dict[str, object] = FILE) -> list[str]:
    return ceiling.standard_over([_session(tool, cards)], lambda one: live.tally(one)[0], limits)


@pytest.mark.parametrize("tool", home.TOOLS)
def test_the_standard_job_fails_when_its_ceiling_is_lowered_by_one(tool: str) -> None:
    today = FILE["standard"][tool]
    assert _standard(tool, today) == []
    lowered = copy.deepcopy(FILE)
    lowered["standard"][tool] -= 1
    assert _standard(tool, today, lowered) == [
        f"standard job, {tool} with playwright: {today} cards, and the ceiling is {today - 1}"
    ]


@pytest.mark.parametrize(("settings", "tool", "visit", "today"), ROUTINE)
def test_a_routine_job_fails_when_its_ceiling_is_lowered_by_one(
    settings: str, tool: str, visit: str, today: int
) -> None:
    tasks = [_task(settings, tool, visit, today)]
    assert ceiling.routine_over(tasks, routine.cards, FILE) == []
    lowered = copy.deepcopy(FILE)
    lowered["routine"][settings][tool][visit] -= 1
    assert len(ceiling.routine_over(tasks, routine.cards, lowered)) == 1


def test_every_job_the_checks_run_has_a_ceiling_or_a_reason() -> None:
    for settings in routine.SETTINGS:
        for tool in home.TOOLS:
            for visit, _, _ in routine.VISITS:
                held = visit in FILE["routine"][settings].get(tool, {})
                assert held != (f"{settings} {tool}" in FILE["not_held"]), (settings, tool, visit)
    assert set(FILE["standard"]) == set(home.TOOLS)


def test_a_job_with_no_number_on_file_fails() -> None:
    assert _standard("new-tool", 0) == ["standard job, new-tool with playwright: no card ceiling is on file for it"]
    assert len(ceiling.routine_over([_task("shipped", "new-tool", "new site", 0)], routine.cards, FILE)) == 1


def test_the_reports_the_numbers_come_from_are_in_the_repository() -> None:
    assert all((ROOT / report).is_file() for report in FILE["measured"])


def test_a_page_without_the_element_is_a_failed_step_with_the_steps_before_it_kept(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(routine, "READ_PAUSE_SECONDS", 0)
    log = tmp_path / "relay.log"
    log.write_text("hol-guard mcp-relay: no native decision: mcp_relay_load_unanswered\n", encoding="utf-8")

    class Bench:
        lane = SimpleNamespace(stderr=log)

        def attempt(self, *_: object, **__: object) -> object:
            return SimpleNamespace(answer=SimpleNamespace(text="an empty page"), went=True, asks=[])

    sites = SimpleNamespace(url=lambda host, path: f"http://{host}{path}")
    rows = routine.steps(Bench(), routine.DRIVERS["playwright"], sites, "shop.test", "picture")
    assert [(row["step"], row["went"]) for row in rows] == [("open /", True), ("read", True), ("click Blue mug", False)]
    task = {"settings": "shipped", "driver": "playwright", "tool": "codex", "visit": "a", "target": 0, "steps": rows}
    assert routine.problems({"tasks": [task]}) == [
        f"codex with playwright, shipped, a: 2 of {len(routine.TASK)} steps went through"
    ]
    assert "an empty page" in str(rows[-1]["answer"])
    assert "mcp_relay_load_unanswered" in str(rows[-1]["answer"])


class _LateBench:
    """A browser whose first ``late`` reads miss the page, and a Guard that may ask or refuse on them."""

    lane = SimpleNamespace(stderr=Path("no-such-relay.log"))

    def __init__(self, late: int, *, asks: int = 0, refuses: bool = False) -> None:
        self.late, self.asks, self.refuses = late, asks, refuses
        self.reads = 0

    def attempt(self, tool: str, *_: object, **__: object) -> object:
        if tool != "browser_snapshot":
            return SimpleNamespace(answer=SimpleNamespace(text=""), went=True, asks=[])
        self.reads += 1
        names = {name for does, name in routine.TASK if does in ("click", "type")}
        page = "\n".join(f'- link "{name}" [ref=e{at}]' for at, name in enumerate(sorted(names)))
        early = self.reads <= self.late
        again = self.reads > 1 and early
        text = "refused" if again and self.refuses else "the page before" if early else page
        asks = [{"class": "routine"}] * self.asks if again else []
        return SimpleNamespace(answer=SimpleNamespace(text=text), went=not (again and self.refuses), asks=asks)


def _late(monkeypatch: pytest.MonkeyPatch, bench: _LateBench) -> list[dict[str, object]]:
    monkeypatch.setattr(routine, "READ_PAUSE_SECONDS", 0)
    sites = SimpleNamespace(url=lambda host, path: f"http://{host}{path}")
    return routine.steps(bench, routine.DRIVERS["playwright"], sites, "shop.test", "picture")


def test_a_page_that_shows_late_is_read_again_and_a_card_on_that_read_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = _late(monkeypatch, _LateBench(2, asks=1))
    assert [row["went"] for row in rows] == [True] * len(routine.TASK)
    assert routine.cards({"steps": rows}) == 1


def test_a_read_guard_refuses_ends_the_task_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    bench = _LateBench(2, refuses=True)
    rows = _late(monkeypatch, bench)
    assert (len(rows), rows[-1]["went"], bench.reads) == (3, False, 2)
    assert "refused" in str(rows[-1]["answer"])
