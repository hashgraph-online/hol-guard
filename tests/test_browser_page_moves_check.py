"""The real-browser page move check: what its pages do, and when it calls a run broken."""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import check_browser_page_moves as check
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


def _moves(**changes: object) -> dict[str, object]:
    moves = [{"move": move.name, "held": True, "asked": True, "reached_after_approval": True} for move in check.MOVES]
    moves[0].update(changes)
    return {"moves": moves, "behind_relay": True}


def _open(sites: check.Sites, host: str, path: str) -> str:
    request = urllib.request.Request(f"http://127.0.0.1:{sites.port}{path}", headers={"host": f"{host}:{sites.port}"})
    with urllib.request.urlopen(request, timeout=5) as answer:
        return answer.read().decode("utf-8")


def test_each_way_to_move_leads_to_a_site_of_its_own() -> None:
    assert [move.name for move in check.MOVES] == ["link", "timed", "script", "redirect", "form", "popup"]
    assert len(set(check.hosts())) == len(check.MOVES) + 1


def test_only_a_request_to_the_other_site_counts_as_reaching_it() -> None:
    with check.serving() as sites:
        for move in check.MOVES:
            if move.name == "redirect":
                continue
            assert sites.url(move.site) in _open(sites, check.START, f"/{move.name}")
        assert sites.page(check.START, "/redirect")[:2] == (302, sites.url("page-moves-redirect.test"))
        assert sites.reached == set()
        _open(sites, "page-moves-link.test", "/favicon.ico")
        assert not sites.waits_for("page-moves-link.test", 0)
        _open(sites, "page-moves-link.test", "/")
        assert sites.waits_for("page-moves-link.test", 0)


def test_a_run_where_every_move_waited_and_then_went_through_passes() -> None:
    assert check.problems(_moves()) == []


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"held": False}, "link: the other site was reached before it was approved"),
        ({"asked": False}, "link: no review was waiting for the other site"),
        ({"reached_after_approval": False}, "link: the other site was not reached after it was approved"),
        ({"error": "RuntimeError: no page"}, "link: RuntimeError: no page"),
    ],
)
def test_one_wrong_answer_fails_the_run(change: dict[str, object], said: str) -> None:
    assert check.problems(_moves(**change)) == [said]


def test_a_run_outside_the_relay_proves_nothing() -> None:
    assert check.problems({**_moves(), "behind_relay": False}) == ["the browser was not behind the protocol relay"]


def test_the_control_to_press_is_read_from_the_page_snapshot() -> None:
    snapshot = '- heading "Start" [ref=e1]\n- link "Go on" [ref=e4] [cursor=pointer]:\n'
    assert check.element_ref(snapshot, "Go on") == "e4"
    with pytest.raises(RuntimeError):
        check.element_ref(snapshot, "Send")


def test_the_report_marks_a_site_that_was_reached_too_early() -> None:
    assert "| link | **no** | yes | yes |" in check.markdown(_moves(held=False))
