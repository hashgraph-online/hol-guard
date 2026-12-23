"""The real-browser page move check: what its pages do, and when it calls a run broken."""

from __future__ import annotations

import subprocess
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


class _Session:
    def __init__(self, answer: dict[str, object]) -> None:
        self.answer = answer

    def request(self, message: dict[str, object]) -> tuple[float, dict[str, object]]:
        return 0.0, {"jsonrpc": "2.0", "id": message["id"], **self.answer}


def test_a_call_guard_holds_is_a_stopped_call_not_a_broken_run() -> None:
    held = {"error": {"code": -32001, "message": "HOL Guard blocked tool call browser_navigate from canary."}}
    went, text = check.Browser(_Session(held), reviews=None).call("browser_navigate", {"url": "x"})  # type: ignore[arg-type]
    assert not went
    assert "blocked tool call" in text


def test_a_call_that_went_through_returns_its_text() -> None:
    answered = {"result": {"content": [{"type": "text", "text": "page"}]}}
    went, text = check.Browser(_Session(answered), reviews=None).call("browser_snapshot", {})  # type: ignore[arg-type]
    assert went
    assert text == "page"


def test_an_error_that_is_not_guard_still_breaks_the_run() -> None:
    broken = {"error": {"code": -32603, "message": "driver crashed"}}
    with pytest.raises(RuntimeError, match="driver crashed"):
        check.Browser(_Session(broken), reviews=None).call("browser_snapshot", {})  # type: ignore[arg-type]


class _SlowReviews:
    """A queue whose review shows up on the second look."""

    def __init__(self) -> None:
        self.looks = 0
        self.approved: list[object] = []

    def waiting(self, timeout: float = 120) -> list[dict[str, object]]:
        self.looks += 1
        return [{"request_id": "r1"}] if self.looks >= 2 and not self.approved else []

    def wait_for(self, wanted: object, seconds: float) -> list[dict[str, object]]:
        return check.Reviews.wait_for(self, wanted, 0.0)  # type: ignore[arg-type]

    def approve(self, review: dict[str, object]) -> None:
        self.approved.append(review["request_id"])


class _StalledListing:
    """A queue whose listing outlasts the time it is given."""

    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def waiting(self, timeout: float = 120) -> list[dict[str, object]]:
        self.timeouts.append(timeout)
        raise subprocess.TimeoutExpired("hol-guard", timeout)


def test_a_stalled_listing_gets_only_the_time_left() -> None:
    reviews = _StalledListing()
    assert check.Reviews.wait_for(reviews, lambda _: True, 3.0) == []  # type: ignore[arg-type]
    assert reviews.timeouts and all(timeout <= 3.0 for timeout in reviews.timeouts)


class _HeldThenAnswered:
    def __init__(self) -> None:
        self.calls = 0

    def request(self, message: dict[str, object]) -> tuple[float, dict[str, object]]:
        self.calls += 1
        if self.calls == 1:
            return 0.0, {"id": message["id"], "error": {"code": -32001, "message": "held"}}
        return 0.0, {"id": message["id"], "result": {"content": [{"type": "text", "text": "opened"}]}}


def test_a_review_saved_just_after_the_stop_is_still_approved() -> None:
    reviews = _SlowReviews()
    browser = check.Browser(_HeldThenAnswered(), reviews)  # type: ignore[arg-type]
    assert browser.approved("browser_navigate", {"url": "x"}, lambda _: True) == "opened"
    assert reviews.approved == ["r1"]


class _UnlistedReviews:
    """A queue whose rows the check's filter does not pick, as in CI's first run."""

    def __init__(self) -> None:
        self.named: list[str] = []

    def waiting(self) -> list[dict[str, object]]:
        return []

    def wait_for(self, wanted: object, seconds: float) -> list[dict[str, object]]:
        return []

    def approve_named(self, text: str) -> bool:
        found = check._REQUEST_ID.search(text)
        if found:
            self.named.append(found.group(1))
        return found is not None


class _HeldWithIdThenAnswered(_HeldThenAnswered):
    def request(self, message: dict[str, object]) -> tuple[float, dict[str, object]]:
        self.calls += 1
        if self.calls == 1:
            text = "HOL Guard stopped tool call browser_navigate from playwright (request " + "ab" * 16 + ")."
            return 0.0, {"id": message["id"], "error": {"code": -32001, "message": text}}
        return 0.0, {"id": message["id"], "result": {"content": [{"type": "text", "text": "opened"}]}}


def test_the_review_a_stopped_answer_names_is_approved() -> None:
    reviews = _UnlistedReviews()
    browser = check.Browser(_HeldWithIdThenAnswered(), reviews)  # type: ignore[arg-type]
    assert browser.approved("browser_navigate", {"url": "x"}, lambda _: True) == "opened"
    assert reviews.named == ["ab" * 16]


class _UndecidedThenAnswered(_HeldThenAnswered):
    def request(self, message: dict[str, object]) -> tuple[float, dict[str, object]]:
        self.calls += 1
        if self.calls <= 2:
            text = "HOL Guard could not obtain a native decision for this tool call."
            return 0.0, {"id": message["id"], "error": {"code": -32001, "message": text}}
        return 0.0, {"id": message["id"], "result": {"content": [{"type": "text", "text": "opened"}]}}


def test_a_call_stopped_before_the_runtime_decided_is_tried_again(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check, "_UNDECIDED_PAUSE_SECONDS", 0.0)
    session = _UndecidedThenAnswered()
    browser = check.Browser(session, _UnlistedReviews())  # type: ignore[arg-type]
    assert browser.approved("browser_navigate", {"url": "x"}, lambda _: True) == "opened"
    assert session.calls == 3


class _ChangingTools:
    """A server that says its tool list changed while the first call was answered."""

    def __init__(self) -> None:
        self.tools_changed = 0
        self.methods: list[object] = []

    def request(self, message: dict[str, object]) -> tuple[float, dict[str, object]]:
        self.methods.append(message["method"])
        if message["method"] == "tools/call" and self.tools_changed == 0:
            self.tools_changed = 1
        result: dict[str, object] = {"tools": []} if message["method"] == "tools/list" else {"content": []}
        return 0.0, {"jsonrpc": "2.0", "id": message["id"], "result": result}


def test_the_tools_are_listed_again_once_the_server_says_they_changed() -> None:
    session = _ChangingTools()
    browser = check.Browser(session, reviews=None)  # type: ignore[arg-type]
    browser.call("browser_navigate", {"url": "x"})
    browser.call("browser_navigate", {"url": "x"})
    browser.call("browser_navigate", {"url": "x"})
    assert session.methods == ["tools/call", "tools/list", "tools/call", "tools/call"]
    assert browser.relisted == 1
