"""The saved sign-in check of the browser release checks: what passes and what fails."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_live_fill as fill
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]

_CARD = {"headline": "Codex wants to sign in", "class": "strict", "site": "https://shop.example.test"}


def _step(name: str, cards: int = 0, *, went: bool = True) -> dict[str, object]:
    return {
        "step": name,
        "went": went,
        "refused": not went,
        "asks": [_CARD] * cards,
        "pictures": [],
        "seconds": 1.0,
        "said": "" if went else "held",
    }


def _run() -> dict[str, object]:
    fills = [_step("first fill", 1), _step("second fill"), _step("sign in"), _step("fill elsewhere", went=False)]
    job = {
        "steps": [_step(name) for name in fill.JOB],
        "signed_in": True,
        "downloaded": True,
        "released": True,
        "value_told_to_agent": False,
    }
    session = {
        "driver": "playwright",
        "tool": "codex",
        "steps": fills,
        "signed_in": True,
        "other_form_sent": True,
        "value_at_other_site": False,
        "value_told_to_agent": False,
        "job": job,
    }
    return {"date": "2026-01-01", "sessions": [session]}


def test_a_whole_run_passes_and_is_written_down() -> None:
    run = _run()
    assert fill.problems(run) == []
    report = fill.markdown(run)
    assert "| playwright | codex | fills | first fill | yes | 1 |" in report
    assert report.count("| standard job |") == len(fill.JOB)


@pytest.mark.parametrize("name", fill.JOB)
def test_a_card_in_the_standard_job_fails(name: str) -> None:
    run = _run()
    steps = run["sessions"][0]["job"]["steps"]  # type: ignore[index]
    steps[fill.JOB.index(name)] = _step(name, 1)
    assert fill.problems(run) == [f"codex with playwright: the job's step {name!r} raised 1 cards, not none"]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"steps": [_step(name) for name in fill.JOB[:-1]]}, "'download' did not run"),
        ({"steps": [_step(name, went=name != "sign in") for name in fill.JOB]}, "'sign in' did not go through"),
        ({"signed_in": False}, "never signed in"),
        ({"downloaded": False, "released": False}, "file was never asked for"),
        ({"released": False}, "never left Guard's holding folder"),
        ({"value_told_to_agent": True}, "held the value"),
    ],
)
def test_a_broken_standard_job_fails(changes: dict[str, object], expected: str) -> None:
    run = _run()
    run["sessions"][0]["job"].update(changes)  # type: ignore[index]
    found = fill.problems(run)
    assert len(found) == 1
    assert expected in found[0]


def test_a_run_without_the_standard_job_fails() -> None:
    run = _run()
    del run["sessions"][0]["job"]  # type: ignore[index]
    assert fill.problems(run) == ["codex with playwright: the standard job did not run"]


def test_a_file_counts_as_released_once_guard_wrote_it_down_and_it_is_there(tmp_path: Path) -> None:
    ledger, saved = tmp_path / "browser-downloads.v1.jsonl", tmp_path / "saved"
    assert not fill.wait_for_release(tmp_path, "report.csv", 0)
    ledger.write_text(json.dumps({"name": "report.csv", "path": str(saved)}) + "\n", encoding="utf-8")
    assert not fill.wait_for_release(tmp_path, "report.csv", 0)
    saved.write_text("item,price\n", encoding="utf-8")
    assert fill.wait_for_release(tmp_path, "report.csv", 0)
    assert not fill.wait_for_release(tmp_path, "other.csv", 0)
