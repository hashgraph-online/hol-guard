"""Test the installed reliability smoke's comparison with inert process snapshots."""

from __future__ import annotations

import json

import pytest

from scripts.ci.check_installed_doctor_reliability import (
    _stable_json,  # pyright: ignore[reportPrivateUsage]
    _stable_text,  # pyright: ignore[reportPrivateUsage]
)

_PREFIX = "Daemons besides the published one: "


def _text(processes: str) -> str:
    return f"Daemon starts: 1\n{_PREFIX}{processes}\n\nJournal: ok\n"


def _json(
    status: str,
    pids: list[object],
    *,
    published: int | None = None,
    failed: int = 1,
    since: int = 100,
) -> str:
    return json.dumps(
        {
            "schema": "hol-guard-daemon-reliability.v1",
            "window": {"days": 30, "since_ns": since, "until_ns": since + 30 * 86_400 * 10**9},
            "orphaned_daemons": {"status": status, "published_pid": published, "pids": pids},
            "failed_launches": {"total": failed},
        }
    )


def test_distinct_valid_process_samples_do_not_mask_fixture_output() -> None:
    assert _stable_text(_text("7, 23")) == _stable_text(_text("none")) == _stable_text(_text("unknown"))
    assert _stable_text(_text("7")) != _stable_text(_text("unknown").replace("starts: 1", "starts: 2"))
    assert _stable_json(_json("known", [7, 23])) == _stable_json(_json("unknown", [], since=200))
    assert _stable_json(_json("known", [7])) != _stable_json(_json("unknown", [], failed=2))
    assert _stable_json(_json("known", [7])) != _stable_json(_json("unknown", [], published=61))


@pytest.mark.parametrize("text", [_text("not_checked"), _text("0"), _text("7, wrong"), _text("none") * 2, ""])
def test_invalid_process_text_is_rejected(text: str) -> None:
    with pytest.raises(AssertionError):
        _ = _stable_text(text)


@pytest.mark.parametrize("status,pids", [("not_checked", []), ("unknown", [7]), ("known", [True]), ("known", [0])])
def test_invalid_process_json_is_rejected(status: str, pids: list[object]) -> None:
    with pytest.raises(AssertionError):
        _ = _stable_json(_json(status, pids))
