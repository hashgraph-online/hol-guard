"""The catalog lineage check must survive long commit messages in the range.

The refresh asks GitHub's compare endpoint whether the installed catalog's
source is an ancestor of the published one. That answer also carries commit
objects with their full messages and signature payloads. A single long
squash-merge message in the range pushed it past the old 64 KiB bound, so every
later refresh failed with ``release transport content length exceeds byte
limit`` and the installed catalog stopped updating for good.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from codex_plugin_scanner.guard.catalog_delivery import lifecycle, transport

FLOOR = "1" * 40
SOURCE = "2" * 40


def _commit(sha: str, message: str) -> dict[str, object]:
    return {
        "sha": sha,
        "commit": {"message": message, "verification": {"payload": message, "verified": True}},
    }


def _compare_answer(url: str, *, commits: list[dict[str, object]], floor_message: str) -> bytes:
    floor = _commit(FLOOR, floor_message)
    return json.dumps(
        {
            "url": url.split("?", 1)[0],
            "status": "ahead",
            "ahead_by": 1529,
            "behind_by": 0,
            "total_commits": 1529,
            "base_commit": floor,
            "merge_base_commit": floor,
            "commits": commits,
        }
    ).encode()


def _bounded_download(answer):
    calls: list[tuple[str, int]] = []

    def download(url: str, maximum: int) -> bytes:
        calls.append((url, maximum))
        data = answer(url)
        if len(data) > maximum:
            raise ValueError("release transport content length exceeds byte limit")
        return data

    return download, calls


def test_lineage_request_asks_for_no_commit_list(monkeypatch: pytest.MonkeyPatch) -> None:
    long_message = "x" * 40_000

    def answer(url: str) -> bytes:
        query = parse_qs(urlsplit(url).query)
        page, per_page = int(query["page"][0]), int(query["per_page"][0])
        listed = [_commit(SOURCE, long_message)] if (page - 1) * per_page < 1529 else []
        return _compare_answer(url, commits=listed, floor_message="floor")

    download, calls = _bounded_download(answer)
    monkeypatch.setattr(transport, "download", download)

    result = lifecycle.ancestry({"source": FLOOR}, SOURCE)

    assert result is not None
    assert result["commits"] == []
    assert result["status"] == "ahead" and result["behind_by"] == 0
    [(url, _maximum)] = calls
    assert url.split("?", 1)[0] == f"https://api.github.com/repos/{transport.REPOSITORY}/compare/{FLOOR}...{SOURCE}"


def test_a_long_floor_commit_message_still_fits(monkeypatch: pytest.MonkeyPatch) -> None:
    # The floor commit comes back twice, as base and merge base, whatever page is asked.
    download, calls = _bounded_download(lambda url: _compare_answer(url, commits=[], floor_message="y" * 40_000))
    monkeypatch.setattr(transport, "download", download)

    result = lifecycle.ancestry({"source": FLOOR}, SOURCE)

    assert result is not None and result["base_commit"]["sha"] == FLOOR
    assert calls[0][1] == lifecycle.ANCESTRY_MAX_BYTES


def test_matching_sources_need_no_lineage_request(monkeypatch: pytest.MonkeyPatch) -> None:
    download, calls = _bounded_download(lambda url: b"{}")
    monkeypatch.setattr(transport, "download", download)

    assert lifecycle.ancestry({"source": SOURCE}, SOURCE) is None
    assert calls == []
