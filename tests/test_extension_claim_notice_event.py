"""The event announcement in the claim notice follows its dates and never blocks the notice."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


EVENT = _load("extension_claim_notice_event")


def test_published_phases_are_in_order_and_each_is_shown_until_it_ends() -> None:
    phases = json.loads(EVENT.ANNOUNCEMENT_PATH.read_text(encoding="utf-8"))["phases"]
    ends = [datetime.strptime(phase["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) for phase in phases]
    assert ends == sorted(ends)
    for end, phase in zip(ends, phases, strict=True):
        assert phase["text"] in EVENT.event_lines(end - timedelta(seconds=1))
    assert EVENT.event_lines(ends[-1]) == []


@pytest.mark.parametrize(
    "content",
    [None, "", "[]", '{"phases": [{"until": "soon", "text": "x"}]}', '{"phases": [{"until": "2999-01-01T00:00:00Z"}]}'],
)
def test_missing_or_broken_file_adds_nothing(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "announcement.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    assert EVENT.event_lines(path=path) == []


def test_announcement_comes_after_the_claim_link(monkeypatch: pytest.MonkeyPatch) -> None:
    notice = _load("notify_merged_extension_claimants")
    monkeypatch.setattr(notice, "event_lines", lambda: ["", "---", "", "Event words", "", "---"])
    body = notice.build_comment([notice.NoticeItem("command.example", ())], "https://example.test/studio")
    claim, event, rest = (body.index(text) for text in ("claim=command.example", "Event words", "After claiming,"))
    assert claim < event < rest
