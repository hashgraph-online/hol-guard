"""The recorded tool lists of the two built-in browsers and their profiles stay the same list."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scripts.browser_recorded_tools import RECORDED, drift, main

_ROOT = Path(__file__).resolve().parents[1]
_LISTS = Path("tests") / "fixtures" / "browser_drivers"
_PROFILES = Path("contributions") / "browser-drivers"


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    for driver, profile in RECORDED.items():
        for source in (_LISTS / driver / "tools.json", _PROFILES / profile):
            (tmp_path / source).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(_ROOT / source, tmp_path / source)
    return tmp_path


def _edit(path: Path, change) -> None:
    value = json.loads(path.read_text(encoding="utf-8"))
    change(value["tools"])
    path.write_text(json.dumps(value), encoding="utf-8")


def test_the_shipped_profiles_type_every_recorded_tool():
    assert drift(_ROOT, {}) == []
    assert main([]) == 0


@pytest.mark.parametrize("driver", RECORDED)
def test_a_tool_added_to_a_recorded_list_fails(repository: Path, driver: str):
    _edit(repository / _LISTS / driver / "tools.json", lambda tools: tools.append({"name": "tabs_pin"}))
    assert drift(repository, {}) == [f"{driver}: tabs_pin is new and the profile does not have it"]
    assert main(["--repository", str(repository)]) == 1


@pytest.mark.parametrize("driver", RECORDED)
def test_a_tool_removed_from_a_recorded_list_fails(repository: Path, driver: str):
    _edit(
        repository / _LISTS / driver / "tools.json",
        lambda tools: tools.remove(next(tool for tool in tools if tool["name"] == "browser_batch")),
    )
    assert drift(repository, {}) == [f"{driver}: browser_batch is gone, but the profile still has it"]


def test_a_newer_list_is_compared_with_the_recorded_one(repository: Path):
    recorded = json.loads((repository / _LISTS / "claude_browser" / "tools.json").read_text(encoding="utf-8"))
    names = [tool["name"] for tool in recorded["tools"]]
    listed = repository / "listed.json"
    argument = ["--repository", str(repository), "--listed", f"claude_browser={listed}"]
    listed.write_text(json.dumps(names), encoding="utf-8")
    assert main(argument) == 0
    listed.write_text(json.dumps(["tabs_pin", *names[1:]]), encoding="utf-8")
    assert drift(repository, {"claude_browser": listed}) == [
        "claude_browser: tabs_pin is new and the recorded list does not have it",
        f"claude_browser: {names[0]} is gone, but the recorded list still has it",
    ]


@pytest.mark.parametrize("content", ["", "[]", "{}", '["a", "a"]', '["Not A Slug"]', '[{"title": "x"}]'])
def test_an_unreadable_list_is_never_a_clean_check(repository: Path, content: str):
    (repository / _LISTS / "claude_browser" / "tools.json").write_text(content, encoding="utf-8")
    assert len(drift(repository, {})) == 1
    assert main(["--repository", str(repository)]) == 1


def test_a_saved_protocol_answer_is_read_only_when_it_is_the_whole_list(repository: Path):
    recorded = json.loads((repository / _LISTS / "claude_browser" / "tools.json").read_text(encoding="utf-8"))
    listed = repository / "listed.json"
    answer = {"jsonrpc": "2.0", "id": 2, "result": {"tools": recorded["tools"]}}
    listed.write_text(json.dumps(answer), encoding="utf-8")
    assert drift(repository, {"claude_browser": listed}) == []
    answer["result"]["nextCursor"] = "more"
    listed.write_text(json.dumps(answer), encoding="utf-8")
    findings = drift(repository, {"claude_browser": listed})
    assert len(findings) == 1 and "one page of a longer tool list" in findings[0]
