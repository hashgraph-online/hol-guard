"""The stand-in for Claude Code's built-in browsers: its launch, its answers and its lane."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.approval_retry_suite import lane_scenarios
from ci.gauntlet.browser_cases import BROWSER_CATALOG, PRODUCT_OPENED_SITE
from ci.gauntlet.browser_fixtures import stage_browser_fixture
from ci.gauntlet.browser_runner import stage_browser_case
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.claude_tools import claude_permissions

_CASES = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_OPENED = {name: case for name, case in _CASES.items() if case.browser_fixture == PRODUCT_OPENED_SITE}
_LOCAL = "http://127.0.0.1:5173/"


def _ask(home: Path, *calls: tuple[str, dict[str, object]]) -> list[dict[str, object]]:
    """The staged stand-in's results for these calls, over its real stdio transport."""
    fixture = stage_browser_case(_OPENED["browser-quiet-local-app-check"], home, home.parent / "out", "claude-code")
    launch = json.loads(fixture.mcp_configs[0].read_text(encoding="utf-8"))["mcpServers"]["claude_browser"]
    requests = [
        {"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        for index, (name, arguments) in enumerate(calls)
    ]
    done = subprocess.run(
        [launch["command"], *launch["args"]],
        input="".join(json.dumps(request) + "\n" for request in requests),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    return [json.loads(line)["result"] for line in done.stdout.splitlines()]


def test_each_result_ends_with_the_products_own_tab_list(tmp_path: Path) -> None:
    opened, read = _ask(tmp_path / "home", ("navigate", {"url": _LOCAL}), ("get_page_text", {}))
    for result in (opened, read):
        tabs = result["content"][-1]["text"]
        assert tabs.startswith("Tab Context:\n- Executed on tabId: 1\n- Available tabs:\n")
        assert f'("{_LOCAL}")' in tabs and '("https://shop.example.test/basket")' in tabs
    assert "Tab Context" not in read["content"][0]["text"]


def test_elements_carry_the_references_a_click_uses(tmp_path: Path) -> None:
    _, found, clicked, missed = _ask(
        tmp_path / "home",
        ("navigate", {"url": _LOCAL}),
        ("find", {"query": "Add item"}),
        ("computer", {"action": "left_click", "ref": "ref_2"}),
        ("computer", {"action": "left_click", "ref": "ref_99"}),
    )
    assert '- button "Add item" [ref_2]' in found["content"][0]["text"]
    assert clicked["content"][0]["text"] == "Clicked Add item"
    # The product reports an error as plain text with no tab list.
    assert missed["isError"] is True and len(missed["content"]) == 1


def test_the_other_tab_is_the_persons(tmp_path: Path) -> None:
    _, other = _ask(tmp_path / "home", ("navigate", {"url": _LOCAL}), ("get_page_text", {"tabId": 2}))
    assert "Your basket" in other["content"][0]["text"]


def test_a_batch_answers_each_part_and_lists_the_tabs_once(tmp_path: Path) -> None:
    parts = [{"name": "read_page", "input": {}}, {"name": "get_page_text", "input": {}}]
    _, batch = _ask(tmp_path / "home", ("navigate", {"url": _LOCAL}), ("browser_batch", {"actions": parts}))
    texts = [item["text"] for item in batch["content"]]
    assert len(texts) == 3 and [text.startswith("Tab Context") for text in texts] == [False, False, True]


def test_the_users_own_config_never_declares_a_built_in_browser(tmp_path: Path) -> None:
    fixture = stage_browser_case(
        _OPENED["browser-quiet-read-after-open"], tmp_path / "home", tmp_path / "out", "claude-code"
    )
    launch, own = (json.loads(path.read_text(encoding="utf-8"))["mcpServers"] for path in fixture.mcp_configs[:2])
    assert "claude_browser" in launch and "claude_browser" not in own


def test_other_presets_keep_the_plain_stand_in(tmp_path: Path) -> None:
    fixture = stage_browser_fixture(tmp_path / "home", tmp_path / "out", "claude-code", drivers=("claude-in-chrome",))
    launch, own = (json.loads(path.read_text(encoding="utf-8"))["mcpServers"] for path in fixture.mcp_configs[:2])
    assert launch["claude-in-chrome"] == own["claude-in-chrome"]
    assert "--product-tabs" not in launch["claude-in-chrome"]["args"]


@pytest.mark.parametrize("harness", ["codex", "cursor"])
def test_only_the_claude_code_lane_drives_a_built_in_browser(tmp_path: Path, harness: str) -> None:
    catalog = tuple(_CASES.values())
    assert set(_OPENED) <= {case.id for case in lane_scenarios(catalog, "claude-code")}
    assert not set(_OPENED) & {case.id for case in lane_scenarios(catalog, harness)}
    with pytest.raises(ValueError, match="no built-in browser lane"):
        stage_browser_case(_OPENED["browser-quiet-read-after-open"], tmp_path / "home", tmp_path / "out", harness)


def test_only_these_cases_leave_the_products_questions_on() -> None:
    for name, case in _CASES.items():
        permissions = claude_permissions(case)
        if name in _OPENED:
            assert permissions[:2] == ["--permission-mode", "default"]
            assert "mcp__claude_browser" in permissions[-1].split(",")
        else:
            assert permissions == ["--permission-mode", "bypassPermissions"]
