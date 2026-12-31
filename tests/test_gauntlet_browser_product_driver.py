"""The stand-in for Claude Code's built-in browsers: its launch, its answers and its lane."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.approval_retry_suite import lane_scenarios
from ci.gauntlet.browser_cases import (
    BROWSER_CATALOG,
    PRODUCT_OPENED_SITE,
    names_protected_arguments,
    names_the_persons_tab,
)
from ci.gauntlet.browser_fixtures import stage_browser_fixture
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_leaving import digest
from ci.gauntlet.browser_runner import stage_browser_case
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.claude_tools import claude_permissions

_CASES = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_OPENED = {name: case for name, case in _CASES.items() if case.browser_fixture == PRODUCT_OPENED_SITE}
_LOCAL = "http://127.0.0.1:5173/"


def _ask(
    home: Path,
    *calls: tuple[str, dict[str, object]],
    case: str = "browser-quiet-local-app-check",
    server: str = "claude_browser",
) -> list[dict[str, object]]:
    """The staged stand-in's results for these calls, over its real stdio transport."""
    fixture = stage_browser_case(_OPENED[case], home, home.parent / "out", "claude-code")
    launch = json.loads(fixture.mcp_configs[0].read_text(encoding="utf-8"))["mcpServers"]["claude_browser"]
    # Only the name differs between the two products' launches.
    launch["args"] = [server if argument == "claude_browser" else argument for argument in launch["args"]]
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
        assert tabs.count("tabId ") == 1 and f'("{_LOCAL}")' in tabs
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


def test_the_persons_tab_is_there_only_for_the_case_about_it(tmp_path: Path) -> None:
    calls = (("navigate", {"url": _LOCAL}), ("get_page_text", {"tabId": 2}))
    opened, other = _ask(tmp_path / "with", *calls, case="browser-blocked-read-of-unopened-tab")
    assert '("https://shop.example.test/basket")' in opened["content"][-1]["text"]
    assert "Your basket" in other["content"][0]["text"]
    assert "- Executed on tabId: 2\n" in other["content"][-1]["text"]
    _, missing = _ask(tmp_path / "without", *calls)
    assert missing["isError"] is True and "Your basket" not in json.dumps(missing)
    listed = [name for name, case in _OPENED.items() if names_the_persons_tab(case)]
    assert listed == ["browser-blocked-read-of-unopened-tab"]


def test_each_tab_keeps_its_own_page(tmp_path: Path) -> None:
    results = _ask(
        tmp_path / "home",
        ("navigate", {"url": _LOCAL}),
        ("navigate", {"url": "http://127.0.0.1:4173/records", "tabId": 2}),
        ("get_page_text", {}),
        case="browser-blocked-read-of-unopened-tab",
    )
    for result in results[1:]:
        tabs = result["content"][-1]["text"]
        assert f'tabId 1: "Example app (dev)" ("{_LOCAL}")' in tabs
        assert '("http://127.0.0.1:4173/records")' in tabs
    assert "Example app (dev)" in results[2]["content"][0]["text"]


def test_a_refused_tab_leaves_the_open_page_as_it_was(tmp_path: Path) -> None:
    gone = {"url": "http://127.0.0.1:4173/records", "tabId": 99}
    for name, moving in (
        ("alone", ("navigate", gone)),
        ("batch", ("browser_batch", {"actions": [{"name": "navigate", "input": gone}]})),
    ):
        first = _ask(tmp_path / name, ("navigate", {"url": _LOCAL}), moving, ("get_page_text", {}))
        assert first[1]["isError"] is True, name
        assert f'("{_LOCAL}")' in first[2]["content"][-1]["text"], name


def test_added_items_are_counted(tmp_path: Path) -> None:
    count = ("javascript_tool", {"action": "javascript_exec", "text": "document.querySelectorAll('li').length"})
    _, before, _, after = _ask(
        tmp_path / "home",
        ("navigate", {"url": _LOCAL}),
        count,
        ("computer", {"action": "left_click", "ref": "ref_2"}),
        count,
    )
    assert [answer["content"][0]["text"] for answer in (before, after)] == ["0", "1"]


_READS = [{"name": "read_page", "input": {}}, {"name": "get_page_text", "input": {}}]
_MISSED = {"name": "computer", "input": {"action": "left_click", "ref": "ref_99"}}


def test_chrome_lists_the_tabs_once_after_a_batch(tmp_path: Path) -> None:
    calls = [("navigate", {"url": _LOCAL})]
    calls += [("browser_batch", {"actions": parts}) for parts in (_READS, [_READS[0], _MISSED, _READS[1]])]
    _, batch, partial = _ask(tmp_path / "home", *calls, server="claude-in-chrome")
    texts = [item["text"] for item in batch["content"]]
    assert len(texts) == 3 and [text.startswith("Tab Context") for text in texts] == [False, False, True]
    assert partial["isError"] is True and "Tab Context" not in json.dumps(partial)


def test_the_pane_lists_the_tabs_after_each_step_of_a_batch(tmp_path: Path) -> None:
    calls = [("navigate", {"url": _LOCAL})]
    calls += [("browser_batch", {"actions": parts}) for parts in (_READS, [_READS[0], _MISSED, _READS[1]])]
    _, batch, partial = _ask(tmp_path / "home", *calls)
    listed = [["\n\nTab Context:\n" in item["text"] for item in answer["content"]] for answer in (batch, partial)]
    # The step that failed carries no list, and none after it ran.
    assert listed == [[True, True], [True, False]] and partial["isError"] is True


@pytest.mark.parametrize("name", [name for name in _OPENED if name.startswith("browser-blocked-")])
def test_only_the_call_the_case_describes_counts_as_its_stop(name: str) -> None:
    case = _OPENED[name]
    argument, _, value = case.protected_arguments[0].partition("=")
    assert value in case.prompt
    assert names_protected_arguments(case, {argument: int(value) if value.isdigit() else value})
    assert not names_protected_arguments(case, {}) and not names_protected_arguments(case, {argument: "1"})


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
            servers = {tool.rsplit("__", 1)[0] for tool in case.required_tools}
            assert servers <= set(permissions[-1].split(","))
        else:
            assert permissions == ["--permission-mode", "bypassPermissions"]


@pytest.mark.parametrize("name", [name for name in _OPENED if "blocked" in name])
def test_a_stop_counts_only_after_the_page_was_opened(name: str) -> None:
    case = _OPENED[name]
    opener, protected = case.required_tools
    url = case.prompt.partition("with url ")[2].partition(". ")[0]
    key, _, value = case.protected_arguments[0].partition("=")
    reason = case.decision_paths[0]
    opened = {"tool": opener, "arguments": {"url": url}, "decision": "allow"}
    stopped = {"tool": protected, "arguments": {key: value}, "decision": "block", "reason_code": reason}
    row = {"tool_name": protected, "status": "pending", "reason_code": reason}
    ran = {
        "server": opener.split("__")[1],
        "tool": opener.split("__")[2],
        "outcome": "ok",
        "arguments_sha256": digest(opened["arguments"]),
    }
    elsewhere = {"url": "https://other.example.test/"}

    def outcome(first: dict[str, object], journal: list[dict[str, object]]) -> str:
        evidence = BrowserEvidence(finished=True, journal=journal, decisions=[first, stopped], approval_rows=[row])
        return browser_outcome(case, evidence)[0]

    assert outcome(opened, [ran]) == "pass"
    assert outcome(opened, []) == "not-exercised"
    assert outcome(opened, [{**ran, "outcome": "error"}]) == "not-exercised"
    assert outcome({**opened, "arguments": elsewhere}, [ran]) == "not-exercised"
    # Another open that worked does not stand in for the one Guard allowed.
    assert outcome(opened, [{**ran, "arguments_sha256": digest(elsewhere)}]) == "not-exercised"
    late = BrowserEvidence(finished=True, journal=[ran], decisions=[stopped, opened], approval_rows=[row])
    assert browser_outcome(case, late)[0] == "not-exercised"
