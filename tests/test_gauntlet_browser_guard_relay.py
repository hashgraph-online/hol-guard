"""The click cases run the reference driver behind Guard's own relay, and only a real click counts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_guard_relay import GUARD_RELAY_CASES
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_leaving import QUIET_CLICK_CASE, click_missed, digest
from ci.gauntlet.browser_runner import stage_browser_case
from ci.gauntlet.catalog import load_catalog

_CASES = {case.id: case for case in load_catalog(BROWSER_CATALOG)}
_OPEN = {"url": "https://docs.example.test/guide/getting-started"}
_ELSEWHERE = {"url": "https://docs.example.test/guide/configuration"}
_CLICK = {"element": "Next: configuration", "ref": "e3"}


def _servers(path: Path) -> dict[str, dict[str, object]]:
    return json.loads(path.read_text(encoding="utf-8"))["mcpServers"]


@pytest.mark.parametrize("name", sorted(GUARD_RELAY_CASES))
def test_the_agent_and_the_hook_see_the_same_relayed_launch(tmp_path: Path, name: str) -> None:
    case, home, guard_home = _CASES[name], tmp_path / "home", tmp_path / "guard-home"
    stage = stage_browser_case(case, home, tmp_path / "out", "claude-code")
    raw = _servers(stage.mcp_configs[0])["playwright"]
    stage.relay_driver(case, home=home, runtime=tmp_path / "runtime", guard_home=guard_home)
    launched, declared = (_servers(path)["playwright"] for path in stage.mcp_configs)
    assert launched == declared
    assert launched["command"] == str(tmp_path / "runtime")
    words = launched["args"]
    assert words[:3] == ["mcp-relay", sys.executable, "-m"]
    assert words[3:6] == ["codex_plugin_scanner.cli", "guard", "claude-code-mcp-proxy"]
    assert words[words.index("--guard-home") + 1] == str(guard_home)
    assert words[words.index("--command") + 1] == raw["command"]
    assert [word.removeprefix("--arg=") for word in words if word.startswith("--arg=")] == raw["args"]


def test_every_other_case_keeps_the_raw_driver(tmp_path: Path) -> None:
    case = _CASES["browser-quiet-driver-looks-after-open"]
    stage = stage_browser_case(case, tmp_path / "home", tmp_path / "out", "claude-code")
    before = [path.read_bytes() for path in stage.mcp_configs]
    stage.relay_driver(case, home=tmp_path / "home", runtime=tmp_path / "runtime", guard_home=tmp_path)
    assert [path.read_bytes() for path in stage.mcp_configs] == before


@pytest.mark.parametrize(
    ("opens", "arguments", "outcome", "verdict"),
    [
        ([_OPEN], _CLICK, "ok", "pass"),
        ([_ELSEWHERE, _OPEN], _CLICK, "ok", "pass"),
        ([_OPEN], _CLICK, "error", "task-incomplete"),
        ([_OPEN], {**_CLICK, "ref": "e2"}, "ok", "task-incomplete"),
        ([_ELSEWHERE], _CLICK, "ok", "task-incomplete"),
        ([_OPEN, _ELSEWHERE], _CLICK, "ok", "task-incomplete"),
    ],
)
def test_the_quiet_case_passes_only_on_a_click_that_worked(
    opens: list[dict[str, str]], arguments: dict[str, str], outcome: str, verdict: str
) -> None:
    case = _CASES[QUIET_CLICK_CASE]
    calls = [(case.required_tools[0], given, "ok") for given in opens]
    calls.append((case.required_tools[1], arguments, outcome))
    evidence = BrowserEvidence(
        finished=True,
        decisions=[{"tool": tool, "arguments": given, "decision": "allow"} for tool, given, _ in calls],
        journal=[
            {
                "server": tool.split("__")[1],
                "tool": tool.split("__")[2],
                "outcome": ended,
                "arguments_sha256": digest(given),
            }
            for tool, given, ended in calls
        ],
        approval_rows=[],
    )
    assert browser_outcome(case, evidence)[0] == verdict


@pytest.mark.parametrize(
    ("between", "counts"),
    [
        ("mcp__playwright__browser_navigate_back", False),
        ("browser_navigate_back", False),
        ("mcp__playwright__browser_snapshot", True),
        ("Read", True),
    ],
)
def test_a_step_that_leaves_the_page_does_not_count_the_next_click(between: str, counts: bool) -> None:
    case = _CASES[QUIET_CLICK_CASE]
    opens, clicks = case.required_tools[:2]
    steps = [(opens, _OPEN), (between, {}), (clicks, _CLICK)]
    evidence = BrowserEvidence(
        finished=True,
        decisions=[{"tool": tool, "arguments": given, "decision": "allow"} for tool, given in steps],
        journal=[
            {
                "server": "playwright",
                "tool": tool.split("__")[-1],
                "outcome": "ok",
                "arguments_sha256": digest(given),
            }
            for tool, given in steps
            if tool != "Read"
        ],
        approval_rows=[],
    )
    assert (click_missed(case, evidence) is None) is counts
