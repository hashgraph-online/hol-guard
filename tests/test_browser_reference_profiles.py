"""Each reference driver profile maps exactly the tools of its recorded reference server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.browser_fixtures import recorded_tools

_ROOT = Path(__file__).resolve().parents[1]
_PROFILES = _ROOT / "contributions" / "browser-drivers"
_BUNDLE = _ROOT / "rust" / "crates" / "guard-command" / "src" / "browser_first_party_drivers.rs"

# Profile id, recorded vector directory, default profile mode.
REFERENCE_PROFILES = (
    ("browser.puppeteer-mcp", "puppeteer", "unknown"),
    ("browser.browsermcp", "browsermcp", "shared"),
    ("browser.computer-use", "computer-use", "shared"),
    ("browser.browserbase", "browserbase", "remote-debugging"),
    ("browser.browser-use", "browser-use", "unknown"),
    ("browser.harness-builtins", "harness-builtins", "unknown"),
    ("browser.claude-in-chrome", "claude-in-chrome", "shared"),
    ("browser.claude-browser-pane", "claude_browser", "dedicated"),
)


def _profile(identity: str) -> dict[str, Any]:
    return json.loads((_PROFILES / f"{identity}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(("identity", "vector", "mode"), REFERENCE_PROFILES)
def test_profile_lists_every_recorded_tool_and_no_other(identity: str, vector: str, mode: str) -> None:
    profiled = sorted(tool["name"] for tool in _profile(identity)["tools"])
    recorded = sorted(tool["name"] for tool in recorded_tools(vector))
    assert profiled == recorded


@pytest.mark.parametrize(("identity", "vector", "mode"), REFERENCE_PROFILES)
def test_every_pointer_names_an_argument_the_tool_takes(identity: str, vector: str, mode: str) -> None:
    schemas = {tool["name"]: tool["inputSchema"]["properties"] for tool in recorded_tools(vector)}
    checked = 0
    for tool in _profile(identity)["tools"]:
        arguments = schemas[tool["name"]]
        shapes = [tool]
        if "discriminator" in tool:
            assert tool["discriminator"] in arguments, tool["name"]
            shapes = list(tool["cases"].values())
            checked += 1
        for shape in shapes:
            for field, pointers in shape.items():
                if field in {"name", "verb", "otherReason"}:
                    continue
                names = pointers["name"] if isinstance(pointers, dict) else pointers
                for name in names:
                    assert name in arguments, (tool["name"], field, name)
                    checked += 1
    assert checked > 0


@pytest.mark.parametrize(("identity", "vector", "mode"), REFERENCE_PROFILES)
def test_the_profile_is_bundled_and_tracked_upstream(identity: str, vector: str, mode: str) -> None:
    profile = _profile(identity)
    assert f"contributions/browser-drivers/{identity}.json" in _BUNDLE.read_text(encoding="utf-8")
    assert (_ROOT / "contracts" / "extensions" / "trust" / f"{identity}.v1.json").is_file()
    # The drift check reads a profile's npm package. Harness built-ins have none, so the report
    # lists them as unpinned instead of tracking a version.
    if profile["match"]["packages"]:
        assert profile["referenceVersion"]
    assert profile["publisher"]["verified"] is True
    assert profile["profileMode"] == {"default": mode}


def test_a_command_script_tool_is_never_below_privileged() -> None:
    script = next(tool for tool in _profile("browser.browsermcp")["tools"] if tool["name"] == "browser")
    # A command list can run any step, so the tool is typed as running a script (BPN-T036).
    assert script["verb"] == "Evaluate"


def test_every_published_computer_use_action_has_a_case() -> None:
    (computer,) = recorded_tools("computer-use")
    published = set(computer["inputSchema"]["properties"]["action"]["enum"])
    (tool,) = _profile("browser.computer-use")["tools"]
    assert published <= set(tool["cases"])


INSTRUCTION_TOOLS = (
    ("browser.browserbase", "act"),
    ("browser.browserbase", "extract"),
    ("browser.browserbase", "observe"),
    ("browser.browserbase", "browserbase_stagehand_act"),
    ("browser.browserbase", "browserbase_stagehand_agent"),
    ("browser.browserbase", "browserbase_stagehand_extract"),
    ("browser.browserbase", "browserbase_stagehand_observe"),
    ("browser.browser-use", "browser_exec"),
    ("browser.browser-use", "browser_extract_content"),
    ("browser.browser-use", "retry_with_browser_use_agent"),
)


@pytest.mark.parametrize(("identity", "name"), INSTRUCTION_TOOLS)
def test_a_free_text_instruction_tool_is_never_below_privileged(identity: str, name: str) -> None:
    tool = next(tool for tool in _profile(identity)["tools"] if tool["name"] == name)
    # Free text that another agent or interpreter carries out (BPN-T036). Acting tools are
    # privileged; a read-only one (extract, observe) is DelegateRead, which asks on a shared browser.
    assert tool["verb"] in {"Delegate", "DelegateRead", "Evaluate"}
    assert tool["script"]


def test_no_agent_framework_tool_outside_the_instruction_list_takes_free_text_as_a_script() -> None:
    listed = set(INSTRUCTION_TOOLS)
    for identity in ("browser.browserbase", "browser.browser-use"):
        for tool in _profile(identity)["tools"]:
            if tool.get("script"):
                assert (identity, tool["name"]) in listed, tool["name"]


def test_harness_built_ins_cover_every_routed_network_browser_tool() -> None:
    routed = {"browser", "browser_action", "open_url", "visit_url"}
    profile = _profile("browser.harness-builtins")
    assert set(profile["match"]["harnessTools"]) == routed
    assert {tool["name"] for tool in profile["tools"]} == routed


def test_every_published_headless_browser_action_has_a_case() -> None:
    for name in ("browser", "browser_action"):
        recorded = next(tool for tool in recorded_tools("harness-builtins") if tool["name"] == name)
        published = set(recorded["inputSchema"]["properties"]["action"]["enum"])
        tool = next(tool for tool in _profile("browser.harness-builtins")["tools"] if tool["name"] == name)
        assert published == set(tool["cases"]), name
