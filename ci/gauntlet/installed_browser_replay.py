"""Browser replay rows for the installed-acceptance lane (BP-T185).

The model-free replay lane drives browser MCP calls as each harness's hook sends them, from
``tests/fixtures/gauntlet_replay_browser_mcp.json``. Installed acceptance runs the shipped build's
own registered hook, so it replays the same rows here: a browser call that reaches an unclassified
review on an installed machine is caught the same way an ordinary shell call is.

Each row becomes one installed case:

- ``quiet`` rows must be allowed, as an ordinary benign case is;
- ``always`` and ``block`` rows must not be allowed. The lane reads only the hook's answer, so the
  exact-action Always allow offer stays the replay lane's check.

Rows run on the harnesses the replay fixture names that send the Claude Code shaped
``mcp__<server>__<tool>`` payload and that the installed contract replays. Cursor sends a different
event with the server's launch command, which the installed contract does not replay.

A row the replay lane lists in ``known_gaps`` is marked ``known_gap``. The lane then reports a quiet
row that was not allowed under ``known_gaps`` instead of failing on it. Disagreeing repeats, hook
infrastructure failures and an allowed ``block`` row still fail. Clearing a stale gap is the replay
gate's job, which fails when a listed case passes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
BROWSER_REPLAY = REPO / "tests" / "fixtures" / "gauntlet_replay_browser_mcp.json"
REPLAY_CASES = REPO / "tests" / "fixtures" / "gauntlet_replay_cases.json"

# Harnesses whose PreToolUse hook names an MCP tool ``mcp__<server>__<tool>``.
MCP_PAYLOAD_HARNESSES = ("claude-code", "codex", "zcode")
EXPECT = {"quiet": "allow", "always": "not-allow", "block": "not-allow"}
CASE_PREFIX = "installed-"


class BrowserReplayError(ValueError):
    """The browser replay fixture cannot be turned into installed cases."""


def _mcp_tool_name(tool: object) -> str:
    prefix, _, rest = str(tool).partition(":")
    server, _, name = rest.partition(":")
    if prefix != "mcp" or not server or not name:
        raise BrowserReplayError(f"{tool!r} is not an mcp:<server>:<tool> row")
    return f"mcp__{server}__{name}"


def _fill_cwd(cwd: object) -> str:
    if cwd != "worktree":
        raise BrowserReplayError(f"the installed lane has one workspace, not {cwd!r}")
    return "{workspace}"


def browser_cases(
    contract: dict[str, Any],
    *,
    rows: dict[str, Any] | None = None,
    known_gaps: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """The installed cases for every browser replay row the contract can replay."""

    document = rows if rows is not None else json.loads(BROWSER_REPLAY.read_text(encoding="utf-8"))
    if known_gaps is None:
        known_gaps = json.loads(REPLAY_CASES.read_text(encoding="utf-8")).get("known_gaps", {})
    replayable = {
        name
        for name, expectation in contract["harnesses"].items()
        if expectation.get("replay") and expectation.get("replay_event") == "PreToolUse"
    }
    cases: list[dict[str, Any]] = []
    for row in document.get("cases", []):
        expect = EXPECT.get(str(row.get("expect")))
        if expect is None:
            raise BrowserReplayError(f"{row.get('id')}: no installed expectation for {row.get('expect')!r}")
        harnesses = [name for name in MCP_PAYLOAD_HARNESSES if name in row.get("harnesses", []) and name in replayable]
        if not harnesses:
            continue
        case: dict[str, Any] = {
            "id": CASE_PREFIX + str(row["id"]),
            "expect": expect,
            "harnesses": harnesses,
            "payload": {
                "hook_event_name": "PreToolUse",
                "tool_name": _mcp_tool_name(row.get("tool")),
                "tool_input": row.get("tool_input", {}),
                "cwd": _fill_cwd(row.get("cwd")),
            },
        }
        if row["id"] in known_gaps:
            case["known_gap"] = str(known_gaps[row["id"]])
        cases.append(case)
    return cases


def with_browser_cases(contract: dict[str, Any]) -> dict[str, Any]:
    """The contract with the browser replay rows appended to its own cases."""

    ids = {case["id"] for case in contract["replay_cases"]}
    added = [case for case in browser_cases(contract) if case["id"] not in ids]
    return {**contract, "replay_cases": [*contract["replay_cases"], *added]}


__all__ = ["BrowserReplayError", "browser_cases", "with_browser_cases"]
