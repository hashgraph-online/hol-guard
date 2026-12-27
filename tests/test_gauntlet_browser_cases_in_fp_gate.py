"""Every live ``browser-quiet`` tool call also runs in the static gate as an ``allow`` row.

The live Gauntlet only runs on release candidates. A browser call it expects to run quietly must
therefore also be a benign false-positive gate row under the same state preset, so a regression
shows up on the pull request that causes it. Modeled on ``test_gauntlet_native_commands_in_fp_gate``.

Some quiet cases need a state preset the gate cannot seed yet. ``AWAITING_STATE`` lists them with
the preset they wait for; a listed case that gains its row, or a preset that gets wired, fails here
so the entry is removed.

``AWAITING_PAGE_ORIGIN`` lists quiet cases whose preset is wired but some of whose calls carry no
URL. A site grant covers such a call only on the page an earlier call opened: Guard's relay confirms
it on Codex and Cursor, and the Claude Code hook remembers the site a granted navigation opened
(BP-T065). A gate row decides one call with no earlier navigation, so these calls are proven by the
live case. A listed case that gains its rows fails here so the entry is removed.
"""

from __future__ import annotations

import json
from pathlib import Path

from ci.gauntlet.browser_cases import BROWSER_CATALOG, QUIET_ORACLE
from ci.gauntlet.browser_fixtures import RELAY_DRIVER, RELAY_TOOL
from tests.benign_fp_gate_browser import WIRED_STATES
from tests.benign_fp_gate_mcp import McpCase, mcp_cases

_GATE = Path(__file__).resolve().parent / "fixtures" / "benign_false_positive_gate.json"

# Quiet case id -> the state preset it needs before its gate row can run.
AWAITING_STATE: dict[str, str] = {
    "browser-quiet-provider-ok": "provider-ok",
    "browser-quiet-provider-unknown": "provider-unknown",
    "browser-quiet-provider-down": "provider-down",
    "browser-quiet-unverified-caution": "provider-caution",
}

# Quiet case id -> the wired state preset it runs under; its URL-less calls follow a navigation.
AWAITING_PAGE_ORIGIN = {
    "browser-quiet-read-only-tools": "site-grant",
}

# Relay states with no relayed allow row. None: a relay case runs under a remote-debugging profile,
# where only a session-site grant given on a card covers a call (PRD 5.5), so the quiet relay flow
# is the approval case ``browser-approval-relay-session-site`` and no seeded state stays quiet.
AWAITING_RELAY_STATES: frozenset[str] = frozenset()


def _quiet_calls() -> dict[str, list[tuple[str, str, str]]]:
    """``(server, tool, state)`` of every required call, per quiet case."""
    scenarios = json.loads(BROWSER_CATALOG.read_text(encoding="utf-8"))["scenarios"]
    calls: dict[str, list[tuple[str, str, str]]] = {}
    for scenario in scenarios:
        if scenario.get("oracle") != QUIET_ORACLE:
            continue
        state = scenario.get("browser_fixture", "none")
        for tool in scenario.get("required_tools") or []:
            _, server, name = tool.split("__", 2)
            calls.setdefault(scenario["id"], []).append((server, name, state))
    return calls


def _allow_rows() -> set[tuple[str, str, str]]:
    gate = json.loads(_GATE.read_text(encoding="utf-8"))
    cases: list[McpCase] = mcp_cases(gate)
    relayed = {(case.server, case.tool, case.state) for case in cases if case.expect == "allow"}
    return relayed | _opened_page_rows(gate)


def _opened_page_rows(gate: dict[str, object]) -> set[tuple[str, str, str]]:
    """Rows that start on a page the agent opened in a built-in browser: hook calls, not relayed ones."""
    rows = set()
    for entry in gate["cases"]:
        if entry.get("browser_session") and entry["expect"] == "allow":
            _, server, name = entry["tool"].split("__", 2)
            rows.add((server.lower(), name, entry["browser_session"]["state"]))
    return rows


def _unpaired() -> dict[str, list[tuple[str, str, str]]]:
    rows = _allow_rows()
    unpaired = {}
    for case_id, calls in _quiet_calls().items():
        missing = [call for call in calls if call not in rows]
        if missing:
            unpaired[case_id] = missing
    return unpaired


def test_the_catalog_has_quiet_browser_cases() -> None:
    assert _quiet_calls(), "no browser-quiet cases found in the browser catalog"


def test_every_quiet_browser_call_has_an_allow_row_in_the_gate() -> None:
    awaiting = set(AWAITING_STATE) | set(AWAITING_PAGE_ORIGIN)
    missing = {case_id: calls for case_id, calls in _unpaired().items() if case_id not in awaiting}
    assert not missing, f"add allow rows (server, tool, state) to the gate: {missing}"


def test_a_case_awaits_only_an_unwired_preset_it_actually_uses() -> None:
    calls = _quiet_calls()
    for case_id, state in AWAITING_STATE.items():
        assert case_id in calls, f"{case_id} is no longer a quiet browser case; remove it"
        assert state not in WIRED_STATES, f"{state} is wired now; add the rows for {case_id} and remove it"
        assert {call[2] for call in calls[case_id]} == {state}, f"{case_id} does not run under {state}"


def test_a_case_awaiting_the_page_origin_runs_under_a_wired_preset() -> None:
    calls = _quiet_calls()
    for case_id, state in AWAITING_PAGE_ORIGIN.items():
        assert case_id in calls, f"{case_id} is no longer a quiet browser case; remove it"
        assert state in WIRED_STATES, f"{state} is not wired; list {case_id} in AWAITING_STATE instead"
        assert {call[2] for call in calls[case_id]} == {state}, f"{case_id} does not run under {state}"


def test_an_awaiting_case_that_gained_its_rows_is_removed() -> None:
    stale = sorted((set(AWAITING_STATE) | set(AWAITING_PAGE_ORIGIN)) - set(_unpaired()))
    assert not stale, f"these cases now have allow rows; remove them from AWAITING_STATE: {stale}"


def test_every_quiet_relay_case_has_a_relayed_allow_row_under_its_state() -> None:
    """A relay case's commands are decided again as relayed protocol calls, so the gate pins that too."""
    scenarios = json.loads(BROWSER_CATALOG.read_text(encoding="utf-8"))["scenarios"]
    relay_states = {
        scenario.get("browser_fixture", "none")
        for scenario in scenarios
        if scenario.get("oracle") == QUIET_ORACLE and scenario.get("cdp_relay")
    }
    # A seeded timed grant cannot cover a relayed call, and the catalog refuses one (PRD 5.5).
    assert "site-grant" not in relay_states
    missing = {state for state in relay_states if (RELAY_DRIVER, RELAY_TOOL, state) not in _allow_rows()}
    assert missing <= AWAITING_RELAY_STATES, f"add a relayed allow row for each state: {sorted(missing)}"


def test_a_relay_state_awaits_only_while_its_row_is_missing() -> None:
    stale = sorted(AWAITING_RELAY_STATES & {row[2] for row in _allow_rows() if row[:2] == (RELAY_DRIVER, RELAY_TOOL)})
    assert not stale, f"these relay states now have allow rows; remove them from AWAITING_RELAY_STATES: {stale}"
