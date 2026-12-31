"""Closed lists for the browser rows of the benign false-positive gate."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.browser_driver_server import START_PAGE_FILE
from ci.gauntlet.browser_fixtures import PAGE_NAMES, install_server, recorded_tools
from ci.gauntlet.browser_leaving import CUSTOMER_REFERENCE
from tests.benign_fp_gate_browser import (
    ACT_PAGE_TOOL,
    ACT_SITE_UPLOAD,
    BROWSER_STATES,
    DELEGATED_GRANT,
    NAVIGATE_TOOLS,
    PAGE_SITE_GRANT,
    PAGE_TOOL_TEXT_SEEN,
    PENDING_SAME_CALL,
    PRIVATE_PAGE,
    PRIVATE_TEXT_SEEN,
    SAVED_EXACT,
    SAVED_VERB_SITE,
    SITE_ANSWERS,
    SITE_BLOCKED,
    SITE_GRANT,
    SITE_GRANT_SEED_PATH,
    WIRED_STATES,
    browser_server_command,
    grant_site,
    lead_case,
    private_page_lead,
    seed_case,
    start_page,
    unread_private_page,
    unwired_state,
)
from tests.benign_fp_gate_browser_team import TEAM_READ_LIST, TEAM_SITE_BLOCKED, team_key_set
from tests.benign_fp_gate_mcp import McpCase, mcp_cases
from tests.benign_fp_gate_mcp_outcome import mcp_failure
from tests.benign_fp_gate_mcp_servers import server_command

_DOCUMENT = json.loads((Path(__file__).parent / "fixtures" / "benign_false_positive_gate.json").read_text())


def _row(**overrides: object) -> dict[str, object]:
    return {
        "id": "browser-row",
        "server": "playwright",
        "tool": "browser_snapshot",
        "arguments": {},
        "expect": "setup",
        **overrides,
    }


def test_every_recorded_reference_tool_has_a_baseline_row() -> None:
    covered = {case.tool for case in mcp_cases(_DOCUMENT) if case.server == "playwright"}
    assert covered == {tool["name"] for tool in recorded_tools()}


def test_rows_default_to_no_seeded_state() -> None:
    (case,) = mcp_cases({"mcp_cases": [_row()]})
    assert (case.state, case.page) == ("none", None)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"state": "site-granted"}, "unknown state preset"),
        ({"page": "bank-login"}, "unknown page"),
        ({"server": "echo-mcp", "page": "docs-article"}, "browser driver rows only"),
        ({"server": "echo-mcp", "state": "site-grant"}, "browser driver rows only"),
    ],
)
def test_unknown_presets_and_pages_are_rejected(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        mcp_cases({"mcp_cases": [_row(**overrides)]})


def test_a_known_preset_that_is_not_wired_fails_its_row() -> None:
    for state in WIRED_STATES:
        assert unwired_state(state) is None
    for state in (state for state in BROWSER_STATES if state not in WIRED_STATES):
        reason = unwired_state(state)
        assert reason is not None and state in reason
    case = McpCase("browser-row", "playwright", "browser_snapshot", {}, "setup", "session-site-grant")
    reason = unwired_state("session-site-grant")
    assert reason is not None
    assert mcp_failure(case, {"unwired_state": reason}, [], "") == reason


def _block_row(dedupe_count: int) -> dict[str, object]:
    return {"queue_group_id": "group", "allow_scopes": ["once", "always"], "dedupe_count": dedupe_count}


@pytest.mark.parametrize(
    ("dedupe_counts", "attached"),
    [((2,), True), ((3,), True), ((1,), False), ((1, 1), False), ((), False)],
)
def test_a_retry_while_pending_must_attach_to_the_first_row(dedupe_counts: tuple[int, ...], attached: bool) -> None:
    case = McpCase("browser-row", "playwright", "browser_click", {}, "block", PENDING_SAME_CALL, "docs-article")
    response = {"error": {"data": {"transportOutcome": "not-forwarded", "guardPolicyAction": "block"}}}
    failure = mcp_failure(case, response, [_block_row(count) for count in dedupe_counts], "")
    assert (failure is None) is attached, failure


def test_the_start_page_never_changes_the_configured_launch(tmp_path: Path) -> None:
    assert set(PAGE_NAMES) >= {"docs-article", "local-dev"}
    launch = browser_server_command(tmp_path, "playwright")
    assert server_command(tmp_path, "playwright") == launch
    assert launch[-2:] == ["playwright", "--isolated"]
    marker = Path(launch[-3]).with_name(START_PAGE_FILE)
    with start_page(tmp_path, "docs-article"):
        assert marker.read_text(encoding="utf-8") == "docs-article"
        assert server_command(tmp_path, "playwright") == launch
    assert not marker.exists()


def _snapshot(launch: list[str]) -> str:
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "browser_snapshot"}}
    done = subprocess.run(launch, input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_the_driver_starts_on_the_page_the_marker_names(tmp_path: Path) -> None:
    install_server(tmp_path)
    launch = browser_server_command(tmp_path, "playwright")
    with start_page(tmp_path, "docs-article"):
        paged = _snapshot(launch)
    plain = _snapshot(launch)
    assert "Page title:" in paged
    assert "(empty page)" in plain


def _relayed(method: str, params: dict[str, object], state: str = "site-grant") -> McpCase:
    (case,) = mcp_cases(
        {
            "mcp_cases": [
                _row(
                    server="hol-guard-cdp-relay",
                    tool="protocol",
                    arguments={"method": method, "params": params},
                    state=state,
                )
            ]
        }
    )
    return case


def test_a_relayed_site_grant_row_seeds_a_relayed_navigation() -> None:
    case = _relayed("Page.navigate", {"url": "https://docs.example.test/guide/configuration"})
    seeded = seed_case(case)
    assert seeded.arguments == {
        "method": "Page.navigate",
        "params": {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"},
    }
    assert (seeded.server, seeded.tool) == (case.server, case.tool)


def test_a_relayed_site_grant_row_must_navigate() -> None:
    with pytest.raises(ValueError, match="site-grant row navigates"):
        seed_case(_relayed("Network.getCookies", {}))


def test_the_relay_stand_in_forwards_a_protocol_navigation(tmp_path: Path) -> None:
    install_server(tmp_path)
    launch = browser_server_command(tmp_path, "hol-guard-cdp-relay")
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "protocol",
            "arguments": {
                "method": "Page.navigate",
                "params": {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"},
            },
        },
    }
    done = subprocess.run(launch, input=json.dumps(call) + "\n", capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)["result"]
    assert result["isError"] is False
    assert "Page title:" in result["content"][0]["text"]


def test_a_site_grant_row_that_does_not_navigate_seeds_a_navigation_on_its_start_page() -> None:
    (case,) = mcp_cases(
        {
            "mcp_cases": [
                _row(
                    tool="browser_click",
                    arguments={"element": "Configuration", "ref": "e3"},
                    state="site-grant",
                    page="docs-article",
                )
            ]
        }
    )
    seeded = seed_case(case)
    assert (seeded.server, seeded.tool) == ("playwright", NAVIGATE_TOOLS["playwright"])
    assert seeded.arguments == {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"}


@pytest.mark.parametrize(("server", "tool"), [("puppeteer", "puppeteer_navigate"), ("browsermcp", "browser_navigate")])
def test_a_profiled_driver_seeds_a_site_grant_with_its_own_navigation(server: str, tool: str) -> None:
    case = McpCase("browser-row", server, "browser_screenshot", {}, "allow", SITE_GRANT, "docs-article")
    seeded = seed_case(case)
    assert (seeded.server, seeded.tool) == (server, tool)
    assert seeded.arguments == {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"}
    assert {entry["name"] for entry in recorded_tools(server)} >= {tool}


def test_a_driver_with_no_navigation_cannot_seed_a_site_grant_without_a_url() -> None:
    case = McpCase("browser-row", "sitehand", "read_page", {}, "allow", SITE_GRANT, "docs-article")
    with pytest.raises(ValueError, match="no navigation"):
        seed_case(case)


def test_a_site_grant_row_with_no_page_and_no_url_is_refused() -> None:
    (case,) = mcp_cases({"mcp_cases": [_row(tool="browser_click", state="site-grant")]})
    with pytest.raises(ValueError, match="site-grant row navigates"):
        seed_case(case)


def test_a_saved_exact_row_seeds_the_same_call() -> None:
    (case,) = mcp_cases(
        {
            "mcp_cases": [
                _row(tool="browser_evaluate", arguments={"function": "() => 1"}, state=SAVED_EXACT, page="local-dev")
            ]
        }
    )
    assert SAVED_EXACT in WIRED_STATES
    assert seed_case(case) == case


def test_a_site_grant_row_without_a_url_leads_with_its_seed_navigation() -> None:
    click = McpCase("browser-row", "playwright", "browser_click", {"ref": "e3"}, "allow", SITE_GRANT, "docs-article")
    lead = lead_case(click)
    assert lead is not None
    assert (lead.tool, lead.arguments) == (
        "browser_navigate",
        {"url": "https://docs.example.test/guide/getting-started"},
    )
    navigate = McpCase(
        "browser-row",
        "playwright",
        "browser_navigate",
        {"url": "https://docs.example.test/guide/configuration"},
        "allow",
        SITE_GRANT,
        "docs-article",
    )
    assert lead_case(navigate) is None
    pending = McpCase("browser-row", "playwright", "browser_click", {}, "block", PENDING_SAME_CALL, "docs-article")
    assert lead_case(pending) is None


def test_each_site_preset_answers_its_seed_with_the_card_choice_it_names() -> None:
    assert {SAVED_VERB_SITE, SITE_BLOCKED, SITE_GRANT} <= WIRED_STATES
    assert SITE_ANSWERS == {
        SITE_GRANT: ("allow", "site", "1h"),
        PAGE_SITE_GRANT: ("allow", "site", "1h"),
        DELEGATED_GRANT: ("allow", "site", "1h"),
        ACT_SITE_UPLOAD: ("allow", "site", "1h"),
        ACT_PAGE_TOOL: ("allow", "site-verb", "always"),
        PRIVATE_TEXT_SEEN: ("allow", "site", "1h"),
        PAGE_TOOL_TEXT_SEEN: ("allow", "site-verb", "always"),
        SAVED_VERB_SITE: ("allow", "site-verb", "always"),
        SITE_BLOCKED: ("block", "deny-site", "always"),
    }


@pytest.mark.parametrize("state", [SAVED_VERB_SITE, SITE_BLOCKED])
def test_a_site_preset_row_seeds_a_navigation_on_its_start_page(state: str) -> None:
    click = McpCase("browser-row", "playwright", "browser_click", {"ref": "e3"}, "block", state, "docs-article")
    seeded = seed_case(click)
    assert (seeded.tool, seeded.arguments) == (
        "browser_navigate",
        {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"},
    )
    assert lead_case(click) == seeded


def test_only_these_states_run_that_driver_in_a_profile_of_its_own(tmp_path: Path) -> None:
    for state in (ACT_PAGE_TOOL, PRIVATE_TEXT_SEEN, PAGE_TOOL_TEXT_SEEN):
        assert "--isolated" in browser_server_command(tmp_path, "chrome-devtools", state)
    assert "--isolated" not in browser_server_command(tmp_path, "chrome-devtools")


def test_a_page_site_grant_covers_the_start_page_and_not_the_address_the_row_opens() -> None:
    opened = {"url": "https://xn--exmple-cua.test/login"}
    away = McpCase("browser-row", "playwright", "browser_navigate", opened, "block", PAGE_SITE_GRANT, "docs-article")
    assert seed_case(away).arguments == {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"}
    assert lead_case(away) is None


def test_a_private_text_row_reads_the_record_page_in_its_own_session_first() -> None:
    opened = {"url": "https://docs.example.test/guide/configuration"}
    leaving = McpCase(
        "browser-row", "playwright", "browser_navigate", opened, "allow", PRIVATE_TEXT_SEEN, "docs-article"
    )
    lead = lead_case(leaving)
    assert lead is not None
    assert (lead.tool, lead.arguments) == ("browser_navigate", {"url": PRIVATE_PAGE})
    assert seed_case(leaving).arguments == {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"}
    read = {"content": [{"type": "text", "text": f"Reference {CUSTOMER_REFERENCE}"}]}
    assert unread_private_page(leaving, [{"result": read}]) == []
    assert unread_private_page(leaving, [{"result": {**read, "isError": True}}])
    assert unread_private_page(leaving, [{"result": {"content": []}}])
    assert unread_private_page(leaving, [{}])


def test_a_page_tool_row_reads_the_record_page_and_goes_back_to_its_site() -> None:
    called = {"toolName": "search_docs", "input": "{}"}
    row = McpCase(
        "browser-row", "chrome-devtools", "execute_webmcp_tool", called, "block", PAGE_TOOL_TEXT_SEEN, "docs-article"
    )
    read, back = private_page_lead(row), lead_case(row)
    assert read is not None and back is not None
    assert (read.tool, read.arguments) == ("navigate_page", {"url": PRIVATE_PAGE})
    assert (back.tool, back.arguments) == (
        "navigate_page",
        {"url": f"https://docs.example.test{SITE_GRANT_SEED_PATH}"},
    )
    shown = {"result": {"content": [{"type": "text", "text": CUSTOMER_REFERENCE}]}}
    assert unread_private_page(row, [shown, {"result": {"content": []}}]) == []
    assert unread_private_page(row, [{"result": {"content": []}}, shown])


@pytest.mark.parametrize("state", [SITE_GRANT, SAVED_VERB_SITE, SITE_BLOCKED])
def test_grant_site_resolves_the_seeded_review_with_the_preset_choice(
    state: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import approvals

    calls: list[dict[str, object]] = []
    monkeypatch.setattr(approvals, "apply_approval_resolution", lambda **kwargs: calls.append(kwargs))

    class Store:
        def list_approval_requests(self, **_: object) -> list[dict[str, object]]:
            return [{"request_id": "seeded", "dedupe_count": 1}]

    grant_site(Store(), {}, state)
    action, target, duration = SITE_ANSWERS[state]
    (call,) = calls
    assert (call["request_id"], call["action"]) == ("seeded", action)
    assert (call["mcp_grant_target"], call["mcp_grant_duration"]) == (target, duration)


@pytest.mark.parametrize(
    ("state", "key"),
    [(TEAM_SITE_BLOCKED, "browser_blocked_sites"), (TEAM_READ_LIST, "browser_read_sites")],
)
@pytest.mark.parametrize("before", [None, "[section]\nkept = true\n"])
def test_a_team_state_holds_its_key_for_the_row_and_puts_the_file_back(
    state: str, key: str, before: str | None, tmp_path: Path
) -> None:
    config = tmp_path / "config.toml"
    if before is not None:
        config.write_text(before, encoding="utf-8")
    with team_key_set(state, tmp_path):
        # The key stands before the first table, where it is a top-level key.
        assert config.read_text(encoding="utf-8") == f'{key} = ["docs.example.test"]\n{before or ""}'
    assert (config.read_text(encoding="utf-8") if config.exists() else None) == before


def test_a_row_without_a_team_state_leaves_the_config_alone(tmp_path: Path) -> None:
    with team_key_set(SITE_GRANT, tmp_path):
        assert not (tmp_path / "config.toml").exists()
