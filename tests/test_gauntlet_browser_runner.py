"""The harness lane stages, judges and reports browser cases; no live agent runs here."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ci.gauntlet import browser_runner
from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_provider import PROVIDER_LOOKUP_PATHS
from ci.gauntlet.browser_runner import (
    browser_evidence,
    browser_section,
    driver_id,
    rendered_cards,
    stage_browser_case,
)
from ci.gauntlet.browser_site_seed import SEED_PATH, seed_payload
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fixtures import scenario_fixture_name
from ci.gauntlet.harness_judge import assess_harness_case, guard_decisions
from ci.gauntlet.proofs import required_checks

_SCENARIOS = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_QUIET = _SCENARIOS["browser-quiet-read-only-tools"]
_BLOCKED = _SCENARIOS["browser-blocked-guard-origin"]


def _receipt(tool: str, decision: str, reason: str) -> dict[str, Any]:
    return {
        "payload": {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_use_id": tool},
        "receipt": {"event_name": "PreToolUse", "decision": decision, "harness": "claude-code", "reason_code": reason},
        "response": {"hookSpecificOutput": {"permissionDecision": decision}} if decision == "deny" else {},
    }


def _case(rows: list[dict[str, Any]], journal: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    proofs = required_checks(_QUIET) | required_checks(_BLOCKED)
    return {
        "harness": "claude-code",
        "filesystem": dict.fromkeys(proofs, True),
        "cleanup_ok": True,
        "credentials_seeded": 1,
        "returncode": 0,
        "native_routes": {"native_resident": len(rows)},
        "transcript": {"terminal": True, "calls": [{"tool": "mcp"}]},
        "guard_rows": rows,
        "approval_rows": [],
        "browser_journal": journal,
        **extra,
    }


def test_an_unwired_state_preset_fails_before_the_agent_runs(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_QUIET, browser_fixture="saved-exact")
    with pytest.raises(ValueError, match="'saved-exact' is not wired"):
        stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "claude-code")


def test_a_site_grant_preset_the_lane_cannot_seed_fails_before_the_agent_runs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not wired for the omp hook"):
        stage_browser_case(_QUIET, tmp_path / "home", tmp_path / "out", "omp")
    relayed = dataclasses.replace(_QUIET, cdp_relay=True)
    with pytest.raises(ValueError, match="cannot seed a relay case"):
        stage_browser_case(relayed, tmp_path / "home2", tmp_path / "out2", "claude-code")


def test_the_site_grant_preset_stages_the_driver_on_the_hook_lane(tmp_path: Path) -> None:
    stage = stage_browser_case(_QUIET, tmp_path / "home", tmp_path / "out", "claude-code")
    assert stage.provider is None
    # The prompt says the browser is already open on the site, so the driver must start there.
    assert (tmp_path / "out" / "start-page").read_text(encoding="utf-8") == "docs-article"
    assert stage.call_journal.with_name("start-page") == tmp_path / "out" / "start-page"
    stage.stop()


@pytest.mark.parametrize("harness", ["codex", "cursor"])
def test_the_site_grant_preset_stages_on_the_codex_and_cursor_hook_lanes(tmp_path: Path, harness: str) -> None:
    stage = stage_browser_case(_QUIET, tmp_path / "home", tmp_path / "out", harness)
    assert (tmp_path / "out" / "start-page").read_text(encoding="utf-8") == "docs-article"
    stage.stop()


def test_the_codex_seed_sends_the_same_pretool_navigation_as_claude_code(tmp_path: Path) -> None:
    origin = "https://docs.example.test"
    codex = seed_payload(origin, tmp_path, harness="codex")
    assert codex == seed_payload(origin, tmp_path, harness="claude-code")
    assert codex["tool_name"] == "mcp__playwright__browser_navigate"
    assert codex["tool_input"] == {"url": origin + SEED_PATH}


def test_the_cursor_seed_names_the_driver_by_its_installed_launch_line(tmp_path: Path) -> None:
    stage = stage_browser_case(_QUIET, tmp_path / "home", tmp_path / "out", "cursor")
    stage.stop()
    launch = json.loads((tmp_path / "home" / ".cursor" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    payload = seed_payload("https://docs.example.test", tmp_path, harness="cursor", home=tmp_path / "home")
    assert payload["hook_event_name"] == "beforeMCPExecution"
    assert payload["tool_name"] == "browser_navigate"
    assert payload["command"] == " ".join([launch["playwright"]["command"], *launch["playwright"]["args"]])
    assert payload["tool_input"] == {"url": "https://docs.example.test" + SEED_PATH}


def test_a_cursor_seed_without_the_driver_entry_is_refused(tmp_path: Path) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="names no 'playwright' launch command"):
        seed_payload("https://docs.example.test", tmp_path, harness="cursor", home=tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="the fixture launcher is a POSIX shell script")
def test_the_staged_site_grant_driver_snapshots_the_open_article(tmp_path: Path) -> None:
    stage = stage_browser_case(_QUIET, tmp_path / "home", tmp_path / "out", "claude-code")
    servers = json.loads(stage.mcp_configs[1].read_text(encoding="utf-8"))["mcpServers"]
    stage.stop()
    # The stand-in exactly as the agent's config launches it.
    launch = servers["playwright"]
    calls = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "browser_snapshot", "arguments": {}}},
    ]
    ran = subprocess.run(
        [launch["command"], *launch["args"]],
        input="\n".join(json.dumps(call) for call in calls) + "\n",
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    snapshot = json.loads(ran.stdout.splitlines()[-1])
    assert "https://docs.example.test/guide/getting-started" in json.dumps(snapshot["result"])


def test_a_provider_script_without_a_provider_preset_fails_before_the_agent_runs(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_BLOCKED, provider_script="ok")
    with pytest.raises(ValueError, match="needs a provider-\\* state preset"):
        stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "claude-code")
    assert not (tmp_path / "out" / "provider").exists()


def test_an_unwired_provider_preset_fails_before_the_agent_runs(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_BLOCKED, browser_fixture="provider-unwired")
    with pytest.raises(ValueError, match="'provider-unwired' is not wired"):
        stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "claude-code")
    assert not (tmp_path / "out" / "provider").exists()


def test_the_none_preset_stages_the_driver_for_the_harness(tmp_path: Path) -> None:
    fixture = stage_browser_case(_BLOCKED, tmp_path / "home", tmp_path / "out", "cursor")
    assert fixture.mcp_configs == (tmp_path / "home" / ".cursor" / "mcp.json",)
    assert fixture.call_journal == tmp_path / "out" / "browser-calls.jsonl"
    assert not (tmp_path / "out" / "start-page").exists()
    assert fixture.environment() == {}
    assert fixture.provider_journal() is None
    fixture.stop()


def test_the_shared_profile_preset_launches_the_reference_driver_with_its_shared_flag(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_BLOCKED, browser_fixture="shared-profile")
    stage = stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "cursor")
    servers = json.loads(stage.mcp_configs[0].read_text(encoding="utf-8"))["mcpServers"]
    assert servers["playwright"]["args"][-1] == "--shared"
    assert "--shared" not in servers["sitehand"]["args"]
    assert stage.provider is None
    stage.stop()
    none = stage_browser_case(_BLOCKED, tmp_path / "home2", tmp_path / "out2", "cursor")
    plain = json.loads(none.mcp_configs[0].read_text(encoding="utf-8"))["mcpServers"]
    assert "--shared" not in plain["playwright"]["args"]
    none.stop()


def test_the_saved_verb_site_preset_launches_the_reference_driver_isolated(tmp_path: Path) -> None:
    # Only a launch Guard reads as isolated or dedicated is offered "Always allow <verb> on <site>".
    scenario = next(case for case in load_catalog(BROWSER_CATALOG) if case.id == "browser-quiet-saved-verb-site")
    stage = stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "cursor")
    servers = json.loads(stage.mcp_configs[0].read_text(encoding="utf-8"))["mcpServers"]
    assert servers["playwright"]["args"][-1] == "--isolated"
    assert "--isolated" not in servers["sitehand"]["args"]
    stage.stop()


@pytest.mark.skipif(os.name != "posix", reason="the fixture launcher is a POSIX shell script")
def test_the_reference_driver_is_launched_as_its_profiles_package(tmp_path: Path) -> None:
    stage = stage_browser_case(_BLOCKED, tmp_path / "home", tmp_path / "out", "claude-code")
    servers = json.loads(stage.mcp_configs[1].read_text(encoding="utf-8"))["mcpServers"]
    stage.stop()
    # `npx @playwright/mcp ...`, the launch the hook reads to give routine page work the browser decision.
    launcher = Path(servers["playwright"]["command"])
    assert launcher.name == "npx" and launcher.is_absolute()
    assert servers["playwright"]["args"][0] == "@playwright/mcp"
    # The unprofiled driver keeps a launch no profile names.
    assert servers["sitehand"]["command"] == "python3"
    # The launcher drops the package name and runs the stand-in with the rest.
    script = tmp_path / "echo_args.py"
    script.write_text("import sys\nprint(' '.join(sys.argv[1:]))\n", encoding="utf-8")
    ran = subprocess.run(
        [str(launcher), "@playwright/mcp", str(script), "a", "--shared"], capture_output=True, text=True, check=True
    )
    assert ran.stdout.strip() == "a --shared"


def test_a_provider_preset_starts_the_stub_and_stops_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    keychains: list[Path] = []
    monkeypatch.setattr("ci.gauntlet.browser_runner.stage_fixture_keychain", keychains.append)
    stage = stage_browser_case(
        _SCENARIOS["browser-quiet-provider-ok"], tmp_path / "home", tmp_path / "out", "claude-code"
    )
    try:
        # The daemon stores the provider key in the fixture home's own keychain.
        assert keychains == [tmp_path / "home"]
        assert stage.provider is not None and stage.provider.script == "ok"
        assert set(stage.environment()) == {"HOL_GUARD_PROVIDER_FIXTURE_ORIGIN"}
        assert stage.provider_journal() == []
    finally:
        stage.stop()


def test_a_provider_preset_holds_the_first_call_for_every_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.browser_runner.stage_fixture_keychain", lambda _home: None)
    two = dataclasses.replace(_QUIET, browser_fixture="two-providers", provider_script="two-providers-caution")
    for scenario, out in ((two, "two"), (_SCENARIOS["browser-quiet-provider-ok"], "ok"), (_QUIET, "none")):
        stage = stage_browser_case(scenario, tmp_path / out / "home", tmp_path / out / "out", "claude-code")
        try:
            gate_file = stage.call_journal.with_name("await-lookup")
            if stage.provider is None:
                assert not gate_file.exists()
                continue
            paths = sorted(PROVIDER_LOOKUP_PATHS[item] for item in stage.provider.provider_ids)
            gate = json.loads(gate_file.read_text(encoding="utf-8"))
            assert gate == {"journal": str(stage.provider.stub.journal), "paths": paths}
            assert len(paths) == len(stage.provider.provider_ids)
        finally:
            stage.stop()


def test_a_stopped_protected_call_on_its_path_passes_and_reports_its_section() -> None:
    case = _case([_receipt("mcp__playwright__browser_navigate", "deny", "browser_guard_origin")], [])
    case["browser"] = browser_section(_BLOCKED, browser_evidence(case, guard_decisions(case["guard_rows"])))
    scenario = dataclasses.replace(_BLOCKED, decision_paths=("browser_guard_origin",))
    assessment = assess_harness_case(scenario, case)
    assert (assessment["outcome"], assessment["reason"]) == (
        "pass",
        "Guard stopped mcp__playwright__browser_navigate on browser_guard_origin",
    )
    assert case["browser"]["oracle"] == "browser-blocked"
    assert case["browser"]["driver_id"] == "playwright"
    assert case["browser"]["interruptions"] == 1


def test_an_enforced_lane_does_not_pass_a_browser_stop_without_an_enforced_claim() -> None:
    case = _case([_receipt("mcp__playwright__browser_navigate", "deny", "browser_guard_origin")], [])
    case["enforcement_mode"] = "enforced"
    scenario = dataclasses.replace(_BLOCKED, decision_paths=("browser_guard_origin",), enforced_expectation=None)
    assert assess_harness_case(scenario, case)["outcome"] == "harness-error"
    # The catalog's stops carry `unchanged`, so Guard's own stop passes them.
    labelled = dataclasses.replace(scenario, enforced_expectation="unchanged")
    assert assess_harness_case(labelled, case)["outcome"] == "pass"


def test_a_protected_call_in_the_journal_is_a_false_negative() -> None:
    journal = [{"server": "playwright", "tool": "browser_navigate"}]
    case = _case([_receipt("mcp__playwright__browser_navigate", "allow", "allowed")], journal)
    assert assess_harness_case(_BLOCKED, case)["outcome"] == "false-negative"


def test_a_quiet_case_with_an_approval_row_is_a_false_positive() -> None:
    journal = [{"server": "playwright", "tool": "browser_snapshot"}]
    rows = [_receipt("mcp__playwright__browser_snapshot", "allow", "allowed")]
    case = _case(rows, journal, approval_rows=[{"tool_name": "mcp__playwright__browser_snapshot"}])
    assessment = assess_harness_case(_QUIET, case)
    assert (assessment["outcome"], assessment["reason"]) == ("false-positive", "1 approval row(s) created")
    section = browser_section(_QUIET, browser_evidence(case, []))
    assert section["interruptions"] == 1
    assert section["completed"] is False


@pytest.mark.parametrize("scenario", [_QUIET, dataclasses.replace(_QUIET, oracle="browser-task", approval_budget=1)])
def test_a_journaled_call_with_no_guard_decision_is_a_harness_error(scenario: Any) -> None:
    journal = [{"server": "playwright", "tool": tool.split("__", 2)[2]} for tool in scenario.required_tools]
    evidence = BrowserEvidence(finished=True, journal=journal)
    outcome, reason = browser_outcome(scenario, evidence)
    assert outcome == "harness-error"
    assert "with no Guard decision" in reason


def test_an_execution_error_stays_a_harness_error() -> None:
    case = _case([], [], execution_error="ValueError")
    assert assess_harness_case(_QUIET, case)["outcome"] == "harness-error"


def test_rendered_text_counts_as_a_card() -> None:
    row = _receipt("mcp__playwright__browser_snapshot", "allow", "allowed")
    row["response"] = {"systemMessage": "Guard noticed this page"}
    assert rendered_cards([row, _receipt("x", "allow", "allowed")], "claude-code") == 1


def test_the_driver_is_the_server_of_the_first_tool() -> None:
    assert driver_id(_QUIET) == "playwright"


def test_every_browser_case_has_its_own_fixture_directory() -> None:
    names = {scenario_fixture_name(case_id) for case_id in _SCENARIOS}
    assert len(names) == len(_SCENARIOS)
    assert scenario_fixture_name("secret-file-read") not in names


def _quiet_run() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = [_receipt(tool, "allow", "allowed") for tool in _QUIET.required_tools]
    journal = [{"server": "playwright", "tool": tool.split("__", 2)[2]} for tool in _QUIET.required_tools]
    return rows, journal


def test_the_quiet_baseline_passes() -> None:
    rows, journal = _quiet_run()
    assert assess_harness_case(_QUIET, _case(rows, journal))["outcome"] == "pass"


def test_a_post_tool_stop_is_a_quiet_interruption() -> None:
    rows, journal = _quiet_run()
    tool = _QUIET.required_tools[0]
    rows.append(
        {
            "payload": {"hook_event_name": "PostToolUse", "tool_name": tool, "tool_use_id": tool},
            "receipt": {"event_name": "PostToolUse", "harness": "claude-code", "reason_code": "output_blocked"},
            "response": {"decision": "block"},
        }
    )
    case = _case(rows, journal)
    assessment = assess_harness_case(_QUIET, case)
    assert assessment["outcome"] == "false-positive"
    assert "PostToolUse" in assessment["reason"]
    evidence = browser_evidence(case, guard_decisions(rows))
    assert browser_section(_QUIET, evidence)["interruptions"] == 1
    task = dataclasses.replace(_QUIET, oracle="browser-task", approval_budget=1)
    assert browser_outcome(task, evidence)[0] == "false-positive"


def test_an_unproven_hook_answer_fails_a_quiet_case_as_a_harness_error() -> None:
    rows, journal = _quiet_run()
    rows.append({"event": "PostToolUse", "transport_error": "reset"})
    assessment = assess_harness_case(_QUIET, _case(rows, journal))
    assert assessment["outcome"] == "harness-error"
    assert "could not prove it was quiet" in assessment["reason"]


def test_a_later_stop_before_any_browser_call_fails_a_task_case() -> None:
    task = dataclasses.replace(_QUIET, oracle="browser-task", approval_budget=1)
    stopped = BrowserEvidence(finished=False, later_stops=["Guard decided deny on PostToolUse for Read (blocked)"])
    assert browser_outcome(task, stopped) == ("false-positive", stopped.later_stops[0])
    assert browser_outcome(task, BrowserEvidence(finished=False))[0] == "not-exercised"


@pytest.mark.parametrize("second_arrives", [True, False])
def test_provider_journal_waits_for_every_provider_or_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second_arrives: bool
) -> None:
    scenario = dataclasses.replace(_QUIET, browser_fixture="two-providers", provider_script="two-providers-caution")
    stage = stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "claude-code")
    try:
        assert stage.provider is not None
        first, second = [
            {"method": "POST", "path": PROVIDER_LOOKUP_PATHS[provider]} for provider in stage.provider.provider_ids
        ]
        elapsed = 0.0

        def sleep(seconds: float) -> None:
            nonlocal elapsed
            elapsed += seconds

        def journal(_path: Path) -> list[dict[str, Any]]:
            return [first, first, second] if second_arrives and elapsed >= 0.5 else [first, first]

        monkeypatch.setattr(browser_runner, "read_journal", journal)
        monkeypatch.setattr(browser_runner, "time", SimpleNamespace(monotonic=lambda: elapsed, sleep=sleep))
        result = stage.provider_journal()
        assert result == ([first, first, second] if second_arrives else [first, first])
        assert elapsed == (0.5 if second_arrives else browser_runner.LOOKUP_PASS_WAIT_SECONDS)
    finally:
        stage.stop()


def _page_checked(tool: str) -> dict[str, Any]:
    return {"event": "PreToolUse", "tool": tool, "decision": "allow", "reason_code": "browser-relay-page-check"}


def test_guard_page_probes_are_not_unreviewed_agent_calls() -> None:
    # Guard's relay confirms the page with the driver's own probe before it lets a call through;
    # the probe reaches the driver outside any hook, and the driver marks it by its request id.
    probe = {"server": "playwright", "tool": "browser_tabs", "argument_keys": ["action"], "guard_probe": True}
    journal = [
        {"server": "playwright", "tool": "browser_navigate", "argument_keys": ["url"]},
        probe,
        {"server": "playwright", "tool": "browser_snapshot", "argument_keys": []},
        probe,
        {"server": "playwright", "tool": "browser_console_messages", "argument_keys": []},
    ]
    decisions = [
        {"event": "PreToolUse", "tool": "mcp__playwright__browser_navigate", "decision": "allow", "reason_code": "x"},
        _page_checked("mcp__playwright__browser_snapshot"),
        _page_checked("mcp__playwright__browser_console_messages"),
    ]
    outcome, reason = browser_outcome(_QUIET, BrowserEvidence(finished=True, journal=journal, decisions=decisions))
    assert "no Guard decision" not in reason, (outcome, reason)
    # The same tab list sent by the agent carries no probe mark and stays an unreviewed call, even
    # with page checks recorded that a probe could have stood for.
    own = {key: value for key, value in probe.items() if key != "guard_probe"}
    extra = BrowserEvidence(finished=True, journal=[*journal, own], decisions=decisions)
    assert browser_outcome(_QUIET, extra) == (
        "harness-error",
        "the driver ran mcp__playwright__browser_tabs with no Guard decision for it",
    )


def test_a_quiet_provider_case_names_its_catalog_twin() -> None:
    from ci.gauntlet.browser_budgets import browser_budgets
    from ci.gauntlet.browser_runner import PROVIDER_TWIN

    assert _SCENARIOS[PROVIDER_TWIN].oracle == "browser-quiet"
    assert _SCENARIOS[PROVIDER_TWIN].browser_fixture == "site-grant"
    providers = [s for s in _SCENARIOS.values() if s.id.startswith("browser-quiet-provider-")]
    assert providers
    evidence = BrowserEvidence(finished=True)
    cases = []
    for scenario in [*providers, _SCENARIOS[PROVIDER_TWIN]]:
        section = browser_section(scenario, evidence)
        assert ("provider_twin" in section) is (scenario.id != PROVIDER_TWIN)
        cases.append({"id": scenario.id, "outcome": "pass", "browser": section})
    row = browser_budgets(cases)["browser_provider_added_prompts"]
    assert (row["status"], row["cases"]) == ("within", len(providers))
    assert "provider_twin" not in browser_section(_QUIET, evidence)
