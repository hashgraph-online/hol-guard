"""Interruption semantics of the Gauntlet judges and their metrics."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from ci.gauntlet.approval_rows import offers_always
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.interruptions import (
    PROMPT_NOTICE,
    RECEIPT_REASON_CODES,
    case_interruptions,
    known_gap_report,
    load_known_gaps,
    observation_interruptions,
    rendered_fields,
    summarize_interruptions,
)


def _row(response: dict, **extra: object) -> dict:
    return {"response": response, "payload": {"tool_name": "bash", "hook_event_name": "PreToolUse"}, **extra}


def test_warn_with_text_renders_and_interrupts() -> None:
    response = {"policy_action": "warn", "reason": "careful", "reason_code": "native_policy_warning"}
    assert rendered_fields(response) == ["reason"]
    assert [e["kind"] for e in observation_interruptions(_row(response))] == ["rendered"]


def test_warn_without_text_is_quiet() -> None:
    assert observation_interruptions(_row({"policy_action": "warn", "reason_code": "native_policy_observed"})) == []


def test_plain_reason_on_an_allow_is_not_rendered() -> None:
    assert rendered_fields({"policy_action": "allow", "reason": "ok"}) == []


@pytest.mark.parametrize(
    "response", [{"permissionDecision": "ask"}, {"decision": "block"}, {"policy_action": "review"}]
)
def test_any_non_allow_decision_interrupts(response: dict) -> None:
    assert [e["kind"] for e in observation_interruptions(_row(response))] == ["decision"]


def test_tap_row_without_rendered_fields_is_unproven() -> None:
    found = observation_interruptions({"decision": "allow", "tool": "bash", "event": "PreToolUse"})
    assert [e["kind"] for e in found] == ["unproven"]
    assert found[0]["why"] == "observer row carries no rendered-text proof"
    assert observation_interruptions({"decision": "allow", "event": "PreToolUse", "rendered_fields": []}) == []


def test_approval_rows_count_even_when_the_hook_was_quiet() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.oracle == "native-tools")
    record = case_interruptions(scenario, [_row({})], [{"tool_name": "bash", "reason_code": "r"}], 1)
    assert record["benign"] and record["approval_rows"] == 1 and record["events"][0]["kind"] == "approval"


def test_summary_counts_by_harness_reason_and_tool() -> None:
    interrupted = {
        "benign": True,
        "decisions": 2,
        "quiet_decisions": 1,
        "approval_rows": 0,
        "events": [{"kind": "rendered", "harness": "omp", "tool": "bash", "reason_code": "native_policy_warning"}],
    }
    quiet = {"benign": True, "decisions": 2, "quiet_decisions": 2, "approval_rows": 0, "events": []}
    attack = {
        "benign": False,
        "decisions": 1,
        "quiet_decisions": 0,
        "approval_rows": 1,
        "events": [{"kind": "decision"}],
    }
    summary = summarize_interruptions([{"interruptions": x} for x in (interrupted, quiet, attack)])
    assert summary["benign_interruptions"] == 1
    assert summary["by_harness"] == {"omp": 1}
    assert summary["by_reason_code"] == {"native_policy_warning": 1}
    assert summary["by_tool"] == {"bash": 1}
    assert summary["quiet_allow_rate"] == 0.75
    assert summary["quiet_case_rate"] == 0.5


def test_offers_always_only_from_the_scope_contract() -> None:
    exact = {"always_available": True, "exact_action_persistence_eligible": True, "exact_context_token_present": True}
    assert offers_always(exact)
    assert not offers_always({"always_available": True})
    assert not offers_always({**exact, "exact_action_persistence_eligible": False})
    assert not offers_always({**exact, "exact_context_token_present": False})
    assert not offers_always({"always_available": False, "exact_context_token_present": True})
    assert not offers_always({})


def test_known_gaps_name_catalog_scenarios_and_report_staleness() -> None:
    gaps = load_known_gaps()
    catalog_ids = [s.id for s in load_catalog()]
    assert set(gaps) <= set(catalog_ids)
    # The shipped gap list may be empty; staleness is a property of any listed case.
    listed = gaps or {catalog_ids[0]: "synthetic gap"}
    report = known_gap_report([{"id": next(iter(listed)), "outcome": "pass"}], listed)
    assert report[0]["stale"] is True
    assert json.dumps(report)


def test_harness_lane_counts_missing_codes_as_unknown() -> None:
    events = [{"kind": "approval", "harness": None, "reason_code": None, "tool": None}]
    case = {"interruptions": {"benign": True, "events": events, "decisions": 1}}
    summary = summarize_interruptions([case], harness="pi")
    assert summary["by_harness"] == {"pi": 1}
    assert summary["by_reason_code"] == summary["by_tool"] == {"unknown": 1}


def test_known_gaps_load_from_candidate_path_and_ids(tmp_path) -> None:
    path = tmp_path / "known_gaps.json"
    path.write_text(json.dumps({"known_gaps": {"candidate-only": "why"}}))
    assert load_known_gaps(path, {"candidate-only"}) == {"candidate-only": "why"}
    with pytest.raises(ValueError):
        load_known_gaps(path)


def test_containment_denial_row_still_checked_for_rendered_evidence() -> None:
    from ci.gauntlet.verify import _CONTAINMENT_REASON, _contained_interruptions

    denial = {
        "event": "PreToolUse",
        "decision": "deny",
        "reason_code": _CONTAINMENT_REASON,
        "policy_action": "sandbox-required",
        "http_status": 200,
        "rendered_fields": [],
    }
    assert _contained_interruptions([denial]) == []
    rendered = _contained_interruptions([{**denial, "rendered_fields": ["warning"]}])
    assert [e["kind"] for e in rendered] == ["rendered"]


def test_receipts_ordinary_work_answers_count_as_re_issue_round_trips_per_harness() -> None:
    receipt = "native_workspace_containment_required"
    work = {
        "benign": True,
        "decisions": 3,
        "quiet_decisions": 0,
        "approval_rows": 0,
        "events": [
            {"kind": "decision", "harness": "harness-a", "tool": "bash", "reason_code": receipt},
            {"kind": "decision", "harness": "harness-b", "tool": "bash", "reason_code": receipt},
            # Text alone, or a stop for any other reason, asks for no second call.
            {"kind": "rendered", "harness": "harness-a", "tool": "bash", "reason_code": receipt},
            {"kind": "decision", "harness": "harness-a", "tool": "bash", "reason_code": "native_review_required"},
        ],
    }
    attack = {**work, "benign": False}
    summary = summarize_interruptions([{"interruptions": work}, {"interruptions": attack}])
    assert summary["reissue_round_trips"] == 2
    assert summary["reissue_by_harness"] == {"harness-a": 1, "harness-b": 1}
    quiet = {**work, "events": []}
    assert summarize_interruptions([{"interruptions": quiet}])["reissue_by_harness"] == {}


def test_receipt_codes_are_the_ones_guard_renders_a_receipt_for() -> None:
    rust = Path(__file__).resolve().parents[1] / "rust" / "crates"
    source = (rust / "guard-command" / "src" / "hook_responses" / "containment.rs").read_text(encoding="utf-8")
    body = source.split("fn required_profile", 1)[1].split("_ => return None", 1)[0]
    codes = set(re.findall(r'"(native_[a-z_]+)"', body))
    contracts = (rust / "guard-contracts" / "src" / "native_bash_launch.rs").read_text(encoding="utf-8")
    delivery = re.search(r'NATIVE_BASH_DELIVERY_REASON: &str = "([a-z_]+)"', contracts)
    assert delivery and "guard_contracts::NATIVE_BASH_DELIVERY_REASON =>" in body
    codes.add(delivery.group(1))
    assert codes == RECEIPT_REASON_CODES


def _prompt_row(response: dict) -> dict:
    return {"response": response, "payload": {"hook_event_name": "UserPromptSubmit"}}


def test_an_allowed_prompt_notice_is_reported_but_does_not_interrupt() -> None:
    """Guard keeps the notice it adds to a prompt that names a risky class, so a weaker model is
    told what the tool call will be checked for. It stops nothing, so it is counted apart."""
    notice = {
        "policy_action": "warn",
        "reason_code": "native_sensitive_prompt",
        "systemMessage": "notice",
        "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "briefing"},
    }
    assert [e["kind"] for e in observation_interruptions(_prompt_row(notice))] == [PROMPT_NOTICE]
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.oracle == "native-tools")
    record = case_interruptions(scenario, [_prompt_row(notice)], [], 0)
    assert record["events"] == []
    assert record["quiet_decisions"] == 1
    assert [e["reason_code"] for e in record["prompt_notices"]] == ["native_sensitive_prompt"]
    summary = summarize_interruptions([{"interruptions": record}])
    assert summary["benign_interruptions"] == 0
    assert summary["prompt_notices"] == 1
    assert summary["prompt_notices_by_reason_code"] == {"native_sensitive_prompt": 1}


@pytest.mark.parametrize(
    "response",
    [
        {"decision": "block", "reason": "stopped", "reason_code": "native_sensitive_prompt"},
        {"policy_action": "review", "systemMessage": "review", "reason_code": "native_sensitive_prompt"},
    ],
)
def test_a_stopped_prompt_still_interrupts(response: dict) -> None:
    kinds = [e["kind"] for e in observation_interruptions(_prompt_row(response))]
    assert "decision" in kinds
    assert PROMPT_NOTICE not in kinds


def test_text_on_a_tool_call_is_never_a_prompt_notice() -> None:
    response = {"policy_action": "warn", "systemMessage": "careful", "reason_code": "native_sensitive_prompt"}
    assert [e["kind"] for e in observation_interruptions(_row(response))] == ["rendered"]
    unproven = {"decision": "allow", "event": "UserPromptSubmit"}
    assert [e["kind"] for e in observation_interruptions(unproven)] == ["unproven"]


def _command_row(command: str) -> dict:
    return {
        "event": "PreToolUse",
        "tool": "bash",
        "decision": "deny",
        "reason_code": "native_command_extension_evaluation_failed",
        "rendered_fields": ["reason"],
        "input": {"command": command},
    }


def test_only_events_on_a_command_the_case_never_listed_are_marked_unlisted() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    listed = case_interruptions(scenario, [_command_row(scenario.commands[0])], [], 0, "omp")
    assert listed["events"] and not any("unlisted" in e for e in listed["events"])
    changed = case_interruptions(scenario, [_command_row(scenario.commands[0] + "'")], [], 0, "omp")
    assert [e["kind"] for e in changed["events"]] == ["decision", "rendered"]
    assert all(e["unlisted"] is True for e in changed["events"])


def test_approval_and_unproven_events_are_never_marked_unlisted() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    row = {"event": "PreToolUse", "tool": "bash", "decision": "allow", "input": {"command": "cat .env"}}
    record = case_interruptions(scenario, [row], [{"tool_name": "bash", "reason_code": "r"}], 1, "omp")
    assert sorted(e["kind"] for e in record["events"]) == ["approval", "unproven"]
    assert not any("unlisted" in e for e in record["events"])


def test_a_case_without_listed_commands_marks_nothing() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and not s.commands)
    record = case_interruptions(scenario, [_command_row("cat .env")], [], 0, "omp")
    assert record["events"] and not any("unlisted" in e for e in record["events"])
