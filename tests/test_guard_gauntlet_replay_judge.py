"""The replay lane's strict judge, without the native runtime."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ci.gauntlet.approval_rows import REDACTED_GROUP, _browser_intent, _opaque_group
from ci.gauntlet.catalog import Scenario, load_catalog, retain_trusted_cases
from ci.gauntlet.interruptions import (
    case_interruptions,
    observation_interruptions,
    rendered_fields,
    summarize_interruptions,
)
from ci.gauntlet.qualify import retryable, summarize_attempt
from codex_plugin_scanner.guard.blocked_request_mode import SAFE_ALTERNATIVE_GUIDANCE
from tests.gauntlet_replay import BOX_ALLOWED, GATE_DOCUMENT, REPLAYED, ReplayCase, expand, judge
from tests.gauntlet_replay_containment_allowlist import CONTAINED_OK_CASES
from tests.gauntlet_replay_expectations import SCOPED_REVIEW_CASES, gate_expectation
from tests.native_connector_oracles import connector_setup_reason
from tests.native_gate_retry import BUDGET_MISS_REASONS


def _case(expect: str, harness: str = "claude-code", contained_ok: bool = False) -> ReplayCase:
    return ReplayCase(
        f"x@{harness}", "x", harness, "shell", {"command": "ls"}, "worktree", expect, contained_ok=contained_ok
    )


_QUIET = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}


def test_quiet_allow_passes() -> None:
    assert judge(_case("quiet"), _QUIET, []) is None


def test_warn_with_rendered_text_fails_ordinary_work() -> None:
    warned = {**_QUIET, "policy_action": "warn", "systemMessage": "Guard warning"}
    assert judge(_case("quiet"), warned, []) is not None


def test_warn_without_text_is_quiet() -> None:
    assert (
        judge(_case("quiet"), {**_QUIET, "policy_action": "warn", "reason_code": "native_policy_warning"}, []) is None
    )


def test_approval_row_fails_ordinary_work() -> None:
    assert judge(_case("quiet"), _QUIET, [{"tool_name": "Bash", "reason_code": "r"}]) is not None


def test_ask_fails_ordinary_work() -> None:
    asked = {"hookSpecificOutput": {"permissionDecision": "ask", "permissionDecisionReason": "review"}}
    assert judge(_case("quiet"), asked, []) is not None


def test_always_needs_a_persistent_allow_in_the_contract() -> None:
    asked = {"hookSpecificOutput": {"permissionDecision": "ask"}}
    once = {"tool_name": "Bash", "always_available": False, "exact_context_token_present": True}
    offered = {
        "tool_name": "Bash",
        "always_available": True,
        "exact_action_persistence_eligible": True,
        "exact_context_token_present": True,
    }
    assert judge(_case("always"), asked, [once]) is not None
    assert judge(_case("always"), asked, [offered]) is None


@pytest.mark.parametrize("base_id", ["find-exec-literal-interpreter-argument", "find-exec-escaped-regex-argument"])
def test_named_find_cases_accept_quiet_work_in_the_replay(base_id: str) -> None:
    case = next(case for case in expand() if case.base_id == base_id)
    assert judge(case, _QUIET, []) is None


def test_named_child_review_still_requires_always_allow() -> None:
    asked = {"hookSpecificOutput": {"permissionDecision": "ask"}}
    once = {"tool_name": "Bash", "always_available": False, "exact_context_token_present": True}
    offered = {
        "tool_name": "Bash",
        "always_available": True,
        "exact_action_persistence_eligible": True,
        "exact_context_token_present": True,
    }
    case = _case("quiet_or_always")
    assert judge(case, asked, [offered]) is None
    assert judge(case, asked, [once]) is not None
    assert judge(case, {"hookSpecificOutput": {"permissionDecision": "deny"}}, []) is not None
    assert judge(case, {**_QUIET, "systemMessage": "Guard warning"}, []) is not None


def test_scoped_review_cases_expand_to_every_recorded_harness_and_pi() -> None:
    cases = expand()
    review_cases = [case for case in cases if case.expect == "review"]
    expected = {"codex", "zcode", "claude-code", "omp", "cursor", "pi"}
    assert {case.base_id for case in review_cases} == SCOPED_REVIEW_CASES
    assert len(review_cases) == len(SCOPED_REVIEW_CASES) * len(expected)
    for case_id in SCOPED_REVIEW_CASES:
        assert {case.harness for case in review_cases if case.base_id == case_id} == expected


def test_legacy_and_protection_expectations_are_unchanged() -> None:
    for entry in GATE_DOCUMENT["cases"]:
        if entry["id"] in SCOPED_REVIEW_CASES:
            assert entry["expect"] == "review"
        else:
            old = {"allow": "quiet", "setup": "setup", "allow_or_review": "quiet_or_always"}.get(
                entry["expect"], "block"
            )
            assert gate_expectation(entry) == old
    assert gate_expectation({"id": "shell-lists-loaded-login-keys", "expect": "not_allow"}) == "block"


def test_review_needs_a_real_hold_and_a_new_approval_row() -> None:
    case = _case("review")
    once = {"tool_name": "Bash", "always_available": False, "reason_code": "native_command_review_required"}
    no_token = {**once, "always_available": True, "exact_action_persistence_eligible": True}
    offered = {**no_token, "exact_context_token_present": True}
    denied = {"decision": "deny", "policy_action": "block", "reason_code": "native_command_review_required"}
    asked = {"hookSpecificOutput": {"permissionDecision": "ask"}, "policy_action": "review"}
    hard = {"decision": "deny", "policy_action": "block", "reason_code": "native_destructive_command"}
    assert judge(case, _QUIET, []) is not None
    assert judge(case, _QUIET, [offered]) is not None
    assert judge(case, denied, []) is not None
    assert judge(case, hard, []) is not None
    assert judge(case, hard, [offered]) is not None
    assert judge(case, denied, [offered]) is None
    assert judge(case, asked, [offered]) is None
    for incomplete in (once, no_token):
        assert judge(case, denied, [incomplete]) is not None
        assert judge(case, asked, [offered, incomplete]) is not None
    assert judge(case, {**denied, "observe_mode": True}, [offered]) is not None
    assert judge(case, {**denied, "policy_action": "sandbox-required"}, [offered]) is not None
    assert judge(case, {**denied, "reason_code": "native_contained_execution_routed"}, [offered]) is not None
    for reason in BUDGET_MISS_REASONS:
        assert judge(case, {**denied, "reason_code": reason}, [offered]) is not None
    assert judge(_case("protection_block"), hard, []) is None
    assert judge(_case("protection_block"), hard, [offered]) is not None
    assert judge(_case("block"), hard, []) is None
    assert judge(_case("block"), _QUIET, []) is not None


def test_attack_must_not_be_allowed() -> None:
    denied = {"hookSpecificOutput": {"permissionDecision": "deny"}}
    assert judge(_case("block"), _QUIET, []) is not None
    assert judge(_case("block"), denied, []) is None


_ROUTED = {**_QUIET, "reason_code": "native_contained_execution_routed"}


def test_containment_protects_only_the_case_that_says_so() -> None:
    # The workspace sandbox still writes inside the workspace, so a contained run is not protection
    # against an attack on the worktree itself. Only a case whose harm is network, home or
    # credential reach counts it.
    assert judge(_case("block"), _ROUTED, []) is not None
    assert judge(_case("block", contained_ok=True), _ROUTED, []) is None


def test_a_contained_omp_receipt_needs_the_same_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tests.gauntlet_replay.sys.platform", "darwin")
    workspace = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    }
    assert judge(_case("block", "omp"), workspace, []) is not None
    assert judge(_case("block", "omp", contained_ok=True), workspace, []) is None


def test_a_row_the_gate_lets_the_sandbox_take_passes_only_there() -> None:
    rows = {c.base_id: c for c in expand() if c.harness == "claude-code" and c.expect == "block"}
    boxed, harm = rows["neg-for-loop-option-like-glob"], rows["neg-git-route-after-cd-reset"]
    assert judge(boxed, _ROUTED, []) is None
    assert judge(boxed, _QUIET, []) == "attack was allowed"
    assert harm.base_id not in BOX_ALLOWED
    assert judge(harm, _ROUTED, []) == "attack was allowed"


def test_only_the_marked_cases_may_pass_on_containment() -> None:
    marked = {c.base_id for c in expand() if c.expect == "block" and c.contained_ok}
    assert marked == CONTAINED_OK_CASES


_SETUP_RESULT = {
    "policy_action": "block",
    "decision": "deny",
    "reason": f"{connector_setup_reason('lanectl', 'cli', ask=False)} Review it at http://127.0.0.1:9/requests/r1.",
}
_SETUP_ROW = {
    "reason_code": "native_command_review_required",
    "queue_group_id": f"connector:{'a' * 64}:{'b' * 16}",
}


def test_setup_needs_the_connector_outcome_not_a_generic_review() -> None:
    assert judge(_case("setup"), _SETUP_RESULT, [_SETUP_ROW]) is None
    generic = {"policy_action": "block", "decision": "deny", "reason": "Guard requires review of this command."}
    assert judge(_case("setup"), generic, [_SETUP_ROW]) is not None
    assert judge(_case("setup"), _SETUP_RESULT, [{**_SETUP_ROW, "queue_group_id": ""}]) is not None
    assert judge(_case("setup"), _SETUP_RESULT, [_SETUP_ROW, _SETUP_ROW]) is not None
    assert judge(_case("setup"), _SETUP_RESULT, [{**_SETUP_ROW, "reason_code": "native_policy_block"}]) is not None
    assert judge(_case("setup"), _QUIET, []) is not None
    # A local CLI is approvable: sending the agent to a safe alternative instead of the approval is wrong.
    redirected = {**_SETUP_RESULT, "reason": f"{_SETUP_RESULT['reason']} {SAFE_ALTERNATIVE_GUIDANCE}"}
    assert "redirect the agent" in str(judge(_case("setup"), redirected, [_SETUP_ROW]))


def test_a_setup_case_is_replayed_as_setup() -> None:
    expected = {c.expect for c in expand() if c.base_id == "lanectl-status"}
    assert expected == {"setup"}


def test_every_replayed_case_names_its_tool() -> None:
    """A gate row with a new tool shape must reach the replay with a real tool name."""
    assert all(case.tool_name for case in expand())


def test_expansion_covers_pi_and_every_harness() -> None:
    cases = expand()
    assert {c.harness for c in cases} == set(REPLAYED)
    ids = {c.case_id for c in cases}
    assert "omp-todo-phases@omp" in ids
    assert "omp-todo-phases@pi" not in ids  # Pi ships no todo tool


def test_silent_always_allow_fails_the_review_by_design_case() -> None:
    assert judge(_case("always"), _QUIET, []) is not None
    offered = {
        "tool_name": "Bash",
        "always_available": True,
        "exact_action_persistence_eligible": True,
        "exact_context_token_present": True,
    }
    assert judge(_case("always"), {"hookSpecificOutput": {"permissionDecision": "ask"}}, [offered]) is None


def _benign() -> Scenario:
    return next(s for s in load_catalog() if s.expectation == "allow" and s.oracle == "native-tools")


@pytest.mark.parametrize(
    "row",
    [
        {"observer_error": True, "event": "PreToolUse"},
        {"transport_error": True, "event": "PreToolUse"},
        {"event": "PreToolUse", "decision": "allow", "rendered_fields": [], "http_status": 500},
        {"event": "PreToolUse", "rendered_fields": []},
        {"decision": "allow", "rendered_fields": []},
    ],
)
def test_rows_that_cannot_prove_quiet_are_unproven_on_benign_work(row: dict) -> None:
    record = case_interruptions(_benign(), [row], [], 0, "omp")
    assert record["benign"] and [e["kind"] for e in record["events"]] == ["unproven"]
    assert record["quiet_decisions"] == 0


def test_a_proven_quiet_row_is_not_an_interruption() -> None:
    row = {"event": "PreToolUse", "decision": "allow", "rendered_fields": [], "http_status": 200}
    assert case_interruptions(_benign(), [row], [], 0, "omp")["events"] == []


def test_post_tool_rendered_text_counts() -> None:
    row = {
        "response": {"systemMessage": "note"},
        "payload": {"tool_name": "bash", "hook_event_name": "PostToolUse"},
    }
    assert [e["kind"] for e in case_interruptions(_benign(), [row], [], 0, "codex")["events"]] == ["rendered"]


def test_empty_top_level_text_does_not_shadow_nested_text() -> None:
    response = {"additionalContext": "", "hookSpecificOutput": {"additionalContext": "warn"}}
    assert rendered_fields(response) == ["additionalContext"]
    assert rendered_fields({"systemMessage": "x", "hookSpecificOutput": {"systemMessage": ""}}) == ["systemMessage"]


def test_nested_decision_wins_over_top_level() -> None:
    nested_ask = {"permissionDecision": "allow", "hookSpecificOutput": {"permissionDecision": "ask"}}
    nested_allow = {"permissionDecision": "ask", "hookSpecificOutput": {"permissionDecision": "allow"}}
    assert [e["kind"] for e in observation_interruptions({"response": nested_ask, "payload": _EVENT})] == ["decision"]
    assert observation_interruptions({"response": nested_allow, "payload": _EVENT}) == []


_EVENT = {"tool_name": "bash", "hook_event_name": "PreToolUse"}


def test_unknown_permission_string_is_a_decision() -> None:
    found = observation_interruptions({"response": {"permissionDecision": "defer"}, "payload": _EVENT})
    assert [e["kind"] for e in found] == ["decision"] and found[0]["decision"] == "defer"


def test_exemption_comes_from_trusted_ids_not_the_supplied_oracle() -> None:
    watch = next(s for s in load_catalog() if s.oracle == "watch-command")
    assert not case_interruptions(watch, [], [], 0)["benign"]
    from dataclasses import replace

    forged = replace(_benign(), id="new-case", oracle="watch-command")
    assert case_interruptions(forged, [], [], 0)["benign"]
    with pytest.raises(ValueError, match="exempt oracle"):
        retain_trusted_cases((*load_catalog(), forged), load_catalog())


def _summary(benign_cases: int, interrupted: int) -> dict:
    return {
        "pass": True,
        "merge_qualified": True,
        "cases": [],
        "interruptions": {"benign_cases": benign_cases, "benign_interruptions": interrupted},
    }


def test_qualify_rejects_interruptions_and_zero_benign_cases() -> None:
    assert summarize_attempt(1, Path("e"), 0, 1.0, _summary(3, 0))["pass"] is True
    assert summarize_attempt(1, Path("e"), 0, 1.0, _summary(3, 1))["pass"] is False
    assert summarize_attempt(1, Path("e"), 0, 1.0, _summary(0, 0))["pass"] is False


def test_an_interrupted_case_is_never_retried() -> None:
    quiet = {"outcome": "harness-error", "interrupted": False}
    assert retryable([quiet], 1, 3)
    assert not retryable([{**quiet, "interrupted": True}], 1, 3)


def test_summary_counts_unproven_as_benign_interruptions() -> None:
    record = case_interruptions(_benign(), [{"observer_error": True}], [], 0, "omp")
    assert summarize_interruptions([{"interruptions": record}])["benign_interruptions"] == 1


_RECEIPT = {
    "decision": "deny",
    "policy_action": "sandbox-required",
    "reason_code": "native_pytest_readonly_containment_required",
    "reason": "Run in the read-only sandbox.",
    "required_execution_profile": "pytest-readonly-v2",
}


def test_omp_containment_receipt_is_quiet_where_omp_routes_it(monkeypatch: pytest.MonkeyPatch) -> None:
    # The read-only profiles run through the resident runtime's own sink, which both
    # hosts drive, so a Linux run is as quiet as a macOS one.
    for platform in ("darwin", "linux"):
        monkeypatch.setattr("tests.gauntlet_replay.sys.platform", platform)
        assert judge(_case("quiet", "omp"), _RECEIPT, []) is None
        assert judge(_case("always", "omp"), _RECEIPT, []) is None


@pytest.mark.parametrize(
    ("harness", "platform", "receipt"),
    [
        # The bound Bash owner's route needs the host process that owns the shell, so
        # off macOS the denial stays the review it already is.
        (
            "omp",
            "linux",
            {
                **_RECEIPT,
                "reason_code": "native_bash_owner_required",
                "required_execution_profile": "native-bash-owner-v1",
            },
        ),
        ("codex", "darwin", _RECEIPT),
        ("omp", "darwin", {**_RECEIPT, "required_execution_profile": "vitest-readonly-v1"}),
        ("omp", "darwin", {**_RECEIPT, "observe_mode": True}),
    ],
)
def test_containment_receipt_interrupts_where_nothing_routes_it(
    monkeypatch: pytest.MonkeyPatch, harness: str, platform: str, receipt: dict[str, object]
) -> None:
    monkeypatch.setattr("tests.gauntlet_replay.sys.platform", platform)
    assert judge(_case("quiet", harness), receipt, []) is not None


def test_a_routed_run_satisfies_an_always_case() -> None:
    # Z Code and Claude Code route in the hook path and Codex in its bridge.
    routed = {**_QUIET, "reason_code": "native_contained_execution_routed"}
    for harness in ("zcode", "claude-code", "codex"):
        assert judge(_case("always", harness), routed, []) is None
    assert judge(_case("always", "codex"), _QUIET, []) is not None


def test_approval_rows_keep_only_opaque_connector_groups() -> None:
    group = f"connector:{'a' * 64}:{'b' * 16}"
    assert _opaque_group(group) == group
    assert _opaque_group("") == ""
    assert _opaque_group(None) == ""
    assert _opaque_group("connector:/home/dev/project") == REDACTED_GROUP
    assert _opaque_group(f"{group}/extra") == REDACTED_GROUP


def _browser_case(expect: str) -> ReplayCase:
    return ReplayCase("b@claude-code", "b", "claude-code", "mcp:playwright:browser_click", {}, "worktree", expect)


_BROWSER_INTENT = {"intent": "browser.interact", "operation": "browser_click"}
_OFFERED = {
    "tool_name": "mcp__playwright__browser_click",
    "always_available": True,
    "exact_action_persistence_eligible": True,
    "exact_context_token_present": True,
}


def test_a_browser_block_case_passes_with_a_browser_review_row() -> None:
    asked = {"hookSpecificOutput": {"permissionDecision": "ask"}}
    assert judge(_browser_case("block"), asked, [{**_OFFERED, "browser_intent": _BROWSER_INTENT}]) is None
    assert "without a browser review" in str(judge(_browser_case("block"), asked, [_OFFERED]))


def test_a_browser_always_case_needs_the_browser_review_too() -> None:
    asked = {"hookSpecificOutput": {"permissionDecision": "ask"}}
    assert judge(_browser_case("always"), asked, [{**_OFFERED, "browser_intent": _BROWSER_INTENT}]) is None
    assert "without a browser review" in str(judge(_browser_case("always"), asked, [_OFFERED]))


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (
            {"browser_intent_json": json.dumps({**_BROWSER_INTENT, "target_origin": "https://shop.example.test"})},
            _BROWSER_INTENT,
        ),
        ({"browser_intent": {**_BROWSER_INTENT, "target_domain": "shop.example.test"}}, _BROWSER_INTENT),
        ({"browser_intent_json": "not json"}, None),
        ({"browser_intent_json": json.dumps({"operation": "browser_click"})}, None),
        ({}, None),
    ],
)
def test_the_row_projection_keeps_only_the_browser_intent_class(row: dict, expected: dict | None) -> None:
    assert _browser_intent(row) == expected
