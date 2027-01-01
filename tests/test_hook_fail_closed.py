from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_render
from codex_plugin_scanner.guard.hook_review import hook_fail_closed
from codex_plugin_scanner.guard.hook_review.hook_fail_closed import (
    fail_closed_pre_tool,
)
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.native_hook_review_pause import select_review_pause

_HOME = Path("unused-guard-home")


def test_scalar_pending_uses_the_original_deadline_and_rejects_a_changed_deny(monkeypatch):
    calls = []

    def render(harness, event, **kwargs):
        calls.append((harness, event, kwargs["guard_home"], kwargs["deadline"]))
        return {"decision": "allow"}

    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_response", render)
    expected = hook_fail_closed.kept_for_retry("pi")
    assert not calls
    assert hook_fail_closed.kept_for_retry("pi", guard_home=_HOME, deadline=9) == expected
    assert calls == [("pi", "PreToolUse", _HOME, 9)]


def _queue_delivery(
    harness: str,
    verdict: Mapping[str, object],
    *,
    approval: dict[str, str] | None,
    guard_home: Path,
    queued: bool = True,
    expired: bool = True,
) -> dict[str, object]:
    """Exercise the worker's queue continuation without a resident renderer."""
    calls = []

    def enqueue(step: dict[str, object]) -> dict[str, object]:
        calls.append(step["op"])
        if step["op"] == "command_block":
            return {"ok": True, "response": None}
        if step["op"] == "saved_decision":
            return {"ok": True, "answered": False, "expired": False}
        return {"ok": True, "queued": queued, "expired": expired, "approval": approval or {}, "home": str(guard_home)}

    result = select_review_pause(
        object(),
        harness=harness,
        workspace=None,
        deadline=None,
        claim_saved_approval=False,
        claimed_saved_allow_hash=None,
        claimed_approval_request_id=None,
        custom=False,
        delivery=enqueue,
        verdict=verdict,
        payload={},
        relay_launch=None,
        review_evidence={
            "policy_binding_valid": True,
            "binding": "bound-identity",
            "token": "exact",
            "once_only_reason": None,
            "payload_facts": {
                "is_command": True,
                "tool_name": "Bash",
                "launch_target": "git status",
                "artifact_id": "codex:bash",
                "connector_candidate": False,
                "receipt_only": False,
                "package_review_reason": None,
            },
        },
    )
    assert calls == ["command_block", "saved_decision", "enqueue"]
    assert isinstance(result.response, dict)
    return result.response


@pytest.mark.parametrize("harness", ["pi", "omp", "grok", "openclaw"])
def test_flat_harnesses_get_a_fixed_deny(harness: str) -> None:
    rendered = fail_closed_pre_tool(harness)
    assert rendered["decision"] == "deny"
    assert rendered["policy_action"] == "block"
    assert rendered["reason_code"] == "native_hook_render_unavailable"


def test_hermes_blocks_and_other_harnesses_use_the_hook_envelope() -> None:
    assert fail_closed_pre_tool("hermes")["decision"] == "block"
    rendered = fail_closed_pre_tool("claude_code")
    assert rendered["hookSpecificOutput"] == {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": "HOL Guard could not complete native review safely.",
    }


def test_review_queue_failure_stays_blocked_if_resident_cannot_render(tmp_path: Path) -> None:
    response = _queue_delivery("codex", {}, approval=None, guard_home=tmp_path, queued=False)
    assert response == fail_closed_pre_tool(
        "codex",
        reason_code="native_review_queue_failed",
        reason="HOL Guard could not record this review for approval.",
    )
    hook_output = response["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "deny"
    assert "approval_url" not in response


def test_standalone_queue_failure_never_needs_the_original_verdict(tmp_path: Path):
    response = _queue_delivery("pi", {"decision": "allow"}, approval=None, guard_home=tmp_path, queued=False)
    assert response["decision"] == "deny"
    assert response["reason_code"] == "native_review_queue_failed"
    assert "approval_url" not in response


def test_bound_fail_closed_pre_tool_prefers_the_native_renderer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, object] = {}

    def render(harness: str, event_name: str, **kwargs: object) -> dict[str, object]:
        seen.update(harness=harness, event_name=event_name, **kwargs)
        return {"decision": "deny", "from": "rust"}

    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_response", render)
    response = fail_closed_pre_tool(
        "pi",
        reason="Unavailable.",
        reason_code="native_hook_worker_unavailable",
        guard_home=tmp_path,
        deadline=12.0,
    )
    assert response == {"decision": "deny", "from": "rust"}
    assert seen == {
        "harness": "pi",
        "event_name": "PreToolUse",
        "reason": "Unavailable.",
        "reason_code": "native_hook_worker_unavailable",
        "guard_home": tmp_path,
        "deadline": 12.0,
    }


def test_bound_fail_closed_pre_tool_uses_standalone_renderer_without_resident(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(native_hook_render, "native_render_cli", lambda *_args, **_kwargs: None)

    def render(feature: str, command: str, request: dict[str, object], **kwargs: object) -> dict[str, object]:
        assert feature == "native-hook-availability-response-v1"
        assert command == "hook-unavailable-event"
        assert request["event_name"] == "PreToolUse"
        assert kwargs["bounded_input"] is True
        return {"decision": "deny", "reason": request["reason"]}

    monkeypatch.setattr(runtime_request, "runtime_answer", render)
    assert fail_closed_pre_tool("pi", reason="Unavailable.", guard_home=tmp_path) == {
        "decision": "deny",
        "reason": "Unavailable.",
    }


def test_unavailable_resident_never_renders_an_allow() -> None:
    allowed = {"decision": "allow", "policy_action": "allow"}
    assert _queue_delivery("pi", allowed, approval=None, guard_home=_HOME)["decision"] == "deny"
    assert _queue_delivery("codex", allowed, approval=None, guard_home=_HOME)["policy_action"] == "block"


def test_unavailable_verdict_uses_the_native_fail_closed_renderer() -> None:
    response = _queue_delivery("pi", {"decision": "allow", "minimum_action": "allow"}, approval=None, guard_home=_HOME)
    assert response == fail_closed_pre_tool("pi")


def test_review_outage_uses_standalone_native_verdict() -> None:
    url = "http://127.0.0.1/approval"
    response = _queue_delivery(
        "pi",
        {"decision": "deny", "reason": f"Approve it here: {url}.", "tool_input": {"omitted": True}},
        approval={"approval_url": url},
        guard_home=_HOME,
    )
    assert response["decision"] == "deny"
    assert response["reason"] == "Approve it here."
    assert "omitted" not in str(response)


def test_paused_review_excludes_store_fields(tmp_path: Path) -> None:
    approval = {"request_id": "r", "status": "private-store-field"}
    rendered = _queue_delivery("pi", {"reason": "needs review"}, approval=approval, guard_home=tmp_path, expired=False)
    assert rendered["decision"] == "deny"
    assert "private-store-field" not in str(rendered)


@pytest.mark.parametrize("harness", ["omp", "codex"])
def test_blocking_verdict_keeps_its_reason_when_render_fails(harness: str) -> None:
    verdict = {
        "decision": "deny",
        "minimum_action": "require-reapproval",
        "reason": "Copying .env needs a fresh approval.",
        "reason_code": "native_policy_reapproval_required",
    }
    rendered = _queue_delivery(harness, verdict, approval=None, guard_home=_HOME)
    assert rendered["policy_action"] == "block"
    assert rendered["reason_code"] == "native_policy_reapproval_required"
    assert "Copying .env needs a fresh approval." in str(rendered)


def test_review_render_failure_keeps_the_verdict_reason_code() -> None:
    verdict = {"decision": "deny", "reason": "Needs review.", "reason_code": "native_pre_tool_review"}
    approval = {"approval_url": "http://127.0.0.1/a", "request_id": "r"}
    rendered = _queue_delivery("omp", verdict, approval=approval, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_pre_tool_review"
    assert rendered["reason"] == "Needs review."


def test_allow_verdict_that_failed_to_render_keeps_the_unavailable_code() -> None:
    rendered = _queue_delivery(
        "omp",
        {"decision": "allow", "minimum_action": "allow", "reason_code": "native_allow", "reason": "fine"},
        approval=None,
        guard_home=_HOME,
    )
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_hook_render_unavailable"
    assert rendered["reason"] == "HOL Guard could not complete native review safely."


def test_allow_decision_over_a_blocking_floor_keeps_the_verdict_reason() -> None:
    verdict = {
        "decision": "allow",
        "minimum_action": "require-reapproval",
        "reason_code": "native_policy_reapproval_required",
        "reason": "Copying .env needs a fresh approval.",
    }
    rendered = _queue_delivery("omp", verdict, approval=None, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_policy_reapproval_required"
    assert rendered["reason"] == "Copying .env needs a fresh approval."


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_no_renderer_returns_only_the_fixed_deny(decision: str, monkeypatch: pytest.MonkeyPatch) -> None:
    url = "/approvals/unsigned"
    verdict = {"decision": decision, "minimum_action": "warn", "reason": url, "reason_code": "unverified"}
    from codex_plugin_scanner.guard.hook_review.hook_native_review_approval import pause_native_pre_tool_for_approval

    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_response", lambda *a, **kw: None)
    response = pause_native_pre_tool_for_approval(
        object(),
        harness="omp",
        payload={},
        native_result=verdict,
        native_receipt=None,
        workspace=None,
        guard_home=_HOME,
    )
    assert response == fail_closed_pre_tool("omp", **hook_fail_closed.PAUSE_DELIVERY["failures"]["binding"])
    assert response["decision"] == "deny"
    assert url not in str(response)


def test_a_reason_that_looks_like_a_placeholder_is_sent_verbatim() -> None:
    rendered = fail_closed_pre_tool("pi", reason="$reason_code", reason_code="$reason")
    assert rendered["reason"] == "$reason_code"
    assert rendered["reason_code"] == "$reason"


def test_every_event_kind_answers_from_the_shared_contract() -> None:
    assert hook_fail_closed.fail_closed_response("grok", "Stop") == {}
    assert hook_fail_closed.fail_closed_response("codex", "beforeShellExecution")["policy_action"] == "block"
    assert hook_fail_closed.fail_closed_response("copilot", "userPromptSubmitted", prompt_reason="Paused.") == {
        "behavior": "deny",
        "message": "Paused.",
        "interrupt": False,
        "policy_action": "block",
        "reason_code": "native_prompt_unavailable",
    }
    assert hook_fail_closed.fail_closed_response("claude_code", "Notification")["hookSpecificOutput"] == {
        "hookEventName": "Notification"
    }


@pytest.mark.parametrize(
    ("harness", "event", "prompt"),
    [
        ("copilot", "userPromptSubmitted", None),
        ("copilot", "userPromptSubmitted", "Pause prompt."),
        ("codex", "PreToolUse", "Pause prompt."),
        ("claude_code", "PermissionRequest", None),
        ("grok", "Stop", None),
    ],
)
def test_previous_resident_uses_standalone_failure_renderer(monkeypatch, tmp_path, harness, event, prompt):
    from time import monotonic

    deadline = monotonic() + 5
    calls = []

    def previous(kind, host, params, **options):
        assert options == {"guard_home": tmp_path, "deadline": deadline}
        calls.append((kind, host, params))
        return None

    monkeypatch.setattr(native_hook_render, "native_render_cli", previous)
    expected = hook_fail_closed.fail_closed_response(harness, event, reason="Pause tool.", prompt_reason=prompt)
    monkeypatch.setattr(hook_fail_closed, "_envelope", lambda *a, **kw: pytest.fail("offline fallback"))
    actual = hook_fail_closed.fail_closed_response(
        harness, event, reason="Pause tool.", prompt_reason=prompt, guard_home=tmp_path, deadline=deadline
    )
    assert actual == expected
    assert calls == [
        (
            "availability_response",
            harness.replace("_", "-"),
            {
                "event_name": event,
                "reason": "Pause tool.",
                "reason_code": "native_hook_render_unavailable",
                "prompt_reason": prompt,
            },
        )
    ]


def test_fail_closed_response_uses_the_native_contract_renderer(monkeypatch: pytest.MonkeyPatch) -> None:
    response = {"from": "rust", "policy_action": "block"}
    monkeypatch.setattr(native_hook_render, "native_render_cli", lambda *a, **kw: ("document", response))
    assert hook_fail_closed.fail_closed_response("pi", "PreToolUse", guard_home=_HOME) == response


def test_failure_renderer_exception_keeps_the_fixed_prompt_deny(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("renderer unavailable")

    monkeypatch.setattr(native_hook_render, "native_render_cli", unavailable)
    assert hook_fail_closed.fail_closed_response(
        "copilot", "userPromptSubmitted", guard_home=_HOME
    ) == hook_fail_closed.fail_closed_response("copilot", "userPromptSubmitted")


def test_review_render_failure_drops_a_raw_approval_url() -> None:
    """A fixed deny carries no signed link, so it carries no raw link either."""

    url = "http://127.0.0.1:8765/approvals/r"
    verdict = {
        "decision": "deny",
        "reason": f"Needs review. Open HOL Guard to approve or keep this blocked: {url}.",
        "reason_code": "native_pre_tool_review",
    }
    rendered = _queue_delivery("omp", verdict, approval={"approval_url": url}, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_pre_tool_review"
    # The separator that introduced the link goes with it, the way the resident
    # strips the same text: no "keep this blocked: ." is left for the agent.
    assert rendered["reason"] == "Needs review. Open HOL Guard to approve or keep this blocked."


def test_review_render_failure_uses_the_native_link_redaction() -> None:
    url = "/approvals/fixture"
    verdict = {"decision": "deny", "reason": f"Needs review: {url}."}
    actual = _queue_delivery("omp", verdict, approval={"approval_url": url}, guard_home=_HOME)
    assert actual["decision"] == "deny"
    assert actual["reason"] == "Needs review."
