from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_availability, native_hook_render
from codex_plugin_scanner.guard.hook_review import hook_fail_closed
from codex_plugin_scanner.guard.hook_review.hook_fail_closed import (
    fail_closed_pre_tool,
    render_pre_tool_review,
)
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.native_hook_decision import NativeHookDecisionError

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


def _resident_unavailable(*_args: object, **_kwargs: object) -> dict[str, object]:
    raise NativeHookDecisionError("resident unavailable")


@pytest.fixture
def standalone_review_renderer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hook_fail_closed, "native_review_response", _resident_unavailable)
    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_verdict", lambda *_a, **_k: None)


@pytest.fixture
def offline_review_renderers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hook_fail_closed, "native_review_response", _resident_unavailable)
    for name in (
        "native_render_fail_closed_response",
        "native_render_fail_closed_verdict",
        "standalone_fail_closed_verdict",
    ):
        monkeypatch.setattr(hook_fail_closed, name, lambda *_a, **_k: None)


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


def test_review_queue_failure_stays_blocked_if_resident_cannot_render(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(kind: str, harness: str, params: dict[str, object], **kwargs: object) -> None:
        assert (kind, harness) == ("review_queue_failed", "codex")
        assert params == {"verdict": {}}
        assert kwargs["guard_home"] == tmp_path

    monkeypatch.setattr(hook_fail_closed, "native_render_cli", unavailable)
    monkeypatch.setattr(hook_fail_closed, "standalone_queue_failure", lambda *_a, **_k: None)
    response = hook_fail_closed.render_review_queue_failure(
        "codex",
        guard_home=tmp_path,
        deadline=None,
    )
    assert response == fail_closed_pre_tool(
        "codex",
        reason_code="native_review_queue_failed",
        reason="HOL Guard could not record this review for approval.",
    )
    hook_output = response["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "deny"
    assert "approval_url" not in response


def test_standalone_queue_failure_never_needs_the_original_verdict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(hook_fail_closed, "native_render_cli", lambda *_a, **_k: None)
    monkeypatch.setattr(hook_fail_closed, "_envelope", lambda *_a, **_k: pytest.fail("unexpected fallback"))
    response = hook_fail_closed.render_review_queue_failure("pi", guard_home=tmp_path, deadline=None)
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


@pytest.mark.usefixtures("offline_review_renderers")
def test_unavailable_resident_never_renders_an_allow() -> None:
    allowed = {"decision": "allow", "policy_action": "allow"}
    assert render_pre_tool_review("pi", allowed, approval=None, guard_home=_HOME)["decision"] == "deny"
    assert render_pre_tool_review("codex", allowed, approval=None, guard_home=_HOME)["policy_action"] == "block"


def test_unavailable_verdict_uses_the_native_fail_closed_renderer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hook_fail_closed, "native_review_response", _resident_unavailable)
    monkeypatch.setattr(
        hook_fail_closed,
        "native_render_fail_closed_verdict",
        lambda *_a, **_k: {"decision": "deny", "from": "rust"},
    )
    assert render_pre_tool_review(
        "pi", {"decision": "allow", "minimum_action": "allow"}, approval=None, guard_home=_HOME
    ) == {
        "decision": "deny",
        "from": "rust",
    }


def test_review_outage_uses_standalone_native_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "http://127.0.0.1/approval"
    native_deny = {"decision": "deny", "reason": "Approve it here."}

    def answer(feature: str, command: str, request: object, **kwargs: object) -> dict[str, object]:
        assert feature == "native-hook-unavailable-verdict-v1"
        assert command == "hook-unavailable-event"
        assert request == {
            "harness": "pi",
            "verdict": {"decision": "deny", "reason": f"Approve it here: {url}."},
            "approval_url": url,
        }
        assert kwargs["deadline"] == 100.125
        return native_deny

    monkeypatch.setattr(hook_fail_closed, "native_review_response", _resident_unavailable)
    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_verdict", lambda *_a, **_k: None)
    monkeypatch.setattr(native_hook_availability, "monotonic", lambda: 100.0)
    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert (
        render_pre_tool_review(
            "pi",
            {"decision": "deny", "reason": f"Approve it here: {url}.", "tool_input": {"omitted": True}},
            approval={"approval_url": url},
            guard_home=_HOME,
            deadline=100.125,
        )
        == native_deny
    )


def test_paused_review_asks_the_resident_with_the_link_fields_only(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, object, object]] = []

    def respond(kind: str, inputs: object, *, guard_home: object, deadline: object = None) -> dict[str, object]:
        seen.append((kind, inputs, guard_home))
        return {"decision": "deny", "from": "resident"}

    monkeypatch.setattr(hook_fail_closed, "native_review_response", respond)
    approval = {"approval_url": "http://127.0.0.1/a", "request_id": "r", "status": "pending"}
    rendered = render_pre_tool_review("pi", {"reason": "needs review"}, approval=approval, guard_home=_HOME)
    assert rendered == {"decision": "deny", "from": "resident"}
    assert seen == [
        (
            "paused_review",
            {
                "harness": "pi",
                "verdict": {"reason": "needs review"},
                "approval": {"approval_url": "http://127.0.0.1/a", "request_id": "r"},
                "guard_home": str(_HOME),
            },
            _HOME,
        )
    ]


@pytest.mark.parametrize("harness", ["omp", "codex"])
@pytest.mark.usefixtures("standalone_review_renderer")
def test_blocking_verdict_keeps_its_reason_when_render_fails(harness: str) -> None:
    verdict = {
        "decision": "deny",
        "minimum_action": "require-reapproval",
        "reason": "Copying .env needs a fresh approval.",
        "reason_code": "native_policy_reapproval_required",
    }
    rendered = render_pre_tool_review(harness, verdict, approval=None, guard_home=_HOME)
    assert rendered["policy_action"] == "block"
    assert rendered["reason_code"] == "native_policy_reapproval_required"
    assert "Copying .env needs a fresh approval." in str(rendered)


@pytest.mark.usefixtures("standalone_review_renderer")
def test_review_render_failure_keeps_the_verdict_reason_code() -> None:
    verdict = {"decision": "deny", "reason": "Needs review.", "reason_code": "native_pre_tool_review"}
    approval = {"approval_url": "http://127.0.0.1/a", "request_id": "r"}
    rendered = render_pre_tool_review("omp", verdict, approval=approval, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_pre_tool_review"
    assert rendered["reason"] == "Needs review."


@pytest.mark.usefixtures("standalone_review_renderer")
def test_allow_verdict_that_failed_to_render_keeps_the_unavailable_code() -> None:
    rendered = render_pre_tool_review(
        "omp",
        {"decision": "allow", "minimum_action": "allow", "reason_code": "native_allow", "reason": "fine"},
        approval=None,
        guard_home=_HOME,
    )
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_hook_render_unavailable"
    assert rendered["reason"] == "HOL Guard could not complete native review safely."


@pytest.mark.usefixtures("standalone_review_renderer")
def test_allow_decision_over_a_blocking_floor_keeps_the_verdict_reason() -> None:
    verdict = {
        "decision": "allow",
        "minimum_action": "require-reapproval",
        "reason_code": "native_policy_reapproval_required",
        "reason": "Copying .env needs a fresh approval.",
    }
    rendered = render_pre_tool_review("omp", verdict, approval=None, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_policy_reapproval_required"
    assert rendered["reason"] == "Copying .env needs a fresh approval."


@pytest.mark.usefixtures("offline_review_renderers")
@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_no_renderer_returns_only_the_fixed_deny(decision: str) -> None:
    url = "/approvals/unsigned"
    verdict = {"decision": decision, "minimum_action": "warn", "reason": url, "reason_code": "unverified"}
    response = render_pre_tool_review("omp", verdict, approval={"approval_url": url}, guard_home=_HOME)
    assert response == fail_closed_pre_tool("omp")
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


def test_guard_home_uses_the_rust_hook_failure_renderer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict[str, object] = {}

    def native_failure(*_args: object, **kwargs: object) -> tuple[str, int]:
        seen.update(kwargs)
        return '{"decision":"deny","reason_code":"native_hook_worker_unavailable"}', 2

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_failure_bridge.native_hook_failure",
        native_failure,
    )
    assert hook_fail_closed.fail_closed_response("codex", "PreToolUse", guard_home=tmp_path) == {
        "decision": "deny",
        "reason_code": "native_hook_worker_unavailable",
    }
    assert seen["reason_code"] == "native_hook_render_unavailable"


def test_guard_home_preserves_default_prompt_guidance_for_native_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, object] = {}

    def native_failure(*args: object, **kwargs: object) -> tuple[str, int]:
        seen["args"] = args
        seen.update(kwargs)
        return '{"behavior":"deny"}', 2

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_failure_bridge.native_hook_failure",
        native_failure,
    )
    assert hook_fail_closed.fail_closed_response("copilot", "userPromptSubmitted", guard_home=tmp_path) == {
        "behavior": "deny"
    }
    assert seen["args"] == ("copilot", "userPromptSubmitted", hook_fail_closed.RENDER_UNAVAILABLE_REASON)
    assert seen["prompt_reason"] == hook_fail_closed.PROMPT_UNAVAILABLE_REASON


@pytest.mark.parametrize("event, expected", [("userPromptSubmitted", "Pause prompt."), ("PreToolUse", "Pause tool.")])
def test_previous_failure_renderer_receives_only_the_selected_reason(monkeypatch, tmp_path, event, expected):
    from codex_plugin_scanner.guard import native_runner_authority as authority

    requests = []

    def old_renderer(kind, args, *, deadline_monotonic):
        assert kind == "hook_failure"
        assert deadline_monotonic == 123.0
        requests.append(dict(args))
        if "prompt_reason" in args:
            raise authority.NativeRunnerAuthorityRefusalError("native_runner_authority_invalid")
        return {"document": '{"decision":"deny"}', "exit_code": 2}

    monkeypatch.setattr(authority, "native_runner_authority", old_renderer)
    assert hook_fail_closed.fail_closed_response(
        "copilot", event, reason="Pause tool.", prompt_reason="Pause prompt.", guard_home=tmp_path, deadline=123.0
    ) == {"decision": "deny"}
    assert len(requests) == 2
    assert requests[0]["prompt_reason"] == "Pause prompt."
    assert "prompt_reason" not in requests[1]
    assert requests[1]["reason"] == expected


def test_fail_closed_response_uses_the_native_contract_renderer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_failure_bridge.native_hook_failure_document",
        lambda *args, **kwargs: {"from": "rust", "policy_action": "block"},
    )
    assert hook_fail_closed.fail_closed_response("pi", "PreToolUse", guard_home=_HOME) == {
        "from": "rust",
        "policy_action": "block",
    }


@pytest.mark.usefixtures("standalone_review_renderer")
def test_review_render_failure_drops_a_raw_approval_url() -> None:
    """A fixed deny carries no signed link, so it carries no raw link either."""

    url = "http://127.0.0.1:8765/approvals/r"
    verdict = {
        "decision": "deny",
        "reason": f"Needs review. Open HOL Guard to approve or keep this blocked: {url}.",
        "reason_code": "native_pre_tool_review",
    }
    rendered = render_pre_tool_review("omp", verdict, approval={"approval_url": url}, guard_home=_HOME)
    assert rendered["decision"] == "deny"
    assert rendered["reason_code"] == "native_pre_tool_review"
    # The separator that introduced the link goes with it, the way the resident
    # strips the same text: no "keep this blocked: ." is left for the agent.
    assert rendered["reason"] == "Needs review. Open HOL Guard to approve or keep this blocked."


def test_review_render_failure_uses_the_native_link_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_hook_render

    monkeypatch.setattr(hook_fail_closed, "native_review_response", _resident_unavailable)
    url = "/approvals/fixture"
    verdict = {"decision": "deny", "reason": f"Needs review: {url}."}
    response = {"decision": "deny", "reason": "Needs review."}

    def render(kind, harness, params, *, guard_home, deadline):
        assert kind == "fail_closed_review_verdict"
        assert harness == "omp"
        assert params == {"verdict": verdict, "approval_url": url}
        assert guard_home == _HOME
        assert deadline == 10
        return "document", response

    monkeypatch.setattr(native_hook_render, "native_render_cli", render)
    actual = render_pre_tool_review("omp", verdict, approval={"approval_url": url}, guard_home=_HOME, deadline=10)
    assert actual == response
