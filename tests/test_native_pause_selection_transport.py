"""A resident can select and settle a retry in one call."""

import time
from collections.abc import Mapping

import pytest

from codex_plugin_scanner.guard.hook_review.hook_fail_closed import kept_for_retry
from codex_plugin_scanner.guard.hook_review.hook_native_review_pause_selection import select_review_pause
from codex_plugin_scanner.guard.native_hook_review_binding import admit_accepted_call
from codex_plugin_scanner.guard.native_hook_review_pause import (
    NativeHookReviewPauseError,
    NativeHookReviewReuseCompletionError,
    PauseSelection,
    terminal_review_selection,
)
from codex_plugin_scanner.guard.sqlite_tuning import sqlite_operation_deadline_monotonic
from tests.hook_transport_support import bind_scalar
from tests.native_pause_support import (
    PausePlan,
    PausePreview,
    native_hook_review_claimed_selection,
    native_hook_review_pause_preview,
)


def test_admission_needs_no_planner_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("admission must use the packaged store routes")

    monkeypatch.setattr("codex_plugin_scanner.guard.mdm.runtime_request.runtime_answer", unexpected)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_resident_command.resident_command_answer", unexpected)
    calls: list[str] = []

    class UnsupportedError(RuntimeError):
        reason = "native_guard_store_method_unknown"

    class Store:
        def native_review_pause_effect(self, **_kwargs: object) -> None:
            calls.append("pause")
            raise UnsupportedError()

        def record_native_admitted_call(self, **_kwargs: object) -> None:
            calls.append("legacy")

    def deliver(action: str | None, *, claimed: bool = False, claim: bool = True) -> None:
        from codex_plugin_scanner.guard.hook_review.hook_fail_closed import PAUSE_DELIVERY
        from codex_plugin_scanner.guard.native_hook_availability import projected_route

        plan = PAUSE_DELIVERY["admission"]
        tree = plan["worker"] if action is None else plan["pause"].get(action)
        family = projected_route(
            tree, {"harness": "codex", "status": "accepted", "claim": claim, "claimed": claimed}, {}
        )
        routes = plan["routes"][family][5] if family in plan["routes"] else ()
        admit_accepted_call(
            Store(),
            harness="codex",
            payload={"tool_call_id": "call-1", "tool_name": "bash"},
            response={"approval_reuse_status": "accepted"},
            pause_action=action,
            routes=tuple(routes),
        )

    deliver("reuse", claimed=True)
    deliver("saved_decision", claim=False)
    deliver("queue")
    deliver(None)
    assert calls == []
    deliver("reuse")
    assert calls == ["pause", "legacy"]


@pytest.mark.parametrize(
    ("reply", "selection"),
    [
        ({"action": "reuse", "reuse": "pending", "response": None}, PauseSelection("reuse", "pending")),
        (
            {"action": "reuse", "reuse": "pending", "response": kept_for_retry("codex")},
            PauseSelection("reuse", "pending", kept_for_retry("codex")),
        ),
        ({"action": "reuse", "reuse": "pending", "response": kept_for_retry("pi")}, None),
        ({"action": "reuse", "reuse": "pending", "response": {**kept_for_retry("codex"), "allow": True}}, None),
        ({"action": "saved_decision", "reuse": None, "response": None}, PauseSelection("saved_decision")),
        ({"action": "custom_response", "reuse": None, "response": None}, PauseSelection("custom_response")),
        ({"action": "expired", "reuse": None, "response": None}, PauseSelection("expired")),
        ({"action": "reuse", "reuse": "allowed", "response": None}, None),
        ({"action": "queue", "reuse": None, "response": None}, None),
    ],
)
def test_expired_retry_selection_is_read_only(
    reply: dict[str, object], selection: PauseSelection | None, monkeypatch
) -> None:
    bind_scalar(monkeypatch, lambda *_a, **_k: pytest.fail("resident already selected"))

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: Mapping[str, object]) -> object:
            assert action == "reuse" and method == "settle_native_review_reuse"
            assert args["select_expired_retry"] is True
            assert args["render_expired_retry"] is True
            assert args["peek"] is True and args["spend"] is False
            assert "terminal_selection" not in args
            return reply

    def select() -> PauseSelection:
        return select_review_pause(
            Store(),
            harness="codex",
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
            workspace=None,
            deadline=time.monotonic() - 1,
            claim_saved_approval=True,
            claimed_saved_allow_hash=None,
            claimed_approval_request_id=None,
            saved=selection == PauseSelection("saved_decision"),
            custom=selection == PauseSelection("custom_response"),
            verdict={},
            payload={},
            relay_launch=None,
        )

    if selection is None:
        with pytest.raises(NativeHookReviewPauseError, match="native_hook_review_pause_unavailable"):
            select()
    elif selection.disposition == "expired":
        with pytest.raises(TimeoutError, match="Native approval review deadline expired"):
            select()
    else:
        assert select() == selection


@pytest.mark.parametrize("saved,receipt_only", [(True, False), (False, True)])
def test_inconsistent_legacy_plan_cannot_spend(saved: bool, receipt_only: bool, monkeypatch) -> None:
    bind_scalar(monkeypatch, lambda *_a, **_k: pytest.fail("inconsistent preview must not spend"))

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: Mapping[str, object]) -> object:
            assert args["spend"] is False and args["peek"] is True
            return {"reuse": "pending", "action": "reuse", "without_reuse": "queue"}

    with pytest.raises(NativeHookReviewPauseError, match="native_hook_review_pause_unavailable"):
        select_review_pause(
            Store(),
            harness="codex",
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
                    "receipt_only": receipt_only,
                    "package_review_reason": None,
                },
            },
            workspace=None,
            deadline=time.monotonic() + 5,
            claim_saved_approval=True,
            claimed_saved_allow_hash=None,
            claimed_approval_request_id=None,
            saved=saved,
            custom=False,
            verdict={},
            payload={},
            relay_launch=None,
        )


@pytest.mark.parametrize("older", [False, True])
def test_non_spending_selection_keeps_approval_for_the_caller(older: bool, monkeypatch) -> None:
    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: Mapping[str, object]) -> object:
            assert action == "reuse" and method == "settle_native_review_reuse"
            assert args["select_without_spend"] is True
            assert args["peek"] is True and args["spend"] is False
            if older:
                return {"reuse": "pending", "action": "reuse", "without_reuse": "queue"}
            return {"reuse": None, "action": "queue", "without_reuse": None, "selected_without_spend": True}

    fallback_calls: list[object] = []

    def legacy_settle(_store: object, **args: object) -> None:
        assert args["spend"] is False and args["peek"] is False
        fallback_calls.append(args)

    bind_scalar(monkeypatch, legacy_settle)
    result = select_review_pause(
        Store(),
        harness="codex",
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
        workspace=None,
        deadline=time.monotonic() + 5,
        claim_saved_approval=False,
        claimed_saved_allow_hash=None,
        claimed_approval_request_id=None,
        saved=False,
        custom=False,
        verdict={},
        payload={},
        relay_launch=None,
    )
    assert result == PauseSelection("queue")
    assert len(fallback_calls) == int(older)


@pytest.mark.parametrize(
    "peer",
    [
        "current",
        "older",
        "lost_reply",
        "late",
        "invalid_deny",
        "missing_decision",
        "wrong_action",
        "wrong_decision",
        "wrong_continue",
        "blocked_continue",
        "blocked_allow",
        "receipt",
        "receipt_allow",
        "receipt_old",
        "receipt_specific",
        "receipt_conflict",
        "receipt_wrong_event",
        "receipt_continue",
        "receipt_reuse",
    ],
)
def test_terminal_selection_keeps_the_legacy_request_read_only(peer: str) -> None:
    observed: list[str] = []
    response: dict[str, object] = {"approval_reuse_status": "accepted", "decision": "allow"}
    receipt: dict[str, object] = {"decision": "deny", "policy_action": "review"}
    containment = peer.startswith("receipt")
    deadline = time.monotonic() + 30

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: Mapping[str, object]) -> object:
            observed.append(method)
            assert action == "reuse"
            assert args["spend"] is False
            assert args["peek"] is True
            assert "spend_before_ms" not in args
            assert args["terminal_selection"] == ({**terminal, "render_containment": True} if containment else terminal)
            assert args["render_expired_retry"] is True
            assert sqlite_operation_deadline_monotonic() == deadline
            if containment:
                if peer == "receipt_allow":
                    receipt.update(decision="allow")
                if peer in ("receipt_specific", "receipt_conflict", "receipt_wrong_event"):
                    receipt["hookSpecificOutput"] = {
                        "permissionDecision": "allow" if peer == "receipt_conflict" else "deny",
                        "hookEventName": "PostToolUse" if peer == "receipt_wrong_event" else "PreToolUse",
                    }
                    if peer == "receipt_specific":
                        del receipt["decision"]
                if peer == "receipt_continue":
                    receipt["continue"] = True
                if peer == "receipt_reuse":
                    receipt["approval_reuse_status"] = "accepted"
                return {"reuse": None, "action": "containment", "response": None if peer == "receipt_old" else receipt}
            if peer == "older":
                return {"reuse": "pending", "action": "reuse", "without_reuse": "queue"}
            if peer == "lost_reply":
                raise RuntimeError("resident reply lost")
            if peer in ("late", "invalid_deny"):
                deny = kept_for_retry("codex") if peer == "late" else response
                return {"reuse": "pending", "action": "reuse", "response": deny}
            if peer == "missing_decision":
                del response["decision"]
            if peer == "wrong_action":
                response["policy_action"] = "block"
            if peer == "wrong_decision":
                response["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": "deny"}
            if peer == "wrong_continue":
                response["continue"] = 1
            if peer.startswith("blocked_"):
                response["approval_reuse_status"] = "blocked"
                if peer == "blocked_continue":
                    response["decision"] = "deny"
                    response["continue"] = True
                return {"reuse": "blocked", "action": "reuse", "response": response}
            return {"reuse": "allowed", "action": "reuse", "response": response}

    terminal = terminal_review_selection(
        {"policy_action": "review"}, {"tool_name": "Bash", "tool_use_id": "call"}, None, 123
    )

    def preview():
        return native_hook_review_pause_preview(
            Store(),
            harness="codex",
            artifact_id="codex:bash",
            tool_name="Bash",
            launch_target="git status",
            workspace=None,
            identity="bound-identity",
            inputs={
                "saved_decision": False,
                "custom_response": False,
                "containment_receipt_only": containment,
                "package_response": False,
            },
            terminal=terminal,
            deadline=deadline,
        )

    if peer in (
        "lost_reply",
        "invalid_deny",
        "missing_decision",
        "wrong_action",
        "wrong_decision",
        "wrong_continue",
        "blocked_continue",
        "blocked_allow",
        "receipt_allow",
        "receipt_conflict",
        "receipt_wrong_event",
        "receipt_continue",
        "receipt_reuse",
    ):
        with pytest.raises(NativeHookReviewReuseCompletionError):
            preview()
    elif containment:
        assert preview() == PauseSelection("containment", response=None if peer == "receipt_old" else receipt)
    elif peer == "late":
        assert preview() == PauseSelection("reuse", "pending", kept_for_retry("codex"))
    elif peer == "older":
        assert preview() == PausePreview("pending", PausePlan("reuse", "queue"))
    else:
        assert preview() == PauseSelection("reuse", "allowed", response)
    assert observed == ["settle_native_review_reuse"]


@pytest.mark.parametrize(
    "reply",
    [
        {"action": "reuse", "reuse": "blocked", "without_reuse": "queue"},
        {"action": "reuse", "reuse": "allowed", "without_reuse": "containment"},
        {"action": "saved_decision", "reuse": "allowed", "without_reuse": None},
        {"action": "reuse", "reuse": "blocked", "without_reuse": "queue", "terminal_reuse": 1},
        "allowed",
    ],
)
@pytest.mark.parametrize("claim", [True, False])
def test_claimed_selection_requires_a_native_plan(reply: object, claim: bool) -> None:
    inputs: dict[str, object] = {
        "saved_decision": False,
        "custom_response": False,
        "containment_receipt_only": False,
        "package_response": False,
    }

    class Store:
        def submit_claimed_review(self, method: str, **args: object) -> object:
            assert method == "select_claimed_native_review"
            assert args["claim_saved_approval"] is claim
            assert args.get("spend_before_ms") == (123 if claim else None)
            assert args["pause_plan"] == inputs
            assert args["claimed_approval_request_id"] == "approval-1"
            return reply

    def preview():
        return native_hook_review_claimed_selection(
            Store(),
            harness="codex",
            artifact_id="codex:bash",
            tool_name="Bash",
            launch_target="git status",
            workspace=None,
            identity="bound-identity",
            claimed_saved_allow_hash="bound-identity",
            claimed_approval_request_id="approval-1",
            inputs=inputs,
            claim_saved_approval=claim,
            spend_before_ms=123 if claim else None,
        )

    if reply != {"action": "reuse", "reuse": "blocked", "without_reuse": "queue"}:
        with pytest.raises(NativeHookReviewPauseError, match="native_hook_review_pause_unavailable"):
            preview()
    else:
        assert preview() == PauseSelection("reuse", "blocked")
