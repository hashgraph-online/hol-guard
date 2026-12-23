"""The edge answers a review's policy binding, retry binding and token; the pause only reads it."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_hook_edge as exact
from codex_plugin_scanner.guard.native_hook_review_pause import PausePlan


def _evidence(**overrides: object) -> dict[str, object]:
    return {
        "policy_binding_valid": True,
        "binding": "b",
        "token": "t",
        "once_only_reason": None,
        "payload_facts": {
            "is_command": True,
            "tool_name": "Bash",
            "launch_target": "make build",
            "artifact_id": "codex:native-pretool:Bash",
            "connector_candidate": False,
            "receipt_only": False,
            "package_review_reason": None,
        },
        **overrides,
    }


def test_the_edge_evidence_is_read_as_sent() -> None:
    assert exact.review_evidence_parts(_evidence()) == (True, "b", "t", None)
    once = _evidence(token=None, once_only_reason="compound_command")
    assert exact.review_evidence_parts(once) == (True, "b", None, "compound_command")


def test_the_resident_decides_the_policy_binding() -> None:
    rejected = _evidence(policy_binding_valid=False, binding=None, token=None, once_only_reason="unproven_launch")
    assert exact.review_evidence_parts(rejected) == (False, None, None, "unproven_launch")


@pytest.mark.parametrize(
    "overrides",
    [
        {"token": None, "once_only_reason": None},
        {"token": "t", "once_only_reason": "compound_command"},
        {"token": "t", "once_only_reason": "allow"},
        {"token": 7, "once_only_reason": None},
    ],
)
def test_a_wire_answer_without_one_identity_is_rejected(overrides: dict[str, object]) -> None:
    assert exact.review_evidence_parts(_evidence(**overrides)) is None


@pytest.mark.parametrize("evidence", [None, {}, _evidence(policy_binding_valid="yes"), _evidence(binding=1)])
def test_missing_or_malformed_evidence_proves_nothing(evidence: Mapping[str, object] | None) -> None:
    assert exact.review_evidence_parts(evidence) is None


def _pause(
    review: Any,
    tmp_path: Path,
    native_result: Mapping[str, object],
    local_cli_rule: Mapping[str, object] | None = None,
    review_evidence: Mapping[str, object] | None = None,
    guard_home: Path | None = None,
    *,
    claim_saved_approval: bool = True,
    store: object | None = None,
) -> dict[str, object]:
    return review.pause_native_pre_tool_for_approval(
        object() if store is None else store,
        harness="codex",
        payload={"tool_name": "Bash", "tool_input": {"command": "make build"}, "cwd": str(tmp_path)},
        native_result=native_result,
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path / "guard-home" if guard_home is None else guard_home,
        local_cli_rule=local_cli_rule,
        review_evidence=review_evidence,
        claim_saved_approval=claim_saved_approval,
    )


_REVIEW = {"decision": "deny", "minimum_action": "review", "policy_action": "review"}


@pytest.mark.parametrize("decision", ("allow", "deny"))
def test_pause_never_selects_a_custom_response_without_binding_evidence(tmp_path: Path, decision: str) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    custom = {"blocked": True, "harness_response": {"decision": decision, "source": "custom"}}
    response = _pause(review, tmp_path, {**_REVIEW, "command_extensions": {"uncertainty_count": 0}}, custom)
    assert response["reason_code"] == "native_review_policy_binding_invalid"


def test_policy_binding_failure_prefers_rust_fail_closed_renderer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_fail_closed
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    seen: dict[str, object] = {}

    def render(harness: str, event_name: str, **kwargs: object) -> dict[str, object]:
        seen.update(harness=harness, event_name=event_name, **kwargs)
        return {"decision": "deny", "renderer": "rust"}

    monkeypatch.setattr(hook_fail_closed, "native_render_fail_closed_response", render)

    response = review._policy_binding_failed("codex", tmp_path)

    assert response == {"decision": "deny", "renderer": "rust"}
    assert seen["harness"] == "codex"
    assert seen["event_name"] == "PreToolUse"
    assert seen["reason_code"] == "native_review_policy_binding_invalid"


@pytest.mark.parametrize(
    "evidence",
    [
        None,
        _evidence(policy_binding_valid=False),
        {key: value for key, value in _evidence().items() if key != "payload_facts"},
        _evidence(payload_facts={"artifact_id": "codex:native-pretool:Bash"}),
    ],
)
def test_missing_or_rejected_evidence_is_denied_before_any_saved_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, evidence: Mapping[str, object] | None
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    monkeypatch.setattr(
        review, "native_saved_decision_response", lambda *_a, **_k: pytest.fail("no saved decision without a binding")
    )
    response = _pause(review, tmp_path, _REVIEW, review_evidence=evidence)

    assert response["reason_code"] == "native_review_policy_binding_invalid"
    assert response["policy_action"] == "block"


def _settled_retry(monkeypatch: pytest.MonkeyPatch, reuse: str):
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_a, **_k: None)
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_a, **_k: None)
    monkeypatch.setattr(review, "native_review_settle", lambda *_a, **_k: reuse)
    monkeypatch.setattr(review, "native_package_review_response", lambda *_a, **_k: pytest.fail("requeued"))
    return review


def test_contradictory_reuse_cannot_deliver_a_saved_allow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    review = _settled_retry(monkeypatch, "pending")
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_a, **_k: {"decision": "allow"})
    monkeypatch.setattr(review, "select_review_pause", lambda *_a, **_k: ("saved_decision", "pending", None))
    response = _pause(review, tmp_path, _REVIEW, review_evidence=_evidence())
    assert response["reason_code"] == "native_review_policy_binding_invalid"


@pytest.mark.parametrize(
    ("reuse", "action", "status"),
    [("allowed", "allow", "accepted"), ("blocked", "block", "blocked")],
)
def test_a_settled_retry_uses_the_resident_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path, reuse: str, action: str, status: str
) -> None:
    review = _settled_retry(monkeypatch, reuse)

    response = _pause(review, tmp_path, _REVIEW, review_evidence=_evidence(), guard_home=native_context_digest)

    assert response["policy_action"] == action
    assert response["approval_reuse_status"] == status


@pytest.mark.parametrize("reuse", ["allowed", "blocked"])
def test_unavailable_retry_rendering_does_not_accept_or_requeue_the_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reuse: str
) -> None:
    review = _settled_retry(monkeypatch, reuse)
    monkeypatch.setattr(review, "native_render_cli", lambda *_a, **_k: None)

    response = _pause(review, tmp_path, _REVIEW, review_evidence=_evidence())

    assert response["policy_action"] == "block"
    assert "approval_reuse_status" not in response


def test_codex_non_spending_retry_leaves_admission_to_the_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    review = _settled_retry(monkeypatch, "allowed")
    verdict = {"decision": "allow", "approval_reuse_status": "accepted"}
    monkeypatch.setattr(review, "native_hook_review_pause", lambda *_a, **_k: PausePlan("reuse"))
    monkeypatch.setattr(review, "native_render_cli", lambda *_a, **_k: ("document", verdict))

    class Store:
        def record_native_review_admission(self, **_kwargs):
            pytest.fail("admission before settlement")

        def native_review_pause_effect(self, *, method, args, **_kwargs):
            assert method == "settle_native_review_reuse"
            assert args["spend"] is False
            return "allowed"

    response = _pause(review, tmp_path, _REVIEW, review_evidence=_evidence(), claim_saved_approval=False, store=Store())
    assert response is verdict


def _receipt_ask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verdict: Mapping[str, object],
    *,
    receipt_only: bool,
    resident_available: bool = False,
    local_available: bool = True,
    lost_reuse: str | None = None,
) -> tuple[dict[str, object], list[object]]:
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    queued: list[object] = []
    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_a, **_k: None)
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_a, **_k: None)
    settlements = iter(["pending", None] if lost_reuse else [None])
    spend_attempts: list[object] = []

    def settle(*_args: object, **kwargs: object) -> str | None:
        spend_attempts.append(kwargs["spend"])
        return next(settlements)

    monkeypatch.setattr(review, "native_review_settle", settle)
    from codex_plugin_scanner.guard import native_hook_render as render

    def projection(reason: str) -> dict[str, object]:
        return {"decision": "deny", "policy_action": verdict["policy_action"], "reason": reason}

    monkeypatch.setattr(render, "_render", lambda *_a, **_k: projection("resident") if resident_available else None)

    def local_projection(feature, command, wire, **options):
        assert feature == render._CONTAINMENT_CLI_FEATURE
        assert command == "hook-render-containment"
        assert options["allow_bundled_helper"] is True
        assert wire["verdict"] == verdict
        if not local_available:
            return None
        return {
            "schema": render._RESULT_SCHEMA,
            "request_id": wire["request_id"],
            "request_sha256": "sha256:" + render._canonical_request_sha256(wire),
            "status": "ok",
            "code": "ok",
            "payload": {"response": projection("standalone")},
        }

    monkeypatch.setattr(render, "runtime_answer", local_projection)
    plan_calls: list[object] = []

    def plan(inputs: Mapping[str, object], **_kwargs: object) -> PausePlan:
        plan_calls.append(inputs["reuse"])
        action = "containment" if inputs["containment_receipt_only"] else "queue"
        if inputs["reuse"] == "pending":
            return PausePlan("reuse", action if lost_reuse == "resident" else None)
        return PausePlan(action)

    monkeypatch.setattr(review, "native_hook_review_pause", plan)
    monkeypatch.setattr(
        review,
        "native_package_review_response",
        lambda *_a, **_k: SimpleNamespace(response=None, package_approval=None),
    )
    monkeypatch.setattr(review, "native_review_approval_center_url", lambda _store: None)
    monkeypatch.setattr(
        review,
        "queue_native_pre_tool_review",
        lambda *_a, **_k: (
            queued.append(1) or {"hook_response": {"decision": "deny", "policy_action": "review", "queued": True}}
        ),
    )
    payload: dict[str, object] = {"tool_name": "Bash", "tool_input": {"command": "make build"}, "cwd": str(tmp_path)}
    if receipt_only:
        payload["guard_containment_receipt_only"] = True

    facts = _evidence()["payload_facts"]
    assert isinstance(facts, dict)
    response = review.pause_native_pre_tool_for_approval(
        object(),
        harness="omp",
        payload=payload,
        native_result=verdict,
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path / "guard-home",
        review_evidence=_evidence(payload_facts={**facts, "receipt_only": receipt_only}),
    )
    expected_calls = {"resident": ["pending"], "legacy": ["pending"], None: [None]}
    assert plan_calls == expected_calls[lost_reuse]
    assert spend_attempts == ([False, True] if lost_reuse else [False])
    return response, queued


@pytest.mark.parametrize("receipt_only", [True, False])
@pytest.mark.parametrize("resident_available", [True, False])
def test_a_contained_sink_receipt_ask_is_answered_without_queueing_a_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, receipt_only: bool, resident_available: bool
) -> None:
    response, queued = _receipt_ask(
        tmp_path, monkeypatch, _REVIEW, receipt_only=receipt_only, resident_available=resident_available
    )

    # The sink still reads a review, which it re-asks as the issued call or refuses.
    assert response["policy_action"] == "review"
    assert response["decision"] == "deny"
    if receipt_only:
        assert response["reason"] == ("resident" if resident_available else "standalone")
    assert queued == ([] if receipt_only else [1])
    assert response.get("queued") is (None if receipt_only else True)


def test_a_contained_sink_receipt_ask_keeps_a_policy_block_a_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    block = {"decision": "deny", "minimum_action": "block", "policy_action": "block"}
    response, queued = _receipt_ask(tmp_path, monkeypatch, block, receipt_only=True)

    # Only a review is re-asked as the issued call; a block for the core stands.
    assert response["policy_action"] == "block"
    assert queued == []


def test_a_contained_sink_receipt_ask_denies_when_both_renderers_are_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    response, queued = _receipt_ask(tmp_path, monkeypatch, _REVIEW, receipt_only=True, local_available=False)

    assert response["decision"] == "deny"
    assert response["policy_action"] == "block"
    assert queued == []


@pytest.mark.parametrize("lost_reuse", ["resident", "legacy"])
def test_a_receipt_ask_uses_its_containment_plan_after_another_attempt_spends_the_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost_reuse: str
) -> None:
    response, queued = _receipt_ask(
        tmp_path, monkeypatch, _REVIEW, receipt_only=True, resident_available=True, lost_reuse=lost_reuse
    )

    assert response["decision"] == "deny"
    assert response["policy_action"] == "review"
    assert queued == []
