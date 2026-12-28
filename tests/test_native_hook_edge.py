from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker_native import _edge_harness_response
from codex_plugin_scanner.guard.native_hook_edge import _decode_edge
from codex_plugin_scanner.guard.native_hook_render import canonical_hook_event_name
from codex_plugin_scanner.guard.native_payload_facts import (
    HOOK_EXECUTION_ENVIRONMENT_KEY,
    LIBRARY_SEARCH_PATH_NAMES,
    collect_hook_execution_environment,
)
from codex_plugin_scanner.guard.native_runtime import (
    NativeRuntimeCapabilities,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
)
from tests.native_pretool_edge_fixtures import canonical_receipt_bytes


@pytest.mark.parametrize("value", ("1", "true", "TRUE", "yes", "on"))
def test_git_config_no_system_accepts_git_truthy_values(monkeypatch, value):
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", value)
    assert collect_hook_execution_environment()["git_config_no_system"] is True


def test_loader_search_paths_are_stamped_by_value_and_injection_variables_are_not(monkeypatch):
    for name in LIBRARY_SEARCH_PATH_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/usr/local/cuda/lib64:/usr/lib")
    monkeypatch.setenv("DYLD_FALLBACK_LIBRARY_PATH", "")
    monkeypatch.setenv("LD_PRELOAD", "/synthetic/preload.so")
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/synthetic/insert.dylib")
    context = collect_hook_execution_environment()
    assert context["library_search_paths"] == {"LD_LIBRARY_PATH": "/usr/local/cuda/lib64:/usr/lib"}
    assert {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES"} <= set(context["environment_names"])
    # A value over the native path bound is withheld; the name alone keeps Git reads reviewed.
    monkeypatch.setenv("LD_LIBRARY_PATH", "/x" * 20_000)
    oversized = collect_hook_execution_environment()
    assert oversized["library_search_paths"] == {}
    assert "LD_LIBRARY_PATH" in oversized["environment_names"]
    monkeypatch.setenv("LD_LIBRARY_PATH", "/usr/lib/\udcff")
    surrogate = collect_hook_execution_environment()
    assert surrogate["library_search_paths"] == {}
    assert "LD_LIBRARY_PATH" in surrogate["environment_names"]


def test_execution_lookup_context_is_feature_gated_and_omits_environment_values(monkeypatch):
    from codex_plugin_scanner.guard.native_hook_edge import _encode_hook_envelope

    monkeypatch.setenv("PATH", "/verified/system/bin")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/verified/user/config")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "synthetic-secret-must-not-serialize")
    arguments = dict(
        payload={
            "tool_name": "bash",
            "command": "git status --short",
            HOOK_EXECUTION_ENVIRONMENT_KEY: collect_hook_execution_environment(),
        },
        harness="omp",
        event="PreToolUse",
        guard_home=Path("/guard"),
        home_dir=Path("/home/test"),
        cwd=Path("/workspace"),
        source_ref_external_allowed=False,
        deadline_budget_ms=500,
        snapshot={"generation": 1},
    )
    legacy = json.loads(_encode_hook_envelope(**arguments))
    assert "execution_environment" not in legacy["source"]
    encoded = _encode_hook_envelope(**arguments, execution_context_supported=True)
    context = json.loads(encoded)["source"]["execution_environment"]
    assert context["path"] == "/verified/system/bin"
    assert context["xdg_config_home"] == "/verified/user/config"
    assert context["git_config_no_system"] is False
    assert "GIT_EXTERNAL_DIFF" in context["environment_names"]
    assert b"synthetic-secret-must-not-serialize" not in encoded
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "different-synthetic-value")
    arguments["payload"][HOOK_EXECUTION_ENVIRONMENT_KEY] = collect_hook_execution_environment()
    changed = json.loads(_encode_hook_envelope(**arguments, execution_context_supported=True))
    assert changed["source"]["execution_environment"]["environment_digest"] != context["environment_digest"]
    forwarded = {**context, "path": "/actual/caller/bin"}
    arguments["payload"][HOOK_EXECUTION_ENVIRONMENT_KEY] = forwarded
    encoded = json.loads(_encode_hook_envelope(**arguments, execution_context_supported=True))
    assert encoded["source"]["execution_environment"] == forwarded
    assert "guard_execution_environment" not in encoded["raw_payload"]
    monkeypatch.setenv("XDG_CONFIG_HOME", "")
    arguments["payload"][HOOK_EXECUTION_ENVIRONMENT_KEY] = collect_hook_execution_environment()
    empty_xdg = json.loads(_encode_hook_envelope(**arguments, execution_context_supported=True))
    empty_context = empty_xdg["source"]["execution_environment"]
    assert empty_context["xdg_config_home"] is None
    assert empty_context["git_config_no_system"] is False
    assert "XDG_CONFIG_HOME" not in empty_context["environment_names"]
    arguments["payload"][HOOK_EXECUTION_ENVIRONMENT_KEY] = None
    unavailable = json.loads(_encode_hook_envelope(**arguments, execution_context_supported=True))
    assert "execution_environment" not in unavailable["source"]


def test_post_tool_activity_can_be_requested_without_a_receipt():
    from codex_plugin_scanner.guard.native_hook_edge import _encode_hook_envelope

    encoded = _encode_hook_envelope(
        payload={"hook_event_name": "PostToolUse", "tool_input": {"command": "pwd"}},
        harness="codex",
        event="PostToolUse",
        guard_home=Path("/guard"),
        home_dir=Path("/home/test"),
        cwd=Path("/workspace"),
        source_ref_external_allowed=False,
        deadline_budget_ms=500,
        snapshot={"generation": 1},
        record_activity=True,
    )
    envelope = json.loads(encoded)
    assert envelope["record_activity"] is True
    assert "record_receipt" not in envelope


def _edge_result() -> dict[str, object]:
    edge = {
        "schema": "guard-hook-edge-result.v2",
        "authority": "rust",
        # The edge answers with the request id the envelope carried.
        "request_id": "request-1",
        "harness": "claude-code",
        "event_name": "PreToolUse",
        "payload_kind": "inline",
        "harness_response": {"continue": True},
        "requires_approval": False,
        "recording_only_response": False,
        "local_cli_rule_blocked": None,
        "containment_route": "none",
        "result": {
            "schema": "guard-pre-tool-result.v1",
            "version": 1,
            "authority": "rust",
            "action": {
                "schema": "guard-pre-tool-action.v1",
                "version": 1,
                "harness": "claude-code",
                "event": "PreToolUse",
                "action_type": "command",
                "operation": "execute",
                "bounded": True,
                "sensitive_target": False,
            },
            "decision": "allow",
            "policy_action": "allow",
            "minimum_action": "allow",
            "reason_code": "native_exact_safe_command",
            "reason": "bounded command allowed by Rust",
            "explicitly_benign": True,
        },
    }
    receipt: dict[str, object] = {
        "schema": "guard-native-hook-decision-receipt.v1",
        "version": 1,
        "authority": "rust",
        "decision_id": "0" * 64,
        "request_id": "request-1",
        "request_digest": "a" * 64,
        "harness": "claude-code",
        "event_name": "PreToolUse",
        "payload_kind": "inline",
        "policy_generation": 1,
        "policy_digest": None,
        "rule_digest": None,
        "runtime_identity": None,
        "decision": "allow",
        "model_output_action": "not_applicable",
        "policy_action": "allow",
        "observed_policy_action": None,
        "reason_code": "native_exact_safe_command",
        "workspace_bound": False,
        "source_ref_external_allowed": False,
        "reviewed_output_sha256": None,
        "observe_mode": False,
        "deadline_budget_ms": 100,
    }
    receipt["decision_id"] = hashlib.sha256(canonical_receipt_bytes(receipt)).hexdigest()
    edge["receipt"] = receipt
    return edge


@pytest.mark.parametrize("alias", ("UserPromptSubmit", "userPromptSubmitted", "user_prompt_submit", "prompt"))
def test_prompt_event_aliases_enter_one_native_authority_route(alias: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(policy, "_runtime_availability", lambda *_args, **_kwargs: {"event_name": "UserPromptSubmit"})
    assert canonical_hook_event_name({"hook_event_name": alias}) == "UserPromptSubmit"


@pytest.mark.parametrize("field", ["request_id", "activity_recorded", "receipt_recorded", "exact_command_block"])
@pytest.mark.parametrize("value", [None, 1, {}])
def test_edge_rejects_malformed_optional_fields(field: str, value: object) -> None:
    assert _decode_edge({**_edge_result(), field: value}) is None


def test_edge_decoder_accepts_omitted_optional_request_id() -> None:
    assert _decode_edge(_edge_result()) == _edge_result()
    with_extra = _edge_result()
    with_extra["semantic_override"] = "allow"
    assert _decode_edge(with_extra) is None


@pytest.mark.parametrize("value", (None, "yes", 1))
def test_edge_decoder_requires_rust_approval_classification(value: object) -> None:
    edge = _edge_result()
    if value is None:
        edge.pop("requires_approval")
    else:
        edge["requires_approval"] = value
    assert _decode_edge(edge) is None


@pytest.mark.parametrize("blocked", (True, False))
def test_edge_decoder_binds_custom_rule_classification(blocked: bool) -> None:
    edge = _edge_result()
    edge["local_cli_rule"] = {"blocked": blocked, "harness_response": {"policy_action": "block"}}
    edge["local_cli_rule_blocked"] = blocked
    assert _decode_edge(edge) == edge
    edge["local_cli_rule_blocked"] = not blocked
    assert _decode_edge(edge) is None


def test_edge_decoder_rejects_a_custom_rule_without_its_classification() -> None:
    edge = _edge_result()
    edge["local_cli_rule"] = {"blocked": True, "harness_response": {"policy_action": "block"}}
    assert _decode_edge(edge) is None


@pytest.mark.parametrize("value", (None, "yes", 1))
def test_edge_decoder_requires_rust_recording_only_classification(value: object) -> None:
    edge = _edge_result()
    if value is None:
        edge.pop("recording_only_response")
    else:
        edge["recording_only_response"] = value
    assert _decode_edge(edge) is None


@pytest.mark.parametrize("route", ("none", "sink", "grant"))
def test_edge_decoder_accepts_the_stamped_containment_route(route: str) -> None:
    edge = {**_edge_result(), "containment_route": route}
    assert _decode_edge(edge) == edge


@pytest.mark.parametrize("route", ("allow", None, ["sink"], 1))
def test_edge_decoder_refuses_a_containment_route_it_does_not_know(route: object) -> None:
    assert _decode_edge({**_edge_result(), "containment_route": route}) is None


def test_edge_decoder_refuses_an_edge_without_a_containment_route() -> None:
    # Read as `none`, an unstamped edge would skip the grant and sink steps.
    edge = _edge_result()
    del edge["containment_route"]
    assert _decode_edge(edge) is None


@pytest.mark.parametrize(("recorded", "accepted"), [(True, True), (False, True), ("yes", False), (1, False)])
def test_edge_decoder_reads_whether_the_edge_recorded_its_receipt(recorded: object, accepted: bool) -> None:
    edge = {**_edge_result(), "receipt_recorded": recorded}
    assert _decode_edge(edge) == (edge if accepted else None)


@pytest.mark.parametrize(("recorded", "accepted"), [(True, True), (False, True), ("yes", False), (1, False)])
def test_edge_decoder_reads_whether_the_edge_recorded_its_activity(recorded: object, accepted: bool) -> None:
    edge = {**_edge_result(), "activity_recorded": recorded}
    assert _decode_edge(edge) == (edge if accepted else None)


@pytest.mark.parametrize(("hint", "accepted"), [(True, True), (False, True), ("no", False), (0, False)])
def test_edge_decoder_reads_whether_a_saved_block_may_name_the_command(hint: object, accepted: bool) -> None:
    edge = {**_edge_result(), "exact_command_block": hint}
    assert _decode_edge(edge) == (edge if accepted else None)


def test_edge_decoder_accepts_a_rust_transition_observation_stamp() -> None:
    observation = {"operation_id": "op", "request_id": "request", "observation": None}
    edge = {**_edge_result(), "transition_hook_observation": observation}
    assert _decode_edge(edge) == edge


@pytest.mark.parametrize("value", ("observation", []))
def test_edge_decoder_rejects_a_malformed_transition_observation_stamp(value: object) -> None:
    assert _decode_edge({**_edge_result(), "transition_hook_observation": value}) is None


def test_readback_uses_only_the_queued_reason_without_starting_a_helper(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope

    monkeypatch.setattr(envelope, "_completion_fields", lambda *_: pytest.fail("unexpected helper"))
    verdict = {"decision": "deny", "reason": "original"}
    fields = {"reason": "setup"}
    row = {"connector_setup": {"setup_reason": "setup", "verdict_fields": fields}}
    assert envelope.queued_review_verdict(verdict, row, None) == {"decision": "deny", "reason": "setup"}
    fields["reason"] = "different"
    assert envelope.queued_review_verdict(verdict, row, None) == verdict
    fields.update(reason="setup", decision="allow")
    assert envelope.queued_review_verdict(verdict, row, None) == verdict


def test_completion_cannot_change_a_settled_decision_or_leak_row_data(monkeypatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.native_hook_edge_envelope import completed_harness_response, queued_review_verdict

    sent = []

    def malformed(feature, command, request, **kwargs):
        assert feature == "native-hook-completion-fields-v1"
        assert command == "hook-edge-handoff"
        assert kwargs["allow_bundled_helper"] is True
        assert kwargs["deadline"] <= deadline
        sent.append(request)
        return {"fields": {"reason": "override", "decision": "allow", "guard_transition_observation": {}}}

    monkeypatch.setattr(runtime_request, "runtime_answer", malformed)
    deadline = time.monotonic() + 0.5
    verdict = {"decision": "deny", "reason": "original"}
    row = {"connector_setup": {"setup_reason": "setup", "private": "omitted"}, "raw_command_text": "omitted"}
    assert queued_review_verdict(verdict, row, deadline) == verdict
    stamp = {"observation": {"request_id": "abc"}}
    assert completed_harness_response(verdict, {"transition_hook_observation": stamp}, deadline) == verdict
    assert sent == [
        {"completion_fields": {"kind": "queued_review", "setup_reason": "setup"}},
        {"completion_fields": {"kind": "transition", "transition": stamp}},
    ]


def test_a_diagnostic_observation_gets_longer_than_a_queued_reason(monkeypatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.native_hook_edge_envelope import completed_harness_response, queued_review_verdict

    limits: list[float] = []

    def answer(*_args, **kwargs):
        limits.append(kwargs["deadline"] - time.monotonic())

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    stamp = {"observation": {"request_id": "abc"}}
    queued_review_verdict({"decision": "deny"}, {"connector_setup": {"setup_reason": "setup"}}, None)
    completed_harness_response({"decision": "deny"}, {"transition_hook_observation": stamp}, None)
    completed_harness_response({"decision": "deny"}, {"transition_hook_observation": stamp}, time.monotonic() + 0.5)
    assert limits[0] <= 1.0 < 3.0 < limits[1] <= 4.0
    assert limits[2] <= 0.5


def test_transition_readback_rejects_numeric_substitution_and_omits_unrelated_fields(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope

    def changed(stamp, deadline):
        assert stamp == {"kind": "transition", "transition": {"observation": {"verified": True}}}
        return {"guard_transition_observation": {"verified": 1}}

    monkeypatch.setattr(envelope, "_completion_fields", changed)
    rendered = {"decision": "deny", "guard_transition_observation": {"verified": 1}}
    edge = {"transition_hook_observation": {"observation": {"verified": True}, "private": "omitted"}}
    assert envelope.completed_harness_response(rendered, edge) == {"decision": "deny"}
    assert "guard_transition_observation" in rendered


def test_harness_response_forwards_only_the_rust_transition_observation() -> None:
    edge = {
        "harness_response": {"decision": "allow"},
        "transition_hook_observation": {
            "operation_id": "op",
            "request_id": "request",
            "observation": {"schema": "hol-guard.transition-hook-observation.v1", "request_id": "request"},
        },
    }
    assert _edge_harness_response(edge)["guard_transition_observation"] == {
        "schema": "hol-guard.transition-hook-observation.v1",
        "request_id": "request",
    }


_EVIDENCE = {"policy_binding_valid": True, "binding": "binding", "token": None, "once_only_reason": "reason"}


def test_edge_decoder_keeps_a_reviews_evidence() -> None:
    edge = {**_edge_result(), "review_evidence": dict(_EVIDENCE)}
    assert _decode_edge(edge) == edge


@pytest.mark.parametrize(
    "evidence",
    (
        [],
        {**_EVIDENCE, "policy_binding_valid": "true"},
        {**_EVIDENCE, "binding": 1},
        {**_EVIDENCE, "extra": None},
        {key: value for key, value in _EVIDENCE.items() if key != "token"},
    ),
)
def test_edge_decoder_refuses_malformed_review_evidence(evidence: object) -> None:
    assert _decode_edge({**_edge_result(), "review_evidence": evidence}) is None


def test_edge_decoder_requires_a_receipt() -> None:
    # Whether the receipt records this result is the edge's own check now.
    missing_receipt = _edge_result()
    del missing_receipt["receipt"]
    assert _decode_edge(missing_receipt) is None


def test_edge_decoder_keeps_a_repair_link() -> None:
    # The edge adds the link and its status to a block the user can repair;
    # this decoder used to refuse the whole answer and drop the link.
    edge = _edge_result()
    result = edge["result"]
    assert isinstance(result, dict)
    result.update(repair_url="http://127.0.0.1:1/repair", repair_status="approval_required")
    assert _decode_edge(edge) == edge


def _advertise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *features: str) -> dict[str, object]:
    """Answer from a resident advertising `features`; returns what it was sent."""

    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime,
        size=runtime.stat().st_size,
        mtime_ns=runtime.stat().st_mtime_ns,
        sha256="a" * 64,
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="test",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=(
            "hook-envelope-v2",
            "hook-harness-response-v1",
            "edge-self-check-v1",
            "native-resident-client-v1",
            "pre-tool-generic-authority-v1",
            "git-execution-context-v1",
            "edge-pre-tool-activity-record-v1",
            *features,
        ),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto",
            available=True,
            compatible=True,
            reason="ready",
            identity=identity,
            capabilities=capabilities,
        ),
    )
    captured: dict[str, object] = {}

    def fake_client(**kwargs: object) -> bytes:
        captured.update(kwargs)
        return json.dumps(_edge_result(), separators=(",", ":")).encode()

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request", fake_client)
    return captured
