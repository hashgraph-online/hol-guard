from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_context import _resolve_existing_digest_home, native_context_digest
from tests.test_native_decision_receipt import _receipt

PROBE_FIELD = "guard_transition_probe"
PROBE_SCHEMA = "hol-guard.transition-hook-probe.v1"


def _correlate(payload, receipt):
    answer = native_context_digest(
        "transition_hook_observation",
        {"payload": payload, "receipt": receipt},
        guard_home=_resolve_existing_digest_home(None),
    )
    assert answer is not None
    return answer.get("transition_hook_observation")


def probe_payload(command="pwd"):
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        PROBE_FIELD: {
            "schema": PROBE_SCHEMA,
            "operation_id": str(uuid.uuid4()),
            "request_id": "transition-hook-" + uuid.uuid4().hex,
        },
    }


@pytest.mark.usefixtures("native_hook_force")
def test_live_probe_identity_never_changes_the_command_decision(tmp_path: Path) -> None:
    from tests.live_hook_review_support import live_hook_review, quietly_allowed

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for valid in (True, False, True):
        payload = probe_payload("pwd")
        probe = payload[PROBE_FIELD]
        if not valid:
            probe["operation_id"] = "invalid"
        response = live_hook_review(payload, harness="codex", home_dir=tmp_path, cwd=workspace)
        assert quietly_allowed(response)
        observation = response.get("guard_transition_observation")
        if valid:
            assert isinstance(observation, dict)
            assert observation["operation_id"] == probe["operation_id"]
            assert observation["request_id"] == probe["request_id"]
        else:
            assert observation is None


@pytest.mark.parametrize("fault", ["missing", "extended", "schema", "operation", "request", "not_object"])
def test_probe_metadata_is_strict_and_never_a_decision_override(fault):
    payload = probe_payload()
    if fault == "missing":
        payload.pop(PROBE_FIELD)
    elif fault == "not_object":
        payload[PROBE_FIELD] = "allow"
    else:
        field, value = {
            "extended": ("approval", "allow"),
            "schema": ("schema", "foreign"),
            "operation": ("operation_id", "foreign"),
            "request": ("request_id", "request-1"),
        }[fault]
        payload[PROBE_FIELD][field] = value
    assert _correlate(payload, None) is None


@pytest.mark.parametrize("fault", [None, "request", "event", "harness", "observe", "secret"])
def test_bridge_probe_sideband_requires_fresh_redacted_enforcing_receipt(fault):
    payload = probe_payload()
    request_id = payload[PROBE_FIELD]["request_id"]
    overrides = {"request_id": request_id, "harness": "codex", "event_name": "PreToolUse"}
    if fault in {"request", "event", "harness", "observe"}:
        field, value = {
            "request": ("request_id", "foreign"),
            "event": ("event_name", "PostToolUse"),
            "harness": ("harness", "claude-code"),
            "observe": ("observe_mode", True),
        }[fault]
        overrides[field] = value
    receipt = _receipt(**overrides)
    if fault == "secret":
        receipt["command"] = "private command must not be emitted"
    correlation = _correlate(payload, receipt)
    assert correlation is not None and correlation["request_id"] == request_id
    observation = correlation["observation"]
    if fault is None:
        assert observation is not None and "private command must not be emitted" not in json.dumps(observation)
    else:
        assert observation is None


def test_omp_receipt_is_bound_to_fresh_probe_id():
    """The OMP transport uses the same strict receipt correlation as Codex."""
    payload = probe_payload("ollama rm synthetic-model")
    request_id = payload[PROBE_FIELD]["request_id"]
    receipt = _receipt(
        request_id=request_id,
        harness="omp",
        event_name="PreToolUse",
        decision="deny",
        model_output_action="block",
        policy_action="block",
        observed_policy_action="block",
        reason_code="native_command_permission_disabled",
    )
    correlation = _correlate(payload, receipt)
    assert correlation is not None and correlation["request_id"] == request_id
    observation = correlation["observation"]
    assert observation is not None
    assert observation["native_receipt"]["harness"] == "omp"
    assert observation["native_receipt"]["decision_id"] == receipt["decision_id"]
