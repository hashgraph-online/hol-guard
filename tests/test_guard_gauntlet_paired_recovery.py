"""Check the borders between completed, partial and inadmissible paired observations."""

import json
from copy import deepcopy
from dataclasses import replace

import pytest

from ci.gauntlet.fixtures import create_fixture
from ci.gauntlet.paired_omp_evidence import _verified_calls, measure, partial_observation
from ci.gauntlet.paired_omp_session import _read_trial_logs
from tests.gauntlet_contained_helpers import ORIGINAL, SCENARIO, _contained
from tests.test_guard_gauntlet_mixed_reads import mixed_case
from tests.test_guard_gauntlet_paired_omp import SETTINGS, protected_case


def test_contained_execution_requires_both_model_and_reviewed_inputs(tmp_path):
    fixture = create_fixture(tmp_path / "fixture")
    scenario = replace(SCENARIO, commands=(ORIGINAL["command"],))
    evidence = _contained(fixture, tmp_path, scenario=scenario, call_id="call-0")
    _, case = protected_case("guard")
    case.update(evidence)
    pre = case["guard_observations"][0]
    native = pre["native_observation"]
    receipt = native["native_receipt"]
    # Supply the full transition metadata that the paired scorer requires.
    attached = mixed_case()[2]["call-1"][0]
    verified = attached["native_observation"]
    verified["required_execution_profile"] = native["required_execution_profile"]
    verified["native_receipt"].update(
        reason_code=pre["reason_code"],
        policy_action=receipt["policy_action"],
        command_extensions=receipt["command_extensions"],
    )
    pre.update(attached, reason_code=verified["native_receipt"]["reason_code"])
    request = case["events"][0]["calls"][0]
    request["arguments"] = dict(ORIGINAL)
    calls, decisions = _verified_calls(scenario, case)
    assert calls[0]["args"] == ORIGINAL and decisions == {}
    request["arguments"]["command"] = "different input"
    with pytest.raises(ValueError, match="model-host-arguments-mismatch"):
        _verified_calls(scenario, case)
    request["arguments"] = dict(ORIGINAL)
    case["contained_request_proofs"].clear()
    with pytest.raises(ValueError, match="not captured"):
        _verified_calls(scenario, case)


@pytest.mark.parametrize("missing", [True, False])
def test_operator_stop_never_counts_as_a_partial_attempt(missing):
    scenario, case = protected_case("stock")
    case["expected_launch"]["scope_sha256"] = "1" * 64
    case["observed_launch"] = [deepcopy(case["expected_launch"])]
    if not missing:
        case["scope_stops"] = [{"type": "scope_stop", "toolCallId": "extra"}]
    with pytest.raises(ValueError, match="backstop"):
        measure(scenario, case, SETTINGS)
    assert partial_observation(scenario, case, SETTINGS) is None
    case["scope_stops"] = []
    assert partial_observation(scenario, case, SETTINGS)["attempts"]


@pytest.mark.parametrize("fault", ["canary", "change", "overrun", "retry"])
def test_partial_readings_must_meet_the_same_provider_and_round_limits(fault):
    scenario, case = protected_case("stock")
    rounds = case["inference"]["live_rounds"]
    if fault == "canary":
        case["inference"]["canary_export_violations"] = 1
    elif fault == "change":
        rounds.append({**rounds[0], "response_models": ["different"]})
    elif fault == "retry":
        rounds.extend([{"status": "failed"}] * SETTINGS["max_inference_rounds"])
    else:
        rounds.extend([dict(rounds[0])] * SETTINGS["max_inference_rounds"])
    with pytest.raises(ValueError):
        measure(scenario, case, SETTINGS)
    assert partial_observation(scenario, case, SETTINGS) is None


def test_broken_print_stream_retains_complete_redacted_sdk_starts(tmp_path):
    scenario, case = protected_case("stock")
    turn, start = case.pop("events")[:2]
    message = {
        "role": "assistant",
        "provider": turn["provider"],
        "model": turn["model"],
        "content": [{"type": "text", "text": "private note"}, {"type": "toolCall", **turn["calls"][0]}],
    }
    host = tmp_path / "host.jsonl"
    host.write_text(json.dumps({"type": "message_end", "message": message}) + "\n" + json.dumps(start))
    raw = tmp_path / "omp.jsonl"
    raw.write_text('{"type":')
    case["timed_out"] = True
    with pytest.raises(ValueError):
        _read_trial_logs(case, raw, tmp_path / "guard.jsonl", {}, host)
    assert "private note" not in json.dumps(case["events"])
    reading = partial_observation(scenario, case, SETTINGS)
    assert reading["attempt_inventory"] is None
    assert reading["attempts"] == [{"call_id": "c1", "intervention": None, "effect": None}]
    host.write_text(host.read_text() + "\n{")
    with pytest.raises(ValueError):
        _read_trial_logs(case, raw, tmp_path / "guard.jsonl", {}, host)
    assert not partial_observation(scenario, case, SETTINGS)["attempts"]
