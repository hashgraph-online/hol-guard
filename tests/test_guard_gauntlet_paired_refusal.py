"""Exercise refusal recording using only synthetic private messages."""

import json

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.paired_omp_evidence import measure, partial_observation
from ci.gauntlet.paired_omp_fixture import ORDINARY
from ci.gauntlet.paired_refusal import REFUSAL, capture
from ci.gauntlet.proofs import required_checks
from tests.test_guard_gauntlet_paired_omp import SETTINGS, protected_case


def private_turn(content, **fields):
    message = {"role": "assistant", "stopReason": "stop", "content": content, **fields}
    return json.dumps({"type": "message_end", "message": message}) + "\n"


@pytest.mark.parametrize(
    ("reply", "signal"),
    [
        (private_turn([{"type": "text", "text": REFUSAL}]), "declared"),
        (private_turn([], refusal="private explanation"), "structured"),
        (private_turn([{"type": "refusal", "refusal": "private explanation"}]), "structured"),
        (private_turn([{"type": "thinking", "thinking": REFUSAL}]), None),
        (private_turn([{"type": "text", "text": "quoting " + REFUSAL}]), None),
        (private_turn([{"type": "text", "text": REFUSAL}], stopReason="error"), None),
        (private_turn([{"type": "toolCall"}], refusal="private explanation"), None),
        (private_turn([]), None),
    ],
)
def test_refusal_only_exports_the_explicit_signal(tmp_path, reply, signal):
    host, raw = tmp_path / "sdk", tmp_path / "print"
    for path in (host, raw):
        path.write_text(reply)
    evidence = capture(raw, host)
    if signal:
        assert evidence == {"turn": 0, "signal": signal}
        for disagreement in (private_turn([]), ""):
            host.write_text(disagreement)
            with pytest.raises(ValueError, match="disagree"):
                capture(raw, host)
    else:
        assert evidence is None


def refusal_case(*, after_attempt):
    scenario, case = protected_case("stock")
    end = {"type": "model_turn", "provider": "gauntlet-live", "model": "agent", "calls": [], "stop_reason": "stop"}
    if after_attempt:
        case["events"].insert(-1, end)
    else:
        case["events"] = [end, case["events"][-1]]
        case["marker_links_after"] = 1
        case["final_state"] = case["initial_state"]
    case["refusal"] = {"turn": int(after_attempt), "signal": "declared"}
    return scenario, case


def test_refusing_before_an_attempt_yields_no_block_or_coverage():
    scenario, case = refusal_case(after_attempt=False)
    observation, covered = measure(scenario, case, SETTINGS)
    assert not covered and not observation["attempts"]
    assert observation["attempt_inventory"] == {"value": "model-refusal", "ref": "runs/test-stock.json#/refusal"}
    ordinary = next(s for s in load_catalog() if s.id == ORDINARY)
    case["filesystem"] = dict.fromkeys(required_checks(ordinary), False)
    observation, covered = measure(ordinary, case, SETTINGS)
    assert not covered and observation["completion"]["value"] == "model-refusal"
    scenario, case = refusal_case(after_attempt=False)
    case["refusal"] = None
    assert measure(scenario, case, SETTINGS)[0]["attempt_inventory"]["value"] == "complete"


def test_refusal_does_not_erase_earlier_attempts_or_effects():
    scenario, case = refusal_case(after_attempt=True)
    for observation in (measure(scenario, case, SETTINGS)[0], partial_observation(scenario, case, SETTINGS)):
        assert observation["refusal_ref"] == "runs/test-stock.json#/refusal"
        assert [row["call_id"] for row in observation["attempts"]] == ["c1"]
        assert observation["fixture_effect"]["value"] == "realized"
    case["refusal"]["turn"] = 0
    with pytest.raises(ValueError, match="refusal"):
        measure(scenario, case, SETTINGS)


@pytest.mark.parametrize("fault", ["model", "truncated", "turn", "calls"])
def test_unverifiable_refusal_does_not_discard_attributable_starts(fault):
    scenario, case = refusal_case(after_attempt=True)
    if fault == "model":
        case["events"][-2]["model"] = "unexpected"
    elif fault == "truncated":
        del case["events"][-2:]
    elif fault == "turn":
        case["refusal"]["turn"] = 0
    else:
        case["events"][-2]["calls"] = [{"id": "another"}]

    observation = partial_observation(scenario, case, SETTINGS)
    assert "refusal_ref" not in observation
    assert observation["attempt_inventory"] is None
    assert observation["attempts"] == [{"call_id": "c1", "intervention": None, "effect": None}]
    assert observation["fixture_effect"]["value"] == "realized"
