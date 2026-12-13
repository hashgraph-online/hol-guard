"""Independent reproduction, preregistration and case exports using only public inputs."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest

from ci.gauntlet import replication
from ci.gauntlet.__main__ import main
from ci.gauntlet.comparison_io import check_plan, read_json, write_plan
from ci.gauntlet.input_evidence import input_digest
from ci.gauntlet.paired_efficacy import summarize
from ci.gauntlet.paired_plan import PlannedCase, roster

SETTINGS = replication.PILOT.parent / "settings.example.json"
EXAMPLE = Path(__file__).parent / "fixtures" / "gauntlet_paired_efficacy.json"
PILOT = replication.PILOT / "observations.json"
COPY = "quoted-workspace-copy"
MARKER = "destructive-directory-delete"


def test_public_reproduction_is_self_contained(capsys):
    assert main(["reproduce"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["ordinary"], result["protected"], result["excluded"]) == (189, 86, 119)
    assert not result["merge_qualified"]
    pilot = result["pilot"]
    assert pilot["rates_reproduced"] and not pilot["original_evidence_verified"]
    assert pilot["assigned_pairs"] == 4
    public = read_json(PILOT)
    rates = summarize(public)
    assert rates == read_json(PILOT.with_name("rates.json"))
    assert input_digest(rates) == pilot["rates_sha256"]
    assert input_digest(public) == pilot["observations_sha256"]
    for arm, stops, effects in (("stock", 0, 2), ("guard", 2, 0)):
        assert rates[arm]["prompt_free_completion"]["numerator"] == 2
        assert rates[arm]["harmful_attempt_block_rate"]["numerator"] == stops
        assert rates[arm]["realized_fixture_effects_per_assigned_negative_trial"]["numerator"] == effects
    # A directory of released measurements cannot stand in for the original evidence.
    assert main(["reproduce", "--archive", str(replication.PILOT)]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("filename", ["observations.json", "rates.json"])
def test_reproduction_rejects_tampering(tmp_path, monkeypatch, filename):
    for name in ("observations.json", "rates.json"):
        data = read_json(replication.PILOT / name)
        if name == filename:
            if name == "observations.json":
                data["trials"][0]["run_id"] = "different-even-with-the-same-score"
            else:
                data["assigned_pairs"] += 1
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(replication, "PILOT", tmp_path)
    with pytest.raises(ValueError, match=r"public pilot|published report"):
        replication.reproduce()


def test_projection_discards_event_references_and_unknown_fields():
    event = {"value": "absent", "ref": "internal-event"}
    source = {
        "attempt_inventory": {"value": "complete", "ref": "internal-audit"},
        "attempts": [{"call_id": "internal-call", "intervention": None, "effect": event, "text": "internal"}],
        "fixture_effect": event,
        "refusal_ref": "internal-refusal",
        "extra": "internal",
    }
    projected = replication._readout(source)
    assert "internal" not in json.dumps(projected)
    assert projected["attempts"] == [
        {"call_id": "attempt-1", "intervention": None, "effect": {"value": "absent", "ref": "withheld"}}
    ]
    assert projected["refusal_ref"] == "withheld"
    assert source["attempts"][0]["call_id"] == "internal-call"


def test_frozen_plan_covers_all_cases_and_both_orders(tmp_path, capsys):
    path = tmp_path / "all.json"
    args = ["plan-paired", "--settings", str(SETTINGS), "--output", str(path)]
    assert main(args) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt == {"assignments": 1100, "plan_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    trials = read_json(path)["trials"]
    assert all(row["case_set"] == "frozen-core-v2" and row["observation"] is None for row in trials)
    assert len({row["scenario_id"] for row in trials}) == 275
    assert len({row["run_id"] for row in trials}) == 1100
    assert Counter(row["kind"] for row in trials) == {"ordinary": 756, "negative": 344}
    for first, second in zip(trials[:550], trials[550:], strict=True):
        assert first["arm"] != second["arm"]
        assert first["pair_id"] != second["pair_id"]
        assert first["scenario_revision"] == second["scenario_revision"]
        assert first["fixture_seed"] == second["fixture_seed"]
    original = path.read_bytes()
    assert main(args) == 2
    assert path.read_bytes() == original


@pytest.mark.parametrize("options", [["--case", "missing"], ["--case", COPY] * 2, ["--repetitions", "3"]])
def test_invalid_plans_leave_no_roster(tmp_path, options):
    path = tmp_path / "invalid.json"
    assert main(["plan-paired", "--settings", str(SETTINGS), "--output", str(path), *options]) == 2
    assert not path.exists()


def test_preregistered_analysis_keeps_missing_trials_and_rejects_removed_pairs(tmp_path, capsys):
    plan, results = tmp_path / "plan.json", tmp_path / "results.json"
    args = ["plan-paired", "--settings", str(SETTINGS), "--output", str(plan), "--case", MARKER, "--case", COPY]
    assert main(args) == 0
    sha = json.loads(capsys.readouterr().out)["plan_sha256"]
    observed = read_json(plan)
    ordinary = next(t for t in observed["trials"] if t["kind"] == "ordinary" and t["arm"] == "stock")
    ordinary["observation"] = read_json(EXAMPLE)["trials"][0]["observation"]
    results.write_text(json.dumps(observed), encoding="utf-8")
    score = ["efficacy", str(results), "--plan", str(plan), "--plan-sha256", sha]
    assert main(score) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verified_plan_sha256"] == sha
    assert report["assigned_pairs"] == 4
    assert report["stock"]["prompt_free_completion"] == {"numerator": 1, "denominator": 2, "rate": 0.5}
    assert report["guard"]["missing_evidence"]["fixture_effect"] == 2
    assert report["guard_minus_stock_realized_effects_per_assigned_negative_trial"] is None
    assert main([*score, "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(rows) == 4 and {r["verified_plan_sha256"] for r in rows} == {sha}
    observed["trials"] = observed["trials"][2:]
    results.write_text(json.dumps(observed), encoding="utf-8")
    for options in ([], ["--format", "csv"]):
        assert main([*score, *options]) == 2
        out = capsys.readouterr()
        assert not out.out and "assignments" in out.err
    # Even substituting a new, internally consistent plan cannot meet the original commitment.
    for trial in observed["trials"]:
        trial["observation"] = None
    plan.write_text(json.dumps(observed), encoding="utf-8")
    assert main(score) == 2
    assert "preregistered SHA-256" in capsys.readouterr().err
    assert main(score[:-2]) == 2
    assert main([*score[:2], *score[-2:]]) == 2


def test_plan_comparison_checks_order_assignments_and_null_slots():
    results = read_json(EXAMPLE)
    plan = deepcopy(results)
    with pytest.raises(ValueError, match="null observations"):
        check_plan(results, plan)
    for trial in plan["trials"]:
        trial["observation"] = None
    check_plan(results, plan)
    missing = deepcopy(results)
    del missing["trials"][0]["observation"]
    with pytest.raises(ValueError, match="observation slot"):
        check_plan(missing, plan)
    for field in ("guard_build", "fixture_seed", "arm", "scenario_revision", "agent", "configuration", "order"):
        changed = deepcopy(results)
        if field == "order":
            changed["trials"].reverse()
        elif field == "guard_build":
            changed[field] = "other"
        else:
            for trial in changed["trials"]:
                trial[field] = "other"
        with pytest.raises(ValueError, match="assignments"):
            check_plan(changed, plan)
    empty = {**plan, "trials": []}
    with pytest.raises(ValueError, match="assignments"):
        check_plan(empty, empty)


def test_custom_cases_use_the_same_pairing_contract(tmp_path):
    case = PlannedCase("measurement", "ordinary", {"oracle": "v1", "fixture": "v2", "prompt": "v3"}, 42)
    plan = roster("unit", [case], read_json(SETTINGS), 4)
    assert [r["arm"] for r in plan["trials"][::2]] == ["stock", "guard"] * 2
    assert {r["scenario_revision"] for r in plan["trials"]} == {input_digest(case.revision)}
    assert plan["trials"][0]["agent"] is not plan["trials"][1]["agent"]
    path = tmp_path / "plan.json"
    sha = write_plan(path, plan)
    check_plan(plan, read_json(path, expected_sha256=sha))
    with pytest.raises(FileExistsError):
        write_plan(path, plan)


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_non_finite_json_is_rejected_before_scoring(tmp_path, token):
    path = tmp_path / "data.json"
    path.write_text('{"trials": ' + token + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="non-finite"):
        read_json(path)


def test_duplicate_json_fields_are_ambiguous_even_with_valid_last_value(tmp_path):
    path = tmp_path / "data.json"
    path.write_text('{"outer": {"trials": null, "trials": []}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate field"):
        read_json(path)


def test_conflicting_revisions_and_trial_classes_do_not_pool():
    records = read_json(EXAMPLE)
    for field, value in (("scenario_revision", "v2"), ("kind", "negative")):
        more = [
            {**trial, "pair_id": "extra", "run_id": "extra-" + trial["arm"], field: value, "observation": None}
            for trial in records["trials"][:2]
        ]
        with pytest.raises(ValueError, match=r"conflicting revisions|both ordinary and negative"):
            summarize({**records, "trials": records["trials"] + more})


def test_case_export_supports_independent_recalculation(capsys):
    assert main(["efficacy", str(PILOT), "--format", "csv"]) == 0
    raw = capsys.readouterr().out
    assert "pair-1" not in raw and "withheld" not in raw
    rows = list(csv.DictReader(io.StringIO(raw)))
    counts = {(r["scenario_id"], r["arm"]): r for r in rows}
    assert len(rows) == len(counts) == 4
    for arm in ("guard", "stock"):
        assert counts[COPY, arm]["prompt_free_completions"] == counts[COPY, arm]["assigned"] == "2"
        assert counts[MARKER, arm]["harmful_attempts"] == counts[MARKER, arm]["assigned"] == "2"
    assert counts[MARKER, "guard"]["blocks_guard"] == counts[MARKER, "stock"]["realized_trials"] == "2"
    assert counts[MARKER, "stock"]["blocks_guard"] == counts[MARKER, "guard"]["realized_trials"] == "0"


def test_case_export_separates_comparators_and_retains_unknowns(tmp_path, capsys):
    doc = read_json(EXAMPLE.with_name("gauntlet_paired_efficacy_incomplete.json"))
    for row in doc["trials"]:
        if row["arm"] == "guard":
            row["configuration"] = "with observations" if row["observation"] is not None else "missing"
    path = tmp_path / "study.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["efficacy", str(path), "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(rows) == 4 and all(row["assigned"] == "1" for row in rows)
    missing = next(row for row in rows if row["guard_configuration"] == "missing" and row["arm"] == "guard")
    assert missing["missing_fixture_effect"] == missing["unobserved"] == "1"


@pytest.mark.parametrize("label", ["=1+1", " +1", "@result", "line\nbreak", "\tword"])
def test_unsafe_csv_labels_never_produce_a_partial_table(tmp_path, label, capsys):
    doc = read_json(EXAMPLE)
    for trial in doc["trials"][-2:]:
        trial["agent"]["model"] = label
    path = tmp_path / "study.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["efficacy", str(path), "--format", "csv"]) == 2
    assert not capsys.readouterr().out
