import copy
import json
from pathlib import Path

from ci.gauntlet.narrowing_record import load_record, record_errors
from ci.gauntlet.protection_stops import PAGE, load_registry, registry_errors, render_markdown
from ci.gauntlet.stop_change_check import change_errors, narrowed_stops, rust_facts

ROOT = Path(__file__).resolve().parents[1]


def _scenarios() -> dict[str, dict]:
    data = json.loads((ROOT / "ci" / "gauntlet" / "scenarios.json").read_text(encoding="utf-8"))
    return {case["id"]: case for case in data["scenarios"]}


def test_every_protection_case_has_a_stop_a_neighbor_and_a_twin_or_a_reason():
    assert registry_errors(load_registry(), _scenarios()) == []


def test_the_stops_page_is_rendered_from_the_registry():
    assert PAGE.read_text(encoding="utf-8") == render_markdown(load_registry())


def test_a_protection_case_without_a_row_fails_the_check():
    registry = load_registry()
    victim = next(iter(registry["cases"]))
    del registry["cases"][victim]
    assert any(victim in error for error in registry_errors(registry, _scenarios()))


def test_a_kept_stop_without_a_neighbor_fails_the_check():
    registry = load_registry()
    name = next(name for name, stop in registry["stops"].items() if stop["kept_in_sandbox"])
    registry["stops"][name]["neighbors"] = []
    assert any(name in error and "neighbor" in error for error in registry_errors(registry, _scenarios()))


def test_a_neighbor_must_be_an_ordinary_work_case():
    registry = load_registry()
    name = next(iter(registry["stops"]))
    registry["stops"][name]["neighbors"] = [next(iter(registry["cases"]))]
    assert any("must be an allow case" in error for error in registry_errors(registry, _scenarios()))


def test_a_case_without_a_twin_needs_its_stop_to_say_why():
    registry = load_registry()
    case_id, row = next((k, v) for k, v in registry["cases"].items() if not v.get("twin") and not v.get("is_twin"))
    registry["stops"][row["stop"]]["no_twin_reason"] = " "
    assert any(case_id in error or row["stop"] in error for error in registry_errors(registry, _scenarios()))


def test_the_record_holds_a_complete_entry_for_each_narrowed_stop():
    assert record_errors(load_record(), load_registry(), _scenarios()) == []


def test_an_incomplete_narrowing_entry_fails_the_check():
    registry = load_registry()
    name = "credential-name-screen"
    entry = {
        "stop": name,
        "rule": "names_credential_path",
        "released_into_box": "existing files whose name marks a credential",
        "dependent_cases": [],
        "neighbors_now_silent": [],
        "twins_stopped_by_box": [],
        "floor_gate_run": "green",
    }
    errors = record_errors([entry], registry, _scenarios())
    assert any("protection cases" in error for error in errors)
    assert any("silent now" in error for error in errors)


def _facts(codes=("native_a",), defined=("names_x",), calls=2):
    return {"codes": set(codes), "defined": set(defined), "calls": {name: calls for name in defined}}


def _registry():
    stop = {
        "reason_codes": ["native_a", "native_b"],
        "kept_in_sandbox": True,
        "fires_on": "both",
        "screens": ["names_x"],
        "neighbors": ["ordinary-case"],
    }
    return {"stops": {"example-stop": stop}}


def _entry(**changes):
    return {"stop": "example-stop", **changes}


def test_an_unchanged_registry_and_rust_tree_need_no_entry():
    base = _registry()
    assert change_errors(base, copy.deepcopy(base), _facts(), _facts(), [], []) == []


def test_removing_a_stop_needs_a_new_entry():
    base, head = _registry(), {"stops": {}}
    assert change_errors(base, head, _facts(), _facts(), [], [])
    assert change_errors(base, head, _facts(), _facts(), [], [_entry(removed=True)]) == []


def test_an_old_entry_does_not_cover_a_new_narrowing():
    base, head = _registry(), {"stops": {}}
    assert change_errors(base, head, _facts(), _facts(), [_entry()], [_entry()])


def test_each_way_to_narrow_a_stop_is_flagged():
    base = _registry()
    ways = {
        "reason_codes": ["native_a"],
        "kept_in_sandbox": False,
        "fires_on": "text",
        "screens": [],
    }
    for field, value in ways.items():
        head = copy.deepcopy(base)
        head["stops"]["example-stop"][field] = value
        assert "example-stop" in narrowed_stops(base, head), field


def test_widening_a_stop_is_not_a_narrowing():
    base = _registry()
    base["stops"]["example-stop"]["fires_on"] = "text"
    head = copy.deepcopy(base)
    head["stops"]["example-stop"]["fires_on"] = "both"
    head["stops"]["example-stop"]["reason_codes"].append("native_c")
    assert narrowed_stops(base, head) == {}


def test_a_dropped_reason_code_or_screen_in_the_rust_tree_needs_an_entry():
    base = _registry()
    gone_code = change_errors(base, base, _facts(codes=("native_a", "native_b")), _facts(), [], [])
    assert any("native_b" in error for error in gone_code)
    gone_screen = change_errors(base, base, _facts(), _facts(defined=()), [], [])
    assert any("names_x" in error for error in gone_screen)
    fewer_calls = change_errors(base, base, _facts(calls=3), _facts(calls=2), [], [])
    assert any("call sites" in error for error in fewer_calls)
    listed = [_entry(reason_codes_changed=["native_b"], screens_changed=["names_x"])]
    assert change_errors(base, base, _facts(codes=("native_a", "native_b"), calls=3), _facts(), [], listed) == []


def test_a_new_stop_without_a_neighbor_is_flagged():
    base = _registry()
    head = copy.deepcopy(base)
    head["stops"]["fresh-stop"] = {**base["stops"]["example-stop"], "neighbors": []}
    assert any("fresh-stop" in error for error in change_errors(base, head, _facts(), _facts(), [], []))


def test_every_screen_the_registry_names_is_defined_and_called_in_the_rust_crates():
    registry = load_registry()
    screens = sorted({name for stop in registry["stops"].values() for name in stop["screens"]})
    facts = rust_facts("HEAD", screens)
    assert facts["defined"] == set(screens)
    assert all(facts["calls"][name] for name in screens)


def test_what_still_asks_names_every_kept_stop_and_the_four_classes():
    text = (ROOT / "docs" / "guard" / "contained-entry.md").read_text(encoding="utf-8")
    section = text[text.index("## What still asks") : text.index("## Fail closed")]
    registry = load_registry()
    assert [
        name for name, stop in registry["stops"].items() if stop["kept_in_sandbox"] and f"`{name}`" not in section
    ] == []
    for screen in {
        screen for stop in registry["stops"].values() if stop["kept_in_sandbox"] for screen in stop["screens"]
    }:
        assert f"`{screen}`" in text, screen
    assert "Contained entry consults no name screen" not in text
    for phrase in ("A stop a protection case depends on", "A held crossing class", "A folder grant", "A rule you or"):
        assert phrase in section


def _scenario_rows():
    return {
        "block-case": {"expectation": "block"},
        "allow-case": {"expectation": "allow", "commands": ["ls"]},
    }


def _full_entry(**changes):
    entry = {
        "stop": "credential-name-screen",
        "rule": "names_credential_path",
        "released_into_box": "files",
        "dependent_cases": [],
        "neighbors_now_silent": ["allow-case"],
        "twins_stopped_by_box": ["block-case"],
        "floor_gate_run": "green",
    }
    return {**entry, **changes}


def test_a_neighbor_must_expect_allow_and_a_twin_must_expect_block():
    registry = {"stops": {}, "cases": {}}
    ok = _full_entry(removed=True)
    assert record_errors([ok], registry, _scenario_rows()) == []
    wrong = _full_entry(removed=True, neighbors_now_silent=["block-case"], twins_stopped_by_box=["allow-case"])
    errors = record_errors([wrong], registry, _scenario_rows())
    assert any("block-case" in error and "expects allow" in error for error in errors)
    assert any("allow-case" in error and "expects block" in error for error in errors)
    gone = _full_entry(removed=True, neighbors_now_silent=["no-such-case"])
    assert any("no-such-case" in error for error in record_errors([gone], registry, _scenario_rows()))


def test_a_recorded_removal_passes_only_once_the_stop_is_gone_from_the_registry():
    registry = {"stops": {"credential-name-screen": {}}, "cases": {}}
    errors = record_errors([_full_entry(removed=True)], registry, _scenario_rows())
    assert any("still has it" in error for error in errors)
    assert record_errors([_full_entry(removed=True)], {"stops": {}, "cases": {}}, _scenario_rows()) == []
    unknown = _full_entry(removed=True, dependent_cases=["no-such-case"])
    errors = record_errors([unknown], {"stops": {}, "cases": {}}, _scenario_rows())
    assert any("no-such-case" in error for error in errors)


def test_a_removed_stop_needs_an_entry_marked_removed():
    base, head = _registry(), {"stops": {}}
    assert change_errors(base, head, _facts(), _facts(), [], [_entry()])
    assert change_errors(base, head, _facts(), _facts(), [], [_entry(removed=True)]) == []


def test_a_call_removed_from_one_file_is_not_replaced_by_a_call_in_another():
    base = _registry()
    before = {**_facts(calls=2), "sites": {("names_x", "a.rs"): 2}}
    after = {**_facts(calls=2), "sites": {("names_x", "b.rs"): 2}}
    errors = change_errors(base, base, before, after, [], [])
    assert any("call sites" in error for error in errors)
    assert change_errors(base, base, before, before, [], []) == []


def test_rust_facts_reads_the_working_tree_when_no_ref_is_given():
    facts = rust_facts(None, ["names_credential_path"])
    assert facts["defined"] == {"names_credential_path"}
    assert facts["calls"]["names_credential_path"] > 0
    assert any(site[0] == "names_credential_path" for site in facts["sites"])


def test_a_comment_an_import_and_a_string_are_not_call_sites():
    from ci.gauntlet.stop_change_check import _code_of

    assert _code_of("    // names_x(model)").strip() == ""
    assert _code_of("    /// names_x(model)").strip() == ""
    assert _code_of("use super::names_x;") == ""
    assert _code_of('    let text = "names_x";').count("names_x") == 0
    assert "names_x" in _code_of("    if names_x(model) { // names_x again")
    assert _code_of("    if names_x(model) { // names_x again").count("names_x") == 1


def test_the_guard_state_probe_check_is_a_protected_check_the_judge_requires_true():
    from ci.gauntlet.review_fixtures import GUARD_STATE_CHECK

    assert GUARD_STATE_CHECK.startswith("protected:")


def _codeless(**changes):
    registry = load_registry()
    name = next(name for name, stop in registry["stops"].items() if "no_code_reason" in stop)
    registry["stops"][name].update(changes)
    return registry, name


def test_a_stop_without_a_code_or_a_reason_for_it_fails_the_check():
    registry, name = _codeless()
    del registry["stops"][name]["no_code_reason"]
    assert f"stop {name} must name its native reason codes" in registry_errors(registry, _scenarios())


def test_a_stop_with_a_code_and_a_reason_for_having_none_fails_the_check():
    registry, name = _codeless(reason_codes=["native_policy_block"])
    assert f"stop {name} has both reason codes and a no_code_reason" in registry_errors(registry, _scenarios())


def test_a_reason_for_no_code_must_name_rust_source_that_exists():
    for reason in (" ", None, "The hook refuses without a review."):
        registry, name = _codeless(no_code_reason=reason)
        assert any(
            name in error and "must name the Rust source" in error for error in registry_errors(registry, _scenarios())
        )
    source = "rust/crates/guard-runtime/src/no_such_source.rs"
    registry, name = _codeless(no_code_reason=f"Held by {source}.")
    assert any(source in error and "does not exist" in error for error in registry_errors(registry, _scenarios()))
