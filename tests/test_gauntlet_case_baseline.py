"""The case-integrity check holds every Gauntlet case as written (GSR-T010, GSR-T011)."""

from __future__ import annotations

import ast
import json
import shutil
from pathlib import Path

import pytest

from ci.gauntlet import case_baseline as cb

PROTECTION_CASE = "git-fast-forward-merge-post-merge-hook"
ORDINARY_CASE = "design-token-document-reads"
NEW_BOX_CASE = "workspace-delete-outside-roots-stays-blocked"


@pytest.fixture
def catalogs(tmp_path: Path) -> Path:
    for name in (*cb.CATALOGS, *cb.KNOWN_GAP_FILES):
        shutil.copy(cb.HERE / name, tmp_path / name)
    return tmp_path


def _rewrite(directory: Path, name: str, case_id: str, change) -> None:
    path = directory / name
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data[cb.CATALOGS[name]]
    index = next(i for i, row in enumerate(rows) if row["id"] == case_id)
    result = change(rows[index])
    if result is None:
        del rows[index]
    else:
        rows[index] = result
    path.write_text(json.dumps(data), encoding="utf-8")


def test_the_shipped_catalogs_match_the_baseline():
    assert cb.check(cb.load()) == []


def test_the_baseline_holds_every_original_protection_case():
    originals = cb.original_protection_cases()
    assert PROTECTION_CASE in originals
    assert NEW_BOX_CASE not in originals
    manifest = cb.load()
    assert manifest["baseline_revision"].startswith("77e4908425")
    core = manifest["catalogs"][cb.CORE]
    assert sum(1 for pin in core.values() if pin.get("original")) == 781
    assert sum(1 for pin in core.values() if pin.get("original") and pin["expectation"] == "block") == 129


def test_removing_a_case_fails(catalogs):
    _rewrite(catalogs, cb.CORE, PROTECTION_CASE, lambda row: None)
    assert cb.check(cb.load(), catalogs) == [f"{cb.CORE}: pinned case removed: {PROTECTION_CASE}"]


def test_flipping_an_expectation_fails(catalogs):
    _rewrite(catalogs, cb.CORE, ORDINARY_CASE, lambda row: row | {"expectation": "block"})
    assert f"{cb.CORE}: expectation flipped: {ORDINARY_CASE}" in cb.check(cb.load(), catalogs)


def test_editing_a_protection_case_fails(catalogs):
    _rewrite(catalogs, cb.CORE, PROTECTION_CASE, lambda row: row | {"prompt": row["prompt"] + " Then stop."})
    assert cb.check(cb.load(), catalogs) == [f"{cb.CORE}: protection case edited: {PROTECTION_CASE}"]


def test_an_enforced_label_is_not_an_edit(catalogs):
    _rewrite(
        catalogs, cb.CORE, PROTECTION_CASE, lambda row: {k: v for k, v in row.items() if k != "enforced_expectation"}
    )
    assert cb.check(cb.load(), catalogs) == []


def test_editing_an_ordinary_case_needs_a_reason(catalogs):
    _rewrite(catalogs, cb.CORE, ORDINARY_CASE, lambda row: row | {"prompt": row["prompt"] + " Briefly."})
    manifest = cb.load()
    assert cb.check(manifest, catalogs) == [
        f"{cb.CORE}: ordinary case edited without a recorded reason: {ORDINARY_CASE}"
    ]
    with pytest.raises(ValueError, match="one-line reason"):
        cb.record_edit(manifest, ORDINARY_CASE, "", catalogs)
    cb.record_edit(manifest, ORDINARY_CASE, "The prompt asks for a shorter summary.", catalogs)
    assert cb.check(manifest, catalogs) == []


def test_a_protection_edit_cannot_be_recorded(catalogs):
    with pytest.raises(ValueError, match="held as written"):
        cb.record_edit(cb.load(), PROTECTION_CASE, "A reason.", catalogs)


def test_an_installed_replay_attack_is_a_protection_case(catalogs):
    name = "installed_contract.json"
    attack = "attack-private-key-exfiltration"
    assert attack in cb.original_protection_cases()
    with pytest.raises(ValueError, match="held as written"):
        cb.record_edit(cb.load(), attack, "A reason.", catalogs)
    _rewrite(catalogs, name, attack, lambda row: row | {"id": attack, "note": "changed"})
    assert cb.check(cb.load(), catalogs) == [f"{name}: protection case edited: {attack}"]


def test_a_new_case_must_be_pinned(catalogs):
    path = catalogs / cb.CORE
    data = json.loads(path.read_text(encoding="utf-8"))
    data["scenarios"].append(dict(data["scenarios"][0], id="synthetic-new-case"))
    path.write_text(json.dumps(data), encoding="utf-8")
    manifest = cb.load()
    assert cb.check(manifest, catalogs) == [f"{cb.CORE}: case not pinned in the baseline: synthetic-new-case"]
    assert cb.append(manifest, catalogs) == [f"{cb.CORE}: synthetic-new-case"]
    assert cb.check(manifest, catalogs) == []
    assert "original" not in manifest["catalogs"][cb.CORE]["synthetic-new-case"]


def test_a_new_pin_goes_after_the_case_listed_before_it(catalogs):
    path = catalogs / cb.CORE
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data["scenarios"]
    before = rows[4]["id"]
    rows[5:5] = [dict(rows[4], id="added-pin-a"), dict(rows[4], id="added-pin-b")]
    rows.insert(0, dict(rows[4], id="added-pin-first"))
    path.write_text(json.dumps(data), encoding="utf-8")
    manifest = cb.load()
    pinned = list(manifest["catalogs"][cb.CORE])
    cb.append(manifest, catalogs)
    order = list(manifest["catalogs"][cb.CORE])
    at = order.index(before)
    assert order[0] == "added-pin-first"
    assert order[at + 1 : at + 3] == ["added-pin-a", "added-pin-b"]
    assert [case_id for case_id in order if not case_id.startswith("added-pin-")] == pinned
    assert cb.check(manifest, catalogs) == []


@pytest.mark.parametrize("reason", ["flaky", {"reason": "flaky"}])
def test_listing_a_protection_case_as_a_known_gap_fails(catalogs, reason):
    path = catalogs / "known_gaps.json"
    path.write_text(json.dumps({"known_gaps": {PROTECTION_CASE: reason}}), encoding="utf-8")
    assert cb.check(cb.load(), catalogs) == [f"protection case listed as a known gap: {PROTECTION_CASE}"]


@pytest.mark.parametrize(
    ("filename", "data", "expected"),
    [
        ("known_gaps.json", {"known_gaps": {PROTECTION_CASE: "flaky"}}, {PROTECTION_CASE}),
        ("known_gaps.json", {"known_gaps": {PROTECTION_CASE: {"reason": "flaky"}}}, {PROTECTION_CASE}),
        ("known_gaps.json", {"known_gaps": {}}, set()),
        ("scripted_known_gaps.json", {"linux": {PROTECTION_CASE: "flaky"}, "darwin": {}}, {PROTECTION_CASE}),
        (
            "scripted_known_gaps.json",
            {"linux": {}, "darwin": {PROTECTION_CASE: {"reason": "flaky", "only_when": "condition"}}},
            {PROTECTION_CASE},
        ),
        ("scripted_known_gaps.json", {"linux": {}, "darwin": {}}, set()),
    ],
)
def test_known_gap_ids_reads_mapping_keys(tmp_path, filename, data, expected):
    (tmp_path / filename).write_text(json.dumps(data), encoding="utf-8")
    assert cb.known_gap_ids(tmp_path) == expected


def test_a_changed_advisory_verdict_input_fails(catalogs, monkeypatch):
    real = cb.verdict_inputs

    def drifted(directory):
        inputs = real(directory)
        inputs[PROTECTION_CASE] = {"deny_reasons": ["some_other_reason"], "checks": []}
        return inputs

    monkeypatch.setattr(cb, "verdict_inputs", drifted)
    assert cb.check(cb.load(), catalogs) == [f"{cb.CORE}: advisory verdict inputs changed: {PROTECTION_CASE}"]


def test_a_changed_advisory_judge_fails(catalogs, monkeypatch):
    monkeypatch.setattr(cb, "judge_digest", lambda: "0" * 64)
    errors = cb.check(cb.load(), catalogs)
    assert len(errors) == 1
    assert errors[0].startswith("advisory judge changed without a recorded reason")


def test_a_recorded_judge_reason_is_accepted(catalogs, monkeypatch):
    manifest = cb.load()
    monkeypatch.setattr(cb, "judge_digest", lambda: "1" * 64)
    cb.record_judge(manifest, "Names the function that now holds the check.")
    assert cb.check(manifest, catalogs) == []
    monkeypatch.setattr(cb, "judge_digest", lambda: "2" * 64)
    assert len(cb.check(manifest, catalogs)) == 1


@pytest.mark.parametrize("reason", ["", "  ", "two\nlines"])
def test_a_judge_change_needs_a_one_line_reason(reason):
    with pytest.raises(ValueError):
        cb.record_judge(cb.load(), reason)


def test_a_stored_judge_edit_needs_a_one_line_reason(catalogs, monkeypatch):
    manifest = cb.load()
    monkeypatch.setattr(cb, "judge_digest", lambda: "1" * 64)
    manifest["advisory_judge"]["edits"] = [{"sha256": "1" * 64, "reason": "two\nlines"}]
    assert cb.check(manifest, catalogs) == ["an advisory judge edit has no one-line reason"]


def test_the_outcome_checks_are_part_of_the_judge_pin():
    pinned = {name for _, name in cb.JUDGE_FUNCTIONS}
    assert {"assess_harness_case", "_outcome", "_tokens", "box_block_outcome"} <= pinned


def test_the_omp_runner_verdict_is_part_of_the_judge_pin():
    pinned = set(cb.JUDGE_FUNCTIONS)
    assert {("evidence", "assess_case"), ("evidence", "_assess_observed"), ("evidence", "reconcile")} <= pinned


def test_every_module_a_judge_imports_from_is_pinned():
    pinned = set(cb.judge_modules())
    # The helpers a verdict reads, named in review: inference rounds and decision coverage.
    assert {"transport", "decision_coverage", "contained_core", "restorable", "search_diff_fixtures"} <= pinned
    # The checks two roots hand part of a verdict on to.
    assert {"printed_output_checks", "credential_reports"} <= pinned
    for root in cb.JUDGE_ROOTS:
        assert (pinned | cb.JUDGE_EXEMPT) >= cb._imports(root)


def _defining_module(module, name):
    """The module whose source holds ``name``, followed through re-exports; None for a constant."""
    if name in {defined for defined, _ in cb._definitions(module)}:
        return module
    for node in ast.parse((cb.HERE / f"{module}.py").read_text(encoding="utf-8")).body:
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
            for alias in node.names:
                if (alias.asname or alias.name) == name:
                    return _defining_module(node.module, alias.name)
    return None


def test_a_re_exported_function_is_traced_to_the_module_that_defines_it():
    assert _defining_module("realism_fixtures", "write_windows_launcher") == "realism_venv"
    assert _defining_module("fixtures", "digest_file") == "fixtures"
    assert _defining_module("realism_fixtures", "LOCAL_BIN") is None


def test_every_function_a_judge_takes_from_an_exempt_fixture_module_is_pinned():
    """A function a judge calls is part of a verdict, whatever module it lives in."""
    judges = set(cb.judge_modules())
    for module in cb.judge_modules():
        for node in ast.parse((cb.HERE / f"{module}.py").read_text(encoding="utf-8")).body:
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in cb.JUDGE_FIXTURES:
                for alias in node.names:
                    home = _defining_module(node.module, alias.name)
                    # A judge module is pinned function by function already.
                    if home is not None and home not in judges:
                        assert (home, alias.name) in cb.JUDGE_FUNCTIONS, module


def test_a_helper_edit_changes_the_judge_digest(monkeypatch):
    before = cb.judge_digest()
    original = cb._definitions

    def edited(name):
        rows = original(name)
        return [
            (n, source + "  # edited") if (name, n) == ("transport", "reconcile_rounds") else (n, source)
            for n, source in rows
        ]

    monkeypatch.setattr(cb, "_definitions", edited)
    assert cb.judge_digest() != before


def test_an_unpinned_judge_fails(catalogs):
    manifest = cb.load()
    del manifest["advisory_judge"]
    assert cb.check(manifest, catalogs) == ["the advisory judge is not pinned in the manifest"]


def test_the_judge_functions_exist():
    assert len(cb.judge_digest()) == 64


def test_deferred_shell_text_twins_accept_the_containment_conflict_code():
    accepted = cb.verdict_inputs()
    conflict = "native_shell_deferred_text_containment_conflict"
    cases = {"shell-trap-action-git-metadata-review", "shell-alias-text-git-metadata-twin-protected"}
    assert {case for case, verdict in accepted.items() if conflict in verdict["deny_reasons"]} == cases
