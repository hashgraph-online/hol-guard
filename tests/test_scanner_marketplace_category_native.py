"""Marketplace category capture and selected-runtime transport regression controls."""

from __future__ import annotations

import json

import pytest
from codex_plugin_scanner.checks import category_native, category_page, marketplace, marketplace_native
from tests import scanner_marketplace_historical as historical


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "{",
        "[]",
        "{}",
        '{"name":42}',
        '{"name":"example","plugins":[false,{"source":{}},{"source":"remote"}]}',
        '{"name":"example","plugins":[{"source":{"source":"local","path":"../PRIVATE_PATH"}}]}',
    ],
)
def test_prior_and_explicit_output_limit_reuse_original_observations(tmp_path, monkeypatch, raw):
    path = tmp_path / "marketplace.json"
    if raw is not None:
        path.write_text(raw, encoding="utf-8")
    legacy = historical._legacy_run_marketplace_checks(tmp_path)
    original_loader = marketplace_native.load_marketplace_context
    original_validator = marketplace_native.validate_marketplace_path_requirements
    calls = []
    validations = []

    def load(root):
        calls.append(root)
        return original_loader(root)

    def validate(context, row):
        validations.append(row)
        return original_validator(context, row)

    monkeypatch.setattr(marketplace_native, "load_marketplace_context", load)
    monkeypatch.setattr(marketplace_native, "validate_marketplace_path_requirements", validate)

    def limit(category, facts, slots):
        assert category == "marketplace"
        wire = json.dumps(facts)
        assert "PRIVATE_PATH" not in wire and str(tmp_path) not in wire
        path.unlink(missing_ok=True)
        raise category_native.NativeCategoryValidationError("output limit")

    monkeypatch.setattr(category_page, "category_transport", lambda: limit)
    if raw is None:
        assert marketplace.run_marketplace_checks(tmp_path) == legacy
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            marketplace.run_marketplace_checks(tmp_path)
    assert len(calls) == 3
    if raw is None or raw in ("{", "[]", "{}", '{"name":42}'):
        assert not validations
    assert len(legacy) == 3


def test_ambiguous_postdispatch_does_not_replay(tmp_path, monkeypatch):
    (tmp_path / "marketplace.json").write_text('{"name":"example","plugins":[]}', encoding="utf-8")
    calls = []

    def ambiguous(*args):
        calls.append(1)
        raise category_native.NativeCategoryValidationError("lost")

    monkeypatch.setattr(category_page, "category_transport", lambda: ambiguous)
    with pytest.raises(category_native.NativeCategoryValidationError):
        marketplace.run_marketplace_checks(tmp_path)
    assert calls == [1]
    assert not hasattr(marketplace, "_legacy_run_marketplace_checks")


def test_oversized_native_slices_keep_full_observations(tmp_path, monkeypatch, native_hook_force):
    path = tmp_path / "marketplace.json"
    path.write_text(json.dumps({"name": "example", "plugins": [False, False]}), encoding="utf-8")
    expected = historical._legacy_run_marketplace_checks(tmp_path)
    monkeypatch.setattr(marketplace_native, "_MAX_ROWS", 1)
    assert marketplace.run_marketplace_checks(tmp_path) == expected


@pytest.mark.parametrize(
    "mode", ["honest", "all-pass", "invalid-json-pass", "suppress", "reorder", "wrong-rule", "wrong-path"]
)
def test_bound_native_reply_cannot_hide_observed_failures(tmp_path, monkeypatch, mode):
    path = tmp_path / "marketplace.json"
    path.write_text(
        json.dumps(
            {
                "name": "example",
                "plugins": [
                    {"source": {"source": "local", "path": "../PRIVATE_PATH"}, "policy": {}},
                    False,
                ],
            }
        ),
        encoding="utf-8",
    )
    if mode == "invalid-json-pass":
        path.write_text("{", encoding="utf-8")
    expected = historical._legacy_run_marketplace_checks(tmp_path)

    def native(category, facts, slots):
        assert category == "marketplace"
        locations = facts["locations"]
        rows = []
        for index, check in enumerate(expected):
            findings = [
                {
                    "rule_id": item.rule_id,
                    "severity": item.severity.value,
                    "category": item.category,
                    "title": item.title,
                    "description": item.description,
                    "remediation": item.remediation,
                    "file_path": f"__hol_scanner_slot_{locations[index]}__",
                    "line_number": None,
                    "source": "native",
                }
                for item in check.findings
            ]
            rows.append(
                {
                    "name": check.name,
                    "passed": check.passed,
                    "applicable": check.applicable,
                    "completed": check.completed,
                    "points": check.points,
                    "max_points": check.max_points,
                    "message": check.message,
                    "findings": findings,
                }
            )
        if mode in {"all-pass", "invalid-json-pass"}:
            # Well-shaped, request-bound and internally consistent, but false.
            for row in rows:
                row.update(passed=True, points=row["max_points"], findings=[])
        elif mode == "suppress":
            rows[1]["findings"].pop(0)
        elif mode == "reorder":
            rows[1]["findings"].reverse()
        elif mode == "wrong-rule":
            rows[0]["findings"][0]["rule_id"] = "MARKETPLACE_SOURCE_INVALID"
        elif mode == "wrong-path":
            rows[0]["findings"][0]["file_path"] = "__hol_scanner_slot_99__"
        return rows

    monkeypatch.setattr(category_page, "category_transport", lambda: native)
    if mode == "honest":
        assert marketplace.run_marketplace_checks(tmp_path) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            marketplace.run_marketplace_checks(tmp_path)


def test_three_absent_observations_need_no_runtime(tmp_path, monkeypatch):
    expected = historical._legacy_run_marketplace_checks(tmp_path)
    original = marketplace_native.load_marketplace_context
    reads = []

    def load(root):
        reads.append(root)
        return original(root)

    monkeypatch.setattr(marketplace_native, "load_marketplace_context", load)

    def unexpected():
        pytest.fail("Ordinary absence must not dispatch a native scan")

    monkeypatch.setattr(category_page, "category_transport", unexpected)
    assert marketplace.run_marketplace_checks(tmp_path) == expected
    assert len(reads) == 3
    assert all(not check.applicable and check.passed for check in expected)


def test_mixed_absent_and_present_observations_still_dispatch(tmp_path, monkeypatch):
    manifest = tmp_path / "marketplace.json"
    manifest.write_text('{"name":"example","plugins":[]}', encoding="utf-8")
    original = marketplace_native.load_marketplace_context
    reads = 0

    def load(root):
        nonlocal reads
        reads += 1
        return None if reads == 1 else original(root)

    def selected(category, facts, slots):
        assert category == "marketplace"
        assert facts["json"]["status"] == "absent"
        assert facts["policy"]["status"] == facts["sources"]["status"] == "present"
        raise category_native.NativeCategoryValidationError("lost")

    monkeypatch.setattr(marketplace_native, "load_marketplace_context", load)
    monkeypatch.setattr(category_page, "category_transport", lambda: selected)
    with pytest.raises(category_native.NativeCategoryValidationError):
        marketplace.run_marketplace_checks(tmp_path)
    assert reads == 3
