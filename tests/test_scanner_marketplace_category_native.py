"""Marketplace category capture and selected-runtime transport regression controls."""

from __future__ import annotations

import hashlib
import json

import pytest

from codex_plugin_scanner.checks import category_native, marketplace, marketplace_native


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
    legacy = marketplace._legacy_run_marketplace_checks(tmp_path)
    original_loader = marketplace.load_marketplace_context
    original_validator = marketplace.validate_marketplace_path_requirements
    calls = []
    validations = []

    def load(root):
        calls.append(root)
        return original_loader(root)

    def validate(context, row):
        validations.append(row)
        return original_validator(context, row)

    monkeypatch.setattr(marketplace, "load_marketplace_context", load)
    monkeypatch.setattr(marketplace, "validate_marketplace_path_requirements", validate)
    monkeypatch.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
    assert marketplace.run_marketplace_checks(tmp_path) == legacy
    assert len(calls) == 3
    old_validations = list(validations)
    calls.clear()
    validations.clear()

    def limit(feature, command, prepare, **kwargs):
        assert feature == "native-scanner-marketplace-category-v1"
        assert command == "scanner-category-validation"
        assert kwargs["bounded_input"]
        wire = prepare()
        if raw is None:
            assert wire is None
            return None
        assert "PRIVATE_PATH" not in wire and str(tmp_path) not in wire
        path.unlink(missing_ok=True)
        kwargs["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "marketplace",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": "output_limit",
        }

    monkeypatch.setattr(category_native, "runtime_answer", limit)
    assert marketplace.run_marketplace_checks(tmp_path) == legacy
    assert len(calls) == 3
    assert validations == old_validations


def test_ambiguous_postdispatch_does_not_replay(tmp_path, monkeypatch):
    (tmp_path / "marketplace.json").write_text('{"name":"example","plugins":[]}', encoding="utf-8")

    def ambiguous(feature, command, prepare, **kwargs):
        assert prepare()
        kwargs["on_dispatch"]()
        return None

    monkeypatch.setattr(category_native, "runtime_answer", ambiguous)

    def forbidden(*args, **kwargs):
        pytest.fail("Ambiguous selected result must not run legacy scoring")

    monkeypatch.setattr(marketplace_native._Snapshot, "legacy_checks", forbidden)
    with pytest.raises(category_native.NativeCategoryValidationError):
        marketplace.run_marketplace_checks(tmp_path)


def test_predispatch_row_limit_keeps_captured_first_observation(tmp_path, monkeypatch):
    path = tmp_path / "marketplace.json"
    path.write_text(json.dumps({"name": "example", "plugins": [False, False]}), encoding="utf-8")
    expected_first = marketplace.check_marketplace_json(tmp_path)
    monkeypatch.setattr(marketplace_native, "_MAX_ROWS", 1)

    def preflight(feature, command, prepare, **kwargs):
        assert prepare() is None
        path.unlink()
        return None

    monkeypatch.setattr(category_native, "runtime_answer", preflight)
    checks = marketplace.run_marketplace_checks(tmp_path)
    assert checks[0] == expected_first
    assert not checks[1].applicable and not checks[2].applicable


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
    expected = marketplace._legacy_run_marketplace_checks(tmp_path)

    def native(feature, command, prepare, **kwargs):
        wire = prepare()
        request = json.loads(wire)
        locations = request["facts"]["locations"]
        kwargs["on_dispatch"]()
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
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "marketplace",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "checks": rows,
        }

    monkeypatch.setattr(category_native, "runtime_answer", native)
    if mode == "honest":
        assert marketplace.run_marketplace_checks(tmp_path) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            marketplace.run_marketplace_checks(tmp_path)


def test_three_absent_observations_need_no_native_dispatch_or_old_scoring(tmp_path, monkeypatch):
    expected = marketplace._legacy_run_marketplace_checks(tmp_path)
    original = marketplace.load_marketplace_context
    calls = []

    def load(root):
        calls.append(root)
        return original(root)

    def selected(_feature, _command, prepare, **_kwargs):
        assert prepare() is None
        return None

    def forbidden(*_args, **_kwargs):
        pytest.fail("Three captured absences need no old scoring or native dispatch")

    monkeypatch.setattr(marketplace, "load_marketplace_context", load)
    monkeypatch.setattr(category_native, "runtime_answer", selected)
    for check in (
        "_legacy_run_marketplace_checks",
        "check_marketplace_json",
        "check_policy_fields",
        "check_sources_safe",
    ):
        monkeypatch.setattr(marketplace, check, forbidden)
    assert marketplace.run_marketplace_checks(tmp_path) == expected
    assert len(calls) == 3
    assert all(not check.applicable and check.passed for check in expected)


def test_mixed_absent_and_present_observations_still_dispatch(tmp_path, monkeypatch):
    manifest = tmp_path / "marketplace.json"
    manifest.write_text('{"name":"example","plugins":[]}', encoding="utf-8")
    original = marketplace.load_marketplace_context
    reads = 0

    def load(root):
        nonlocal reads
        reads += 1
        return None if reads == 1 else original(root)

    def selected(_feature, _command, prepare, **kwargs):
        wire = prepare()
        facts = json.loads(wire)["facts"]
        assert facts["json"]["status"] == "absent"
        assert facts["policy"]["status"] == facts["sources"]["status"] == "present"
        kwargs["on_dispatch"]()
        return None

    monkeypatch.setattr(marketplace, "load_marketplace_context", load)
    monkeypatch.setattr(category_native, "runtime_answer", selected)
    with pytest.raises(category_native.NativeCategoryValidationError):
        marketplace.run_marketplace_checks(tmp_path)
    assert reads == 3
