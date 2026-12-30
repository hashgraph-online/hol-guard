"""Whole code quality category parity and bounded native transport."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.checks import category_native, code_quality
from tests.scanner_code_quality_category_fixtures import capture, cases, redacted_checks

_ORACLE = Path(__file__).parents[1] / "rust/crates/guard-runtime/testdata/scanner_category_code_quality_parity.json"


def _oracle():
    return json.loads(_ORACLE.read_text(encoding="utf-8"))


def test_finite_observations_match_frozen_actual_python(tmp_path: Path, monkeypatch) -> None:
    vectors = []
    for fixture in cases():
        facts, slots, dynamic, shell = capture(tmp_path, monkeypatch, fixture)
        old = code_quality._project_eval(dynamic), code_quality._project_shell(shell)
        assert "PRIVATE" not in json.dumps(facts)
        vectors.append(
            {"facts": facts, "slot_count": len(slots), "checks": redacted_checks(old, slots, dynamic, shell)}
        )
    assert json.loads(json.dumps(vectors)) == _oracle()


@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "hostless",
        "predispatch",
        "bounded",
        "limit",
        "current",
        "lost",
        "forged",
        "wrong_path",
        "wrong_display",
        "wrong_order",
        "false_message",
        "wrong_title",
        "wrong_remediation",
        "wrong_shell_message",
        "wrong_shell_description",
    ],
)
def test_complete_category_transport_reuses_only_captured_observations(tmp_path: Path, monkeypatch, mode: str) -> None:
    case_index = 7 if mode == "wrong_order" else 5
    fixture = cases()[case_index]
    facts, slots, dynamic, shell = capture(tmp_path, monkeypatch, fixture)
    expected = code_quality._project_eval(dynamic), code_quality._project_shell(shell)
    vector = _oracle()[case_index]
    assert facts == vector["facts"] and len(slots) == vector["slot_count"]
    walks = iter(fixture)
    calls: list[str] = []
    reads: list[object] = []

    def walk(*_args):
        reads.append(object())
        return next(walks)

    monkeypatch.setattr(code_quality, "_find_code_files", walk)
    if mode == "bounded":
        monkeypatch.setattr(category_native, "_MAX_SLOTS", 1)

    def transport(feature, command, build, **options):
        assert feature == "native-scanner-code-quality-category-v1"
        assert command == "scanner-category-validation"
        assert options["bounded_input"] is True
        calls.append(feature)
        if mode in {"prior", "hostless"}:
            return None
        wire = build()
        assert len(reads) == 2
        if mode == "bounded":
            assert wire is None
            return None
        assert isinstance(wire, str)
        assert "PRIVATE" not in wire
        request = json.loads(wire)
        assert request["facts"] == facts
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        header = {
            "schema": "guard-scanner-category-result.v1",
            "category": "code-quality",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        }
        if mode == "limit":
            return {**header, "result": "output_limit"}
        result = {**header, "checks": vector["checks"]}
        if mode == "forged":
            result["checks"] = [*vector["checks"]]
            result["checks"][0] = {**vector["checks"][0], "findings": [], "passed": True, "points": 5}
        if mode in {
            "wrong_path",
            "wrong_display",
            "wrong_order",
            "false_message",
            "wrong_title",
            "wrong_remediation",
            "wrong_shell_message",
            "wrong_shell_description",
        }:
            result["checks"] = json.loads(json.dumps(vector["checks"]))
            dynamic_check, shell_check = result["checks"]
            if mode == "wrong_path":
                dynamic_check["findings"][0]["file_path"] = "__hol_scanner_slot_0__"
            elif mode == "wrong_display":
                dynamic_check["findings"][0]["description"] = dynamic_check["findings"][0]["description"].replace(
                    "__hol_scanner_slot_0__", "__hol_scanner_slot_1__"
                )
            elif mode == "wrong_order":
                assert dynamic_check["findings"][0]["file_path"] == dynamic_check["findings"][1]["file_path"]
                assert dynamic_check["findings"][0]["description"] != dynamic_check["findings"][1]["description"]
                dynamic_check["findings"].reverse()
            elif mode == "false_message":
                dynamic_check["message"] = "No eval() or new Function() usage detected"
            elif mode == "wrong_title":
                dynamic_check["findings"][0]["title"] = "Synthetic false title"
            elif mode == "wrong_remediation":
                dynamic_check["findings"][0]["remediation"] = "Synthetic false remediation"
            elif mode == "wrong_shell_message":
                shell_check["message"] = "No shell injection patterns detected"
            else:
                shell_check["findings"][0]["description"] = "Synthetic false description"
        return result

    monkeypatch.setattr(category_native, "runtime_answer", transport)

    def no_legacy(*_args):
        pytest.fail("Selected current category used the old scoring functions")

    rejected = mode in {
        "predispatch",
        "lost",
        "forged",
        "wrong_path",
        "wrong_display",
        "wrong_order",
        "false_message",
        "wrong_title",
        "wrong_remediation",
        "wrong_shell_message",
        "wrong_shell_description",
    }
    if mode == "current" or rejected:
        monkeypatch.setattr(code_quality, "_project_eval", no_legacy)
        monkeypatch.setattr(code_quality, "_project_shell", no_legacy)
    if rejected:
        with pytest.raises(category_native.NativeCategoryValidationError):
            code_quality.run_code_quality_checks(tmp_path)
    else:
        assert code_quality.run_code_quality_checks(tmp_path) == expected
    assert len(reads) == 2 and len(calls) == 1
    assert next(walks, None) is None


@pytest.mark.parametrize("case_index", range(9))
def test_bound_valid_oracle_result_keeps_exact_rendering(tmp_path: Path, monkeypatch, case_index: int) -> None:
    fixture = cases()[case_index]
    facts, _, dynamic, shell = capture(tmp_path, monkeypatch, fixture)
    expected = code_quality._project_eval(dynamic), code_quality._project_shell(shell)
    vector = _oracle()[case_index]
    walks = iter(fixture)
    monkeypatch.setattr(code_quality, "_find_code_files", lambda *_: next(walks))

    def transport(feature, command, build, **options):
        wire = build()
        assert json.loads(wire)["facts"] == facts
        options["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "code-quality",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "checks": vector["checks"],
        }

    def no_legacy(*_args):
        pytest.fail("A valid current response must not use the legacy scoring functions")

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    monkeypatch.setattr(code_quality, "_project_eval", no_legacy)
    monkeypatch.setattr(code_quality, "_project_shell", no_legacy)
    assert code_quality.run_code_quality_checks(tmp_path) == expected
    assert next(walks, None) is None


def test_two_walks_read_current_contents_in_old_order(tmp_path: Path, monkeypatch) -> None:
    file = tmp_path / "PRIVATE_changed.ts"
    file.write_text("eval(value);", encoding="utf-8")
    original = code_quality._find_code_files
    calls = []

    def discover(root, files=None):
        calls.append(root)
        if len(calls) == 2:
            file.write_text("exec(`command ${value}`);", encoding="utf-8")
        return original(root, files)

    monkeypatch.setattr(code_quality, "_find_code_files", discover)

    def bounded_output(feature, command, build, **options):
        assert feature == "native-scanner-code-quality-category-v1"
        wire = build()
        assert isinstance(wire, str)
        options["on_dispatch"]()
        file.write_text("value = 1;", encoding="utf-8")
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "code-quality",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": "output_limit",
        }

    monkeypatch.setattr(category_native, "runtime_answer", bounded_output)
    dynamic, shell = code_quality.run_code_quality_checks(tmp_path)
    assert [finding.rule_id for finding in dynamic.findings] == ["DANGEROUS_DYNAMIC_EXECUTION"]
    assert [finding.rule_id for finding in shell.findings] == ["SHELL_INJECTION_PATTERN"]
    assert calls == [tmp_path, tmp_path]


def test_observation_exception_does_not_replay_or_advance_to_second_walk(tmp_path: Path, monkeypatch) -> None:
    walks = []

    def fail(root, files=None):
        walks.append(root)
        raise ValueError("synthetic discovery failure")

    def transport(feature, command, build, **options):
        build()
        pytest.fail("A failed observation must escape before dispatch")

    monkeypatch.setattr(code_quality, "_find_code_files", fail)
    monkeypatch.setattr(category_native, "runtime_answer", transport)
    with pytest.raises(ValueError, match="synthetic discovery failure"):
        code_quality.run_code_quality_checks(tmp_path)
    assert walks == [tmp_path]


def test_slow_observation_does_not_spend_native_execution_budget(tmp_path: Path, monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_runtime

    clock = [100.0]
    (tmp_path / "safe.ts").write_text("const value = 2;", encoding="utf-8")
    walk = code_quality._find_code_files
    walks = []

    def slow_walk(root, files=None):
        walks.append(root)
        clock[0] += 6.0
        return walk(root, files)

    monkeypatch.setattr(category_native.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(code_quality, "_find_code_files", slow_walk)
    status_calls = []

    def status(*, deadline_monotonic):
        status_calls.append(deadline_monotonic)
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=tmp_path / "synthetic-runtime"),
            capabilities=SimpleNamespace(features=("native-scanner-code-quality-category-v1",)),
        )

    calls = []

    def process(_path, args, **options):
        calls.append(args)
        wire = options["input_text"]
        assert json.loads(wire)["facts"] == {"dynamic": [], "shell": []}
        assert options["timeout_seconds"] == 5.0
        assert options["bounded_input_deadline"] == 117.0
        return json.dumps(
            {
                "schema": "guard-scanner-category-result.v1",
                "category": "code-quality",
                "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
                "checks": _oracle()[0]["checks"],
            }
        )

    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    result = code_quality.run_code_quality_checks(tmp_path)
    assert all(check.passed for check in result)
    assert walks == [tmp_path, tmp_path]
    assert calls == [("scanner-category-validation", "--stdin")]
    assert status_calls == [105.0]
