"""Shared category result binding and exact scanner scoring invariants."""

from __future__ import annotations

import hashlib
import json

import pytest

from codex_plugin_scanner.checks import category_native as native
from codex_plugin_scanner.models import CheckResult


def _row(*, findings=(), applicable=True, completed=True, passed=True, points=4, maximum=4):
    return {
        "name": "Synthetic",
        "passed": passed,
        "points": points,
        "max_points": maximum,
        "message": "Check __hol_scanner_slot_0__",
        "findings": list(findings),
        "applicable": applicable,
        "completed": completed,
    }


def _finding():
    return {
        "rule_id": "SYN_UNCHECKED",
        "severity": "info",
        "category": "gemini",
        "title": "Synthetic",
        "description": "Check __hol_scanner_slot_0__",
        "remediation": "Synthetic only",
        "file_path": "__hol_scanner_slot_0__",
        "line_number": None,
        "source": "native",
    }


def test_category_contract_rejects_score_denominator_and_completion_forgery() -> None:
    contract = native.CheckContract("Synthetic", 4, {"SYN_UNCHECKED": "info"})
    slots = ("private-__hol_scanner_slot_1__",)
    assert native._decode(_row(), "gemini", slots, contract).message == "Check " + slots[0]
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode(_row(applicable=False, points=0, maximum=0), "gemini", slots, contract)
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode(_row(completed=False), "gemini", slots, contract)
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode(_row(points=1), "gemini", slots, contract)

    incomplete = native.CheckContract(
        "Synthetic", 4, {"SYN_UNCHECKED": "info"}, incomplete_rules=frozenset({"SYN_UNCHECKED"})
    )
    failed = _row(findings=(_finding(),), completed=False, passed=False, points=0)
    assert not native._decode(failed, "gemini", slots, incomplete).completed
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode({**failed, "completed": True}, "gemini", slots, incomplete)
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode(_row(completed=False), "gemini", slots, incomplete)

    conditional = native.CheckContract("Synthetic", 0, {"SYN_UNCHECKED": "info"}, applicable=None)
    assert not native._decode(_row(applicable=False, points=0, maximum=0), "gemini", slots, conditional).applicable
    with pytest.raises(native.NativeCategoryValidationError):
        native._decode(_row(applicable=True, points=0, maximum=0), "gemini", slots, conditional)


@pytest.mark.parametrize("mode", ["prior", "predispatch", "limit", "current", "lost", "bad_hash", "bad_slot"])
def test_category_bound_transport_and_no_ambiguous_replay(mode, monkeypatch) -> None:
    reads = []
    fallback = []
    slot = "private-__hol_scanner_slot_0__"
    contract = native.CheckContract("Synthetic", 4, {})
    expected = (CheckResult("Synthetic", True, 4, 4, f"Check {slot}"),)

    def prepare():
        reads.append(1)
        return {"positive": True}, (slot,)

    def legacy():
        fallback.append(len(reads))
        return expected

    def transport(feature, command, build, **options):
        assert feature == "native-scanner-gemini-category-v1"
        assert command == "scanner-category-validation"
        assert options["bounded_input"] is True
        if mode == "prior":
            return None
        wire = build()
        assert slot not in wire
        assert json.loads(wire)["slot_count"] == 1
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        header = {
            "schema": "guard-scanner-category-result.v1",
            "category": "gemini",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        }
        if mode == "limit":
            return {**header, "result": "output_limit"}
        row = _row()
        if mode == "bad_hash":
            header["request_sha256"] = "0" * 64
        if mode == "bad_slot":
            row["message"] = "Check __hol_scanner_slot_1__"
        return {**header, "checks": [row]}

    monkeypatch.setattr(native, "runtime_answer", transport)
    if mode in ("lost", "bad_hash", "bad_slot"):
        with pytest.raises(native.NativeCategoryValidationError):
            native.run_native_category("gemini", prepare, legacy, (contract,), allow_captured_fallback=True)
        assert not fallback
    else:
        assert (
            native.run_native_category("gemini", prepare, legacy, (contract,), allow_captured_fallback=True)
            == expected
        )
        expected_fallback = []
        if mode == "prior":
            expected_fallback = [0]
        elif mode in ("predispatch", "limit"):
            expected_fallback = [1]
        assert fallback == expected_fallback
    assert reads == ([] if mode == "prior" else [1])
