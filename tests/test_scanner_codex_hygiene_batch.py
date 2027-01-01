"""Exercise the Codex batch transport with synthetic exact category replies."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import best_practices, category_native, operational_security
from codex_plugin_scanner.checks.codex_hygiene_batch import run_codex_hygiene_checks
from tests.test_scanner_best_practices_category_native import _reply as best_reply
from tests.test_scanner_best_practices_category_native import _sample as best_sample
from tests.test_scanner_operational_security_category_native import _reply as operational_reply
from tests.test_scanner_operational_security_category_native import _sample as operational_sample

_BATCH = "native-scanner-codex-hygiene-category-v1"
_OPERATIONAL = "native-scanner-operational-security-category-v1"
_BEST = "native-scanner-best-practices-category-v1"


@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "selected",
        "output_limit",
        "lost",
        "not_dispatched",
        "wrong_digest",
        "wrong_line",
        "crossed_slot",
        "wrong_order",
        "later_observation_error",
        "earlier_native_error",
    ],
)
def test_combined_codex_hygiene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    best_sample(tmp_path)
    operational_sample(tmp_path)
    original_operational = operational_security.observe
    original_best = best_practices.observe
    operational = original_operational(tmp_path)
    best = original_best(tmp_path)
    operational_facts, operational_labels = operational_security.wire(operational)
    best_facts, best_labels = best_practices.wire(best)
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        expected = (
            operational_security.run_operational_security_checks(tmp_path),
            best_practices.run_best_practice_checks(tmp_path),
        )

    observations: Counter[str] = Counter()
    calls: list[str] = []

    def observe_operational(root):
        observations["operational"] += 1
        return original_operational(root)

    def observe_best(root):
        observations["best"] += 1
        if mode in ("later_observation_error", "earlier_native_error"):
            raise OSError("synthetic later observation error")
        return original_best(root)

    monkeypatch.setattr(operational_security, "observe", observe_operational)
    monkeypatch.setattr(best_practices, "observe", observe_best)

    def transport(feature, command, prepare, **options):
        calls.append(feature)
        assert command == "scanner-category-validation"
        if mode == "prior":
            return None
        wire = prepare()
        if mode in ("later_observation_error", "earlier_native_error") and feature == _BATCH:
            assert wire is None
            return None
        assert isinstance(wire, str)
        if mode == "not_dispatched":
            return None
        options["on_dispatch"]()
        if mode == "lost" or mode == "earlier_native_error":
            return None
        request = json.loads(wire)
        if feature == _OPERATIONAL:
            return operational_reply(operational, operational_labels, wire)
        if feature == _BEST:
            return best_reply(best, best_labels, wire)
        assert feature == _BATCH
        assert request["slot_count"] == len(operational_labels) + len(best_labels)
        assert request["facts"] == {
            "operational": operational_facts,
            "operational_slots": len(operational_labels),
            "best": best_facts,
            "best_slots": len(best_labels),
        }
        for private in ("private-skill", "private-workflow", "private-action", "private body", str(tmp_path)):
            assert private not in wire
        header = {
            "schema": "guard-scanner-category-result.v1",
            "category": "codex-hygiene",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        }
        if mode == "output_limit":
            return {**header, "result": "output_limit"}
        op_rows = operational_reply(operational, operational_labels, wire)["checks"]
        best_rows = best_reply(best, best_labels, wire)["checks"]
        remapped = re.sub(
            r"__hol_scanner_slot_(\d+)__",
            lambda m: f"__hol_scanner_slot_{len(operational_labels) + int(m[1])}__",
            json.dumps(best_rows),
        )
        rows = [*op_rows, *json.loads(remapped)]
        if mode == "wrong_digest":
            header["request_sha256"] = "wrong"
        elif mode == "wrong_line":
            rows[0]["findings"][0]["line_number"] = 100
        elif mode == "crossed_slot":
            rows[len(op_rows)]["findings"][0]["file_path"] = "__hol_scanner_slot_0__"
        elif mode == "wrong_order":
            rows.reverse()
        return {**header, "checks": rows}

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    if mode == "later_observation_error":
        with pytest.raises(OSError, match="synthetic later observation error"):
            run_codex_hygiene_checks(tmp_path)
    elif mode in (
        "lost",
        "not_dispatched",
        "wrong_digest",
        "wrong_line",
        "crossed_slot",
        "wrong_order",
        "earlier_native_error",
    ):
        with pytest.raises(category_native.NativeCategoryValidationError):
            run_codex_hygiene_checks(tmp_path)
    else:
        assert run_codex_hygiene_checks(tmp_path) == expected
    assert observations == {"operational": 1, "best": 1}
    expected_calls = [_BATCH]
    if mode in ("prior", "output_limit"):
        expected_calls.extend((_OPERATIONAL, _BEST))
    elif mode in ("later_observation_error", "earlier_native_error"):
        expected_calls.append(_OPERATIONAL)
    assert calls == expected_calls
