"""Task coverage feature negotiation and installed batch parity."""

import hashlib
import json

import pytest
from codex_plugin_scanner.release_diff import build_release_diff


@pytest.mark.parametrize("version", ["2025-03-26", "2025-11-25"])
def test_task_coverage_feature_negotiation_sends_only_absence_facts(version, monkeypatch):
    from codex_plugin_scanner import release_diff

    from tests.test_release_diff_native import historical
    from tests.test_task_coverage_comparison import task_side

    current = task_side(version, extra=("resources",))
    baseline = task_side("2025-11-25", tasks=True)
    expected = historical(f"feature-{version}")
    calls = []

    def current_absence(_feature, _command, wire, **options):
        envelope = json.loads(wire)
        assert envelope["schema"] == "guard.scanner-release-task-absence.v1"
        assert options["allow_bundled_helper"] and options["bounded_input"]
        calls.append("absence")
        return {
            "schema": envelope["schema"],
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "measured": version == "2025-11-25",
        }

    def current_native(_feature, _command, request, **options):
        assert options["allow_bundled_helper"]
        assert options["extra_features"] == (release_diff._TASK_FEATURE, release_diff._TASK_ABSENCE_FEATURE)
        wire = request.build(options["extra_features"])
        envelope = json.loads(wire)
        assert envelope["task_coverage"] == {"current_absence": version == "2025-11-25", "baseline_absence": False}
        assert "protocolVersion" not in wire and "evidenceHash" not in wire and "producer" not in wire
        calls.append("comparison")
        return expected.copy()

    from codex_plugin_scanner import task_coverage

    monkeypatch.setattr(task_coverage, "runtime_answer", current_absence)
    monkeypatch.setattr(release_diff, "runtime_answer", current_native)
    # Public labels are independently validated by the native graph route.
    monkeypatch.setattr(release_diff, "public_capability_groups", lambda groups, **_k: [list(g) for g in groups])
    assert build_release_diff(current, baseline) == expected
    assert calls == ["absence", "comparison"]


@pytest.mark.parametrize("different", [False, True])
def test_installed_task_coverage_remains_exact_after_finding_batches(different, monkeypatch):
    import os

    from codex_plugin_scanner import release_diff
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    from tests.test_release_diff_native import historical
    from tests.test_task_coverage_comparison import task_side

    if not runtime_offers("native-scanner-release-diff-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native release comparison must be installed")
        pytest.skip("Matching installed release comparison unavailable")

    findings = tuple({"ruleId": f"fixture-{i:03}", "severity": "low", "filePath": "file.py"} for i in range(60))
    current = task_side("2025-03-26", findings=findings)
    baseline = task_side("2025-11-25", tasks=True, findings=findings[:-1] if different else findings)
    expected = historical(f"batch-{different}")
    monkeypatch.setattr(release_diff, "_MAX_ROWS", 20)
    actual = build_release_diff(current, baseline)
    assert json.dumps(actual) == json.dumps(expected)
    assert actual["status"] == ("changed" if different else "unknown")
    assert actual["reason"] == "task_coverage_unavailable"


def test_private_receipt_name_never_crosses_native_boundary(monkeypatch):
    from codex_plugin_scanner import task_coverage

    from tests.test_task_coverage_comparison import _rehash, task_side

    report = task_side("2025-11-25")["universal"]
    evidence = report["evidence"]
    evidence[0]["receipts"][0]["name"] = "synthetic-private-receipt"
    _rehash(evidence[0])
    monkeypatch.setattr(task_coverage, "runtime_answer", lambda *_a, **_k: pytest.fail("private name sent"))
    assert not task_coverage.task_absence_measured(report["capabilitySnapshot"], evidence, report["artifact"])
