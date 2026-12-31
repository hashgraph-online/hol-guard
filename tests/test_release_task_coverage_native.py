"""Task coverage feature negotiation and installed batch parity."""

import json

import pytest

from codex_plugin_scanner.release_diff import build_release_diff


@pytest.mark.parametrize("version", ["2025-03-26", "2025-11-25"])
def test_task_coverage_feature_negotiation_sends_only_absence_facts(version, monkeypatch):
    from codex_plugin_scanner import release_diff, release_diff_legacy
    from tests.test_task_coverage_comparison import task_side

    current = task_side(version, extra=("resources",))
    baseline = task_side("2025-11-25", tasks=True)
    expected = release_diff_legacy.build_release_diff(current, baseline)
    original = release_diff.project_task_comparison
    calls = []

    def current_native(_feature, _command, request, **options):
        wire = request.build((release_diff._TASK_FEATURE,))
        envelope = json.loads(wire)
        assert envelope["task_coverage"] == {"current_absence": version == "2025-11-25", "baseline_absence": False}
        assert "protocolVersion" not in wire and "evidenceHash" not in wire and "producer" not in wire
        calls.append("current")
        options["on_dispatch"]()
        return expected.copy()

    def forbid(*_args, **_kwargs):
        pytest.fail("Selected current task coverage must not replay its Python comparator")

    with monkeypatch.context() as selected:
        selected.setattr(release_diff, "runtime_answer", current_native)
        selected.setattr(release_diff, "project_task_comparison", forbid)
        assert build_release_diff(current, baseline) == expected

    def prior_native(_feature, _command, request, **options):
        wire = request.build(())
        assert "task_coverage" not in json.loads(wire)
        calls.append("prior")
        options["on_dispatch"]()
        raw = expected.copy()
        raw.pop("reason", None)
        raw["capabilities"] = {
            "status": "compared",
            "added": ["capability:resources"],
            "removed": ["capability:tasks"],
        }
        return raw

    monkeypatch.setattr(release_diff, "runtime_answer", prior_native)
    monkeypatch.setattr(release_diff, "project_task_comparison", original)
    assert build_release_diff(current, baseline) == expected
    assert calls == ["current", "prior"]


@pytest.mark.parametrize("different", [False, True])
def test_installed_task_coverage_remains_exact_after_finding_batches(different, monkeypatch):
    import os

    from codex_plugin_scanner import release_diff, release_diff_legacy
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from tests.test_task_coverage_comparison import task_side

    if not runtime_offers("native-scanner-release-diff-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native release comparison must be installed")
        pytest.skip("Matching installed release comparison unavailable")

    findings = tuple({"ruleId": f"fixture-{i:03}", "severity": "low", "filePath": "file.py"} for i in range(60))
    current = task_side("2025-03-26", findings=findings)
    baseline = task_side("2025-11-25", tasks=True, findings=findings[:-1] if different else findings)
    expected = release_diff_legacy.build_release_diff(current, baseline)

    def forbid(*_args, **_kwargs):
        pytest.fail("Selected current task coverage must not replay its Python comparator")

    if runtime_offers(release_diff._TASK_FEATURE):
        monkeypatch.setattr(release_diff, "project_task_comparison", forbid)
    elif os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        pytest.fail("Current runtime must own task coverage projection")

    monkeypatch.setattr(release_diff, "_MAX_ROWS", 20)
    actual = build_release_diff(current, baseline)
    assert json.dumps(actual) == json.dumps(expected)
    assert actual["status"] == ("changed" if different else "unknown")
    assert actual["reason"] == "task_coverage_unavailable"
