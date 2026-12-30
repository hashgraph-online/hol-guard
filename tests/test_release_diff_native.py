"""Native release comparison parity and failure boundaries."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.release_diff import build_release_diff
from tests.release_diff_fixture import release_payload as _payload


def test_native_release_diff_refusal_withholds_report_facts(monkeypatch: pytest.MonkeyPatch) -> None:
    from collections.abc import Callable

    from codex_plugin_scanner import release_diff

    previous = _payload(revision="published-r1", score=80, findings=[], capabilities=["capability:tools"])
    current = _payload(revision="published-r2", score=81, findings=[], capabilities=["capability:resources"])

    def refuse(*_args: object, on_dispatch: Callable[[], None], **_kwargs: object) -> None:
        on_dispatch()

    monkeypatch.setattr(release_diff, "runtime_answer", refuse)
    result = build_release_diff(current, previous)
    assert result["status"] == "unknown"
    assert result["reason"] == "release_comparison_unavailable"
    assert result["scoreChange"] is None
    assert "published-r" not in json.dumps(result)


@pytest.mark.parametrize("entrypoint", ["cli", "action"])
def test_installed_release_diff_public_scan_matches_legacy(
    entrypoint: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os
    import sys

    from codex_plugin_scanner import release_diff, release_diff_legacy
    from codex_plugin_scanner.action_runner import main as action_main
    from codex_plugin_scanner.cli import main as cli_main
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    offered = runtime_offers("native-scanner-release-diff-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Matching native release comparison must be installed"
    elif not offered:
        pytest.skip("Matching installed release comparison unavailable")

    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    plugin = tmp_path / "catalog"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin/plugin.json").write_text(
        '{"name":"weather-catalog","version":"1.0.0","description":"Offline public fixture"}',
        encoding="utf-8",
    )
    args = ["scan", str(plugin), "--format", "json", "--cisco-skill-scan", "off", "--cisco-mcp-scan", "off"]
    assert cli_main([*args, "--source-revision", "a" * 40]) == 0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(capsys.readouterr().out, encoding="utf-8")
    result_path = tmp_path / "action-result.json"

    def scan() -> dict[str, object]:
        if entrypoint == "cli":
            assert cli_main([*args, "--diff-base", str(baseline), "--source-revision", "b" * 40]) == 0
            return json.loads(capsys.readouterr().out)["releaseDiff"]
        for key in (
            "GITHUB_EVENT_PATH",
            "GITHUB_OUTPUT",
            "GITHUB_REPOSITORY",
            "GITHUB_STEP_SUMMARY",
            "GITHUB_TOKEN",
            "UNIVERSAL_OUTPUT",
            "REGISTRY_PAYLOAD_OUTPUT",
        ):
            monkeypatch.delenv(key, raising=False)
        for key, value in {
            "MODE": "scan",
            "PLUGIN_DIR": str(plugin),
            "OUTPUT": str(result_path),
            "FORMAT": "json",
            "DIFF_BASE": str(baseline),
            "GITHUB_SHA": "b" * 40,
            "PUBLISH_HINT": "false",
            "ONLINE": "false",
            "REPORT_TO_HOL": "false",
            "SUBMISSION_ENABLED": "false",
            "UPLOAD_SARIF": "false",
            "FAIL_ON": "none",
            "MIN_SCORE": "0",
            "CISCO_SCAN": "off",
            "CISCO_MCP_SCAN": "off",
        }.items():
            monkeypatch.setenv(key, value)
        assert action_main() == 0
        return json.loads(result_path.read_text(encoding="utf-8"))["releaseDiff"]

    def no_reply(*_args: object, **_kwargs: object) -> None:
        return None

    with monkeypatch.context() as patch:
        patch.setattr(release_diff, "runtime_answer", no_reply)
        expected = scan()

    def no_legacy(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("Matching runtime must own release comparison")

    monkeypatch.setattr(release_diff_legacy, "build_release_diff", no_legacy)
    actual = scan()
    assert actual == expected
    # JSON object equality alone misses field sequence changes in the reports.
    assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
    assert actual["status"] == "changed"


def test_release_diff_wire_excludes_unconsumed_fields_and_private_labels() -> None:
    from codex_plugin_scanner import release_diff

    marker = "synthetic-private-field"
    before = _payload(revision="one", score=80, findings=[], capabilities=["capability:tools"])
    after = _payload(revision="two", score=81, findings=[], capabilities=[f"/private/{marker}"])
    before["unusedTopLevel"] = marker
    before["universal"]["unusedNested"] = marker
    before["universal"]["artifact"]["surfaces"] = [marker]
    before["universal"]["evidence"] = [{"type": "behavior", "command": marker, "receipts": [{"stdout": marker}]}]
    wire = release_diff._wire(after, before)
    assert wire is not None
    assert marker not in wire


@pytest.mark.parametrize("condition", ["oversize", "non_wire_identity", "response_recursion"])
def test_selected_native_release_diff_does_not_fall_back(
    condition: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from collections.abc import Callable

    from codex_plugin_scanner import release_diff, release_diff_legacy

    before = _payload(revision="before", score=80, findings=[], capabilities=[])
    after = _payload(revision="after", score=81, findings=[], capabilities=[])
    if condition == "oversize":
        monkeypatch.setattr(release_diff, "_MAX_WIRE", 16)
    elif condition == "non_wire_identity":
        after["universal"]["artifact"]["sourceRevision"] = {"historically_accepted": "shape"}

    def selected(
        _feature: str,
        _command: str,
        prepare: release_diff.RequestWithFeatures,
        *,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> None:
        wire = prepare.build(())
        if condition == "response_recursion":
            assert wire is not None
            on_dispatch()
            raise RecursionError("synthetic excessive response nesting")
        assert wire is None

    def no_fallback(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("Selected native operation must not run compatibility comparison")

    monkeypatch.setattr(release_diff, "runtime_answer", selected)
    monkeypatch.setattr(release_diff_legacy, "build_release_diff", no_fallback)
    result = build_release_diff(after, before)
    assert result["status"] == "unknown"
    assert result["reason"] == "release_comparison_unavailable"


def test_missing_native_feature_keeps_legacy_for_non_wire_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import release_diff

    before = _payload(revision="before", score=80, findings=[], capabilities=[])
    after = _payload(revision="after", score=81, findings=[], capabilities=[])
    after["universal"]["artifact"]["sourceRevision"] = {"historically_accepted": "shape"}

    def unavailable(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(release_diff, "runtime_answer", unavailable)
    result = build_release_diff(after, before)
    assert result["status"] == "changed"
    assert result["current"]["sourceRevision"] == {"historically_accepted": "shape"}


def test_installed_release_diff_preserves_nested_and_invalid_json_order(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from codex_plugin_scanner import release_diff_legacy
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    offered = runtime_offers("native-scanner-release-diff-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Matching native release comparison must be installed"
    elif not offered:
        pytest.skip("Matching installed release comparison unavailable")

    def side(revision: str, severities: tuple[str, ...]) -> dict[str, object]:
        return _payload(
            revision=revision,
            score=80,
            findings=[
                {"ruleId": "sample-rule", "severity": severity, "filePath": "catalog/plugin.json"}
                for severity in severities
            ],
            capabilities=[],
        )

    before = side("before", ("medium", "low", "medium"))
    after = side("after", ("medium", "high", "medium"))
    cases = (after, {"universal": {}})
    expected = [release_diff_legacy.build_release_diff(current, before) for current in cases]

    def no_legacy(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("Both parity cases must execute the installed Rust comparison")

    monkeypatch.setattr(release_diff_legacy, "build_release_diff", no_legacy)
    for current, reference in zip(cases, expected, strict=True):
        actual = build_release_diff(current, before)
        assert json.dumps(actual, indent=2) == json.dumps(reference, indent=2)


def test_ignored_static_evidence_does_not_consume_the_wire_budget() -> None:
    from codex_plugin_scanner import release_diff

    previous = _payload(revision="old", score=80, findings=[], capabilities=[])
    current = _payload(revision="new", score=81, findings=[], capabilities=[])
    previous["universal"]["evidence"] = [{"type": "static"}] * (release_diff._MAX_ROWS + 1)
    wire = release_diff._wire(current, previous)
    assert wire is not None
    assert json.loads(wire)["baseline"]["evidence"] == []
    previous["universal"]["evidence"].append({"type": "behavior", "verificationPass": False})
    wire = release_diff._wire(current, previous)
    assert wire is not None and len(json.loads(wire)["baseline"]["evidence"]) == 1


@pytest.mark.parametrize("reverse", [False, True])
def test_invalid_header_short_circuits_large_opposite_report(reverse: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import release_diff

    many = [{"ruleId": "fixture-rule", "filePath": "catalog/forecast.json", "severity": "low"}] * (
        release_diff._MAX_ROWS + 1
    )
    good = _payload(revision="good", score=80, findings=many, capabilities=[])
    bad = {"universal": {"schemaVersion": "unrecognized"}}

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Invalid headers must not project either report")

    monkeypatch.setattr(release_diff, "_side", unexpected)
    wire = release_diff._wire(*((bad, good) if reverse else (good, bad)))
    assert wire is not None
    record = json.loads(wire)
    assert record["current"] == record["baseline"] == {"artifact": None}


def test_capability_graph_receives_shared_absolute_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    from collections.abc import Callable
    from types import SimpleNamespace

    from codex_plugin_scanner import artifact_graph, release_diff
    from codex_plugin_scanner.guard.mdm import runtime_request

    clock = [100.0]
    reading = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(release_diff, "time", reading)
    monkeypatch.setattr(artifact_graph, "time", reading)
    before = _payload(revision="same", score=80, findings=[], capabilities=["capability:tools"])
    after = _payload(revision="same", score=81, findings=[], capabilities=["capability:tools"])

    def graph(
        feature: str,
        _command: str,
        _wire: str,
        *,
        deadline: float,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> None:
        assert feature == "native-scanner-artifact-graph-v1"
        assert deadline == 105.0
        on_dispatch()
        clock[0] = deadline

    def compare(
        _feature: str,
        _command: str,
        build: release_diff.RequestWithFeatures,
        *,
        deadline: float,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> dict[str, object]:
        assert deadline == 108.0
        clock[0] = 104.0
        wire = build.build(())
        assert wire is not None and json.loads(wire)["projection_unavailable"] is True
        assert deadline - clock[0] == 3.0
        on_dispatch()
        result = release_diff._unavailable()
        result.update(reason="capability_projection_unavailable", scoreChange=1, status="changed")
        return result

    monkeypatch.setattr(runtime_request, "runtime_answer", graph)
    monkeypatch.setattr(release_diff, "runtime_answer", compare)
    result = build_release_diff(after, before)
    assert result["reason"] == "capability_projection_unavailable"
    assert result["scoreChange"] == 1


@pytest.mark.parametrize("field", ["findings", "artifact", "score", "occurrence", "capabilities"])
def test_native_release_diff_rejects_invalid_nested_reply(field: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import release_diff

    reply = release_diff._unavailable()
    if field == "findings":
        reply["findings"] = None
    elif field == "artifact":
        reply["current"]["artifactKind"] = ["plugin"]
    elif field == "score":
        reply["scoreChange"] = 101
    elif field == "occurrence":
        reply["findings"]["new"] = [
            {"ruleId": "rule", "severity": "low", "filePath": None, "lineNumber": 1, "count": True}
        ]
    else:
        reply["capabilities"]["added"] = [{"private": "not a label"}]
    monkeypatch.setattr(release_diff, "runtime_answer", lambda *_args, **_kwargs: reply)
    safe = build_release_diff({}, {})
    assert safe == release_diff._unavailable()
    assert safe is not reply


def test_installed_native_comparison_batches_reports_above_original_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from codex_plugin_scanner import release_diff, release_diff_legacy
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-scanner-release-diff-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native release comparison must be installed")
        pytest.skip("Matching installed release comparison unavailable")

    def row(index: int, severity: str) -> dict[str, str]:
        return {
            "ruleId": "fixture-rule",
            "filePath": f"catalog/{'r' * 160}/{index:04}.json",
            "severity": severity,
        }

    now = [row(i, "medium" if i == 1500 else "low") for i in range(1, 2301)]
    old = [row(i, "low") for i in range(2300)]
    now.append(row(500, "low"))
    after = _payload(revision="same", score=81, findings=now, capabilities=[])
    before = _payload(revision="same", score=80, findings=old, capabilities=[])
    assert len(now) + len(old) > release_diff._MAX_ROWS
    assert len(json.dumps((now, old)).encode("utf-8")) > release_diff._MAX_WIRE
    expected = release_diff_legacy.build_release_diff(after, before)

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Large native comparison must not fall back to Python")

    monkeypatch.setattr(release_diff_legacy, "build_release_diff", no_legacy)
    actual = build_release_diff(after, before)
    assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
    assert actual["scoreChange"] == 1
    assert len(actual["findings"]["new"]) == 2
    assert len(actual["findings"]["resolved"]) == 1
    assert len(actual["findings"]["severityChanged"]) == 1


def test_failed_later_native_frame_does_not_publish_partial_comparison() -> None:
    import time

    from codex_plugin_scanner import release_diff
    from codex_plugin_scanner.release_diff_batch import collect_findings

    base = release_diff._unavailable()
    first = {
        "status": "changed",
        "comparable": True,
        "findings": {
            "new": [{"ruleId": "fixture", "severity": "low", "filePath": None, "lineNumber": None, "count": 1}],
            "resolved": [],
            "severityChanged": [],
        },
    }
    second = {"status": "unknown", "reason": "invalid_universal_result", "comparable": False}

    def run(request: str) -> dict[str, object]:
        return first if request == "first" else second

    assert not collect_findings(base, iter(("first", "second")), run, deadline=time.monotonic() + 5.0)
    assert base == release_diff._unavailable()


@pytest.mark.parametrize("version", ["2025-03-26", "2025-11-25"])
@pytest.mark.parametrize("reverse", [False, True])
def test_installed_task_coverage_comparison_matches_prior_python(version, reverse, monkeypatch):
    import os

    from codex_plugin_scanner import release_diff, release_diff_legacy
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from tests.test_task_coverage_comparison import task_side

    if not runtime_offers("native-scanner-release-diff-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native release comparison must be installed")
        pytest.skip("Matching installed release comparison unavailable")

    absent = task_side(version, extra=("resources",), score=81)
    observed = task_side("2025-11-25", tasks=True)
    current, baseline = (observed, absent) if reverse else (absent, observed)
    expected = release_diff_legacy.build_release_diff(current, baseline)

    def no_legacy(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("Matching runtime must own release comparison")

    monkeypatch.setattr(release_diff_legacy, "build_release_diff", no_legacy)
    if runtime_offers(release_diff._TASK_FEATURE):
        monkeypatch.setattr(release_diff, "project_task_comparison", no_legacy)
    elif os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        pytest.fail("Current runtime must own task coverage projection")
    actual = build_release_diff(current, baseline)
    assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
    assert actual["capabilities"]["status"] == ("compared" if version == "2025-11-25" else "unknown")
    assert actual["scoreChange"] == (-1 if reverse else 1)


def test_task_coverage_missing_native_feature_uses_same_prior_projection(monkeypatch):
    from codex_plugin_scanner import release_diff, release_diff_legacy
    from tests.test_task_coverage_comparison import task_side

    current = task_side("2025-03-26", extra=("resources",))
    baseline = task_side("2025-11-25", tasks=True)
    expected = release_diff_legacy.build_release_diff(current, baseline)
    monkeypatch.setattr(release_diff, "runtime_answer", lambda *_args, **_kwargs: None)
    actual = build_release_diff(current, baseline)
    assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
    assert actual["capabilities"] == {"status": "unknown", "added": ["capability:resources"], "removed": []}


@pytest.mark.parametrize("version", ["2025-03-26", "2025-11-25"])
@pytest.mark.parametrize("reverse", [False, True])
def test_installed_task_declaration_partial_coverage_matches_legacy(version, reverse, monkeypatch):
    import os

    from codex_plugin_scanner import release_diff, release_diff_legacy
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from codex_plugin_scanner.task_coverage import TASK_LABEL
    from tests.test_task_coverage_comparison import _declare_tasks, task_side

    if not runtime_offers("native-scanner-release-diff-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native release comparison must be installed")
        pytest.skip("Matching installed release comparison unavailable")

    absent = task_side(version, extra=("resources",), score=81)
    observed = task_side("2025-11-25", tasks=True)
    _declare_tasks(observed)
    current, baseline = (observed, absent) if reverse else (absent, observed)
    expected = release_diff_legacy.build_release_diff(current, baseline)

    def no_legacy(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("Matching runtime must own release comparison")

    with monkeypatch.context() as native_only:
        native_only.setattr(release_diff_legacy, "build_release_diff", no_legacy)
        if runtime_offers(release_diff._TASK_FEATURE):
            native_only.setattr(release_diff, "project_task_comparison", no_legacy)
        elif os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Current runtime must own task coverage projection")
        actual = build_release_diff(current, baseline)
    assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
    assert actual["capabilities"]["status"] == ("compared" if version == "2025-11-25" else "unknown")
    assert actual["capabilities"]["added" if reverse else "removed"] == [TASK_LABEL]

    # A compatible prior runtime without the feature uses the same projection.
    monkeypatch.setattr(release_diff, "runtime_answer", lambda *_args, **_kwargs: None)
    prior = build_release_diff(current, baseline)
    assert json.dumps(prior, indent=2) == json.dumps(expected, indent=2)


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
