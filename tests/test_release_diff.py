import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner.artifact_graph import ArtifactGraphUnavailableError
from codex_plugin_scanner.capabilities import observed_capability_drift
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.release_diff import build_release_diff
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _payload(
    *,
    revision: str,
    score: int,
    findings: list[dict[str, str]],
    capabilities: list[str],
    score_version: str | None = "security-score.v3",
    coverage_percent: int = 100,
    fingerprint: str | None = None,
    artifact_kind: str = "plugin",
) -> dict[str, object]:
    return {
        "universal": {
            "schemaVersion": "universal-scan-result.v1",
            "artifact": {
                "artifactKind": artifact_kind,
                "sourceRevision": revision,
                "releaseVersion": revision,
                "packageDigest": None,
                "surfaces": ["mcp"],
            },
            "decision": {
                "securityScore": score,
                **({"scoreVersion": score_version} if score_version is not None else {}),
            },
            "coverage": {
                "coveragePercent": coverage_percent,
                **({"coverageFingerprint": fingerprint} if fingerprint is not None else {}),
            },
            "findings": findings,
            "capabilitySnapshot": {
                "declared": [],
                "observed": capabilities,
                "digest": "digest",
            },
        },
    }


def test_release_diff_reports_findings_score_and_capability_changes() -> None:
    baseline = _payload(
        revision="old",
        score=80,
        findings=[{"ruleId": "OLD", "severity": "medium"}, {"ruleId": "CHANGED", "severity": "low"}],
        capabilities=["transport:stdio", "capability:tools"],
    )
    current = _payload(
        revision="new",
        score=74,
        findings=[{"ruleId": "NEW", "severity": "high"}, {"ruleId": "CHANGED", "severity": "high"}],
        capabilities=["transport:streamable-http", "capability:tools"],
    )

    diff = build_release_diff(current, baseline)

    assert diff["status"] == "changed"
    assert diff["comparable"] is True
    assert diff["scoreChange"] == -6
    assert diff["findings"] == {
        "new": [
            {"ruleId": "NEW", "severity": "high", "filePath": None, "lineNumber": None, "count": 1},
        ],
        "resolved": [
            {"ruleId": "OLD", "severity": "medium", "filePath": None, "lineNumber": None, "count": 1},
        ],
        "severityChanged": [
            {
                "ruleId": "CHANGED",
                "filePath": None,
                "lineNumber": None,
                "from": {"low": 1},
                "to": {"high": 1},
            },
        ],
    }
    assert diff["capabilities"] == {
        "status": "compared",
        "added": ["transport:streamable-http"],
        "removed": ["transport:stdio"],
    }
    assert "capability:tools" not in str(diff)


def test_release_diff_keeps_missing_capabilities_unknown() -> None:
    baseline = _payload(
        revision="old",
        score=80,
        findings=[],
        capabilities=["capability:tools"],
    )
    current = _payload(revision="new", score=80, findings=[], capabilities=[])
    current["universal"].pop("capabilitySnapshot")

    diff = build_release_diff(current, baseline)

    assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}


@pytest.mark.parametrize("static_baseline", [False, True])
def test_release_diff_keeps_capability_changes_unknown_across_observation_modes(static_baseline):
    static = _payload(revision="static", score=80, findings=[], capabilities=[])
    static["universal"]["capabilitySnapshot"]["declared"] = ["tools:fixture-reader"]
    verified = _payload(revision="verified", score=80, findings=[], capabilities=["transport:stdio"])
    verified["universal"]["capabilitySnapshot"]["declared"] = ["tools:fixture-reader"]
    verified["universal"]["capabilitySnapshot"]["stdioDiscoveryVerified"] = True
    current, baseline = (verified, static) if static_baseline else (static, verified)

    diff = build_release_diff(current, baseline)

    assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}


@pytest.mark.parametrize("label", ["prompts:canary", "commands:/example/canary", "file_paths:canary"])
def test_release_diff_withholds_private_legacy_declarations(label: str) -> None:
    baseline = _payload(revision="old", score=80, findings=[], capabilities=[])
    current = _payload(revision="new", score=80, findings=[], capabilities=[])
    baseline["universal"]["capabilitySnapshot"]["declared"] = [label]

    for left, right in ((current, baseline), (baseline, current)):
        diff = build_release_diff(left, right)
        assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}
        assert "canary" not in str(diff)


def test_private_observations_are_never_reported_as_changes() -> None:
    current = _payload(revision="new", score=80, findings=[], capabilities=["capability:tools"])
    baseline = _payload(revision="old", score=80, findings=[], capabilities=["capability:private-canary"])
    for left, right in ((current, baseline), (baseline, current)):
        diff = build_release_diff(left, right)
        assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}
        drift = observed_capability_drift(
            left["universal"]["capabilitySnapshot"], right["universal"]["capabilitySnapshot"]
        )
        assert drift == {"status": "unknown", "changedCapabilities": []}
        assert "private-canary" not in str(diff)


def test_release_diff_compares_two_declared_only_snapshots():
    baseline = _payload(revision="old", score=80, findings=[], capabilities=[])
    current = _payload(revision="new", score=80, findings=[], capabilities=[])
    baseline["universal"]["capabilitySnapshot"]["declared"] = ["tools:fixture-reader"]
    current["universal"]["capabilitySnapshot"]["declared"] = ["tools:fixture-search"]

    diff = build_release_diff(current, baseline)

    assert diff["capabilities"] == {
        "status": "compared",
        "added": ["tools:fixture-search"],
        "removed": ["tools:fixture-reader"],
    }


@pytest.mark.parametrize("partial_baseline", [False, True])
@pytest.mark.parametrize(
    "evidence",
    [
        {"type": "behavior", "verificationPass": False},
        {
            "type": "behavior",
            "verificationPass": True,
            "receipts": [{"transport": "stdio", "discoveryComplete": False}],
        },
        {"type": "behavior", "verificationPass": True, "receipts": [{"transport": "stdio"}]},
    ],
)
def test_release_diff_does_not_report_capability_changes_from_incomplete_discovery(partial_baseline, evidence):
    complete = _payload(revision="complete", score=80, findings=[], capabilities=["capability:tools"])
    partial = _payload(revision="partial", score=80, findings=[], capabilities=[])
    partial["universal"]["capabilitySnapshot"]["declared"] = ["declared:configuration"]
    partial["universal"]["evidence"] = [evidence]
    current, baseline = (complete, partial) if partial_baseline else (partial, complete)

    diff = build_release_diff(current, baseline)

    assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}


@pytest.mark.parametrize(
    ("current_fingerprint", "baseline_fingerprint", "current_percent", "expected"),
    [
        ("a" * 64, "a" * 64, 73, -5),
        ("a" * 64, "b" * 64, 78, None),
        ("a" * 64, None, 78, None),
        (None, "a" * 64, 78, None),
        ("invalid", "invalid", 78, None),
        (None, None, 78, -5),
        (None, None, 73, None),
    ],
)
def test_release_diff_compares_scores_on_matching_coverage(
    current_fingerprint: str | None,
    baseline_fingerprint: str | None,
    current_percent: int,
    expected: int | None,
) -> None:
    baseline = _payload(
        revision="old",
        score=78,
        findings=[],
        capabilities=["transport:stdio"],
        coverage_percent=78,
        fingerprint=baseline_fingerprint,
    )
    current = _payload(
        revision="new",
        score=73,
        findings=[{"ruleId": "EXAMPLE", "severity": "medium"}],
        capabilities=["transport:streamable-http"],
        coverage_percent=current_percent,
        fingerprint=current_fingerprint,
    )

    diff = build_release_diff(current, baseline)

    assert diff["scoreChange"] == expected
    assert diff["current"]["securityScore"] == 73
    assert diff["baseline"]["securityScore"] == 78
    assert diff["findings"]["new"][0]["ruleId"] == "EXAMPLE"
    assert diff["capabilities"]["added"] == ["transport:streamable-http"]


@pytest.mark.parametrize(
    ("current_version", "baseline_version", "current_kind"),
    [
        ("security-score.v4", "security-score.v3", "plugin"),
        (None, None, "plugin"),
        ("security-score.v3", "security-score.v3", "repository"),
    ],
)
def test_release_diff_withholds_incompatible_score_changes(
    current_version: str | None,
    baseline_version: str | None,
    current_kind: str,
) -> None:
    baseline = _payload(
        revision="same",
        score=78,
        findings=[],
        capabilities=[],
        score_version=baseline_version,
        fingerprint="a" * 64,
    )
    current = _payload(
        revision="same",
        score=73,
        findings=[],
        capabilities=[],
        score_version=current_version,
        fingerprint="a" * 64,
        artifact_kind=current_kind,
    )

    diff = build_release_diff(current, baseline)

    assert diff["comparable"] == (current_kind == "plugin")
    assert diff["scoreChange"] is None
    assert diff["status"] == ("unchanged" if current_kind == "plugin" else "changed")


def test_release_diff_preserves_repeated_finding_instances() -> None:
    baseline = _payload(
        revision="old",
        score=80,
        findings=[{"ruleId": "REPEATED", "severity": "medium"}],
        capabilities=[],
    )
    current = _payload(
        revision="new",
        score=80,
        findings=[
            {"ruleId": "REPEATED", "severity": "medium"},
            {"ruleId": "REPEATED", "severity": "medium"},
        ],
        capabilities=[],
    )

    diff = build_release_diff(current, baseline)

    assert diff["findings"]["new"] == [
        {"ruleId": "REPEATED", "severity": "medium", "filePath": None, "lineNumber": None, "count": 1},
    ]
    assert diff["findings"]["severityChanged"] == []


def test_release_diff_rejects_an_incomplete_universal_result() -> None:
    diff = build_release_diff(
        {"universal": {"schemaVersion": "universal-scan-result.v1"}},
        _payload(
            revision="old",
            score=80,
            findings=[],
            capabilities=[],
        ),
    )
    assert diff["status"] == "unknown"
    assert diff["reason"] == "invalid_universal_result"


def test_release_diff_matches_the_published_schema() -> None:
    fixture = Path(__file__).parent / "fixtures" / "good-plugin"
    result = scan_plugin(fixture, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    baseline = build_json_payload(result, effective_score=80)
    current = build_json_payload(result, effective_score=81)
    assert (
        baseline["universal"]["coverage"]["coverageFingerprint"]
        == current["universal"]["coverage"]["coverageFingerprint"]
    )
    diff = build_release_diff(current, baseline)
    assert diff["scoreChange"] == 1
    current["releaseDiff"] = diff

    root = Path(__file__).parents[1]
    report_schema = json.loads((root / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    universal_path = root / "docs" / "guard" / "schemas" / "universal-scan-result.v1.schema.json"
    universal_schema = json.loads(universal_path.read_text(encoding="utf-8"))
    for report in (baseline, current):
        Draft202012Validator(report_schema).validate(report)
        Draft202012Validator(universal_schema).validate(report["universal"])


def test_release_diff_tracks_tool_contract_changes_when_source_and_tool_count_match():
    def report(digest, **overrides):
        payload = _payload(revision="same", score=80, findings=[], capabilities=["capability:tools"])
        payload["universal"]["evidence"] = [
            {
                "type": "behavior",
                "verificationPass": True,
                "redactionState": "redacted",
                "receipts": [
                    {
                        "transport": "stdio",
                        "discoveryComplete": True,
                        "redacted": True,
                        "timedOut": False,
                        "capabilities": ["tools"],
                        "toolInventorySha256": digest,
                        **overrides,
                    }
                ],
            }
        ]
        return payload

    baseline = report("a" * 64)
    diff = build_release_diff(report("b" * 64), baseline)
    assert diff["mcpToolInventory"] == "changed"
    assert diff["status"] == "changed"
    assert diff["scoreChange"] == 0
    assert build_release_diff(baseline, baseline)["mcpToolInventory"] == "unchanged"
    mixed = report("b" * 64)
    resources = report(None, capabilities=["resources"])["universal"]["evidence"][0]["receipts"][0]
    del resources["toolInventorySha256"]
    mixed["universal"]["evidence"][0]["receipts"].append(resources)
    assert build_release_diff(mixed, baseline)["mcpToolInventory"] == "changed"
    resources["discoveryComplete"] = False
    assert build_release_diff(mixed, baseline)["mcpToolInventory"] == "unknown"
    for invalid in (
        report(None),
        report("invalid"),
        report("c" * 64, timedOut=True),
        report("d" * 64, discoveryComplete=False),
        report("e" * 64, redacted=False),
    ):
        for left, right in ((baseline, invalid), (invalid, baseline)):
            assert build_release_diff(left, right)["mcpToolInventory"] == "unknown"


def test_release_diff_rejects_an_invalid_baseline_without_guessing() -> None:
    diff = build_release_diff({"universal": {}}, {"universal": {}})
    assert diff["schemaVersion"] == "release-diff.v1"
    assert diff["status"] == "unknown"
    assert diff["reason"] == "invalid_universal_result"
    assert diff["capabilities"]["status"] == "unknown"


def test_release_diff_reports_unverified_capabilities_when_projection_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: object, **_kwargs: object) -> None:
        raise ArtifactGraphUnavailableError("fixture outage")

    monkeypatch.setattr("codex_plugin_scanner.release_diff.public_capability_groups", unavailable)
    baseline = _payload(revision="same", score=80, findings=[], capabilities=["capability:tools"])
    current = _payload(revision="same", score=80, findings=[], capabilities=["capability:resources"])
    diff = build_release_diff(current, baseline)
    assert diff["status"] == "unknown"
    assert diff["reason"] == "capability_projection_unavailable"
    assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}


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
        prepare: Callable[[], str | None],
        *,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> None:
        wire = prepare()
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


def test_installed_release_diff_preserves_nested_and_invalid_json_order() -> None:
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
    for current in (after, {"universal": {}}):
        expected = release_diff_legacy.build_release_diff(current, before)
        actual = build_release_diff(current, before)
        assert json.dumps(actual, indent=2) == json.dumps(expected, indent=2)
