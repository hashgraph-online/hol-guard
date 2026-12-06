from codex_plugin_scanner.release_diff import build_release_diff


def _payload(
    *,
    revision: str,
    score: int,
    findings: list[dict[str, str]],
    capabilities: list[str],
) -> dict[str, object]:
    return {
        "universal": {
            "schemaVersion": "universal-scan-result.v1",
            "artifact": {
                "artifactKind": "plugin",
                "sourceRevision": revision,
                "releaseVersion": revision,
                "packageDigest": None,
                "surfaces": ["mcp"],
            },
            "decision": {"securityScore": score},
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
        capabilities=["transport:stdio", "capability:read"],
    )
    current = _payload(
        revision="new",
        score=74,
        findings=[{"ruleId": "NEW", "severity": "high"}, {"ruleId": "CHANGED", "severity": "high"}],
        capabilities=["transport:streamable-http", "capability:read"],
    )

    diff = build_release_diff(current, baseline)

    assert diff["status"] == "changed"
    assert diff["comparable"] is True
    assert diff["scoreChange"] == -6
    assert diff["findings"] == {
        "new": ["NEW"],
        "resolved": ["OLD"],
        "severityChanged": ["CHANGED"],
    }
    assert diff["capabilities"] == {
        "added": ["transport:streamable-http"],
        "removed": ["transport:stdio"],
    }
    assert "read" not in str(diff)


def test_release_diff_rejects_an_invalid_baseline_without_guessing() -> None:
    diff = build_release_diff({"universal": {}}, {"universal": {}})
    assert diff == {
        "schemaVersion": "release-diff.v1",
        "status": "unknown",
        "reason": "invalid_universal_result",
    }
